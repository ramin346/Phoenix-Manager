// Phoenix forwards explicitly allowed TCP services between two authenticated peers.
package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const sample = 4 << 20
const timeout = 5 * time.Second

var slots = make(chan struct{}, 512)
var ports = map[uint16]bool{}
var cfg *tls.Config

func identity(dir string, server bool) (*tls.Config, error) {
	cert, e := tls.LoadX509KeyPair(dir+"/cert.pem", dir+"/key.pem")
	if e != nil {
		return nil, e
	}
	b, e := os.ReadFile(dir + "/peer.pem")
	if e != nil {
		return nil, e
	}
	peer := x509.NewCertPool()
	if !peer.AppendCertsFromPEM(b) {
		return nil, fmt.Errorf("invalid peer.pem")
	}
	c := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13, RootCAs: peer, ServerName: "phoenix.local", ClientCAs: peer}
	if server {
		c.ClientAuth = tls.RequireAndVerifyClientCert
	}
	return c, nil
}

func bridge(a, b net.Conn) {
	done := make(chan struct{}, 2)
	pipe := func(dst, src net.Conn) {
		_, err := io.Copy(dst, src)
		if h, ok := dst.(interface{ CloseWrite() error }); ok && err == nil {
			h.CloseWrite()
		} else {
			dst.Close()
		}
		done <- struct{}{}
	}
	go pipe(a, b)
	go pipe(b, a)
	<-done
	a.SetDeadline(time.Now().Add(time.Minute))
	b.SetDeadline(time.Now().Add(time.Minute))
	<-done
}

func serve(l net.Listener, handle func(net.Conn)) {
	for {
		c, e := l.Accept()
		if e != nil {
			return
		}
		select {
		case slots <- struct{}{}:
			go func() { defer func() { <-slots }(); defer c.Close(); handle(c) }()
		default:
			c.Close()
		}
	}
}

func target(p uint16) string { return fmt.Sprintf("127.0.0.1:%d", p) }
func exitConn(c net.Conn) {
	c.SetDeadline(time.Now().Add(timeout))
	var p uint16
	if binary.Read(c, binary.BigEndian, &p) != nil {
		return
	}
	if p == 0 { // Control channel for reachability and optional bounded speed sample
		c.Write([]byte{1})
		var op [1]byte
		if _, e := io.ReadFull(c, op[:]); e == nil && op[0] == 1 {
			c.SetDeadline(time.Now().Add(45 * time.Second))
			if _, e = io.CopyN(io.Discard, c, sample); e == nil {
				c.Write(make([]byte, sample))
			}
		}
		return
	}
	if !ports[p] {
		return
	}
	b, e := net.DialTimeout("tcp", target(p), 2*time.Second)
	if e != nil {
		return
	}
	defer b.Close()
	if _, e = c.Write([]byte{1}); e != nil {
		return
	}
	c.SetDeadline(time.Time{})
	bridge(c, b)
}
func connect(addr string, p uint16) (net.Conn, error) {
	deadline := time.Now().Add(timeout)
	c, e := tls.DialWithDialer(&net.Dialer{Deadline: deadline}, "tcp", addr, cfg)
	if e != nil {
		return nil, e
	}
	c.SetDeadline(deadline)
	var ack [1]byte
	if e = binary.Write(c, binary.BigEndian, p); e == nil {
		_, e = io.ReadFull(c, ack[:])
	}
	if e != nil || ack[0] != 1 {
		c.Close()
		return nil, fmt.Errorf("peer did not accept port %d", p)
	}
	c.SetDeadline(time.Time{})
	return c, nil
}

type route struct {
	addr                   string
	mu                     sync.Mutex
	ms, jitter, fail, mbps float64
	known, up              bool
	active                 atomic.Int64
}

func alert(msg string) {
	token, id := os.Getenv("BOT_TOKEN"), os.Getenv("CHAT_ID")
	if token == "" || id == "" {
		return
	}
	client := http.Client{Timeout: 6 * time.Second}
	r, e := client.PostForm("https://api.telegram.org/bot"+token+"/sendMessage", url.Values{"chat_id": {id}, "text": {msg}})
	if e != nil {
		log.Print("notification failed")
		return
	}
	defer r.Body.Close()
	if r.StatusCode != 200 {
		log.Print("notification status ", r.StatusCode)
	}
}
func (r *route) probe() {
	start := time.Now()
	c, e := connect(r.addr, 0)
	if c != nil {
		c.Close()
	}
	d := float64(time.Since(start)) / 1e6
	r.mu.Lock()
	ok := e == nil
	changed := r.known && ok != r.up
	r.known = true
	r.up = ok
	r.fail *= .8
	if !ok {
		r.fail += .2
	} else if r.ms == 0 {
		r.ms = d
	} else {
		delta := r.ms - d
		if delta < 0 {
			delta = -delta
		}
		r.jitter = .8*r.jitter + .2*delta
		r.ms = .8*r.ms + .2*d
	}
	msg := fmt.Sprintf("%s up=%t handshake=%.1fms jitter=%.1fms errors=%.1f%% active=%d", r.addr, ok, r.ms, r.jitter, r.fail*100, r.active.Load())
	r.mu.Unlock()
	log.Print(msg)
	if changed {
		go alert(msg)
	}
}
func (r *route) score() float64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := (1 + r.ms + r.jitter) * (1 + 4*r.fail) * (1 + float64(r.active.Load())/8)
	if r.mbps > 0 {
		s /= 1 + min(r.mbps, 1000)/100
	}
	if !r.up {
		s += 1e8
	}
	return s
}
func choose(rs []*route, skip map[*route]bool) *route {
	var best *route
	min := 1e30
	for _, r := range rs {
		if !skip[r] {
			if s := r.score(); s < min {
				best, min = r, s
			}
		}
	}
	return best
}
func forward(c net.Conn, p uint16, rs []*route, version string) {
	var header []byte
	if version != "off" {
		var err error
		header, err = proxyHeader(version, c.RemoteAddr().(*net.TCPAddr), c.LocalAddr().(*net.TCPAddr))
		if err != nil {
			log.Print(err)
			return
		}
	}
	tried := map[*route]bool{}
	for len(tried) < len(rs) {
		r := choose(rs, tried)
		tried[r] = true
		b, e := connect(r.addr, p)
		if e != nil {
			log.Printf("port %d via %s: %v", p, r.addr, e)
			continue
		}
		defer b.Close()
		if len(header) > 0 {
			b.SetWriteDeadline(time.Now().Add(timeout))
			if _, err := b.Write(header); err != nil {
				log.Printf("port %d PROXY write: %v", p, err)
				return
			}
			b.SetWriteDeadline(time.Time{})
		}
		r.active.Add(1)
		defer r.active.Add(-1)
		bridge(c, b)
		return
	}
}
func benchmark(addr string) (speed float64) {
	c, e := connect(addr, 0)
	if e != nil {
		log.Print(e)
		return
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(45 * time.Second))
	buf := make([]byte, sample+1)
	buf[0] = 1
	t := time.Now()
	if _, e = c.Write(buf); e != nil {
		log.Print(e)
		return
	}
	if _, e = io.ReadFull(c, buf[:1]); e != nil {
		log.Print(e)
		return
	}
	up := time.Since(t).Seconds()
	t = time.Now()
	if _, e = io.CopyN(io.Discard, c, sample-1); e != nil {
		log.Print(e)
		return
	}
	down := (sample - 1) * 8e-6 / time.Since(t).Seconds()
	fmt.Printf("%s upload %.2f Mbps download %.2f Mbps\n", addr, sample*8e-6/up, down)
	return min(sample*8e-6/up, down)
}
func main() {
	role := os.Getenv("ROLE")
	var e error
	cfg, e = identity(".", role == "exit")
	if e != nil {
		log.Fatal(e)
	}
	for _, s := range strings.Fields(os.Getenv("PORTS")) {
		n, e := strconv.ParseUint(s, 10, 16)
		if e != nil || n == 0 {
			log.Fatal("invalid port ", s)
		}
		ports[uint16(n)] = true
	}
	if len(ports) == 0 {
		log.Fatal("set PORTS")
	}
	if role == "exit" {
		_, ps, err := net.SplitHostPort(os.Getenv("LISTEN"))
		n, _ := strconv.Atoi(ps)
		if err != nil || n == 0 || ports[uint16(n)] {
			log.Fatal("invalid or conflicting tunnel port")
		}
		l, e := tls.Listen("tcp", os.Getenv("LISTEN"), cfg)
		if e != nil {
			log.Fatal(e)
		}
		serve(l, exitConn)
		log.Fatal("exit listener stopped")
	}
	if role != "entry" {
		log.Fatal("invalid ROLE")
	}
	var rs []*route
	for _, addr := range strings.Fields(os.Getenv("PATHS")) {
		rs = append(rs, &route{addr: addr})
	}
	if len(rs) == 0 {
		log.Fatal("set PATHS")
	}
	if len(os.Args) > 1 && os.Args[1] == "bench" {
		for _, r := range rs {
			benchmark(r.addr)
		}
		return
	}
	if os.Getenv("AUTO_BENCH") == "yes" {
		go func() {
			for {
				for _, r := range rs {
					speed := benchmark(r.addr)
					r.mu.Lock()
					r.mbps = speed
					r.mu.Unlock()
				}
				time.Sleep(30 * time.Minute)
			}
		}()
	}
	bind := os.Getenv("BIND")
	if net.ParseIP(bind) == nil {
		log.Fatal("set BIND to local IP")
	}
	for _, r := range rs {
		go func() {
			for {
				r.probe()
				time.Sleep(15 * time.Second)
			}
		}()
	}
	for p := range ports {
		l, e := net.Listen("tcp", net.JoinHostPort(bind, strconv.Itoa(int(p))))
		if e != nil {
			log.Fatal(e)
		}
		version := os.Getenv(fmt.Sprintf("PROXY_%d", p))
		if version == "" {
			version = "off"
		}
		if version != "off" && version != "v1" && version != "v2" {
			log.Fatal("invalid proxy setting for ", p)
		}
		log.Printf("listening %s proxy=%s", l.Addr(), version)
		go func() { serve(l, func(c net.Conn) { forward(c, p, rs, version) }); log.Fatal("entry listener stopped") }()
	}
	select {}
}
