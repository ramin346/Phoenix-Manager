package main

import (
	"encoding/hex"
	"net"
	"testing"
)

func TestProxyIPv6(t *testing.T) {
	a := &net.TCPAddr{IP: net.ParseIP("2001:db8::1"), Port: 1234}
	b := &net.TCPAddr{IP: net.ParseIP("2001:db8::2"), Port: 29985}
	line, err := proxyHeader("v1", a, b)
	if err != nil || string(line) != "PROXY TCP6 2001:db8::1 2001:db8::2 1234 29985\r\n" {
		t.Fatal(string(line), err)
	}
	buf, err := proxyHeader("v2", a, b)
	if err != nil || hex.EncodeToString(buf) != "0d0a0d0a000d0a515549540a2121002420010db800000000000000000000000120010db800000000000000000000000204d27521" {
		t.Fatalf("%x %v", buf, err)
	}
}
