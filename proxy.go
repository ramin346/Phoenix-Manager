package main

import (
	"encoding/binary"
	"fmt"
	"net"
)

// Only use kernel-provided endpoints. Never trust a header from a public client.
func proxyHeader(version string, src, dst *net.TCPAddr) ([]byte, error) {
	a, b := src.IP.To4(), dst.IP.To4()
	family, kind := "TCP4", byte(0x11)
	if a == nil && b == nil {
		a, b = src.IP.To16(), dst.IP.To16()
		family, kind = "TCP6", 0x21
	}
	if a == nil || b == nil {
		return nil, fmt.Errorf("mismatched address families")
	}
	switch version {
	case "v1":
		return []byte(fmt.Sprintf("PROXY %s %s %s %d %d\r\n", family, a, b, src.Port, dst.Port)), nil
	case "v2":
		header := []byte("\r\n\r\n\x00\r\nQUIT\n")
		header = append(header, 0x21, kind, 0, byte(len(a)+len(b)+4))
		header = append(header, a...)
		header = append(header, b...)
		header = binary.BigEndian.AppendUint16(header, uint16(src.Port))
		return binary.BigEndian.AppendUint16(header, uint16(dst.Port)), nil
	default:
		return nil, fmt.Errorf("invalid PROXY version %q", version)
	}
}
