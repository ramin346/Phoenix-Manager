package main

import "testing"

func TestSelection(t *testing.T) {
	a, b := &route{ms: 20, up: true}, &route{ms: 30, up: true}
	rs := []*route{a, b}
	if choose(rs, nil) != a {
		t.Fatal("latency")
	}
	a.active.Store(10)
	if choose(rs, nil) != b {
		t.Fatal("load")
	}
	a.mbps = 500
	if choose(rs, nil) != a {
		t.Fatal("throughput")
	}
	a.up = false
	if choose(rs, nil) != b {
		t.Fatal("failure")
	}
	if choose(rs, map[*route]bool{b: true}) != a {
		t.Fatal("retry")
	}
}
