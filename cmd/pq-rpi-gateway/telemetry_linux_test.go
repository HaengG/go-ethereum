//go:build linux

package main

import "testing"

func TestLinuxStatParsing(t *testing.T) {
	total, idle, ok := parseCPUStat("cpu 10 20 30 40 50 60 70 80 100 200\ncpu0 1 2 3\n")
	if !ok || total != 360 || idle != 90 {
		t.Fatalf("CPU counters: %d %d %v", total, idle, ok)
	}
	process, ok := parseProcessStat("123 (worker (gateway)) S 1 2 3 4 5 6 7 8 9 10 110 220 0 0")
	if !ok || process != 330 {
		t.Fatalf("process ticks: %d %v", process, ok)
	}
	if _, _, ok := parseCPUStat("cpu broken"); ok {
		t.Fatal("accepted malformed CPU stat")
	}
	if _, ok := parseProcessStat("missing comm"); ok {
		t.Fatal("accepted malformed process stat")
	}
	s := readHardware()
	if !s.cpuOK || !s.processOK || s.rssMB <= 0 {
		t.Fatalf("missing proc telemetry: %+v", s)
	}
}
