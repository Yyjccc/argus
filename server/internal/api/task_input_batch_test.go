package api

import (
	"fmt"
	"testing"
)

func TestBatchSizeForTargetType(t *testing.T) {
	cases := map[string]int{
		"url":         50,
		"domain":      8,
		"domain_port": 200,
		"ip":          50,
		"ip_port":     200,
		"cidr":        2,
		"ip_range":    2,
		"osint":       100,
		"unknown":     100,
	}
	for typ, want := range cases {
		if got := batchSizeForTargetType(typ); got != want {
			t.Errorf("batchSizeForTargetType(%q) = %d, want %d", typ, got, want)
		}
	}
}

func TestBatchTargetsOfTypeChunking(t *testing.T) {
	mk := func(n int) []string {
		s := make([]string, n)
		for i := range s {
			s[i] = "t"
		}
		return s
	}
	type tc struct {
		typ         string
		count       int
		wantBatches int
		wantLast    int // 最后一批的目标数
	}
	for _, c := range []tc{
		{"ip", 250, 5, 50},       // 250/50
		{"url", 169, 4, 19},      // 169/50 -> 50+50+50+19
		{"domain", 120, 15, 8},   // 120/8 -> 14*8 + 8
		{"ip_port", 200, 1, 200}, // 恰好一批
		{"domain", 38, 5, 6},     // 38/8 -> 4*8 + 6，覆盖本轮 38 域只切 1 批的问题
		{"cidr", 25, 13, 1},      // 25/2 -> 12*2 + 1
	} {
		batches := batchTargetsOfType(mk(c.count), c.typ, "")
		if len(batches) != c.wantBatches {
			t.Errorf("%s %d: got %d batches, want %d", c.typ, c.count, len(batches), c.wantBatches)
			continue
		}
		if last := len(batches[len(batches)-1].Targets); last != c.wantLast {
			t.Errorf("%s %d: last batch %d targets, want %d", c.typ, c.count, last, c.wantLast)
		}
	}
}

func TestGroupAndBatchDomainTargetsSplitsTypicalScan(t *testing.T) {
	targets := make([]string, 38)
	for i := range targets {
		targets[i] = fmt.Sprintf("target-%d.example.test", i)
	}
	batches := groupAndBatchTargets(targets, taskTargetModeDirect)
	if len(batches) != 5 {
		t.Fatalf("38 domains should split into 5 batches of 8, got %d", len(batches))
	}
	total := 0
	for i, b := range batches {
		if b.TargetType != "domain" {
			t.Fatalf("batch %d type=%q, want domain", i, b.TargetType)
		}
		total += len(b.Targets)
		want := 8
		if i == 4 {
			want = 6
		}
		if len(b.Targets) != want {
			t.Fatalf("batch %d size=%d, want %d", i, len(b.Targets), want)
		}
	}
	if total != 38 {
		t.Fatalf("targets lost during split: %d", total)
	}
}
