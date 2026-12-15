package probes

import (
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"netpulse/internal/model"
	"netpulse/internal/platform"
)

func TestSustainedUploads(t *testing.T) {
	// kbs per PID in each 1 s sample
	sample := func(kbs map[int]float64) platform.HostSample {
		h := platform.HostSample{Seconds: 1, Traffic: map[int]platform.Traffic{}}
		for pid, v := range kbs {
			h.Traffic[pid] = platform.Traffic{Out: uint64(v * 1000)}
		}
		return h
	}
	for name, c := range map[string]struct {
		series []map[int]float64
		want   map[int]int
		reads  int
	}{
		"quiet machine":   {[]map[int]float64{{1: 100}}, map[int]int{}, 0},
		"steady sender":   {[]map[int]float64{{1: 900}, {1: 900}, {1: 900}}, map[int]int{1: 3}, 2},
		"one burst":       {[]map[int]float64{{1: 900}, {1: 10}, {1: 900}}, map[int]int{1: 1}, 1},
		"only one of two": {[]map[int]float64{{1: 900, 2: 900}, {1: 900}, {1: 900, 2: 900}}, map[int]int{1: 3, 2: 1}, 2},
		"sampling fails":  {[]map[int]float64{{1: 900}}, map[int]int{1: 1}, 1},
	} {
		reads := 0
		got := sustained(sample(c.series[0]), 500, 3, func() (platform.HostSample, error) {
			reads++
			if reads >= len(c.series) {
				return platform.HostSample{}, errors.New("no more")
			}
			return sample(c.series[reads]), nil
		})
		if reads != c.reads || len(got) != len(c.want) || got[1] != c.want[1] || got[2] != c.want[2] {
			t.Errorf("%s: %v after %d reads, want %v after %d", name, got, reads, c.want, c.reads)
		}
	}
}

func TestHostByteRates(t *testing.T) {
	got := hostRates(
		map[string]hostBytes{"a": {1000, 2000}, "b": {4294967000, 0}, "c": {1 << 40, 5}},
		map[string]hostBytes{"a": {251000, 2000}, "b": {704, 250000}, "c": {10, 5}, "new": {9, 9}}, 2)
	// "b" wrapped a 32-bit counter; "c" restarted a 64-bit one and is left out.
	if len(got) != 2 || got["a"] != (hostRate{1, 0}) || got["b"] != (hostRate{0.004, 1}) {
		t.Fatalf("%+v", got)
	}
}

func TestRouterHostRatesArePolled(t *testing.T) {
	actions := map[string]string{}
	for k, v := range dslRouter {
		actions[k] = v
	}
	u := fakeRouter(t, allServices, actions)
	ri := readRouter(t.Context(), []*url.URL{u})
	ri.pollHosts(t.Context(), 10*time.Millisecond)
	if r, ok := ri.Rates["192.168.1.20"]; !ok || r != (hostRate{}) {
		t.Fatalf("idle host: %v %v", r, ok)
	}
	dev := model.Section{Tables: []model.Table{{Columns: []string{"IP"}, Rows: [][]string{{"192.168.1.20"}, {"192.168.1.21"}}}}}
	ri.addDevices(&dev)
	tb := dev.Tables[0]
	if strings.Join(tb.Columns[3:], ",") != "Router: receiving now,Router: sending now" || tb.Rows[0][3] != "0.0 Mbps" || tb.Rows[1][4] != "-" {
		t.Fatalf("%v %v", tb.Columns, tb.Rows)
	}
	none := routerInfo{}
	none.pollHosts(t.Context(), time.Millisecond)
	if none.Rates != nil {
		t.Fatal("rates invented")
	}
}
