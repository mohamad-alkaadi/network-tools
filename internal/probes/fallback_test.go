package probes

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"netpulse/internal/platform"
)

func TestSampleFallsBackToTCP(t *testing.T) {
	ip := netip.MustParseAddr("192.168.1.1")
	silent := func(context.Context, netip.Addr) (platform.PingReply, error) { return platform.PingReply{}, nil }
	missing := func(context.Context, netip.Addr) (platform.PingReply, error) {
		return platform.PingReply{}, errors.New("no ping tool")
	}
	answers := func(context.Context, netip.Addr) (platform.PingReply, error) {
		return platform.PingReply{OK: true, RTT: 2}, nil
	}
	only := func(port uint16) func(context.Context, netip.AddrPort) (float64, bool) {
		return func(_ context.Context, ap netip.AddrPort) (float64, bool) { return 7, ap.Port() == port }
	}
	for name, c := range map[string]struct {
		key     string
		ping    func(context.Context, netip.Addr) (platform.PingReply, error)
		open    uint16
		port    int
		replies int
		sent    int
	}{
		"ping works":          {"router", answers, 443, 0, 5, 5},
		"ping missing":        {"router", missing, 443, 443, 5, 5},
		"ping blocked, 80":    {"isp", silent, 80, 80, 3, 3},
		"both blocked":        {"isp", silent, 1, 0, 0, 5},
		"missing and no tcp":  {"isp", missing, 1, 0, 0, 0},
		"intermediate router": {"", silent, 443, 0, 0, 5},
	} {
		tg := &target{key: c.key, ip: ip}
		sample(context.Background(), []*target{tg}, 5, time.Millisecond, pinger{c.ping, only(c.open)})
		if tg.port != c.port || len(tg.rtts) != c.replies || tg.sent != c.sent {
			t.Errorf("%s: port %d, %d of %d; want %d, %d of %d", name, tg.port, len(tg.rtts), tg.sent, c.port, c.replies, c.sent)
		}
	}
}

func TestModemHop(t *testing.T) {
	a := netip.MustParseAddr
	answers := func(context.Context, netip.Addr) (platform.PingReply, error) {
		return platform.PingReply{OK: true}, nil
	}
	silent := func(context.Context, netip.Addr) (platform.PingReply, error) { return platform.PingReply{}, nil }
	private := []traceHop{{1, a("192.168.1.1")}, {2, a("10.0.0.1")}}
	public := []traceHop{{1, a("192.168.1.1")}, {2, a("68.85.1.1")}}
	for name, c := range map[string]struct {
		gw   netip.Addr
		path []traceHop
		ping func(context.Context, netip.Addr) (platform.PingReply, error)
		want string
	}{
		"second private hop":    {a("192.168.1.1"), private, silent, "10.0.0.1"},
		"cable modem address":   {a("192.168.1.1"), public, answers, "192.168.100.1"},
		"nothing there":         {a("192.168.1.1"), public, silent, "invalid IP"},
		"router is that device": {a("192.168.100.1"), nil, answers, "invalid IP"},
	} {
		if got := modemHop(context.Background(), c.gw, c.path, c.ping).String(); got != c.want {
			t.Errorf("%s: %s, want %s", name, got, c.want)
		}
	}
}

func TestWatchChecksIncludeModem(t *testing.T) {
	a := netip.MustParseAddr
	hops := watched{gw: a("192.168.1.1"), modem: a("192.168.100.1"), isp: a("68.85.1.1")}
	down := func(netip.Addr) (bool, float64) { return false, 0 }
	for name, c := range map[string]struct {
		answered bool
		internet bool
		up       func(netip.Addr) (bool, float64)
		modemOK  bool
	}{
		"all dead":             {true, false, down, false},
		"internet still works": {true, true, down, true},
		"never answered ping":  {false, false, down, true},
	} {
		answered := map[netip.Addr]bool{}
		if c.answered {
			answered[hops.gw], answered[hops.modem] = true, true
		}
		checks := watchChecks(hops, answered, c.up, c.internet, 0)
		var names []string
		for _, k := range checks {
			names = append(names, k.hop)
		}
		if len(checks) != 4 || checks[1].hop != "modem" || checks[1].ok != c.modemOK {
			t.Errorf("%s: %v %+v", name, names, checks)
		}
	}
}

func TestFirstThatWorks(t *testing.T) {
	try := func(u string) (float64, error) {
		if u == "b" {
			return 42, nil
		}
		return 0, errors.New(u + " refused")
	}
	if v, u, err := firstThatWorks(context.Background(), []string{"a", "b", "c"}, try); v != 42 || u != "b" || err != nil {
		t.Fatal(v, u, err)
	}
	if _, u, err := firstThatWorks(context.Background(), []string{"a", "c"}, try); u != "" || err == nil {
		t.Fatal(u, err)
	}
	if len(uploadURLs) < 2 {
		t.Fatal("upload needs a fallback")
	}
}
