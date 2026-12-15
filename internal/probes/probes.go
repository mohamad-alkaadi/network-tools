// Package probes implements the diagnostic modules. Every probe returns a
// model.Section; what cannot be measured is recorded as skipped.
package probes

import (
	"context"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"netpulse/internal/lookup"
	"netpulse/internal/model"
	"netpulse/internal/platform"
	"netpulse/internal/tables"
)

// maxConcurrency bounds every network scanner.
const maxConcurrency = 32

// Options configures a run.
type Options struct {
	LANScan  bool   // sweep and port-check other devices on the subnet
	Medium   string // user override of the WAN medium
	Previous *model.Scan
	Timeline *model.Timeline // watchdog history, nil if unreadable
	Speeds   []model.DeviceSpeed
	Peer     *PeerResult
	// PrinterTarget is a printer address or subnet entered by the user.
	PrinterTarget string
	Progress      func(section string, done, total int)
}

// run is the state shared by the probes of one scan.
type run struct {
	Options
	env    model.Env
	iface  platform.Iface
	gw     netip.Addr
	online bool
	wifi   bool
	oui    lookup.OUI
	asn    lookup.ASN

	traceOnce sync.Once
	trace     []traceHop
	hostsOnce sync.Once
	hosts     []*Host
	igdOnce   sync.Once
	igd       *igd
	igdURL    *url.URL

	routerOnce sync.Once
	telemetry  routerInfo
}

var modules = map[string]func(context.Context, *run) model.Section{
	"speed": speedProbe, "multihop": multihopProbe, "wan": wanProbe, "wifi": wifiProbe, "cable": cableProbe,
	"devices": devicesProbe, "printers": printersProbe, "call_dns": callDNSProbe,
	"transit_interception": transitProbe, "security": securityProbe, "host_security": hostProbe, "watchdog": watchdogProbe,
}

// Run executes the named modules in order and returns an ungraded scan.
func Run(ctx context.Context, keys []string, o Options) *model.Scan {
	start := time.Now()
	r := &run{Options: o, oui: tables.OUI(), asn: tables.ASN()}
	if r.Progress == nil {
		r.Progress = func(string, int, int) {}
	}
	r.Progress("environment", 0, len(keys))
	r.detect(ctx)
	sc := &model.Scan{Time: start, Sections: []model.Section{}}
	for i, k := range keys {
		fn := modules[k]
		if fn == nil || ctx.Err() != nil {
			continue
		}
		r.Progress(k, i, len(keys))
		s := fn(ctx, r)
		s.Key = k
		sc.Sections = append(sc.Sections, s)
	}
	sc.Env, sc.Seconds = r.env, time.Since(start).Seconds()
	return sc
}

func (r *run) detect(ctx context.Context) {
	r.env = model.Env{OS: runtime.GOOS, Arch: runtime.GOARCH, LinkType: "Unknown", Medium: r.Medium}
	if f, err := platform.ActiveInterface(); err == nil {
		r.iface = f
		r.env.Interface, r.env.LocalIP = f.Name, f.IP
		r.wifi = platform.IsWiFi(ctx, f.Name)
		r.env.LinkType = "Ethernet"
		if r.wifi {
			r.env.LinkType = "Wi-Fi"
		}
	}
	if gw, err := platform.Gateway(ctx); err == nil {
		r.gw, r.env.Gateway = gw, gw.String()
	}
	r.online = reachable(ctx, "1.1.1.1:443") || reachable(ctx, "8.8.8.8:443")
	if !r.online {
		r.env.Offline = true
		return
	}
	if ip, err := publicIP(ctx, "https://1.1.1.1/cdn-cgi/trace"); err == nil {
		r.env.PublicIP = ip.String()
		if as, ok := r.asn.Lookup(ip); ok {
			r.env.ASN, r.env.ISP = as.Number, strings.Clone(as.Name)
		}
	}
	if ip, err := publicIP(ctx, "https://[2606:4700:4700::1111]/cdn-cgi/trace"); err == nil {
		r.env.PublicIP6 = ip.String()
	}
}

func reachable(ctx context.Context, addr string) bool {
	d := net.Dialer{Timeout: 2 * time.Second}
	c, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

var httpClient = &http.Client{Timeout: 6 * time.Second}

// get fetches at most limit bytes of url.
func get(ctx context.Context, c *http.Client, url string, limit int64) (*http.Response, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, nil, err
	}
	res, err := c.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer res.Body.Close()
	b, err := io.ReadAll(io.LimitReader(res.Body, limit))
	return res, b, err
}

func publicIP(ctx context.Context, url string) (netip.Addr, error) {
	_, b, err := get(ctx, httpClient, url, 2048)
	if err != nil {
		return netip.Addr{}, err
	}
	for _, l := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(l, "ip="); ok {
			return netip.ParseAddr(strings.TrimSpace(v))
		}
	}
	return netip.Addr{}, platform.ErrUnsupported
}

// parallel runs fn(0..n-1) with at most maxConcurrency at once.
func parallel(ctx context.Context, n int, fn func(int)) {
	sem := make(chan struct{}, maxConcurrency)
	var wg sync.WaitGroup
	for i := 0; i < n && ctx.Err() == nil; i++ {
		sem <- struct{}{}
		wg.Add(1)
		go func() {
			defer func() { <-sem; wg.Done() }()
			fn(i)
		}()
	}
	wg.Wait()
}

// sleep waits for d unless ctx ends first.
func sleep(ctx context.Context, d time.Duration) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(d):
		return true
	}
}

// stats summarises latency samples in milliseconds.
type stats struct {
	Avg, Median, Worst, Jitter, Loss float64
	N                                int
	Late                             float64 // % of replies too late for a call's jitter buffer
}

func summarize(rtts []float64, sent int) stats {
	s := stats{N: len(rtts), Loss: 100}
	if sent > 0 {
		s.Loss = 100 * float64(sent-len(rtts)) / float64(sent)
	}
	if len(rtts) == 0 {
		return s
	}
	var sum, diff float64
	for i, v := range rtts {
		sum += v
		s.Worst = max(s.Worst, v)
		if i > 0 {
			diff += math.Abs(v - rtts[i-1])
		}
	}
	s.Avg = sum / float64(len(rtts))
	if len(rtts) > 1 {
		s.Jitter = diff / float64(len(rtts)-1)
	}
	c := slices.Clone(rtts)
	slices.Sort(c)
	s.Median = c[len(c)/2]
	return s
}

// pingSeries sends n pings spaced by gap. If ICMP is unusable it times TCP
// connects to tcpPort instead (0 disables the fallback).
func pingSeries(ctx context.Context, host netip.Addr, n int, gap time.Duration, tcpPort int) (s stats, method string) {
	var rtts []float64
	sent := 0
	for i := 0; i < n && ctx.Err() == nil; i++ {
		rep, err := platform.Ping(ctx, host, platform.PingOptions{})
		if err != nil {
			break
		}
		sent++
		if rep.OK {
			rtts = append(rtts, rep.RTT)
		}
		if i == 2 && len(rtts) == 0 {
			break
		}
		sleep(ctx, gap)
	}
	if len(rtts) > 0 || tcpPort == 0 {
		return summarize(rtts, sent), "ICMP ping"
	}
	rtts, sent = rtts[:0], 0
	for i := 0; i < n && ctx.Err() == nil; i++ {
		sent++
		if ms, ok := tcpRTT(ctx, netip.AddrPortFrom(host, uint16(tcpPort))); ok {
			rtts = append(rtts, ms)
		}
		sleep(ctx, gap)
	}
	return summarize(rtts, sent), "TCP connect"
}

func tcpRTT(ctx context.Context, ap netip.AddrPort) (float64, bool) {
	d := net.Dialer{Timeout: time.Second}
	t := time.Now()
	c, err := d.DialContext(ctx, "tcp", ap.String())
	if err != nil {
		return 0, false
	}
	ms := float64(time.Since(t).Microseconds()) / 1000
	c.Close()
	return ms, true
}
