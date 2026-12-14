package probes

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"

	"netpulse/internal/model"
	"netpulse/internal/platform"
)

const maxHops = 20

var (
	cgnat     = netip.MustParsePrefix("100.64.0.0/10")
	internetA = netip.MustParseAddr("1.1.1.1")
	internetB = netip.MustParseAddr("8.8.8.8")
)

// traceHop is one router on the path; IP is invalid if it did not answer.
type traceHop struct {
	TTL int
	IP  netip.Addr
}

// traceroute discovers the path to dst by sending pings with rising TTL.
func traceroute(ctx context.Context, dst netip.Addr) []traceHop {
	hops := make([]traceHop, maxHops)
	reached := make([]bool, maxHops)
	parallel(ctx, maxHops, func(i int) {
		hops[i].TTL = i + 1
		for try := 0; try < 2; try++ {
			rep, err := platform.Ping(ctx, dst, platform.PingOptions{TTL: i + 1})
			if err != nil || rep.OK || rep.Hop {
				if rep.OK {
					hops[i].IP, reached[i] = dst, true
				} else if rep.Hop {
					hops[i].IP = rep.From
				}
				return
			}
		}
	})
	for i := range hops {
		if reached[i] {
			return hops[:i+1]
		}
	}
	last := 0
	for i, h := range hops {
		if h.IP.IsValid() {
			last = i + 1
		}
	}
	return hops[:last]
}

func (r *run) path(ctx context.Context) []traceHop {
	r.traceOnce.Do(func() {
		if r.online {
			r.trace = traceroute(ctx, internetA)
		}
	})
	return r.trace
}

// forwardLoss removes loss that does not persist downstream: a router that
// drops pings addressed to itself while forwarding everything is not at fault.
func forwardLoss(loss []float64) []float64 {
	out := append([]float64(nil), loss...)
	for i := len(out) - 2; i >= 0; i-- {
		out[i] = min(out[i], out[i+1])
	}
	return out
}

type target struct {
	key, name string
	ip        netip.Addr
	rtts      []float64
	sent      int
}

// sample pings every target once per second.
func sample(ctx context.Context, targets []*target, rounds int) {
	var mu sync.Mutex
	for i := 0; i < rounds && ctx.Err() == nil; i++ {
		start := time.Now()
		parallel(ctx, len(targets), func(j int) {
			t := targets[j]
			rep, err := platform.Ping(ctx, t.ip, platform.PingOptions{})
			if err != nil {
				return
			}
			mu.Lock()
			defer mu.Unlock()
			t.sent++
			if rep.OK {
				t.rtts = append(t.rtts, rep.RTT)
			}
		})
		sleep(ctx, time.Second-time.Since(start))
	}
}

// ispHop returns the first router beyond the home network.
func ispHop(path []traceHop) netip.Addr {
	for _, h := range path {
		if h.IP.IsValid() && !h.IP.IsPrivate() && h.IP != internetA {
			return h.IP
		}
	}
	return netip.Addr{}
}

func multihopProbe(ctx context.Context, r *run) (s model.Section) {
	path := r.path(ctx)
	var cps []*target
	add := func(key, name string, ip netip.Addr) {
		if ip.IsValid() {
			cps = append(cps, &target{key: key, name: name, ip: ip})
		}
	}
	add("router", "Hop 1: home router", r.gw)
	modem := netip.Addr{}
	if len(path) > 1 && path[1].IP.IsPrivate() {
		modem = path[1].IP
	} else if m := netip.MustParseAddr("192.168.100.1"); r.gw != m {
		if rep, err := platform.Ping(ctx, m, platform.PingOptions{}); err == nil && rep.OK {
			modem = m
		}
	}
	add("modem", "Hop 2: modem / ONT", modem)
	if r.online {
		add("isp", "Hop 3: provider", ispHop(path))
		add("internet", "Hop 4: internet (1.1.1.1)", internetA)
		add("internet2", "Hop 4: internet (8.8.8.8)", internetB)
	} else {
		s.Skip("No internet connection: only the home hops were tested.")
	}
	if len(cps) == 0 {
		s.Skip("No router or gateway was found. Check that this device is connected to a network.")
		return
	}

	// Intermediate routers from the route are sampled alongside the checkpoints.
	all := append([]*target(nil), cps...)
	byIP := map[netip.Addr]*target{}
	for _, c := range cps {
		byIP[c.ip] = c
	}
	for _, h := range path {
		if h.IP.IsValid() && byIP[h.IP] == nil {
			t := &target{ip: h.IP}
			byIP[h.IP], all = t, append(all, t)
		}
	}
	sample(ctx, all, 10)
	if len(cps) > 0 && cps[0].sent == 0 {
		s.Skip("The system ping tool is unavailable, so hops could not be tested.")
		return
	}

	res := hopResults(cps)
	s.Metrics, s.Notes = res.Metrics, append(s.Notes, res.Notes...)
	s.Skipped = append(s.Skipped, res.Skipped...)

	rows := [][]string{}
	row := func(n, ip string, t *target) {
		cells := []string{n, ip, "-", "-", "-", "-", "-"}
		if a, err := netip.ParseAddr(ip); err == nil {
			if as, ok := r.asn.Lookup(a); ok {
				cells[2] = fmt.Sprintf("AS%d %s", as.Number, as.Name)
			}
		}
		if t != nil && t.sent > 0 {
			st := summarize(t.rtts, t.sent)
			cells[3] = fmt.Sprintf("%.0f%%", st.Loss)
			if st.N > 0 {
				cells[4], cells[5], cells[6] = fmt.Sprintf("%.1f", st.Avg), fmt.Sprintf("%.1f", st.Worst), fmt.Sprintf("%.1f", st.Jitter)
			}
		}
		rows = append(rows, cells)
	}
	for _, c := range cps {
		row(c.name, c.ip.String(), c)
	}
	s.Tables = append(s.Tables, model.Table{Title: "Checkpoints", Columns: []string{"Checkpoint", "IP", "Network", "Loss", "Avg ms", "Worst ms", "Jitter ms"}, Rows: rows})
	rows = [][]string{}
	for _, h := range path {
		if h.IP.IsValid() {
			row(fmt.Sprint(h.TTL), h.IP.String(), byIP[h.IP])
		} else {
			row(fmt.Sprint(h.TTL), "no reply", nil)
		}
	}
	if len(rows) > 0 {
		s.Tables = append(s.Tables, model.Table{Title: "Hop-by-hop route to 1.1.1.1", Columns: []string{"Hop", "IP", "Network", "Loss", "Avg ms", "Worst ms", "Jitter ms"}, Rows: rows})
	}
	return
}

// hopResults grades the checkpoints. A hop that never answers cannot show loss.
func hopResults(cps []*target) (s model.Section) {
	var live []*target
	for _, c := range cps {
		if len(c.rtts) > 0 {
			live = append(live, c)
		} else {
			s.Notes = append(s.Notes, c.name+" ("+c.ip.String()+") does not answer ping, so it is not graded.")
		}
	}
	if len(live) == 0 {
		s.Skip("Nothing answered ping, so packet loss is unknown. A firewall may be blocking it.")
		return
	}
	var chain []*target // router, modem, provider, then the better internet target
	var inet *target
	for _, c := range live {
		if strings.HasPrefix(c.key, "internet") {
			if inet == nil || len(c.rtts) > len(inet.rtts) {
				inet = c
			}
			continue
		}
		chain = append(chain, c)
	}
	if inet != nil {
		best := *inet
		best.key = "internet"
		chain = append(chain, &best)
	}
	loss := make([]float64, len(chain))
	for i, c := range chain {
		loss[i] = summarize(c.rtts, c.sent).Loss
	}
	for i, v := range forwardLoss(loss) {
		c := chain[i]
		st := summarize(c.rtts, c.sent)
		s.Add("hop."+c.key+"_loss", v, fmt.Sprintf("%.0f%%", v))
		if c.key != "modem" {
			s.Add("hop."+c.key+"_rtt", st.Median, fmt.Sprintf("%.1f ms", st.Median))
		}
	}
	return
}
