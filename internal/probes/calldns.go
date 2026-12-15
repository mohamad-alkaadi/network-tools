package probes

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"netpulse/internal/model"
)

// mos estimates call quality with the ITU-T G.107 E-model for G.711.
func mos(rttMs, jitterMs, lossPct float64) float64 {
	delay := rttMs/2 + 2*jitterMs + 10 // one way, plus jitter buffer and codec
	id := 0.024 * delay
	if delay > 177.3 {
		id += 0.11 * (delay - 177.3)
	}
	ie := 95 * lossPct / (lossPct + 25.1) // packet loss concealment
	r := 93.2 - id - ie
	switch {
	case r <= 0:
		return 1
	case r >= 100:
		return 4.5
	}
	return math.Max(1, math.Min(4.5, 1+0.035*r+r*(r-60)*(100-r)*7e-6))
}

// voiceStream sends a small UDP query every 20 ms for d, as a voice call would.
// Public resolvers act as the echo, since no account or server is needed.
func voiceStream(ctx context.Context, server netip.Addr, d time.Duration) (stats, error) {
	c, err := net.Dial("udp", netip.AddrPortFrom(server, 53).String())
	if err != nil {
		return stats{}, err
	}
	defer c.Close()
	total := int(d / (20 * time.Millisecond))
	sent := make([]time.Time, total)
	rtt := make([]float64, total)
	var mu sync.Mutex
	done := make(chan struct{})
	c.SetReadDeadline(time.Now().Add(d + time.Second))
	go func() {
		defer close(done)
		buf := make([]byte, 512)
		for got := 0; got < total; {
			n, err := c.Read(buf)
			if err != nil {
				return
			}
			if n < 2 {
				continue
			}
			i := int(binary.BigEndian.Uint16(buf))
			mu.Lock()
			if i < total && !sent[i].IsZero() && rtt[i] == 0 {
				rtt[i] = float64(time.Since(sent[i]).Microseconds()) / 1000
				got++
			}
			mu.Unlock()
		}
	}()
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	n := 0
	for ; n < total && ctx.Err() == nil; n++ {
		q := dnsQuery(uint16(n), "cloudflare.com", typeA, false)
		mu.Lock()
		sent[n] = time.Now()
		mu.Unlock()
		c.Write(q)
		<-tick.C
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		c.Close()
		<-done
	}
	return callStats(rtt[:n]), nil
}

// jitterBufferMs is how much later than usual a packet may arrive and still be
// played.
const jitterBufferMs = 60

// callStats summarises one round trip per packet sent; 0 means no reply.
func callStats(rtt []float64) stats {
	var ok []float64
	for _, v := range rtt {
		if v > 0 {
			ok = append(ok, v)
		}
	}
	st := summarize(ok, len(rtt))
	for _, v := range ok {
		if v > st.Median+jitterBufferMs {
			st.Late += 100 / float64(len(rtt))
		}
	}
	return st
}

// callQuality scores a measured stream; a late packet is as good as lost.
func callQuality(st stats) float64 { return mos(st.Median, st.Jitter, st.Loss+st.Late) }

// quicOpen sends a QUIC packet with a reserved version; any QUIC server must
// answer with Version Negotiation if UDP 443 is open.
func quicOpen(ctx context.Context, addr string) bool {
	d := net.Dialer{Timeout: 2 * time.Second}
	c, err := d.DialContext(ctx, "udp", addr)
	if err != nil {
		return false
	}
	defer c.Close()
	p := make([]byte, 1200)
	p[0] = 0xc0
	copy(p[1:], []byte{0x1a, 0x2a, 0x3a, 0x4a, 8})
	rand.Read(p[6:14])
	p[14] = 0
	buf := make([]byte, 1500)
	for range 3 {
		c.SetDeadline(time.Now().Add(time.Second))
		c.Write(p)
		if n, err := c.Read(buf); err == nil && n > 6 && buf[0]&0x80 != 0 && bytes.Equal(buf[1:5], []byte{0, 0, 0, 0}) {
			return true
		}
	}
	return false
}

// doh resolves name over encrypted DNS.
func doh(ctx context.Context, name string) (dnsMessage, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://1.1.1.1/dns-query", bytes.NewReader(dnsQuery(0, name, typeA, false)))
	if err != nil {
		return dnsMessage{}, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	res, err := httpClient.Do(req)
	if err != nil {
		return dnsMessage{}, err
	}
	defer res.Body.Close()
	b, err := io.ReadAll(io.LimitReader(res.Body, 4096))
	if err != nil || res.StatusCode != 200 {
		return dnsMessage{}, fmt.Errorf("DoH failed: %s", res.Status)
	}
	return parseDNS(b)
}

var popular = []string{"google.com", "cloudflare.com", "wikipedia.org", "apple.com", "microsoft.com"}

func systemLookup(ctx context.Context, name string) (int, time.Duration, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	start := time.Now()
	a, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", name)
	return len(a), time.Since(start), err
}

func callDNSProbe(ctx context.Context, r *run) (s model.Section) {
	table := model.Table{Title: "Name server comparison", Columns: []string{"Server", "Average ms", "Answered", "Unknown names"}}
	random := func() string { b := make([]byte, 8); rand.Read(b); return fmt.Sprintf("np-%x.com", b) }

	var sys []float64
	for _, n := range popular {
		if _, d, err := systemLookup(ctx, n); err == nil {
			sys = append(sys, float64(d.Microseconds())/1000)
		}
	}
	if len(sys) > 0 {
		st := summarize(sys, len(popular))
		s.Add("dns.latency", st.Median, fmt.Sprintf("%.0f ms", st.Median))
		token, shown := "honest", "Honest"
		if n, _, err := systemLookup(ctx, random()); err == nil && n > 0 {
			token, shown = "hijacked", "Invents answers"
		}
		s.AddToken("dns.nxdomain", token, shown)
		table.Rows = append(table.Rows, []string{"This computer's resolver", fmt.Sprintf("%.0f", st.Avg), fmt.Sprintf("%d/%d", len(sys), len(popular)), shown})
	} else {
		s.Skip("This computer's name resolver did not answer.")
	}
	servers := []netip.Addr{r.gw, internetA, internetB, netip.MustParseAddr("9.9.9.9")}
	for i, srv := range servers {
		if !srv.IsValid() || (i > 0 && !r.online) {
			continue
		}
		var ms []float64
		for _, n := range popular {
			if _, d, err := udpQuery(ctx, srv, n); err == nil {
				ms = append(ms, float64(d.Microseconds())/1000)
			}
		}
		honest := "-"
		if m, _, err := udpQuery(ctx, srv, random()); err == nil {
			honest = "Honest"
			if len(m.Records) > 0 && m.RCode == 0 {
				for _, rec := range m.Records {
					if rec.Addr.IsValid() {
						honest = "Invents answers"
					}
				}
			}
		}
		name := srv.String()
		if i == 0 {
			name = "Router (" + name + ")"
		}
		avg := "-"
		if len(ms) > 0 {
			avg = fmt.Sprintf("%.0f", summarize(ms, len(popular)).Avg)
		}
		table.Rows = append(table.Rows, []string{name, avg, fmt.Sprintf("%d/%d", len(ms), len(popular)), honest})
	}
	if len(table.Rows) > 0 {
		s.Tables = append(s.Tables, table)
	}
	if !r.online {
		s.Skip("No internet connection: call quality and HTTP/3 were not tested.")
		return
	}
	st, err := voiceStream(ctx, internetA, 10*time.Second)
	// One resolver may throttle a fast stream: confirm loss against another.
	if err == nil && st.Loss > 1 {
		if again, e := voiceStream(ctx, internetB, 10*time.Second); e == nil && again.N > 0 && again.Loss < st.Loss {
			st = again
		}
	}
	if err == nil && st.N > 0 {
		score := callQuality(st)
		s.Add("call.mos", score, fmt.Sprintf("%.2f", score))
		s.Add("call.jitter", st.Jitter, fmt.Sprintf("%.1f ms", st.Jitter))
		s.Add("call.loss", st.Loss, fmt.Sprintf("%.1f%%", st.Loss))
		s.Tables = append(s.Tables, model.Table{Title: "Simulated call (UDP every 20 ms for 10 s)", Columns: []string{"Replies", "Median ms", "Worst ms", "Jitter ms", "Loss", "Too late"},
			Rows: [][]string{{fmt.Sprint(st.N), fmt.Sprintf("%.1f", st.Median), fmt.Sprintf("%.1f", st.Worst), fmt.Sprintf("%.1f", st.Jitter), fmt.Sprintf("%.1f%%", st.Loss), fmt.Sprintf("%.1f%%", st.Late)}}})
	} else {
		s.Skip("The simulated call got no replies (UDP port 53 to 1.1.1.1 may be blocked).")
	}
	if quicOpen(ctx, "1.1.1.1:443") || quicOpen(ctx, "cloudflare.com:443") {
		s.AddToken("call.quic", "open", "Open")
	} else {
		s.AddToken("call.quic", "blocked", "Blocked")
	}
	return
}
