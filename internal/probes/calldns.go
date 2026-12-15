package probes

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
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
	st, via := pickStream(voiceSources(ctx, 10*time.Second))
	if via != "" {
		score := callQuality(st)
		s.Add("call.mos", score, fmt.Sprintf("%.2f", score))
		s.Add("call.jitter", st.Jitter, fmt.Sprintf("%.1f ms", st.Jitter))
		// TCP resends what it loses, so its connects say nothing about loss.
		if via != viaTCP {
			s.Add("call.loss", st.Loss, fmt.Sprintf("%.1f%%", st.Loss))
		} else {
			s.Notes = append(s.Notes, "UDP echo is blocked here, so the call score is estimated from TCP connections and does not measure packet loss.")
		}
		s.Tables = append(s.Tables, model.Table{Title: "Simulated call", Columns: []string{"Measured with", "Replies", "Median ms", "Worst ms", "Jitter ms", "Loss", "Too late"},
			Rows: [][]string{{via, fmt.Sprint(st.N), fmt.Sprintf("%.1f", st.Median), fmt.Sprintf("%.1f", st.Worst), fmt.Sprintf("%.1f", st.Jitter), fmt.Sprintf("%.1f%%", st.Loss), fmt.Sprintf("%.1f%%", st.Late)}}})
	} else {
		s.Skip("The simulated call got no replies over UDP or TCP.")
	}
	quicCheck(ctx, &s)
	return
}

// quicCheck compares HTTP/3's UDP transport with a TCP handshake.
func quicCheck(ctx context.Context, s *model.Section) {
	const tries = 5
	var udp, tcp []float64
	host := netip.AddrPortFrom(internetA, 443)
	for range tries {
		if ms, ok := quicReply(ctx, host.String()); ok {
			udp = append(udp, ms)
		}
		if ms, ok := tcpRTT(ctx, host); ok {
			tcp = append(tcp, ms)
		}
		sleep(ctx, 100*time.Millisecond)
	}
	token := quicVerdict(udp, tcp, tries)
	s.AddToken("call.quic", token, map[string]string{"open": "Open", "slow": "Slower than TCP", "blocked": "Blocked"}[token])
	ms := func(v []float64) string {
		if len(v) == 0 {
			return "-"
		}
		return fmt.Sprintf("%.1f", median(v))
	}
	s.Tables = append(s.Tables, model.Table{Title: "HTTP/3 (QUIC) compared with TCP", Columns: []string{"Transport", "Reply ms", "Answered"}, Rows: [][]string{
		{"QUIC over UDP 443", ms(udp), fmt.Sprintf("%d/%d", len(udp), tries)},
		{"TCP 443 handshake", ms(tcp), fmt.Sprintf("%d/%d", len(tcp), tries)},
	}})
}
