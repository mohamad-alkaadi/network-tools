package probes

// Call quality is measured the way a call starts: a STUN server echoes small
// UDP packets. Where that is blocked, DNS and then TCP stand in.

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"
)

const (
	voicePacket = 60 // bytes of UDP payload, as a compressed voice frame
	voiceGap    = 20 * time.Millisecond
	stunMagic   = 0x2112A442
)

var stunServers = []string{"stun.cloudflare.com:3478", "stun.l.google.com:19302"}

// stunRequest is a Binding request padded to voicePacket bytes. The sequence
// number travels in the transaction ID, which the server copies back.
func stunRequest(session [10]byte, seq int) []byte {
	p := make([]byte, voicePacket)
	binary.BigEndian.PutUint16(p, 0x0001)
	binary.BigEndian.PutUint16(p[2:], voicePacket-20)
	binary.BigEndian.PutUint32(p[4:], stunMagic)
	copy(p[8:], session[:])
	binary.BigEndian.PutUint16(p[18:], uint16(seq))
	binary.BigEndian.PutUint16(p[20:], 0x8022) // SOFTWARE, ignored if unknown
	binary.BigEndian.PutUint16(p[22:], voicePacket-24)
	copy(p[24:], bytes.Repeat([]byte(" "), voicePacket-24))
	copy(p[24:], "NetPulse")
	return p
}

// stunSeq returns the sequence number of a Binding success response.
func stunSeq(session [10]byte, p []byte) (int, bool) {
	if len(p) < 20 || binary.BigEndian.Uint16(p) != 0x0101 || binary.BigEndian.Uint32(p[4:]) != stunMagic || !bytes.Equal(p[8:18], session[:]) {
		return 0, false
	}
	return int(binary.BigEndian.Uint16(p[18:])), true
}

// echoStream sends one packet every voiceGap for d and times the replies.
func echoStream(ctx context.Context, addr string, d time.Duration, packet func(int) []byte, seq func([]byte) (int, bool)) (stats, error) {
	var dialer net.Dialer
	c, err := dialer.DialContext(ctx, "udp4", addr)
	if err != nil {
		return stats{}, err
	}
	defer c.Close()
	total := int(d / voiceGap)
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
			i, ok := seq(buf[:n])
			if !ok {
				continue
			}
			mu.Lock()
			if i >= 0 && i < total && !sent[i].IsZero() && rtt[i] == 0 {
				rtt[i] = max(float64(time.Since(sent[i]).Microseconds())/1000, 0.001) // 0 means lost
				got++
			}
			mu.Unlock()
		}
	}()
	tick := time.NewTicker(voiceGap)
	defer tick.Stop()
	n := 0
	for ; n < total && ctx.Err() == nil; n++ {
		p := packet(n)
		mu.Lock()
		sent[n] = time.Now()
		mu.Unlock()
		c.Write(p)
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

func stunStream(ctx context.Context, addr string, d time.Duration) (stats, error) {
	var session [10]byte
	rand.Read(session[:])
	return echoStream(ctx, addr, d, func(i int) []byte { return stunRequest(session, i) },
		func(p []byte) (int, bool) { return stunSeq(session, p) })
}

// dnsStream uses a public resolver as the echo.
func dnsStream(ctx context.Context, server netip.Addr, d time.Duration) (stats, error) {
	return echoStream(ctx, netip.AddrPortFrom(server, 53).String(), d,
		func(i int) []byte { return dnsQuery(uint16(i), "cloudflare.com", typeA, false) },
		func(p []byte) (int, bool) {
			if len(p) < 2 {
				return 0, false
			}
			return int(binary.BigEndian.Uint16(p)), true
		})
}

// voiceSource is one way of measuring; kind groups servers reached alike.
type voiceSource struct {
	kind string
	run  func() (stats, error)
}

// pickStream takes the first source that answers. Loss over 1% is confirmed
// with the next server of the same kind, since one of them may be throttling.
func pickStream(sources []voiceSource) (stats, string) {
	for i, s := range sources {
		st, err := s.run()
		if err != nil || st.N == 0 {
			continue
		}
		if st.Loss > 1 && i+1 < len(sources) && sources[i+1].kind == s.kind {
			if again, e := sources[i+1].run(); e == nil && again.N > 0 && again.Loss < st.Loss {
				st = again
			}
		}
		return st, s.kind
	}
	return stats{}, ""
}

const (
	viaSTUN = "STUN echo"
	viaDNS  = "DNS queries"
	viaTCP  = "TCP connects"
)

func voiceSources(ctx context.Context, d time.Duration) (out []voiceSource) {
	for _, s := range stunServers {
		out = append(out, voiceSource{viaSTUN, func() (stats, error) { return stunStream(ctx, s, d) }})
	}
	for _, ip := range []netip.Addr{internetA, internetB} {
		out = append(out, voiceSource{viaDNS, func() (stats, error) { return dnsStream(ctx, ip, d) }})
	}
	return append(out, voiceSource{viaTCP, func() (stats, error) {
		var rtts []float64
		const n = 30
		for range n {
			if ms, ok := tcpRTT(ctx, netip.AddrPortFrom(internetA, 443)); ok {
				rtts = append(rtts, ms)
			}
			sleep(ctx, 100*time.Millisecond)
		}
		return summarize(rtts, n), ctx.Err()
	}})
}

// quicReply sends a QUIC packet with a reserved version and times the answer.
// A server must reply with Version Negotiation; some reply with version 1
// packets instead, which proves just as well that UDP 443 gets through.
func quicReply(ctx context.Context, addr string) (ms float64, ok bool) {
	d := net.Dialer{Timeout: 2 * time.Second}
	c, err := d.DialContext(ctx, "udp", addr)
	if err != nil {
		return 0, false
	}
	defer c.Close()
	p := make([]byte, 1200)
	p[0] = 0xc0
	copy(p[1:], []byte{0x1a, 0x2a, 0x3a, 0x4a, 8})
	rand.Read(p[6:14])
	buf := make([]byte, 1500)
	start := time.Now()
	c.SetDeadline(start.Add(time.Second))
	c.Write(p)
	n, err := c.Read(buf)
	if err != nil || n <= 6 || buf[0]&0x80 == 0 || binary.BigEndian.Uint32(buf[1:5]) > 1 {
		return 0, false
	}
	return float64(time.Since(start).Microseconds()) / 1000, true
}

func median(v []float64) float64 {
	if len(v) == 0 {
		return 0
	}
	c := slices.Clone(v)
	slices.Sort(c)
	return c[len(c)/2]
}

// quicVerdict compares UDP 443 with TCP 443 on the same server. Clearly slower
// or lossier UDP suggests the provider treats it differently.
func quicVerdict(udp, tcp []float64, sent int) string {
	switch {
	case len(udp) == 0:
		return "blocked"
	case sent-len(udp) >= 2 && len(tcp) == sent:
		return "slow"
	case len(tcp) > 0 && median(udp) > median(tcp)*1.5+20:
		return "slow"
	}
	return "open"
}
