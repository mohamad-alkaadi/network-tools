package server

import (
	"net"
	"net/netip"
	"testing"
	"time"
)

// flood sends n requests and counts the 429 replies.
func flood(s *Server, q req, n int) (limited int) {
	for range n {
		if do(s, q).Code == 429 {
			limited++
		}
	}
	return
}

func TestUnpairedRateLimit(t *testing.T) {
	const url = "http://192.168.1.50:8080"
	const stranger = "192.168.1.66:4000"
	cookie := map[string]string{"Cookie": "netpulse=secret-token"}
	for name, c := range map[string]struct {
		q       req
		limited bool
	}{
		"pair":           {req{url: url + "/pair", remote: stranger}, true},
		"token guessing": {req{url: url + "/?token=wrong", remote: stranger}, true},
		"speed page":     {req{url: url + "/speed", remote: stranger}, true},
		"static asset":   {req{url: url + "/styles.css", remote: stranger}, true},
		"script":         {req{url: url + "/app.js", remote: stranger}, true},
		"bad cookie":     {req{url: url + "/api/state", remote: stranger, header: map[string]string{"Cookie": "netpulse=nope"}}, true},
		"paired device":  {req{url: url + "/styles.css", remote: stranger, header: cookie}, false},
		"this computer":  {req{url: "/styles.css"}, false},
	} {
		s := newServer(t)
		now := time.Unix(1000, 0)
		s.requests.now = func() time.Time { return now }
		got := flood(s, c.q, 100)
		if c.limited && got != 100-unpairedBurst {
			t.Errorf("%s: %d of 100 limited, want %d", name, got, 100-unpairedBurst)
		}
		if !c.limited && got != 0 {
			t.Errorf("%s: %d limited, want none", name, got)
		}
	}
}

func TestRateLimitRefillsAndBlocksTokenWhileEmpty(t *testing.T) {
	s := newServer(t)
	now := time.Unix(1000, 0)
	s.requests.now = func() time.Time { return now }
	q := req{url: "http://192.168.1.50:8080/?token=secret-token", remote: "192.168.1.66:4000"}
	flood(s, req{url: "http://192.168.1.50:8080/pair", remote: q.remote}, unpairedBurst)
	w := do(s, q)
	if w.Code != 429 || w.Header().Get("Retry-After") == "" || w.Header().Get("Set-Cookie") != "" {
		t.Fatalf("flooding device paired anyway: %d %v", w.Code, w.Header())
	}
	now = now.Add(5 * time.Second)
	if w := do(s, q); w.Code != 303 {
		t.Fatalf("after waiting = %d", w.Code)
	}
}

func addr(i int) netip.Addr { return netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)}) }

func TestLimiterMemoryIsBounded(t *testing.T) {
	l := newLimiter(1, 5)
	now := time.Unix(1000, 0)
	l.now = func() time.Time { return now }
	allowed := 0
	for i := range 10000 {
		if l.allow(addr(i)) {
			allowed++
		}
	}
	if len(l.buckets) != maxTracked {
		t.Fatalf("tracking %d addresses, want %d", len(l.buckets), maxTracked)
	}
	// Addresses past the cap share one bucket, so rotating them gains nothing.
	if allowed != maxTracked+5 {
		t.Fatalf("%d requests allowed, want %d", allowed, maxTracked+5)
	}
	now = now.Add(time.Minute) // everyone has refilled and can be forgotten
	if !l.allow(addr(20000)) || len(l.buckets) > maxTracked {
		t.Fatal("idle addresses were not recycled")
	}
}

type fakeConn struct {
	net.Conn
	ip     string
	closed bool
}

func (c *fakeConn) RemoteAddr() net.Addr {
	return net.TCPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr(c.ip), 4000))
}
func (c *fakeConn) Close() error { c.closed = true; return nil }

type fakeListener struct {
	net.Listener
	queue []*fakeConn
}

func (f *fakeListener) Accept() (net.Conn, error) {
	if len(f.queue) == 0 {
		return nil, net.ErrClosed
	}
	c := f.queue[0]
	f.queue = f.queue[1:]
	return c, nil
}

func TestConnectionLimit(t *testing.T) {
	for name, c := range map[string]struct {
		ip        func(i int) string
		open, max int
	}{
		"one address":    {func(int) string { return "192.168.1.66" }, 100, maxConnsPerIP},
		"many addresses": {func(i int) string { return addr(i).String() }, 500, maxTracked},
		"few, hungry":    {func(i int) string { return addr(i % 10).String() }, 500, maxLANConns},
		"this computer":  {func(int) string { return "127.0.0.1" }, 500, 500},
	} {
		f := &fakeListener{}
		for i := range c.open {
			f.queue = append(f.queue, &fakeConn{ip: c.ip(i)})
		}
		l := LimitListener(f).(*limitListener)
		l.opens.now = func() time.Time { return time.Unix(1000, 0) }
		l.opens.burst = 1000 // this test is about concurrency
		var held []net.Conn
		for {
			conn, err := l.Accept()
			if err != nil {
				break
			}
			held = append(held, conn)
		}
		if len(held) != c.max {
			t.Errorf("%s: %d held, want %d", name, len(held), c.max)
		}
		for _, conn := range held {
			conn.Close()
			conn.Close() // closing twice must not free two slots
		}
		if l.total != 0 || len(l.perIP) != 0 {
			t.Errorf("%s: %d/%d slots leaked", name, l.total, len(l.perIP))
		}
	}
}
