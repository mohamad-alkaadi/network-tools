package server

// Flood protection for devices on the LAN. Memory is fixed: at most maxTracked
// addresses are remembered, and this computer is never limited.

import (
	"net"
	"net/netip"
	"sync"
	"time"
)

const (
	maxTracked    = 64
	unpairedBurst = 20
	unpairedRate  = 2 // requests per second

	maxConnsPerIP = 32
	maxLANConns   = 128
	connBurst     = 64
	connRate      = 20 // new connections per second
)

type bucket struct {
	tokens float64
	last   time.Time
}

// limiter is a token bucket per address.
type limiter struct {
	rate, burst float64
	now         func() time.Time

	mu       sync.Mutex
	buckets  map[netip.Addr]*bucket
	overflow bucket // shared by addresses that do not fit in the table
}

func newLimiter(rate, burst float64) *limiter {
	return &limiter{rate: rate, burst: burst, now: time.Now, buckets: make(map[netip.Addr]*bucket, maxTracked)}
}

func (l *limiter) refill(b *bucket, now time.Time) {
	if b.last.IsZero() {
		b.tokens = l.burst
	} else {
		b.tokens = min(l.burst, b.tokens+now.Sub(b.last).Seconds()*l.rate)
	}
	b.last = now
}

// allow takes one token from ip's bucket.
func (l *limiter) allow(ip netip.Addr) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	b := l.buckets[ip]
	if b == nil {
		if len(l.buckets) >= maxTracked {
			// Forgetting a full bucket loses nothing. Never drop a busy one,
			// or rotating addresses would reset the limit.
			for k, v := range l.buckets {
				if v.tokens+now.Sub(v.last).Seconds()*l.rate >= l.burst {
					delete(l.buckets, k)
				}
			}
		}
		if len(l.buckets) < maxTracked {
			b = &bucket{}
			l.buckets[ip] = b
		} else {
			b = &l.overflow
		}
	}
	l.refill(b, now)
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

type limitListener struct {
	net.Listener
	opens *limiter

	mu    sync.Mutex
	perIP map[netip.Addr]int
	total int
}

// LimitListener bounds how many connections LAN devices may hold and open.
// Excess connections are closed at once.
func LimitListener(l net.Listener) net.Listener {
	return &limitListener{Listener: l, opens: newLimiter(connRate, connBurst), perIP: map[netip.Addr]int{}}
}

func (l *limitListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		ap, _ := netip.ParseAddrPort(c.RemoteAddr().String())
		ip := ap.Addr().Unmap()
		if ip.IsLoopback() {
			return c, nil
		}
		if l.opens.allow(ip) && l.acquire(ip) {
			return &limitConn{Conn: c, release: sync.OnceFunc(func() { l.release(ip) })}, nil
		}
		c.Close()
	}
}

func (l *limitListener) acquire(ip netip.Addr) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := l.perIP[ip]
	if l.total >= maxLANConns || n >= maxConnsPerIP || (n == 0 && len(l.perIP) >= maxTracked) {
		return false
	}
	l.perIP[ip] = n + 1
	l.total++
	return true
}

func (l *limitListener) release(ip netip.Addr) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.total--
	if l.perIP[ip]--; l.perIP[ip] <= 0 {
		delete(l.perIP, ip)
	}
}

type limitConn struct {
	net.Conn
	release func()
}

// CloseWrite keeps net/http's graceful close, which the wrapper would hide.
func (c *limitConn) CloseWrite() error {
	if w, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return w.CloseWrite()
	}
	return nil
}

func (c *limitConn) Close() error {
	err := c.Conn.Close()
	c.release()
	return err
}
