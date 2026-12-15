package probes

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"netpulse/internal/model"
)

const (
	streams  = 4
	testTime = 10 * time.Second
	warmUp   = 1500 * time.Millisecond // discard TCP slow start
)

var downloadURLs = []string{
	"https://speed.cloudflare.com/__down?bytes=25000000",
	"https://proof.ovh.net/files/100Mb.dat",
	"https://ash-speed.hetzner.com/100MB.bin",
}

// The fallbacks are public LibreSpeed servers, which discard what they are sent.
var uploadURLs = []string{
	"https://speed.cloudflare.com/__up",
	"https://fra.speedtest.clouvider.net/backend/empty.php",
	"https://nyc.speedtest.clouvider.net/backend/empty.php",
}

// firstThatWorks measures against each server in turn until one succeeds.
func firstThatWorks(ctx context.Context, urls []string, measure func(string) (float64, error)) (mbps float64, server string, err error) {
	for _, u := range urls {
		if mbps, err = measure(u); err == nil {
			return mbps, u, nil
		}
		if ctx.Err() != nil {
			break
		}
	}
	return 0, "", err
}

// noise is the shared, read-only upload payload.
var noise = sync.OnceValue(func() []byte {
	b := make([]byte, 64<<10)
	rand.Read(b)
	return b
})

var buffers = sync.Pool{New: func() any { b := make([]byte, 64<<10); return &b }}

// payload streams noise until its context ends, counting what was read.
type payload struct {
	ctx context.Context
	n   *atomic.Int64
	max int
}

func (p *payload) Read(b []byte) (int, error) {
	if p.ctx.Err() != nil || (p.max < 0) {
		return 0, io.EOF
	}
	if p.max > 0 && len(b) > p.max {
		b = b[:p.max]
	}
	n := copy(b, noise())
	if p.n != nil {
		p.n.Add(int64(n))
	}
	if p.max > 0 {
		if p.max -= n; p.max == 0 {
			p.max = -1
		}
	}
	return n, nil
}

type counter struct{ n *atomic.Int64 }

func (c counter) Write(b []byte) (int, error) { c.n.Add(int64(len(b))); return len(b), nil }

// speedClient uses HTTP/1.1 so each stream is its own TCP connection.
func speedClient() *http.Client {
	return &http.Client{Transport: &http.Transport{
		Proxy:        http.ProxyFromEnvironment,
		TLSNextProto: map[string]func(string, *tls.Conn) http.RoundTripper{},
	}}
}

// throughput runs transfer on parallel streams and returns sustained Mbps.
func throughput(ctx context.Context, d, skip time.Duration, transfer func(context.Context, *atomic.Int64) error) (float64, error) {
	ctx, cancel := context.WithTimeout(ctx, d)
	defer cancel()
	var n atomic.Int64
	var wg sync.WaitGroup
	var failure atomic.Pointer[error]
	for range streams {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ctx.Err() == nil {
				if err := transfer(ctx, &n); err != nil && ctx.Err() == nil {
					failure.Store(&err)
					return
				}
			}
		}()
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	start := time.Now()
	select {
	case <-done:
	case <-time.After(skip):
	}
	base, from := n.Load(), time.Now()
	<-done
	secs, moved := time.Since(from).Seconds(), n.Load()-base
	if from.Sub(start) < skip || moved <= 0 || secs < 0.2 {
		if e := failure.Load(); e != nil {
			return 0, *e
		}
		return 0, fmt.Errorf("no sustained transfer")
	}
	return float64(moved) * 8 / secs / 1e6, nil
}

func download(ctx context.Context, c *http.Client, url string) (float64, error) {
	return throughput(ctx, testTime, warmUp, func(ctx context.Context, n *atomic.Int64) error {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return err
		}
		res, err := c.Do(req)
		if err != nil {
			return err
		}
		defer res.Body.Close()
		if res.StatusCode != http.StatusOK {
			return fmt.Errorf("server replied %s", res.Status)
		}
		buf := buffers.Get().(*[]byte)
		defer buffers.Put(buf)
		_, err = io.CopyBuffer(counter{n}, res.Body, *buf)
		return err
	})
}

func upload(ctx context.Context, c *http.Client, url string) (float64, error) {
	return throughput(ctx, testTime, warmUp, func(ctx context.Context, n *atomic.Int64) error {
		const chunk = 8 << 20
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, &payload{ctx: context.Background(), n: n, max: chunk})
		if err != nil {
			return err
		}
		req.ContentLength = chunk
		res, err := c.Do(req)
		if err != nil {
			return err
		}
		defer res.Body.Close()
		io.Copy(io.Discard, res.Body)
		if res.StatusCode >= 300 {
			return fmt.Errorf("server replied %s", res.Status)
		}
		return nil
	})
}

// bloatGrade converts added latency under load into a letter.
func bloatGrade(ms float64) string {
	for _, g := range []struct {
		limit float64
		grade string
	}{{5, "A+"}, {30, "A"}, {60, "B"}, {150, "C"}, {300, "D"}} {
		if ms < g.limit {
			return g.grade
		}
	}
	return "F"
}

var pingTarget = netip.MustParseAddr("1.1.1.1")

// underLoad measures latency while fn saturates the link.
func underLoad(ctx context.Context, fn func()) stats {
	stop, cancel := context.WithCancel(ctx)
	ch := make(chan stats)
	go func() {
		if !sleep(stop, warmUp) {
			ch <- stats{}
			return
		}
		var rtts []float64
		for stop.Err() == nil && len(rtts) < 120 {
			s, _ := pingSeries(ctx, pingTarget, 1, 0, 443)
			if s.N > 0 {
				rtts = append(rtts, s.Avg)
			}
			sleep(stop, 250*time.Millisecond)
		}
		ch <- summarize(rtts, len(rtts))
	}()
	fn()
	cancel()
	return <-ch
}

func speedProbe(ctx context.Context, r *run) (s model.Section) {
	if !r.online {
		s.Skip("No internet connection, so speed could not be measured.")
		return
	}
	idle, method := pingSeries(ctx, pingTarget, 10, 200*time.Millisecond, 443)
	if idle.N > 0 {
		s.Add("speed.idle_ping", idle.Median, fmt.Sprintf("%.0f ms", idle.Median))
		s.Add("speed.jitter", idle.Jitter, fmt.Sprintf("%.1f ms", idle.Jitter))
	}
	c := speedClient()
	defer c.CloseIdleConnections()
	var down, up float64
	var err error
	var server, upServer string
	loaded := underLoad(ctx, func() {
		down, server, err = firstThatWorks(ctx, downloadURLs, func(u string) (float64, error) { return download(ctx, c, u) })
	})
	if err != nil {
		s.Skip("Download test failed: " + err.Error())
	} else {
		s.Add("speed.download", down, fmt.Sprintf("%.0f Mbps", down))
	}
	loadedUp := underLoad(ctx, func() {
		up, upServer, err = firstThatWorks(ctx, uploadURLs, func(u string) (float64, error) { return upload(ctx, c, u) })
	})
	if err != nil {
		s.Skip("Upload test failed: " + err.Error())
	} else {
		s.Add("speed.upload", up, fmt.Sprintf("%.0f Mbps", up))
	}
	if worst := max(loaded.Median, loadedUp.Median); idle.N > 0 && worst > 0 {
		added := max(0, worst-idle.Median)
		s.Add("speed.bufferbloat", added, fmt.Sprintf("%s (+%.0f ms)", bloatGrade(added), added))
	}
	s.Tables = append(s.Tables, model.Table{Title: "Speed test detail", Columns: []string{"Measurement", "Value"}, Rows: [][]string{
		{"Download server", server}, {"Upload server", upServer}, {"Latency method", method},
		{"Idle ping", fmt.Sprintf("%.1f ms", idle.Median)},
		{"Ping during download", fmt.Sprintf("%.1f ms", loaded.Median)},
		{"Ping during upload", fmt.Sprintf("%.1f ms", loadedUp.Median)},
	}})
	return
}
