// Package server is the embedded dashboard and its JSON/SSE API.
package server

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"netpulse/internal/model"
	"netpulse/internal/probes"
	"netpulse/internal/store"
	"netpulse/internal/tables"
	"netpulse/web"
)

// Config holds startup settings.
type Config struct {
	Port    int
	Token   string // pairing secret for devices other than this computer
	LANScan bool
	DataDir string // where downloaded lookup tables go
}

// Server owns the running state.
type Server struct {
	cfg      Config
	ctx      context.Context
	store    *store.Store
	localIPs func() []string

	scanning atomic.Bool
	busy     atomic.Bool // wall-port test or hog finder
	events   hub

	mu       sync.Mutex
	medium   string
	printer  string // printer address or subnet to probe
	address  string // this computer's address, shown while listening
	router   bool   // whether the router answered when listening began
	peer     *probes.PeerResult
	listener *probes.Listener
	locked   bool // the last listening session ended on wrong PINs
	watchOff context.CancelFunc
	watchRun sync.WaitGroup

	requests *limiter // unpaired devices only

	updating atomic.Bool
	updateDB func(context.Context) error

	collectHost func(context.Context, bool) (*model.HostReport, error)
	hostMu      sync.Mutex // one look at the sockets at a time
	host        *model.HostReport
}

// New creates a server. Background work stops when ctx is cancelled.
func New(ctx context.Context, st *store.Store, cfg Config) *Server {
	update := func(ctx context.Context) error { return tables.Update(ctx, tables.Options{Dir: cfg.DataDir}) }
	s := &Server{cfg: cfg, ctx: ctx, store: st, localIPs: localIPs, collectHost: probes.CollectHost, updateDB: update, requests: newLimiter(unpairedRate, unpairedBurst)}
	s.restore()
	return s
}

func localIPs() []string {
	var out []string
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			out = append(out, n.IP.String())
		}
	}
	return out
}

// hostAllowed blocks DNS rebinding: the Host header must name this machine.
func (s *Server) hostAllowed(host string) bool {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(strings.ToLower(host), "[]")
	if host == "localhost" {
		return true
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.IsLoopback() || slices.Contains(s.localIPs(), ip.String())
	}
	name, err := os.Hostname()
	name = strings.ToLower(name)
	return err == nil && (host == name || host == name+".local")
}

func loopback(r *http.Request) bool {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	return err == nil && ap.Addr().Unmap().IsLoopback()
}

const cookieName = "netpulse"

func (s *Server) tokenOK(v string) bool {
	return s.cfg.Token != "" && subtle.ConstantTimeCompare([]byte(v), []byte(s.cfg.Token)) == 1
}

// guard applies the access rules to every request.
func (s *Server) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self' https://speed.cloudflare.com; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		// Devices without the pairing cookie are throttled before anything
		// else happens, which also slows guessing of the pairing token.
		paired := loopback(r)
		if c, err := r.Cookie(cookieName); err == nil && s.tokenOK(c.Value) {
			paired = true
		}
		if !paired {
			ap, _ := netip.ParseAddrPort(r.RemoteAddr)
			if !s.requests.allow(ap.Addr().Unmap()) {
				h.Set("Retry-After", "2")
				http.Error(w, "too many requests; wait a moment", http.StatusTooManyRequests)
				return
			}
		}
		if !s.hostAllowed(r.Host) {
			http.Error(w, "unknown host name", http.StatusForbidden)
			return
		}
		// Other sites, including other ports on this computer, may link to the
		// dashboard but not call the API: even a read they cannot see would
		// hold an event slot or start a transfer.
		if site := r.Header.Get("Sec-Fetch-Site"); strings.HasPrefix(r.URL.Path, "/api/") && (site == "cross-site" || site == "same-site") {
			http.Error(w, "cross-site request refused", http.StatusForbidden)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			// A custom header forces a CORS preflight, which is never granted.
			origin := r.Header.Get("Origin")
			if r.Header.Get("X-NetPulse") != "1" || (origin != "" && origin != "http://"+r.Host) || r.Header.Get("Sec-Fetch-Site") == "cross-site" {
				http.Error(w, "cross-site request refused", http.StatusForbidden)
				return
			}
		}
		if !loopback(r) {
			if t := r.URL.Query().Get("token"); r.Method == http.MethodGet && s.tokenOK(t) {
				http.SetCookie(w, &http.Cookie{Name: cookieName, Value: t, Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: 30 * 24 * 3600})
				// Only fixed local paths, so this cannot redirect elsewhere.
				to := "/"
				if r.URL.Path == "/speed" {
					to = "/speed"
				}
				http.Redirect(w, r, to, http.StatusSeeOther)
				return
			}
			// The stylesheet is harmless and styles the pairing message.
			if !paired && r.URL.Path != "/styles.css" {
				http.Error(w, "This device is not paired. Scan the QR code shown on the computer running NetPulse.", http.StatusUnauthorized)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// Handler returns the complete HTTP handler.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	files, _ := fs.Sub(web.Files, ".")
	mux.Handle("GET /", http.FileServerFS(files))
	page := func(name string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) { http.ServeFileFS(w, r, web.Files, name) }
	}
	mux.HandleFunc("GET /speed", page("speed.html"))
	mux.HandleFunc("GET /api/state", s.state)
	mux.HandleFunc("GET /api/benchmarks", s.benchmarks)
	mux.HandleFunc("GET /api/events", s.sse)
	mux.HandleFunc("GET /api/host", s.hostLive)
	mux.HandleFunc("GET /api/report/pdf", s.reportPDF)
	mux.HandleFunc("GET /api/qr.png", s.qrCode)
	mux.HandleFunc("POST /api/scan", s.startScan)
	mux.HandleFunc("POST /api/baseline", s.baseline)
	mux.HandleFunc("POST /api/room-test", s.roomTest)
	mux.HandleFunc("POST /api/rooms/clear", s.clearRooms)
	mux.HandleFunc("POST /api/watchdog", s.watchdog)
	mux.HandleFunc("POST /api/lan/listen", s.lanListen)
	mux.HandleFunc("POST /api/lan/test", s.lanTest)
	mux.HandleFunc("POST /api/hog", s.hog)
	mux.HandleFunc("POST /api/settings", s.settings)
	mux.HandleFunc("POST /api/update-db", s.updateDatabases)
	mux.HandleFunc("GET /api/speed/down", s.speedDown)
	mux.HandleFunc("POST /api/speed/up", s.speedUp)
	mux.HandleFunc("POST /api/speed/result", s.speedResult)
	// "GET /" would otherwise swallow GETs on action paths with a 404.
	for _, p := range []string{"scan", "baseline", "room-test", "watchdog", "lan/listen", "lan/test", "hog", "settings", "update-db"} {
		mux.HandleFunc("GET /api/"+p, func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		})
	}
	return s.guard(mux)
}

// readJSON decodes a small request body.
func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	if err := d.Decode(v); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}
