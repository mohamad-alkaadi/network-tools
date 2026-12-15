package server

import (
	"context"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"runtime"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"rsc.io/qr"

	"netpulse/data"
	"netpulse/internal/bench"
	"netpulse/internal/engine"
	"netpulse/internal/model"
	"netpulse/internal/platform"
	"netpulse/internal/probes"
	"netpulse/internal/report"
	"netpulse/internal/store"
	"netpulse/internal/tables"
)

func (s *Server) fail(w http.ResponseWriter, err error) {
	if errors.Is(err, store.ErrNotFound) {
		http.Error(w, "no such scan", http.StatusNotFound)
		return
	}
	// Details can name local paths; they stay on this computer.
	log.Printf("request failed: %v", err)
	http.Error(w, "internal error; see the NetPulse terminal window", http.StatusInternalServerError)
}

// lanURL is the address other devices use to reach this computer.
func (s *Server) lanURL(path string) string {
	f, err := platform.ActiveInterface()
	if err != nil {
		return ""
	}
	return "http://" + net.JoinHostPort(f.IP, strconv.Itoa(s.cfg.Port)) + path + "?token=" + s.cfg.Token
}

func (s *Server) state(w http.ResponseWriter, r *http.Request) {
	out := map[string]any{"version": report.Version, "scanning": s.scanning.Load(), "loopback": loopback(r), "lan_scan": s.cfg.LANScan}
	out["databases"], out["updating"] = tables.Status(), s.updating.Load()
	s.mu.Lock()
	out["printer_target"] = s.printer
	out["medium"], out["peer"], out["watchdog"], out["listening"] = s.medium, s.peer, s.watchOff != nil, s.listener != nil
	out["listen_locked"] = s.locked
	if s.listener != nil {
		out["listen_pin"] = s.listener.PIN // only paired devices reach this
		out["listen_addr"], out["listen_router"] = s.address, s.router
	}
	s.mu.Unlock()
	// Only this computer may see the pairing link.
	if loopback(r) {
		out["pair_url"] = s.lanURL("/")
	}
	history, err := s.store.List(20)
	if err != nil {
		s.fail(w, err)
		return
	}
	rooms, err := s.store.Rooms()
	if err != nil {
		s.fail(w, err)
		return
	}
	speeds, err := s.store.DeviceSpeeds()
	if err != nil {
		s.fail(w, err)
		return
	}
	timeline, err := s.store.Timeline(time.Now())
	if err != nil {
		s.fail(w, err)
		return
	}
	out["history"], out["timeline"] = history, timeline
	latest, err := s.store.Latest()
	medium := ""
	if err == nil {
		medium = latest.Env.Medium
	}
	rt, st := roomTable(rooms), speedTable(speeds)
	engine.GradeTable(&rt, medium)
	engine.GradeTable(&st, medium)
	out["room_table"], out["speed_table"] = rt, st
	if err == nil {
		if before, err := s.store.Baseline(latest.ID); err == nil {
			out["compare"] = engine.Compare(before, latest)
			out["compare_time"] = before.Time
		}
		if err := s.decorate(latest); err != nil {
			s.fail(w, err)
			return
		}
		out["scan"] = latest
	} else if !errors.Is(err, store.ErrNotFound) {
		s.fail(w, err)
		return
	}
	writeJSON(w, out)
}

func (s *Server) benchmarks(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Write(data.Benchmarks)
}

func (s *Server) startScan(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Sections []string `json:"sections"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	keys := bench.SectionKeys
	if len(in.Sections) > 0 {
		var err error
		if keys, err = report.ParseSections(strings.Join(in.Sections, ",")); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
	}
	if s.updating.Load() {
		http.Error(w, "the lookup data is updating; try again in a minute", http.StatusConflict)
		return
	}
	if s.busy.Load() || !s.scanning.CompareAndSwap(false, true) {
		http.Error(w, errBusy.Error(), http.StatusConflict)
		return
	}
	go func() {
		if _, err := s.scan(s.ctx, keys); err != nil {
			log.Printf("scan failed: %v", err)
			s.events.send(event{Type: "error", Message: "The check could not finish; see the NetPulse terminal window."})
		}
	}()
	w.WriteHeader(http.StatusAccepted)
}

// latestOrWatchdog is the latest scan. Before the first check, a running
// watchdog already has something worth sending, so it gets an empty scan.
func (s *Server) latestOrWatchdog() (*model.Scan, error) {
	sc, err := s.store.Latest()
	if !errors.Is(err, store.ErrNotFound) {
		return sc, err
	}
	now := time.Now()
	t, terr := s.store.Timeline(now)
	if terr != nil || !hasHistory(t) {
		return nil, errors.Join(err, terr)
	}
	return &model.Scan{Time: now, Env: model.Env{OS: runtime.GOOS, Arch: runtime.GOARCH}}, nil
}

func (s *Server) reportPDF(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	bad := func(msg string) { http.Error(w, msg, http.StatusBadRequest) }
	sections, err := report.ParseSections(q.Get("sections"))
	if err != nil {
		bad(err.Error())
		return
	}
	redact := false
	if v := q.Get("redact"); v != "" {
		if redact, err = strconv.ParseBool(v); err != nil {
			bad("redact must be true or false")
			return
		}
	}
	style := q.Get("style")
	if style != "" && style != "full" && style != "family" {
		bad("style must be full or family")
		return
	}
	var sc *model.Scan
	if v := q.Get("scan_id"); v != "" {
		id, err := strconv.ParseInt(v, 10, 64)
		if err != nil || id <= 0 {
			bad("invalid scan_id")
			return
		}
		sc, err = s.store.Get(id)
		if err != nil {
			s.fail(w, err)
			return
		}
	} else if sc, err = s.latestOrWatchdog(); err != nil {
		s.fail(w, err)
		return
	}
	o := report.Options{Sections: sections, Redact: redact, Family: style == "family"}
	if before, err := s.store.Baseline(sc.ID); err == nil {
		o.Compare = engine.Compare(before, sc)
	}
	// Live logs belong to the current report, not to an old scan.
	if latest, err := s.latestOrWatchdog(); err == nil && latest.ID == sc.ID {
		if err := s.decorate(sc); err != nil {
			s.fail(w, err)
			return
		}
	}
	w.Header().Set("Content-Type", "application/pdf")
	w.Header().Set("Content-Disposition", `attachment; filename="`+report.Filename(sections, sc.Time)+`"`)
	if err := report.Build(w, sc, o); err != nil {
		s.fail(w, err)
	}
}

func (s *Server) qrCode(w http.ResponseWriter, r *http.Request) {
	if !loopback(r) {
		http.Error(w, "the pairing code is only shown on the computer running NetPulse", http.StatusForbidden)
		return
	}
	path := "/"
	if r.URL.Query().Get("page") == "speed" {
		path = "/speed"
	}
	u := s.lanURL(path)
	if u == "" {
		http.Error(w, "no network", http.StatusNotFound)
		return
	}
	code, err := qr.Encode(u, qr.M)
	if err != nil {
		s.fail(w, err)
		return
	}
	code.Scale = 6
	w.Header().Set("Content-Type", "image/png")
	w.Write(code.PNG())
}

func (s *Server) baseline(w http.ResponseWriter, r *http.Request) {
	var in struct {
		ScanID int64 `json:"scan_id"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if err := s.store.SetBaseline(in.ScanID); err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

func (s *Server) roomTest(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Room string  `json:"room"`
		Ping float64 `json:"ping_ms"`
		Loss float64 `json:"loss_pct"`
		Down float64 `json:"down_mbps"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	in.Room = strings.TrimSpace(in.Room)
	ok := func(v, limit float64) bool { return v >= 0 && v <= limit }
	if in.Room == "" || len([]rune(in.Room)) > 40 || strings.ContainsFunc(in.Room, func(c rune) bool { return !unicode.IsPrint(c) }) ||
		!ok(in.Ping, 60000) || !ok(in.Loss, 100) || !ok(in.Down, 100000) {
		http.Error(w, "give a room name of up to 40 characters", http.StatusBadRequest)
		return
	}
	var t model.RoomTest
	if loopback(r) {
		t = probes.MeasureRoom(r.Context(), in.Room)
	} else {
		// A browser cannot read signal strength; record what it measured.
		ap, _ := netip.ParseAddrPort(r.RemoteAddr)
		t = model.RoomTest{Time: time.Now(), Room: in.Room, Ping: in.Ping, Loss: in.Loss, Down: in.Down, Source: "phone " + ap.Addr().Unmap().String()}
	}
	if err := s.store.AddRoom(t); err != nil {
		s.fail(w, err)
		return
	}
	s.events.send(event{Type: "refresh"})
	writeJSON(w, t)
}

func (s *Server) clearRooms(w http.ResponseWriter, _ *http.Request) {
	if err := s.store.ClearRooms(); err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

// SetWatchdog starts or stops the background monitor.
func (s *Server) SetWatchdog(on bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case on && s.watchOff == nil:
		ctx, cancel := context.WithCancel(s.ctx)
		s.watchOff = cancel
		s.watchRun.Add(1)
		go func() {
			defer s.watchRun.Done()
			probes.Watchdog(ctx, s.store, 30*time.Second)
		}()
	case !on && s.watchOff != nil:
		s.watchOff()
		s.watchRun.Wait() // it closes open outages on the way out
		s.watchOff = nil
	}
}

type toggle struct {
	On bool `json:"on"`
}

func (s *Server) watchdog(w http.ResponseWriter, r *http.Request) {
	var in toggle
	if !readJSON(w, r, &in) {
		return
	}
	s.SetWatchdog(in.On)
	value := "off"
	if in.On {
		value = "on"
	}
	s.save(keyWatchdog, value)
	writeJSON(w, in)
}

const listenFor = 10 * time.Minute

func (s *Server) lanListen(w http.ResponseWriter, r *http.Request) {
	var in toggle
	if !readJSON(w, r, &in) {
		return
	}
	var address string
	var router bool
	if in.On {
		address, router = probes.Station(r.Context())
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.address, s.router = address, router
	if s.listener != nil && !in.On {
		s.listener.Close()
		s.listener = nil
	}
	if in.On && s.listener == nil {
		l, err := probes.Listen(s.ctx, ":"+strconv.Itoa(probes.LANUDPPort), ":"+strconv.Itoa(probes.LANTCPPort), listenFor)
		if err != nil {
			http.Error(w, "cannot listen: "+err.Error(), http.StatusConflict)
			return
		}
		s.listener, s.locked = l, false
		go func() {
			<-l.Done
			s.mu.Lock()
			if s.listener == l {
				s.listener, s.locked = nil, l.Locked()
			}
			s.mu.Unlock()
			s.events.send(event{Type: "refresh"})
		}()
	}
	out := map[string]any{"on": in.On}
	if s.listener != nil {
		out["pin"] = s.listener.PIN
	}
	writeJSON(w, out)
}

var rePIN = regexp.MustCompile(`^[0-9]{4}$`)

// exclusive runs one bandwidth measurement at a time, never during a scan.
func (s *Server) exclusive(w http.ResponseWriter, fn func()) {
	if s.scanning.Load() || !s.busy.CompareAndSwap(false, true) {
		http.Error(w, "another test is running", http.StatusConflict)
		return
	}
	defer s.busy.Store(false)
	fn()
}

func (s *Server) lanTest(w http.ResponseWriter, r *http.Request) {
	var in struct {
		PIN  string `json:"pin"`
		Peer string `json:"peer_ip"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if !rePIN.MatchString(in.PIN) {
		http.Error(w, "enter the 4-digit PIN shown on the listening laptop", http.StatusBadRequest)
		return
	}
	var peer netip.Addr
	if v := strings.TrimSpace(in.Peer); v != "" {
		var err error
		if peer, err = netip.ParseAddr(v); err != nil || !peer.Is4() || !peer.IsPrivate() {
			http.Error(w, "enter the private address shown on the listening laptop, such as 192.168.1.40", http.StatusBadRequest)
			return
		}
	}
	s.exclusive(w, func() {
		res := probes.TestWallPort(r.Context(), in.PIN, peer)
		s.savePeer(res)
		if _, err := s.Scan(r.Context(), []string{"cable"}); err != nil {
			s.fail(w, err)
			return
		}
		writeJSON(w, res)
	})
}

func (s *Server) hog(w http.ResponseWriter, r *http.Request) {
	s.exclusive(w, func() {
		h, err := probes.FindHog(r.Context())
		if err != nil {
			writeJSON(w, map[string]string{"Verdict": err.Error()})
			return
		}
		writeJSON(w, h)
	})
}

// settings saves the choices given; a field left out is not changed.
func (s *Server) settings(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Medium  *string `json:"medium"`
		Printer *string `json:"printer_target"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if in.Medium != nil && !slices.Contains(mediums, *in.Medium) {
		http.Error(w, "unknown connection type", http.StatusBadRequest)
		return
	}
	var printer string
	if in.Printer != nil {
		p, err := probes.ParsePrinterTarget(*in.Printer)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if p.IsValid() {
			printer = p.String()
			if p.IsSingleIP() {
				printer = p.Addr().String()
			}
		}
	}
	s.mu.Lock()
	if in.Medium != nil {
		s.medium = *in.Medium
	}
	if in.Printer != nil {
		s.printer = printer
	}
	s.mu.Unlock()
	if in.Medium != nil {
		s.save(keyMedium, *in.Medium)
	}
	if in.Printer != nil {
		s.save(keyPrinter, printer)
	}
	writeJSON(w, map[string]bool{"ok": true})
}

// updateDatabases downloads new lookup tables. It writes files and contacts
// other servers, so only the computer running NetPulse may ask for it.
func (s *Server) updateDatabases(w http.ResponseWriter, r *http.Request) {
	if !loopback(r) {
		http.Error(w, "databases are updated from the computer running NetPulse", http.StatusForbidden)
		return
	}
	// A scan must not be measured while a download fills the line.
	if s.scanning.Load() || !s.busy.CompareAndSwap(false, true) {
		http.Error(w, "another test is running", http.StatusConflict)
		return
	}
	s.updating.Store(true)
	go func() {
		defer debug.FreeOSMemory()
		msg := "Databases updated."
		if err := s.updateDB(s.ctx); err != nil {
			log.Printf("database update failed: %v", err)
			msg = "The update did not finish, so the previous data is still in use. Check the internet connection, or see the NetPulse terminal window."
		}
		s.updating.Store(false)
		s.busy.Store(false)
		s.events.send(event{Type: "db", Message: msg})
	}()
	w.WriteHeader(http.StatusAccepted)
}

const maxSpeedMB = 32

var block = make([]byte, 64<<10)

func (s *Server) speedDown(w http.ResponseWriter, r *http.Request) {
	mb, err := strconv.Atoi(r.URL.Query().Get("mb"))
	if err != nil || mb < 0 {
		mb = 8
	}
	mb = min(mb, maxSpeedMB)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.Itoa(mb<<20))
	for i := 0; i < mb*16; i++ {
		if _, err := w.Write(block); err != nil {
			return
		}
	}
}

func (s *Server) speedUp(w http.ResponseWriter, r *http.Request) {
	n, err := io.Copy(io.Discard, http.MaxBytesReader(w, r.Body, maxSpeedMB<<20))
	if err != nil {
		http.Error(w, "upload too large", http.StatusRequestEntityTooLarge)
		return
	}
	writeJSON(w, map[string]int64{"bytes": n})
}

func (s *Server) speedResult(w http.ResponseWriter, r *http.Request) {
	var d model.DeviceSpeed
	if !readJSON(w, r, &d) {
		return
	}
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	for _, v := range []float64{d.LANDown, d.LANUp, d.NetDown, d.NetUp} {
		if err != nil || v < 0 || v > 100000 {
			http.Error(w, "invalid result", http.StatusBadRequest)
			return
		}
	}
	d.Name = strings.Map(func(c rune) rune {
		if unicode.IsPrint(c) {
			return c
		}
		return -1
	}, d.Name)
	d.Name = string([]rune(d.Name)[:min(len([]rune(d.Name)), 40)])
	d.IP, d.Time = ap.Addr().Unmap().String(), time.Now()
	if err := s.store.AddDeviceSpeed(d); err != nil {
		s.fail(w, err)
		return
	}
	s.events.send(event{Type: "refresh"})
	writeJSON(w, d)
}
