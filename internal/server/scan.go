package server

import (
	"context"
	"errors"
	"fmt"
	"runtime/debug"
	"slices"
	"time"

	"netpulse/internal/bench"
	"netpulse/internal/engine"
	"netpulse/internal/model"
	"netpulse/internal/probes"
	"netpulse/internal/store"
)

var errBusy = errors.New("a scan is already running")

type event struct {
	Type    string `json:"type"` // progress, done, error, refresh, db
	Section string `json:"section,omitempty"`
	Done    int    `json:"done,omitempty"`
	Total   int    `json:"total,omitempty"`
	ScanID  int64  `json:"scan_id,omitempty"`
	Message string `json:"message,omitempty"`
}

// Scan runs the given sections, merging a partial run into the latest scan.
func (s *Server) Scan(ctx context.Context, keys []string) (*model.Scan, error) {
	if !s.scanning.CompareAndSwap(false, true) {
		return nil, errBusy
	}
	return s.scan(ctx, keys)
}

// scan assumes the scanning flag is held and releases it.
func (s *Server) scan(ctx context.Context, keys []string) (*model.Scan, error) {
	defer s.scanning.Store(false)
	defer debug.FreeOSMemory()
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()

	previous, err := s.store.Latest()
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	timeline, err := s.store.Timeline(time.Now())
	if err != nil {
		return nil, err
	}
	speeds, err := s.store.DeviceSpeeds()
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	o := probes.Options{LANScan: s.cfg.LANScan, Medium: s.medium, PrinterTarget: s.printer, Previous: previous, Timeline: &timeline, Speeds: speeds, Peer: s.peer,
		Progress: func(k string, done, total int) {
			s.events.send(event{Type: "progress", Section: k, Done: done, Total: total})
		}}
	s.mu.Unlock()
	sc := probes.Run(ctx, keys, o)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if previous != nil && len(keys) < len(bench.SectionKeys) {
		merge(sc, previous)
	}
	if err := engine.Evaluate(sc); err != nil {
		return nil, err
	}
	if err := s.store.SaveScan(sc); err != nil {
		return nil, fmt.Errorf("saving the scan: %w", err)
	}
	s.events.send(event{Type: "done", ScanID: sc.ID})
	return sc, nil
}

// merge keeps the sections of old that this run did not repeat.
func merge(sc, old *model.Scan) {
	for _, sec := range old.Sections {
		if sc.Section(sec.Key) == nil {
			sc.Sections = append(sc.Sections, sec)
		}
	}
	slices.SortFunc(sc.Sections, func(a, b model.Section) int {
		return slices.Index(bench.SectionKeys, a.Key) - slices.Index(bench.SectionKeys, b.Key)
	})
	if sc.Env.Medium == "" {
		sc.Env.Medium = old.Env.Medium
	}
	if sc.Env.PublicIP == "" {
		sc.Env.PublicIP, sc.Env.PublicIP6, sc.Env.ASN, sc.Env.ISP = old.Env.PublicIP, old.Env.PublicIP6, old.Env.ASN, old.Env.ISP
	}
	for _, v := range old.Env.SSIDs {
		if !slices.Contains(sc.Env.SSIDs, v) {
			sc.Env.SSIDs = append(sc.Env.SSIDs, v)
		}
	}
}

func hasHistory(t model.Timeline) bool {
	return len(t.Watched) > 0 || len(t.Outages) > 0 || len(t.Spikes) > 0
}

// decorate adds the live logs (outages, rooms, device speeds) to a scan and
// grades it again, for display and export.
func (s *Server) decorate(sc *model.Scan) error {
	timeline, err := s.store.Timeline(time.Now())
	if err != nil {
		return err
	}
	rooms, err := s.store.Rooms()
	if err != nil {
		return err
	}
	if hasHistory(timeline) {
		w := probes.WatchdogSection(&timeline)
		if old := sc.Section("watchdog"); old != nil {
			*old = w
		} else {
			sc.Sections = append(sc.Sections, w) // watchdog is last in order
		}
	}
	if w := sc.Section("wifi"); w != nil && len(rooms) > 0 {
		w.Tables = append(w.Tables, roomTable(rooms))
	}
	return engine.Evaluate(sc)
}

func dash(v float64, format string) string {
	if v == 0 {
		return "-"
	}
	return fmt.Sprintf(format, v)
}

// roomTable lists the walk-through, for the report and the dashboard.
func roomTable(rooms []model.RoomTest) model.Table {
	t := model.Table{Title: "Room-by-room walk-through", Columns: []string{"Room", "Signal", "Link Mbps", "Ping ms", "Loss", "Down Mbps", "Measured by", "Time"}, Rows: [][]string{}}
	for _, r := range rooms {
		t.Rows = append(t.Rows, []string{r.Room, dash(r.RSSI, "%.0f dBm"), dash(r.Link, "%.0f"), dash(r.Ping, "%.0f"),
			fmt.Sprintf("%.0f%%", r.Loss), dash(r.Down, "%.0f"), r.Source, r.Time.Format("15:04")})
	}
	return t
}

// speedTable lists what each device measured from the speed page.
func speedTable(speeds []model.DeviceSpeed) model.Table {
	t := model.Table{Title: "Device speed tests", Columns: []string{"Device", "IP", "Wi-Fi/LAN down", "Wi-Fi/LAN up", "Internet down", "Internet up"}, Rows: [][]string{}}
	for _, d := range speeds {
		name := d.Name
		if name == "" {
			name = "-"
		}
		t.Rows = append(t.Rows, []string{name, d.IP, dash(d.LANDown, "%.0f Mbps"), dash(d.LANUp, "%.0f Mbps"), dash(d.NetDown, "%.0f Mbps"), dash(d.NetUp, "%.0f Mbps")})
	}
	return t
}
