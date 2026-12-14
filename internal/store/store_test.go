package store

import (
	"path/filepath"
	"testing"
	"time"

	"netpulse/internal/model"
)

func open(t *testing.T) *Store {
	s, err := Open(filepath.Join(t.TempDir(), "np #1?.db")) // odd characters in the path must work
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestPragmas(t *testing.T) {
	s := open(t)
	for pragma, want := range map[string]string{"journal_mode": "wal", "cache_size": "-2000", "synchronous": "1"} {
		var got string
		if err := s.db.QueryRow("PRAGMA " + pragma).Scan(&got); err != nil || got != want {
			t.Errorf("%s = %q (%v), want %q", pragma, got, err, want)
		}
	}
}

func TestScansAndBaseline(t *testing.T) {
	s := open(t)
	if _, err := s.Latest(); err != ErrNotFound {
		t.Fatalf("empty store: %v", err)
	}
	var ids []int64
	for _, v := range []string{"HEALTHY", "PROBLEM FOUND", "NEEDS ATTENTION"} {
		sc := &model.Scan{Time: time.Now(), Verdict: v}
		if err := s.SaveScan(sc); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, sc.ID)
	}
	got, err := s.Latest()
	if err != nil || got.ID != ids[2] || got.Verdict != "NEEDS ATTENTION" {
		t.Fatalf("latest = %+v %v", got, err)
	}
	// Without a pinned baseline it is the previous scan.
	if b, err := s.Baseline(ids[2]); err != nil || b.ID != ids[1] {
		t.Fatalf("default baseline = %+v %v", b, err)
	}
	if err := s.SetBaseline(ids[0]); err != nil {
		t.Fatal(err)
	}
	if b, _ := s.Baseline(ids[2]); b.ID != ids[0] {
		t.Fatalf("pinned baseline = %d", b.ID)
	}
	if b, _ := s.Baseline(ids[0]); b != nil {
		t.Fatalf("a scan must not be its own baseline: %d", b.ID)
	}
	if err := s.SetBaseline(999); err != ErrNotFound {
		t.Fatalf("unknown id: %v", err)
	}
	if l, _ := s.List(10); len(l) != 3 || l[0].ID != ids[2] {
		t.Fatalf("list = %+v", l)
	}
}

func TestRoomsOutagesDevices(t *testing.T) {
	s := open(t)
	now := time.Now()
	if err := s.AddRoom(model.RoomTest{Time: now, Room: "Office'); DROP TABLE rooms;--", RSSI: -70}); err != nil {
		t.Fatal(err)
	}
	if r, _ := s.Rooms(); len(r) != 1 || r[0].RSSI != -70 {
		t.Fatalf("rooms = %+v", r)
	}
	id, err := s.StartOutage(model.Outage{Start: now.Add(-time.Hour), Hop: "router", Target: "192.168.1.1"})
	if err != nil {
		t.Fatal(err)
	}
	s.StartOutage(model.Outage{Start: now.Add(-48 * time.Hour), Hop: "isp"})
	if err := s.EndOutage(id, now); err != nil {
		t.Fatal(err)
	}
	if tl, _ := s.Timeline(now); len(tl.Outages) != 1 || tl.Outages[0].End.IsZero() {
		t.Fatalf("outages = %+v", tl.Outages)
	}
	s.AddDeviceSpeed(model.DeviceSpeed{Time: now, IP: "192.168.1.5", LANDown: 10})
	s.AddDeviceSpeed(model.DeviceSpeed{Time: now.Add(time.Second), IP: "192.168.1.5", LANDown: 20})
	if d, _ := s.DeviceSpeeds(); len(d) != 1 || d[0].LANDown != 20 {
		t.Fatalf("speeds = %+v", d)
	}
}
