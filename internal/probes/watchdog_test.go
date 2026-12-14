package probes

import (
	"testing"
	"time"

	"netpulse/internal/model"
)

type fakeLog struct {
	outages []model.Outage
	spikes  []model.Spike
	spans   []model.Span
}

func (f *fakeLog) StartOutage(o model.Outage) (int64, error) {
	f.outages = append(f.outages, o)
	return int64(len(f.outages)), nil
}
func (f *fakeLog) EndOutage(id int64, t time.Time) error { f.outages[id-1].End = t; return nil }
func (f *fakeLog) StartSpike(s model.Spike) (int64, error) {
	f.spikes = append(f.spikes, s)
	return int64(len(f.spikes)), nil
}
func (f *fakeLog) UpdateSpike(id int64, s model.Spike) error {
	f.spikes[id-1].End, f.spikes[id-1].PeakMS, f.spikes[id-1].Samples = s.End, s.PeakMS, s.Samples
	return nil
}
func (f *fakeLog) StartWatch(t time.Time) (int64, error) {
	f.spans = append(f.spans, model.Span{Start: t, End: t})
	return int64(len(f.spans)), nil
}
func (f *fakeLog) Beat(id int64, t time.Time) error { f.spans[id-1].End = t; return nil }

func TestWatchRecorder(t *testing.T) {
	f := &fakeLog{}
	w := newRecorder(f, 30*time.Second)
	t0 := time.Date(2026, 12, 14, 20, 0, 0, 0, time.UTC)
	at := func(s int) time.Time { return t0.Add(time.Duration(s) * time.Second) }
	ok := func(rtt float64) []check { return []check{{hop: "router", target: "192.168.1.1", ok: true, rtt: rtt}} }
	down := []check{{hop: "router", target: "192.168.1.1"}}

	w.tick(at(0), ok(3))
	w.tick(at(30), ok(400)) // spike starts
	w.tick(at(60), ok(900)) // and grows
	w.tick(at(90), ok(2))   // over
	w.tick(at(120), ok(500))
	w.tick(at(150), down)
	w.tick(at(180), down)
	w.tick(at(210), ok(2))

	if len(f.spikes) != 2 || !f.spikes[0].Start.Equal(at(30)) || !f.spikes[0].End.Equal(at(60)) || f.spikes[0].PeakMS != 900 || f.spikes[0].Samples != 2 {
		t.Fatalf("spikes %+v", f.spikes)
	}
	if len(f.outages) != 1 || !f.outages[0].Start.Equal(at(150)) || !f.outages[0].End.Equal(at(210)) {
		t.Fatalf("outages %+v", f.outages)
	}

	// The computer slept: monitoring stopped, so nothing is claimed for the gap.
	w.tick(at(240), down)
	w.tick(at(4000), ok(2))
	if len(f.spans) != 2 || !f.spans[0].End.Equal(at(240)) || !f.spans[1].Start.Equal(at(4000)) || !f.outages[1].End.Equal(at(240)) {
		t.Fatalf("spans %+v outages %+v", f.spans, f.outages)
	}
	w.tick(at(4030), down)
	w.stop(at(4040))
	if !f.outages[2].End.Equal(at(4040)) || !f.spans[1].End.Equal(at(4040)) {
		t.Fatalf("stop: %+v %+v", f.outages, f.spans)
	}
}

func TestWatchdogSection(t *testing.T) {
	now := time.Date(2026, 12, 14, 21, 0, 0, 0, time.UTC)
	tl := model.Timeline{From: now.Add(-24 * time.Hour), To: now}
	if s := WatchdogSection(&tl); len(s.Metrics) != 0 || len(s.Notes) != 1 {
		t.Fatalf("never watched: %+v", s)
	}
	tl.Watched = []model.Span{{Start: now.Add(-time.Hour), End: now}}
	tl.Outages = []model.Outage{{Start: now.Add(-20 * time.Minute), End: now.Add(-18 * time.Minute), Hop: "router", Target: "192.168.1.1"}}
	tl.Spikes = []model.Spike{{Start: now.Add(-40 * time.Minute), End: now.Add(-39 * time.Minute), Hop: "internet", PeakMS: 640, Samples: 3}}
	s := WatchdogSection(&tl)
	out, _ := metricByID(s, "watchdog.outages")
	sp, _ := metricByID(s, "watchdog.spikes")
	if out.Value != 1 || sp.Value != 1 || s.Timeline == nil || len(s.Tables) != 1 || len(s.Tables[0].Rows) != 2 {
		t.Fatalf("%+v", s)
	}
	// Newest first, with exact times.
	r := s.Tables[0].Rows
	if r[0][0] != "2026-12-14 20:40:00" || r[0][2] != "Outage" || r[1][0] != "2026-12-14 20:20:00" || r[1][4] != "peak 640 ms" {
		t.Fatalf("%+v", r)
	}
}
