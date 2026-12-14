package store

import (
	"testing"
	"time"

	"netpulse/internal/model"
)

func TestTimeline(t *testing.T) {
	s := open(t)
	now := time.Now().Truncate(time.Second)
	ago := func(d time.Duration) time.Time { return now.Add(-d) }

	// A span that started before the window is clipped to it.
	old, err := s.StartWatch(ago(30 * time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	s.Beat(old, ago(20*time.Hour))
	live, _ := s.StartWatch(ago(time.Hour))
	s.Beat(live, ago(10*time.Second))

	// Left open by a killed process: it ends where monitoring stopped.
	s.StartOutage(model.Outage{Start: ago(21 * time.Hour), Hop: "router", Target: "a"})
	// Still running.
	s.StartOutage(model.Outage{Start: ago(5 * time.Minute), Hop: "internet", Target: "b"})
	// Began before the window and ended inside it.
	id, _ := s.StartOutage(model.Outage{Start: ago(25 * time.Hour), Hop: "provider", Target: "c"})
	s.EndOutage(id, ago(23*time.Hour))
	// Wholly outside the window.
	id, _ = s.StartOutage(model.Outage{Start: ago(40 * time.Hour), Hop: "router", Target: "d"})
	s.EndOutage(id, ago(39*time.Hour))

	sp, err := s.StartSpike(model.Spike{Start: ago(30 * time.Minute), End: ago(30 * time.Minute), Hop: "internet", PeakMS: 300, Samples: 1})
	if err != nil {
		t.Fatal(err)
	}
	s.UpdateSpike(sp, model.Spike{End: ago(29 * time.Minute), PeakMS: 450, Samples: 3})

	tl, err := s.Timeline(now)
	if err != nil {
		t.Fatal(err)
	}
	if !tl.From.Equal(ago(24*time.Hour)) || !tl.To.Equal(now) {
		t.Fatalf("window %v %v", tl.From, tl.To)
	}
	if len(tl.Watched) != 2 || !tl.Watched[0].Start.Equal(tl.From) || !tl.Watched[0].End.Equal(ago(20*time.Hour)) {
		t.Fatalf("watched %+v", tl.Watched)
	}
	got := map[string]model.Outage{}
	for _, o := range tl.Outages {
		got[o.Target] = o
	}
	if len(got) != 3 || !got["a"].End.Equal(ago(20*time.Hour)) || !got["b"].End.IsZero() || got["c"].End.IsZero() {
		t.Fatalf("outages %+v", tl.Outages)
	}
	if len(tl.Spikes) != 1 || tl.Spikes[0].PeakMS != 450 || tl.Spikes[0].Samples != 3 || !tl.Spikes[0].End.Equal(ago(29*time.Minute)) {
		t.Fatalf("spikes %+v", tl.Spikes)
	}
}
