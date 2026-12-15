package probes

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"netpulse/internal/bench"
	"netpulse/internal/model"
	"netpulse/internal/platform"
)

// WatchLog is the storage the watchdog writes to.
type WatchLog interface {
	StartOutage(model.Outage) (int64, error)
	EndOutage(int64, time.Time) error
	StartSpike(model.Spike) (int64, error)
	UpdateSpike(int64, model.Spike) error
	StartWatch(time.Time) (int64, error)
	Beat(int64, time.Time) error
}

// check is one hop as seen by one watchdog round.
type check struct {
	hop, target string
	ok          bool
	rtt         float64 // ms, 0 if not measured
}

type openSpike struct {
	id int64
	model.Spike
}

// recorder turns rounds of checks into outages, spikes and monitoring spans.
type recorder struct {
	log      WatchLog
	interval time.Duration
	limits   map[string]float64
	span     int64
	last     time.Time
	outages  map[string]int64
	spikes   map[string]*openSpike
}

func newRecorder(log WatchLog, interval time.Duration) *recorder {
	r := &recorder{log: log, interval: interval, outages: map[string]int64{}, spikes: map[string]*openSpike{}}
	if d, err := bench.Load(); err == nil {
		r.limits = d.SpikeMS
	}
	return r
}

// close ends everything still open at t.
func (r *recorder) close(t time.Time) {
	for _, id := range r.outages {
		r.log.EndOutage(id, t)
	}
	clear(r.outages)
	clear(r.spikes)
}

func (r *recorder) tick(now time.Time, checks []check) {
	// Round drops the monotonic reading, which stands still during sleep.
	now = now.Round(0)
	// A long silence means the computer slept: nothing is known about it.
	if r.span != 0 && now.Sub(r.last) > 3*r.interval {
		r.close(r.last)
		r.span = 0
	}
	if r.span == 0 {
		if id, err := r.log.StartWatch(now); err == nil {
			r.span = id
		}
	} else {
		r.log.Beat(r.span, now)
	}
	r.last = now
	for _, c := range checks {
		id, down := r.outages[c.hop]
		switch {
		case !c.ok && !down:
			if id, err := r.log.StartOutage(model.Outage{Start: now, Hop: c.hop, Target: c.target}); err == nil {
				r.outages[c.hop] = id
			}
		case c.ok && down:
			r.log.EndOutage(id, now)
			delete(r.outages, c.hop)
		}
		sp := r.spikes[c.hop]
		if limit := r.limits[c.hop]; limit == 0 || !c.ok || c.rtt <= limit {
			delete(r.spikes, c.hop)
		} else if sp == nil {
			sp = &openSpike{Spike: model.Spike{Start: now, End: now, Hop: c.hop, PeakMS: c.rtt, Samples: 1}}
			if id, err := r.log.StartSpike(sp.Spike); err == nil {
				sp.id, r.spikes[c.hop] = id, sp
			}
		} else {
			sp.End, sp.PeakMS, sp.Samples = now, max(sp.PeakMS, c.rtt), sp.Samples+1
			r.log.UpdateSpike(sp.id, sp.Spike)
		}
	}
}

// stop closes the span and whatever is open when the watchdog ends.
func (r *recorder) stop(now time.Time) {
	now = now.Round(0)
	if r.span == 0 {
		return
	}
	if now.Sub(r.last) > 3*r.interval {
		now = r.last
	}
	r.log.Beat(r.span, now)
	r.close(now)
}

// watched are the hops monitored besides the internet itself.
type watched struct{ gw, modem, isp netip.Addr }

// watchChecks judges one round. A device that has never answered ping is not
// judged by it, and a working internet proves the hops in between.
func watchChecks(w watched, answered map[netip.Addr]bool, up func(netip.Addr) (bool, float64), internet bool, rtt float64) []check {
	var checks []check
	ok, ms := false, 0.0
	target := "no gateway"
	if w.gw.IsValid() {
		ok, ms = up(w.gw)
		target = w.gw.String()
	}
	answered[w.gw] = answered[w.gw] || ok
	checks = append(checks, check{"router", target, w.gw.IsValid() && (ok || !answered[w.gw]), ms})
	if w.modem.IsValid() {
		ok, ms := up(w.modem)
		answered[w.modem] = answered[w.modem] || ok
		checks = append(checks, check{"modem", w.modem.String(), internet || ok || !answered[w.modem], ms})
	}
	if w.isp.IsValid() {
		ok, ms := up(w.isp)
		checks = append(checks, check{"provider", w.isp.String(), internet || ok, ms})
	}
	return append(checks, check{"internet", internetA.String(), internet, rtt})
}

// Watchdog pings the router, modem, provider and internet every interval and
// logs outages and latency spikes until ctx is cancelled.
func Watchdog(ctx context.Context, log WatchLog, interval time.Duration) {
	rec := newRecorder(log, interval)
	defer func() { rec.stop(time.Now()) }()
	answered := map[netip.Addr]bool{} // devices that have replied at least once
	var w watched
	up := func(ip netip.Addr) (bool, float64) {
		for range 3 {
			rep, err := platform.Ping(ctx, ip, platform.PingOptions{})
			if err != nil {
				return true, 0 // a missing ping tool is not an outage
			}
			if rep.OK {
				return true, rep.RTT
			}
		}
		return false, 0
	}
	for {
		w.gw, _ = platform.Gateway(ctx)
		// The route is traced until the provider's router has been found.
		if !w.isp.IsValid() {
			path := traceroute(ctx, internetA)
			if a := ispHop(path); a.IsValid() {
				if ok, _ := up(a); ok {
					w.isp = a
				}
			}
			if !w.modem.IsValid() {
				w.modem = modemHop(ctx, w.gw, path, realPinger.ping)
			}
		}
		internet, rtt := up(internetA)
		if !internet {
			internet, rtt = up(internetB)
		}
		internet = internet || reachable(ctx, "1.1.1.1:443")
		checks := watchChecks(w, answered, up, internet, rtt)
		if ctx.Err() != nil {
			return // a cancelled ping is not an outage
		}
		rec.tick(time.Now(), checks)
		if !sleep(ctx, interval) {
			return
		}
	}
}

func watchdogProbe(_ context.Context, r *run) model.Section {
	return WatchdogSection(r.Timeline)
}

const stamp = "2006-01-02 15:04:05"

// WatchdogSection reports the last 24 hours of monitoring. An empty log only
// means "no outages" for the time the watchdog was actually running.
func WatchdogSection(t *model.Timeline) (s model.Section) {
	s.Key = "watchdog"
	if t == nil || len(t.Watched)+len(t.Outages)+len(t.Spikes) == 0 {
		s.Notes = append(s.Notes, "Nothing has been monitored in the last 24 hours. Turn the watchdog on to monitor over time.")
		return
	}
	s.Timeline = t
	s.Add("watchdog.outages", float64(len(t.Outages)), fmt.Sprint(len(t.Outages)))
	s.Add("watchdog.spikes", float64(len(t.Spikes)), fmt.Sprint(len(t.Spikes)))
	var watched time.Duration
	for _, p := range t.Watched {
		watched += p.End.Sub(p.Start)
	}
	s.Notes = append(s.Notes, fmt.Sprintf("Monitored for %dh %02dm of the last 24 hours, sampled every 30 seconds. Shorter interruptions can be missed.",
		int(watched.Hours()), int(watched.Minutes())%60))

	type event struct {
		at  time.Time
		row []string
	}
	var events []event
	for _, o := range t.Outages {
		end := "ongoing"
		if !o.End.IsZero() {
			end = o.End.Format(stamp)
		}
		events = append(events, event{o.Start, []string{o.Start.Format(stamp), end, "Outage", o.Hop, o.Target}})
	}
	for _, p := range t.Spikes {
		events = append(events, event{p.Start, []string{p.Start.Format(stamp), p.End.Format(stamp), "Latency spike", p.Hop, fmt.Sprintf("peak %.0f ms", p.PeakMS)}})
	}
	slices.SortStableFunc(events, func(a, b event) int { return b.at.Compare(a.at) })
	table := model.Table{Title: "Outages and latency spikes in the last 24 hours", Columns: []string{"Started", "Ended", "Event", "Failed at", "Detail"}}
	for _, e := range events {
		table.Rows = append(table.Rows, e.row)
	}
	if len(table.Rows) > 0 {
		s.Tables = append(s.Tables, table)
	}
	return
}
