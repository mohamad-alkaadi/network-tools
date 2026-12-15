// Package engine turns raw probe results into statuses, a verdict and a
// prioritised list of fixes using only data/benchmarks.json.
package engine

import (
	"cmp"
	"fmt"
	"slices"

	"netpulse/internal/bench"
	"netpulse/internal/model"
)

// Verdicts.
const (
	Healthy   = "HEALTHY"
	Attention = "NEEDS ATTENTION"
	Problem   = "PROBLEM FOUND"
)

// Version identifies the rule set in reports.
const Version = "1.2"

var rank = map[string]int{bench.Info: 0, bench.Good: 1, bench.Fair: 2, bench.Bad: 3}

// downstream lists metrics that are only symptoms when the key metric is bad.
var downstream = map[string][]string{
	"hop.router_loss": {"hop.modem_loss", "hop.isp_loss", "hop.internet_loss", "call.loss"},
	"hop.modem_loss":  {"hop.isp_loss", "hop.internet_loss", "call.loss"},
	"hop.isp_loss":    {"hop.internet_loss", "call.loss"},
}

// Evaluate grades every metric and fills Issues and Verdict.
func Evaluate(s *model.Scan) error {
	d, err := bench.Load()
	if err != nil {
		return err
	}
	s.Issues = []model.Issue{}
	if s.Sections == nil {
		s.Sections = []model.Section{}
	}
	graded := 0
	suppressed := map[string]bool{}
	for i := range s.Sections {
		sec := &s.Sections[i]
		sec.Status = bench.Info
		if sec.Metrics == nil {
			sec.Metrics = []model.Metric{}
		}
		for j := range sec.Tables {
			if sec.Tables[j].Rows == nil {
				sec.Tables[j].Rows = [][]string{}
			}
			if sec.Tables[j].Columns == nil {
				sec.Tables[j].Columns = []string{}
			}
		}
		for j := range sec.Metrics {
			m := &sec.Metrics[j]
			def, known := d.Metrics[m.ID]
			if m.Label == "" {
				m.Label = def.Label
			}
			if m.Label == "" {
				m.Label = infoLabels[m.ID]
			}
			m.Status, m.Normal = d.Eval(m.ID, s.Env.Medium, m.Value, m.Token)
			if rank[m.Status] > rank[sec.Status] {
				sec.Status = m.Status
			}
			if known && m.Status != bench.Info {
				graded++
			}
			if m.Status == bench.Bad {
				for _, id := range downstream[m.ID] {
					suppressed[id] = true
				}
			}
			if m.Status != bench.Bad && m.Status != bench.Fair {
				continue
			}
			priority := def.Weight * 10
			if m.Status == bench.Bad {
				priority += 15
			}
			detail := fmt.Sprintf("%s: %s.", def.Label, m.Display)
			if m.Normal != "" {
				detail += " Healthy: " + m.Normal + "."
			}
			s.Issues = append(s.Issues, model.Issue{MetricID: m.ID, Section: sec.Key, Severity: m.Status,
				Title: def.FixTitle, Detail: detail + " " + def.Why, Steps: def.Fix, Priority: priority})
		}
		for j := range sec.Tables {
			GradeTable(&sec.Tables[j], s.Env.Medium, sec.Metrics...)
		}
	}
	s.Issues = slices.DeleteFunc(s.Issues, func(i model.Issue) bool { return suppressed[i.MetricID] })
	if s.Env.Offline && (s.Section("speed") != nil || s.Section("multihop") != nil) {
		s.Issues = append(s.Issues, model.Issue{MetricID: "internet.offline", Section: "multihop", Severity: bench.Bad,
			Title: "This device cannot reach the internet", Priority: 100,
			Detail: "No public server could be contacted, so speed and route checks were not run.",
			Steps: []string{"Check the router's internet or WAN light", "Power the modem and router off for one minute",
				"If other devices are offline too, contact your provider and send them this report"}})
	}
	slices.SortStableFunc(s.Issues, func(a, b model.Issue) int { return cmp.Compare(b.Priority, a.Priority) })

	s.Verdict = Healthy
	if graded == 0 {
		s.Verdict = Attention // nothing was measured, so health is unproven
	}
	for _, i := range s.Issues {
		if i.Severity == bench.Bad && i.Priority >= 45 {
			s.Verdict = Problem
			break
		}
		s.Verdict = Attention
	}
	return nil
}

var infoLabels = map[string]string{
	"wan.medium": "Connection type", "devices.count": "Devices found",
	"devices.wan_down": "Internet download in use now", "devices.wan_up": "Internet upload in use now",
}

// Delta is one metric compared between two scans.
type Delta struct {
	Section      string `json:"section"`
	ID           string `json:"id"`
	Label        string `json:"label"`
	Before       string `json:"before"`
	After        string `json:"after"`
	BeforeStatus string `json:"before_status"`
	AfterStatus  string `json:"after_status"`
	BeforeNormal string `json:"before_normal"`
	AfterNormal  string `json:"after_normal"`
	Change       string `json:"change"` // better, worse, same
}

// Compare lists metrics present in both evaluated scans.
func Compare(before, after *model.Scan) []Delta {
	d, err := bench.Load()
	if err != nil {
		return nil
	}
	old := map[string]model.Metric{}
	for _, s := range before.Sections {
		for _, m := range s.Metrics {
			old[m.ID] = m
		}
	}
	out := []Delta{}
	for _, s := range after.Sections {
		for _, m := range s.Metrics {
			o, ok := old[m.ID]
			if !ok {
				continue
			}
			x := Delta{Section: s.Key, ID: m.ID, Label: m.Label, Before: o.Display, After: m.Display,
				BeforeStatus: o.Status, AfterStatus: m.Status, BeforeNormal: o.Normal, AfterNormal: m.Normal, Change: "same"}
			better := rank[o.Status] - rank[m.Status]
			if better == 0 {
				// Same grade: compare numbers, ignoring noise under 10%.
				diff := m.Value - o.Value
				if max(diff, -diff) > 0.1*max(o.Value, -o.Value) {
					switch d.Metrics[m.ID].Direction {
					case "higher":
						better = cmp.Compare(diff, 0)
					case "lower":
						better = -cmp.Compare(diff, 0)
					}
				}
			}
			switch {
			case better > 0:
				x.Change = "better"
			case better < 0:
				x.Change = "worse"
			}
			out = append(out, x)
		}
	}
	return out
}
