// Package bench grades measurements against data/benchmarks.json.
package bench

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"

	"netpulse/data"
)

// Statuses a metric can have.
const (
	Good = "good"
	Fair = "fair"
	Bad  = "bad"
	Info = "info"
)

// SectionKeys lists the report sections in display order.
var SectionKeys = []string{"speed", "multihop", "wan", "wifi", "cable", "devices", "printers", "call_dns", "transit_interception", "security", "host_security", "watchdog"}

// Threshold holds limits: one number for higher/lower, [min,max] for range.
type Threshold struct {
	Good []float64 `json:"good"`
	Fair []float64 `json:"fair"`
}

// Metric is one dictionary entry.
type Metric struct {
	Section    string               `json:"section"`
	Label      string               `json:"label"`
	Unit       string               `json:"unit,omitempty"`
	Direction  string               `json:"direction"` // higher, lower, range, enum, info
	Weight     int                  `json:"weight"`    // 3 = can make the verdict PROBLEM FOUND
	Thresholds map[string]Threshold `json:"thresholds,omitempty"`
	GoodValues []string             `json:"good_values,omitempty"`
	FairValues []string             `json:"fair_values,omitempty"`
	Normal     string               `json:"normal,omitempty"` // healthy value in words (enum)
	What       string               `json:"what"`
	Why        string               `json:"why"`
	FixTitle   string               `json:"fix_title"`
	Fix        []string             `json:"improve"`
}

// Feature explains one card for its "?" popover.
type Feature struct {
	Title   string `json:"title"`
	What    string `json:"what"`
	Why     string `json:"why"`
	Improve string `json:"improve"`
}

// HostRule explains one reason a program or port was flagged.
type HostRule struct {
	Level string   `json:"level"` // review or suspicious
	Label string   `json:"label"`
	What  string   `json:"what"`
	Fix   []string `json:"improve"`
}

// HostParams are the lists the host security rules match against.
type HostParams struct {
	C2Ports       []int    `json:"c2_ports"`
	UploadKBs     float64  `json:"upload_kbs"`     // sustained upload worth a look
	UploadSamples int      `json:"upload_samples"` // consecutive samples above it before flagging
	Uploaders     []string `json:"uploaders"`      // browsers, sync and call programs
	ExpectedPorts []int    `json:"expected_ports"` // discovery and address services
	RiskyPorts    []int    `json:"risky_ports"`
	SystemPorts   []int    `json:"system_ports"` // opened by Windows itself
	SystemNames   []string `json:"system_names"`
	TrustedASNs   []uint32 `json:"trusted_asns"` // large providers that often lack reverse DNS
	TrustedOrgs   []string `json:"trusted_orgs"` // same, by organisation name, on port 443 only
}

// Dictionary is the parsed benchmarks.json.
type Dictionary struct {
	Version  string             `json:"version"`
	Metrics  map[string]Metric  `json:"metrics"`
	Features map[string]Feature `json:"features"`

	HostRules  map[string]HostRule `json:"host_rules"`
	HostParams HostParams          `json:"host_params"`
	// SpikeMS is the round trip per watchdog hop that counts as a latency spike.
	SpikeMS map[string]float64 `json:"spike_ms"`
}

// Load parses the embedded dictionary once.
var Load = sync.OnceValues(func() (*Dictionary, error) {
	d := &Dictionary{}
	if err := json.Unmarshal(data.Benchmarks, d); err != nil {
		return nil, fmt.Errorf("benchmarks.json: %w", err)
	}
	return d, nil
})

// Eval grades a value for the WAN medium and describes the healthy range.
// Numeric metrics use n; enum metrics use token.
func (d *Dictionary) Eval(id, medium string, n float64, token string) (status, normal string) {
	m, ok := d.Metrics[id]
	if !ok {
		return Info, ""
	}
	switch m.Direction {
	case "enum":
		switch {
		case slices.Contains(m.GoodValues, strings.ToLower(token)):
			return Good, m.Normal
		case slices.Contains(m.FairValues, strings.ToLower(token)):
			return Fair, m.Normal
		}
		return Bad, m.Normal
	case "higher", "lower", "range":
	default:
		return Info, m.Normal
	}
	t, ok := m.Thresholds[medium]
	if !ok {
		t = m.Thresholds["default"]
	}
	unit := m.Unit
	switch m.Direction {
	case "higher":
		normal = strings.TrimSpace(fmt.Sprintf("%g %s", t.Good[0], unit)) + " or more"
		switch {
		case n >= t.Good[0]:
			return Good, normal
		case n >= t.Fair[0]:
			return Fair, normal
		}
	case "lower":
		normal = strings.TrimSpace(fmt.Sprintf("%g %s", t.Good[0], unit)) + " or less"
		switch {
		case n <= t.Good[0]:
			return Good, normal
		case n <= t.Fair[0]:
			return Fair, normal
		}
	case "range":
		normal = fmt.Sprintf("%g to %g %s", t.Good[0], t.Good[1], unit)
		switch {
		case n >= t.Good[0] && n <= t.Good[1]:
			return Good, normal
		case n >= t.Fair[0] && n <= t.Fair[1]:
			return Fair, normal
		}
	}
	return Bad, normal
}
