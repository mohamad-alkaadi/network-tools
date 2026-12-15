package engine

// Grading of table cells, so every value on screen can be explained against the
// same rules as the headline figures.

import (
	"strconv"
	"strings"

	"netpulse/internal/bench"
	"netpulse/internal/model"
)

// cellRule names the metric a cell measures and, for words, its token.
type cellRule func(row []string, column string) (id, token string)

var hopKeys = map[string]string{"Hop 1": "router", "Hop 2": "modem", "Hop 3": "isp", "Hop 4": "internet"}

// columns grades whole columns by their heading.
func columns(ids map[string]string) cellRule {
	return func(_ []string, column string) (string, string) { return ids[column], "" }
}

func verdictColumn(_ []string, column string) (string, string) {
	if column != "Verdict" {
		return "", ""
	}
	return "host.verdict", ""
}

var cellRules = map[string]cellRule{
	"Checkpoints": func(row []string, column string) (string, string) {
		name, _, _ := strings.Cut(row[0], ":")
		if key := hopKeys[name]; key != "" {
			switch column {
			case "Loss":
				return "hop." + key + "_loss", ""
			case "Avg ms":
				return "hop." + key + "_rtt", ""
			}
		}
		return "", ""
	},
	"Speed test detail": func(row []string, column string) (string, string) {
		if column == "Value" && row[0] == "Idle ping" {
			return "speed.idle_ping", ""
		}
		return "", ""
	},
	"Room-by-room walk-through": columns(map[string]string{"Signal": "wifi.rssi", "Ping ms": "hop.router_rtt", "Loss": "hop.router_loss"}),
	"Nearby access points":      columns(map[string]string{"Signal": "wifi.rssi"}),
	"Name server comparison": func(row []string, column string) (string, string) {
		switch column {
		case "Average ms":
			return "dns.latency", ""
		case "Unknown names":
			if token := map[string]string{"Honest": "honest", "Invents answers": "hijacked"}[cell(row, 3)]; token != "" {
				return "dns.nxdomain", token
			}
		}
		return "", ""
	},
	"Simulated call": columns(map[string]string{"Jitter ms": "call.jitter", "Loss": "call.loss"}),
	"Two-laptop wall port test": func(row []string, column string) (string, string) {
		if column == "Item" {
			return "", ""
		}
		switch row[0] {
		case "Negotiated speed (Mbps)":
			return "cable.link_speed", ""
		case "New NIC errors during test":
			return "cable.nic_errors", ""
		case "Throughput received (Mbps)":
			if column == "Other laptop" {
				return "cable.throughput_up", ""
			}
			return "cable.throughput_down", ""
		case "Datagram loss at 50 Mbps":
			return "cable.udp_loss", ""
		case "Datagram jitter (ms)":
			return "cable.udp_jitter", ""
		}
		return "", ""
	},
	"Open ports": func(row []string, column string) (string, string) {
		if column != "Safety" {
			return "", ""
		}
		return "security.safety", ""
	},
	"Dual stack": columns(map[string]string{"Connect ms": "hop.internet_rtt"}),
	"Secure connection certificates": func(row []string, column string) (string, string) {
		result := cell(row, 2)
		if column != "Result" {
			return "", ""
		}
		switch {
		case result == "public authority":
			return "transit.tls", "clean"
		case strings.HasPrefix(result, "UNEXPECTED"):
			return "transit.tls", "intercepted"
		}
		return "", ""
	},
	"Connection evidence": func(row []string, column string) (string, string) {
		if column == "Value" && row[0] == "Provider hop delay / jitter" {
			return "hop.isp_rtt", ""
		}
		return "", ""
	},
	"Listening ports":            verdictColumn,
	"Active connections":         verdictColumn,
	"Programs using the network": verdictColumn,
	"Device speed tests":         columns(map[string]string{"Internet down": "speed.download", "Internet up": "speed.upload"}),
}

func cell(row []string, i int) string {
	if i < len(row) {
		return row[i]
	}
	return ""
}

// number reads the figure that starts a cell such as "-52 dBm" or "3%".
func number(s string) (float64, bool) {
	f := strings.Fields(s)
	if len(f) == 0 {
		return 0, false
	}
	v, err := strconv.ParseFloat(strings.TrimSuffix(f[0], "%"), 64)
	return v, err == nil
}

// words grades cells that hold a verdict rather than a measurement.
func words(id, text string) model.Grade {
	switch {
	case id == "security.safety" && text == "UNSAFE":
		return model.Grade{ID: "security.unsafe", Status: bench.Bad, Normal: "Safe"}
	case id == "security.safety" && strings.HasPrefix(text, "Review"):
		return model.Grade{ID: "security.review", Status: bench.Fair, Normal: "Safe"}
	case id == "security.safety" && text == "Safe":
		return model.Grade{ID: "security.unsafe", Status: bench.Good, Normal: "Safe"}
	case id == "host.verdict" && text == "Suspicious":
		return model.Grade{ID: "host.suspicious", Status: bench.Bad, Normal: "Normal"}
	case id == "host.verdict" && text == "Review":
		return model.Grade{ID: "host.review", Status: bench.Fair, Normal: "Normal"}
	case id == "host.verdict" && text == "Normal":
		return model.Grade{ID: "host.review", Status: bench.Good, Normal: "Normal"}
	}
	return model.Grade{}
}

// GradeTable fills t.Grades for the connection type medium. card holds the
// section's graded figures, which a table must not contradict.
func GradeTable(t *model.Table, medium string, card ...model.Metric) {
	t.Grades = nil
	title, _, _ := strings.Cut(t.Title, " (2") // the wall test carries its date
	if strings.HasPrefix(t.Title, "Two-laptop") {
		title = "Two-laptop wall port test"
	}
	rule := cellRules[title]
	d, err := bench.Load()
	if rule == nil || err != nil {
		return
	}
	for _, row := range t.Rows {
		grades := make([]model.Grade, len(row))
		for i := range row {
			if i >= len(t.Columns) {
				break
			}
			id, token := rule(row, t.Columns[i])
			switch {
			case id == "security.safety" || id == "host.verdict":
				grades[i] = words(id, row[i])
			case id == "":
			default:
				v, ok := number(row[i])
				if token == "" && !ok {
					continue
				}
				if status, normal := d.Eval(id, medium, v, token); status != bench.Info {
					grades[i] = model.Grade{ID: id, Status: status, Normal: normal}
				}
			}
		}
		if title == "Checkpoints" {
			agreeWithCard(t.Columns, row, grades, card)
		}
		t.Grades = append(t.Grades, grades)
	}
}

// agreeWithCard drops checkpoint grades the card does not share: a hop that
// never answered, and raw loss that does not carry on to later hops.
func agreeWithCard(columns, row []string, grades []model.Grade, card []model.Metric) {
	silent := false
	for i, c := range columns {
		silent = silent || c == "Avg ms" && cell(row, i) == "-"
	}
	for i, g := range grades {
		if !strings.HasSuffix(g.ID, "_loss") {
			continue
		}
		shared := false
		for _, m := range card {
			shared = shared || m.ID == g.ID && m.Status == g.Status
		}
		if silent || !shared {
			grades[i] = model.Grade{}
		}
	}
}
