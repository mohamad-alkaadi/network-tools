package engine

import (
	"testing"

	"netpulse/internal/model"
)

func TestGradeTable(t *testing.T) {
	for name, c := range map[string]struct {
		medium, title string
		columns       []string
		row           []string
		column        int
		id, status    string
	}{
		"router loss":        {"", "Checkpoints", []string{"Checkpoint", "Loss"}, []string{"Hop 1: home router", "5%"}, 1, "hop.router_loss", "bad"},
		"provider rtt dsl":   {"dsl", "Checkpoints", []string{"Checkpoint", "Avg ms"}, []string{"Hop 3: provider", "35.0"}, 1, "hop.isp_rtt", "good"},
		"provider rtt fiber": {"fiber", "Checkpoints", []string{"Checkpoint", "Avg ms"}, []string{"Hop 3: provider", "35.0"}, 1, "hop.isp_rtt", "bad"},
		"modem rtt":          {"", "Checkpoints", []string{"Checkpoint", "Avg ms"}, []string{"Hop 2: modem / ONT", "3.0"}, 1, "", ""},
		"unmeasured":         {"", "Checkpoints", []string{"Checkpoint", "Loss"}, []string{"Hop 1: home router", "-"}, 1, "", ""},
		"room signal":        {"", "Room-by-room walk-through", []string{"Room", "Signal"}, []string{"Den", "-75 dBm"}, 1, "wifi.rssi", "bad"},
		"name server":        {"", "Name server comparison", []string{"Server", "Average ms", "Answered", "Unknown names"}, []string{"Router", "12", "5/5", "Invents answers"}, 3, "dns.nxdomain", "bad"},
		"name server none":   {"", "Name server comparison", []string{"Server", "Average ms", "Answered", "Unknown names"}, []string{"Router", "12", "5/5", "-"}, 3, "", ""},
		"cable send":         {"", "Two-laptop wall port test (2026-12-15 10:00)", []string{"Item", "This laptop", "Other laptop"}, []string{"Throughput received (Mbps)", "940", "90"}, 2, "cable.throughput_up", "fair"},
		"cable speed":        {"", "Two-laptop wall port test (x)", []string{"Item", "This laptop", "Other laptop"}, []string{"Negotiated speed (Mbps)", "100", "1000"}, 1, "cable.link_speed", "fair"},
		"port review":        {"", "Open ports", []string{"Device", "Safety"}, []string{"192.168.1.2", "Review / Exposed"}, 1, "security.review", "fair"},
		"port unsafe":        {"", "Open ports", []string{"Device", "Safety"}, []string{"192.168.1.2", "UNSAFE"}, 1, "security.unsafe", "bad"},
		"certificate":        {"", "Secure connection certificates", []string{"Site", "Root authority", "Result"}, []string{"x", "y", "UNEXPECTED: not trusted by this computer"}, 2, "transit.tls", "bad"},
		"socket verdict":     {"", "Listening ports", []string{"Program", "Verdict"}, []string{"x", "Suspicious"}, 1, "host.suspicious", "bad"},
		"internet speed":     {"dsl", "Device speed tests", []string{"Device", "Internet down"}, []string{"phone", "50 Mbps"}, 1, "speed.download", "good"},
		// A faint neighbouring network is not a fault.
		"neighbour signal": {"", "Nearby access points", []string{"SSID", "Signal"}, []string{"Theirs", "-90 dBm"}, 1, "", ""},
		"plain cell":       {"", "Devices on your network", []string{"IP", "Name"}, []string{"192.168.1.2", "tv"}, 1, "", ""},
		"short row":        {"", "Checkpoints", []string{"Checkpoint", "Loss"}, []string{"Hop 1: home router"}, 1, "", ""},
	} {
		tb := model.Table{Title: c.title, Columns: c.columns, Rows: [][]string{c.row}}
		GradeTable(&tb, c.medium, model.Metric{ID: "hop.router_loss", Status: "bad"})
		var g model.Grade
		if len(tb.Grades) == 1 && c.column < len(tb.Grades[0]) {
			g = tb.Grades[0][c.column]
		}
		if g.ID != c.id || g.Status != c.status || (g.ID != "" && g.Normal == "") {
			t.Errorf("%s: %+v, want %s %s", name, g, c.id, c.status)
		}
	}
}

func TestEvaluateGradesTablesAndComparisons(t *testing.T) {
	mk := func(v float64) *model.Scan {
		s := &model.Scan{Env: model.Env{Medium: "fiber"}, Sections: []model.Section{{Key: "speed", Tables: []model.Table{
			{Title: "Speed test detail", Columns: []string{"Measurement", "Value"}, Rows: [][]string{{"Idle ping", "12.0 ms"}}}}}}}
		s.Sections[0].Add("speed.download", v, "x")
		if err := Evaluate(s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	a, b := mk(50), mk(900)
	if g := a.Sections[0].Tables[0].Grades; len(g) != 1 || g[0][1].ID != "speed.idle_ping" || g[0][1].Status != "good" {
		t.Fatalf("%+v", g)
	}
	d := Compare(a, b)
	if len(d) != 1 || d[0].BeforeNormal == "" || d[0].AfterNormal != "300 Mbps or more" {
		t.Fatalf("%+v", d)
	}
}

// A table must not call something bad that the card above it leaves ungraded or
// passes: silent hops, and loss that does not carry on to later hops.
func TestCheckpointGradesAgreeWithTheCard(t *testing.T) {
	tb := model.Table{Title: "Checkpoints", Columns: []string{"Checkpoint", "Loss", "Avg ms"}, Rows: [][]string{
		{"Hop 1: home router", "0%", "2.0"},
		{"Hop 3: provider", "100%", "-"},
		{"Hop 4: internet (1.1.1.1)", "30%", "14.0"},
	}}
	GradeTable(&tb, "fiber",
		model.Metric{ID: "hop.router_loss", Status: "good"}, model.Metric{ID: "hop.internet_loss", Status: "good"})
	if tb.Grades[0][1].Status != "good" || tb.Grades[1][1].ID != "" || tb.Grades[2][1].ID != "" || tb.Grades[2][2].ID != "hop.internet_rtt" {
		t.Fatalf("%+v", tb.Grades)
	}
}
