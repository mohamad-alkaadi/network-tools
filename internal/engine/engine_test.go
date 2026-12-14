package engine

import (
	"encoding/json"
	"strings"
	"testing"

	"netpulse/internal/model"
)

func scan(medium string, sections ...model.Section) *model.Scan {
	return &model.Scan{Env: model.Env{Medium: medium}, Sections: sections}
}

func sec(key string, m ...model.Metric) model.Section { return model.Section{Key: key, Metrics: m} }

func num(id string, v float64) model.Metric { return model.Metric{ID: id, Value: v, Display: "x"} }

func TestVerdictsAndPriority(t *testing.T) {
	s := scan("fiber", sec("speed", num("speed.download", 900), num("speed.jitter", 2)))
	if err := Evaluate(s); err != nil || s.Verdict != Healthy || len(s.Issues) != 0 || s.Sections[0].Status != "good" {
		t.Fatalf("%v %+v", err, s)
	}
	s = scan("fiber", sec("speed", num("speed.jitter", 12)))
	Evaluate(s)
	if s.Verdict != Attention || len(s.Issues) != 1 || s.Issues[0].Severity != "fair" {
		t.Fatalf("%+v", s)
	}
	s = scan("fiber", sec("speed", num("speed.jitter", 12), num("speed.download", 10)), sec("wifi", num("wifi.rssi", -80)))
	Evaluate(s)
	if s.Verdict != Problem || len(s.Issues) != 3 || s.Issues[0].MetricID != "wifi.rssi" || s.Issues[2].MetricID != "speed.jitter" {
		t.Fatalf("%+v", s.Issues)
	}
	if m := s.Sections[0].Metrics[1]; m.Status != "bad" || m.Normal == "" || m.Label == "" || len(s.Issues[1].Steps) == 0 {
		t.Fatalf("%+v", m)
	}
}

func TestNothingMeasuredIsNotHealthy(t *testing.T) {
	s := scan("", model.Section{Key: "speed", Skipped: []string{"no tool"}})
	Evaluate(s)
	if s.Verdict != Attention || s.Sections[0].Status != "info" {
		t.Fatalf("%+v", s)
	}
}

func TestOffline(t *testing.T) {
	s := scan("", sec("speed"), sec("multihop", num("hop.router_loss", 0)))
	s.Env.Offline = true
	Evaluate(s)
	if s.Verdict != Problem || len(s.Issues) == 0 || s.Issues[0].MetricID != "internet.offline" {
		t.Fatalf("%+v", s)
	}
}

// When the router link loses packets, the hops behind it are symptoms.
func TestFirstFailingHopIsBlamed(t *testing.T) {
	s := scan("", sec("multihop", num("hop.router_loss", 20), num("hop.isp_loss", 20), num("hop.internet_loss", 22)))
	Evaluate(s)
	if len(s.Issues) != 1 || s.Issues[0].MetricID != "hop.router_loss" {
		t.Fatalf("%+v", s.Issues)
	}
}

func TestCompare(t *testing.T) {
	a := scan("", sec("cable", num("cable.link_speed", 100), num("cable.nic_errors", 0)))
	b := scan("", sec("cable", num("cable.link_speed", 1000), num("cable.nic_errors", 7)))
	a.Sections[0].Metrics[0].Display, b.Sections[0].Metrics[0].Display = "100 Mbps", "1000 Mbps"
	Evaluate(a)
	Evaluate(b)
	d := Compare(a, b)
	if len(d) != 2 || d[0].Change != "better" || d[0].Before != "100 Mbps" || d[0].After != "1000 Mbps" || d[1].Change != "worse" {
		t.Fatalf("%+v", d)
	}
}

// The dashboard iterates these, so they must encode as arrays, never null.
func TestEmptyListsEncodeAsArrays(t *testing.T) {
	s := scan("", model.Section{Key: "printers", Tables: []model.Table{{Title: "x"}}})
	Evaluate(s)
	b, _ := json.Marshal(s)
	if strings.Contains(string(b), ":null") {
		t.Fatalf("%s", b)
	}
}

func TestWiFiSecurityWarnings(t *testing.T) {
	for _, c := range []struct{ id, token, status string }{
		{"wifi.wps", "off", "good"}, {"wifi.wps", "on", "fair"},
		{"wifi.encryption", "wpa2", "good"}, {"wifi.encryption", "wpa", "fair"}, {"wifi.encryption", "wpa-mixed", "fair"},
		{"wifi.encryption", "wep", "bad"}, {"wifi.encryption", "open", "bad"},
	} {
		s := scan("", sec("wifi", model.Metric{ID: c.id, Token: c.token, Display: "x"}))
		if err := Evaluate(s); err != nil {
			t.Fatal(err)
		}
		if got := s.Sections[0].Metrics[0].Status; got != c.status {
			t.Errorf("%s %s = %s, want %s", c.id, c.token, got, c.status)
		}
		if c.status != "good" && (len(s.Issues) != 1 || len(s.Issues[0].Steps) < 3 || !strings.Contains(strings.ToLower(strings.Join(s.Issues[0].Steps, " ")), "router")) {
			t.Errorf("%s %s needs router fix steps: %+v", c.id, c.token, s.Issues)
		}
	}
}
