package probes

import (
	"strings"
	"testing"

	"netpulse/internal/model"
	"netpulse/internal/platform"
)

func metricByID(s model.Section, id string) (model.Metric, bool) {
	for _, m := range s.Metrics {
		if m.ID == id {
			return m, true
		}
	}
	return model.Metric{}, false
}

func TestWiFiSecurityAudit(t *testing.T) {
	cur := platform.Network{SSID: "Home", BSSID: "a", Security: "wpa2", WPS: "off"}
	// The other radio of the same router still offers WPS; a neighbour's does not count.
	w := platform.WiFiInfo{Current: &cur, Nearby: []platform.Network{cur, {SSID: "Home", BSSID: "b", WPS: "on"}, {SSID: "Next door", BSSID: "c", WPS: "on"}}}
	var s model.Section
	securityAudit(&s, w)
	if m, ok := metricByID(s, "wifi.wps"); !ok || m.Token != "on" {
		t.Fatalf("%+v", s)
	}
	w.Nearby = w.Nearby[:1]
	s = model.Section{}
	securityAudit(&s, w)
	if m, ok := metricByID(s, "wifi.wps"); !ok || m.Token != "off" {
		t.Fatalf("%+v", s)
	}
	cur.WPS, cur.Security = "", "wpa-mixed"
	w = platform.WiFiInfo{Current: &cur}
	s = model.Section{}
	securityAudit(&s, w)
	if _, ok := metricByID(s, "wifi.wps"); ok || len(s.Skipped) != 1 || !strings.Contains(s.Skipped[0], "WPS") {
		t.Fatalf("unknown WPS must be reported as not checked: %+v", s)
	}
	if m, _ := metricByID(s, "wifi.encryption"); m.Token != "wpa-mixed" || !strings.Contains(m.Display, "WPA1") {
		t.Fatalf("%+v", m)
	}
}

// An empty list means the scan failed: a working one always sees our own network.
func TestCongestionNeedsAScan(t *testing.T) {
	cur := platform.Network{SSID: "Home", BSSID: "a", Band: "2.4 GHz", Channel: 6}
	var s model.Section
	congestion(&s, platform.WiFiInfo{Current: &cur})
	if _, ok := metricByID(s, "wifi.congestion"); ok || len(s.Skipped) != 1 {
		t.Fatalf("no scan results must not be graded as a quiet channel: %+v", s)
	}
	s = model.Section{}
	congestion(&s, platform.WiFiInfo{Current: &cur, Nearby: []platform.Network{cur}})
	if m, ok := metricByID(s, "wifi.congestion"); !ok || m.Value != 0 || len(s.Skipped) != 0 {
		t.Fatalf("%+v", s)
	}
}
