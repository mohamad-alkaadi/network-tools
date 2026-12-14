package report

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
	"time"

	"netpulse/internal/engine"
	"netpulse/internal/model"
)

func sample() *model.Scan {
	s := &model.Scan{ID: 1, Time: time.Date(2026, 12, 14, 9, 30, 0, 0, time.UTC), Env: model.Env{OS: "linux", Arch: "amd64", LinkType: "Wi-Fi", Medium: "fiber",
		Gateway: "192.168.1.1", PublicIP: "198.51.77.23", PublicIP6: "2a02:1234:5678:9a00::1", SSIDs: []string{"SecretNet", "Ünï 网络"}},
		Sections: []model.Section{
			{Key: "speed", Metrics: []model.Metric{{ID: "speed.download", Value: 12, Display: "12 Mbps"}}},
			{Key: "wifi", Metrics: []model.Metric{{ID: "wifi.rssi", Value: -80, Display: "-80 dBm"}}, Tables: []model.Table{{Title: "Nearby access points",
				Columns: []string{"SSID", "BSSID", "Note"}, Rows: [][]string{{"SecretNet", "a8:ff:ba:d4:36:90", "ip 198.51.77.23 and 2a02:1234:5678:9a00::42"}, {"Ünï 网络", "00:11:22:33:44:55", "(x) \\ )"}}}}},
		}}
	engine.Evaluate(s)
	return s
}

func build(t *testing.T, s *model.Scan, o Options) string {
	o.plain = true
	var b bytes.Buffer
	if err := Build(&b, s, o); err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(b.Bytes(), []byte("%PDF-")) {
		t.Fatal("not a PDF")
	}
	return b.String()
}

func TestParseSections(t *testing.T) {
	if s, err := ParseSections(""); err != nil || len(s) != 11 {
		t.Fatal(s, err)
	}
	if s, err := ParseSections("wifi,cable"); err != nil || strings.Join(s, ",") != "wifi,cable" {
		t.Fatal(s, err)
	}
	if s, err := ParseSections("isp,call_dns,dns"); err == nil {
		t.Fatal(s)
	}
	if s, err := ParseSections("isp"); err != nil || s[0] != "transit_interception" {
		t.Fatal(s, err) // the skill's "isp" alias
	}
}

func TestSectionFilter(t *testing.T) {
	all := build(t, sample(), Options{})
	one := build(t, sample(), Options{Sections: []string{"wifi"}})
	for _, want := range []string{"Full Scan", "12 Mbps", "-80 dBm", "PROBLEM FOUND", "SecretNet", "Page 1 of"} {
		if !strings.Contains(all, want) {
			t.Errorf("full report lacks %q", want)
		}
	}
	if strings.Contains(one, "12 Mbps") || strings.Contains(one, "Download speed") || !strings.Contains(one, "Focused Section") {
		t.Error("single-section report leaks other sections")
	}
}

func TestRedaction(t *testing.T) {
	s := sample()
	out := build(t, s, Options{Redact: true})
	for _, secret := range []string{"SecretNet", "198.51.77.23", "d4:36:90", "33:44:55", "9a00::"} {
		if strings.Contains(out, secret) {
			t.Errorf("redacted report contains %q", secret)
		}
	}
	for _, want := range []string{"203.0.113.xxx", "a8:ff:ba:xx:xx:xx", "Network 1"} {
		if !strings.Contains(out, want) {
			t.Errorf("redacted report lacks %q", want)
		}
	}
	if s.Env.PublicIP != "198.51.77.23" || s.Sections[1].Tables[0].Rows[0][0] != "SecretNet" {
		t.Error("redaction modified the original scan")
	}
}

func TestFamilyAndLongTables(t *testing.T) {
	s := sample()
	for i := range 400 {
		s.Sections[1].Tables[0].Rows = append(s.Sections[1].Tables[0].Rows, []string{fmt.Sprint("net", i), "x", strings.Repeat("long ", 40)})
	}
	full := build(t, s, Options{})
	family := build(t, s, Options{Family: true})
	if strings.Contains(family, "Nearby access points") || len(family) > len(full)/4 {
		t.Error("family summary must omit the appendix")
	}
}

func TestFilename(t *testing.T) {
	if got := Filename([]string{"wifi"}, sample().Time); got != "netpulse-report-wifi-2026-12-14.pdf" {
		t.Error(got)
	}
	all, _ := ParseSections("all")
	if got := Filename(all, sample().Time); got != "netpulse-report-full-2026-12-14.pdf" {
		t.Error(got)
	}
}

// A merged partial scan can carry an address that Env no longer holds.
func TestRedactionMasksAddressesFromOlderTables(t *testing.T) {
	s := sample()
	s.Env.PublicIP, s.Env.PublicIP6 = "", ""
	s.Sections[1].Tables = append(s.Sections[1].Tables, model.Table{Title: "Connection evidence", Columns: []string{"Item", "Value"},
		Rows: [][]string{{"Public IP", "198.51.77.99"}, {"Router WAN address", "10.0.0.2"}}})
	out := build(t, s, Options{Redact: true})
	if strings.Contains(out, "198.51.77.99") || !strings.Contains(out, "10.0.0.2") {
		t.Fatal("public address leaked, or private address masked")
	}
}
