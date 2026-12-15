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
	if s, err := ParseSections(""); err != nil || len(s) != 12 {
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

func TestHostSecuritySectionAndUsernameRedaction(t *testing.T) {
	s := sample()
	s.Sections = append(s.Sections, model.Section{Key: "host_security",
		Host:    &model.HostReport{Processes: []model.HostProcess{{Name: "a", Path: "/home/alice/x", User: "alice"}}},
		Metrics: []model.Metric{{ID: "host.suspicious", Value: 1, Display: "1 (evil)"}},
		Tables: []model.Table{{Title: "Programs using the network", Columns: []string{"Program", "Verdict", "Location", "User"}, Rows: [][]string{
			{"evil", "Suspicious", "/home/alice/bin/evil", "alice"},
			{"mac", "Normal", "/Users/bob/Apps/mac", "bob"},
			{"win", "Review", `C:\Users\Jo Smith\AppData\x.exe`, `PC\Jo Smith`},
			{"usb", "Normal", "/run/media/carol/stick/usb", "root"},
		}}}})
	engine.Evaluate(s)
	plain := build(t, s, Options{Sections: []string{"host_security"}})
	for _, want := range []string{"Focused Section", "alice", "Jo Smith", "PROBLEM FOUND"} {
		if !strings.Contains(plain, want) {
			t.Errorf("report lacks %q", want)
		}
	}
	red := build(t, s, Options{Sections: []string{"host_security"}, Redact: true})
	for _, secret := range []string{"alice", "bob", "Jo Smith", "carol"} {
		if strings.Contains(red, secret) {
			t.Errorf("redacted report contains %q", secret)
		}
	}
	for _, want := range []string{"/home/user/bin/evil", "/Users/user/Apps", "root"} {
		if !strings.Contains(red, want) {
			t.Errorf("redacted report lacks %q", want)
		}
	}
	c, _, _ := redact(s, nil)
	if c.Section("host_security").Host != nil || s.Section("host_security").Host == nil {
		t.Error("raw process data must be dropped from the copy only")
	}
}

func TestWatchdogTimeline(t *testing.T) {
	s := sample()
	at := s.Time
	tl := &model.Timeline{From: at.Add(-24 * time.Hour), To: at, Watched: []model.Span{{Start: at.Add(-5 * time.Hour), End: at}},
		Outages: []model.Outage{{Start: at.Add(-time.Hour), End: at.Add(-59 * time.Minute), Hop: "router", Target: "198.51.77.23"}},
		Spikes:  []model.Spike{{Start: at.Add(-2 * time.Hour), End: at.Add(-2 * time.Hour), Hop: "internet", PeakMS: 500, Samples: 1}}}
	s.Sections = append(s.Sections, model.Section{Key: "watchdog", Timeline: tl})
	pdf := build(t, s, Options{Sections: []string{"watchdog"}, Redact: true})
	if !strings.Contains(pdf, "24-hour stability") || !strings.Contains(pdf, "not monitored") {
		t.Fatal("timeline missing")
	}
	s.Sections[len(s.Sections)-1].Timeline = nil
	if strings.Contains(build(t, s, Options{Sections: []string{"watchdog"}}), "24-hour stability") {
		t.Fatal("drawn without data")
	}
	c, _, err := redact(&model.Scan{Env: model.Env{PublicIP: "198.51.77.23"}, Sections: []model.Section{{Key: "watchdog", Timeline: tl}}}, nil)
	if err != nil || c.Sections[0].Timeline.Outages[0].Target == "198.51.77.23" {
		t.Fatalf("target not masked: %v", err)
	}
}

func TestRedactionMasksNamesInFreeTextAndComparison(t *testing.T) {
	s := sample()
	s.Env.SSIDs = []string{"SecretNet", "Home"}
	wifi := &s.Sections[1]
	wifi.Notes = []string{"Move away from SecretNet. Homeowners check the router."}
	wifi.Tables = append(wifi.Tables, model.Table{Title: "Room-by-room walk-through", Columns: []string{"Room"}, Rows: [][]string{{"Office (SecretNet)"}}})
	s.Sections = append(s.Sections,
		model.Section{Key: "cable", Metrics: []model.Metric{{ID: "cable.peer", Token: "found", Display: "annas-laptop"}}},
		model.Section{Key: "devices", Tables: []model.Table{{Title: "Devices on your network", Columns: []string{"IP", "Name"},
			Rows: [][]string{{"192.168.1.20", "Bobs-iPhone"}, {"192.168.1.2", "This computer"}}}}},
		model.Section{Key: "printers", Notes: []string{"Carols Printer moved from 192.168.1.8 to 192.168.1.9"},
			Tables: []model.Table{{Title: "Printers", Columns: []string{"Name", "IP"}, Rows: [][]string{{"Carols Printer", "192.168.1.9"}}}}})
	out := build(t, s, Options{Redact: true, Compare: []engine.Delta{
		{Section: "cable", ID: "cable.peer", Label: "Peer", Before: "old-hostname", After: "annas-laptop"},
		{Section: "wifi", ID: "wifi.channel", Label: "Channel", Before: "SecretNet 1", After: "from 198.51.77.23"},
	}})
	for _, secret := range []string{"SecretNet", "annas-laptop", "old-hostname", "Bobs-iPhone", "Carols Printer", "198.51.77.23"} {
		if strings.Contains(out, secret) {
			t.Errorf("redacted report contains %q", secret)
		}
	}
	for _, want := range []string{"Homeowners", "This computer", "Device 1", "Office \\(Network 1\\)"} {
		if !strings.Contains(out, want) {
			t.Errorf("redacted report lacks %q", want)
		}
	}
}

// A device called "router" identifies nobody, and masking it would garble text.
func TestRedactionKeepsGenericDeviceNames(t *testing.T) {
	s := sample()
	s.Sections[1].Notes = []string{"Restart the router near the printer."}
	s.Sections = append(s.Sections, model.Section{Key: "devices", Tables: []model.Table{{Title: "Devices on your network", Columns: []string{"IP", "Name"},
		Rows: [][]string{{"192.168.1.1", "router"}, {"192.168.1.9", "printer"}}}}})
	if out := build(t, s, Options{Redact: true}); !strings.Contains(out, "Restart the router near the printer.") {
		t.Fatal("ordinary words were masked")
	}
}
