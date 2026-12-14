package platform

import (
	"encoding/binary"
	"testing"
)

const iwScan = "BSS aa:bb:cc:dd:ee:01(on wlan0) -- associated\n" +
	"\tcapability: ESS Privacy (0x0411)\n\tSSID: Home\n" +
	"\tWPA:\t * Version: 1\n\t\t * Group cipher: TKIP\n" +
	"\tRSN:\t * Version: 1\n\t\t * Authentication suites: PSK\n" +
	"\tWPS:\t * Version: 1.0\n\t\t * Wi-Fi Protected Setup State: 2 (Configured)\n" +
	"BSS aa:bb:cc:dd:ee:02(on wlan0)\n\tcapability: ESS Privacy (0x0411)\n\tRSN:\t * Version: 1\n\t\t * Authentication suites: SAE\n" +
	"BSS aa:bb:cc:dd:ee:03(on wlan0)\n\tcapability: ESS Privacy (0x0411)\n\tSSID: WPS: \n" +
	"BSS aa:bb:cc:dd:ee:04(on wlan0)\n\tcapability: ESS (0x0401)\n"

func TestIwScanSecurity(t *testing.T) {
	w := WiFiInfo{
		Current: &Network{BSSID: "aa:bb:cc:dd:ee:01", Security: "wpa2"},
		Nearby: []Network{{BSSID: "aa:bb:cc:dd:ee:01", Security: "wpa2"}, {BSSID: "aa:bb:cc:dd:ee:02"},
			{BSSID: "aa:bb:cc:dd:ee:03"}, {BSSID: "aa:bb:cc:dd:ee:04"}, {BSSID: "ff:ff:ff:ff:ff:ff", Security: "wpa2"}},
	}
	applyBSSSecurity(&w, parseIwScan(iwScan))
	if w.Current.Security != "wpa-mixed" || w.Current.WPS != "on" {
		t.Errorf("current = %+v", w.Current)
	}
	want := []struct{ sec, wps string }{{"wpa-mixed", "on"}, {"wpa3", "off"}, {"wep", "off"}, {"open", "off"}, {"wpa2", ""}}
	for i, n := range w.Nearby {
		if n.Security != want[i].sec || n.WPS != want[i].wps {
			t.Errorf("nearby %d = %q/%q, want %q/%q", i, n.Security, n.WPS, want[i].sec, want[i].wps)
		}
	}
}

func ie(id byte, body ...byte) []byte { return append([]byte{id, byte(len(body))}, body...) }

func TestParseIEs(t *testing.T) {
	b := append(ie(0, 'H'), ie(48, 1, 0)...)
	b = append(b, ie(221, 0x00, 0x50, 0xf2, 0x04, 0x10)...)
	b = append(b, ie(221, 0x00, 0x50, 0xf2, 0x01, 1, 0)...)
	s := parseIEs(b)
	if !s.WPS || !s.WPA1 || !s.RSN {
		t.Fatalf("%+v", s)
	}
	// Another vendor's element and a truncated one are ignored.
	if s := parseIEs(append(ie(221, 0x00, 0x10, 0x18, 0x04), 221, 40, 0x00, 0x50, 0xf2, 0x04)); s.WPS {
		t.Fatalf("%+v", s)
	}
}

func TestParseBSSList(t *testing.T) {
	ies := ie(221, 0x00, 0x50, 0xf2, 0x04)
	const entry = 360
	b := make([]byte, 8+entry, 8+entry+len(ies))
	b = append(b, ies...)
	le := binary.LittleEndian
	le.PutUint32(b, uint32(len(b)))
	le.PutUint32(b[4:], 1)
	e := b[8:]
	copy(e[40:], []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01})
	le.PutUint16(e[88:], 0x0010)
	le.PutUint32(e[352:], entry)
	le.PutUint32(e[356:], uint32(len(ies)))
	m := parseBSSList(b)
	if s, ok := m["aa:bb:cc:dd:ee:01"]; !ok || !s.WPS || !s.Privacy {
		t.Fatalf("%+v", m)
	}
	// A damaged list must not panic or invent entries.
	le.PutUint32(b[4:], 1<<30)
	le.PutUint32(e[356:], 1<<31)
	if m := parseBSSList(b); len(m) > 1 || m["aa:bb:cc:dd:ee:01"].WPS {
		t.Fatalf("%+v", m)
	}
	parseBSSList(b[:5])
}

func TestIwLinkBSSID(t *testing.T) {
	var n Network
	parseIwLink("Connected to AA:BB:CC:DD:EE:01 (on wlan0)\n\tSSID: X\n", &n)
	if n.BSSID != "aa:bb:cc:dd:ee:01" {
		t.Fatalf("%+v", n)
	}
}

func TestMixedModeNames(t *testing.T) {
	w := parseNmcli(" :00\\:11\\:22\\:33\\:44\\:55:Mix:3:2422 MHz:54 Mbit/s:40:WPA1 WPA2:pair_tkip pair_ccmp psk:pair_tkip pair_ccmp psk:20 MHz:wlan0\n", "wlan0")
	if len(w.Nearby) != 1 || w.Nearby[0].Security != "wpa-mixed" {
		t.Errorf("nmcli %+v", w.Nearby)
	}
	for mode, want := range map[string]string{
		"spairport_security_mode_wpa_personal": "wpa", "spairport_security_mode_wpa_personal_mixed": "wpa-mixed",
		"spairport_security_mode_wpa2_personal_mixed": "wpa-mixed", "spairport_security_mode_wep": "wep",
		"spairport_security_mode_wpa3_transition": "wpa3",
	} {
		if got := (spNetwork{Security: mode}).network().Security; got != want {
			t.Errorf("%s = %s, want %s", mode, got, want)
		}
	}
}
