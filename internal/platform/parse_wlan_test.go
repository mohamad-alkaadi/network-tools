package platform

import (
	"encoding/binary"
	"testing"
	"unicode/utf16"
)

var rsnPSK = ie(48, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 2)

func bssEntry(ssid string, last byte, rssi int32, khz uint32, privacy bool, ies []byte) []byte {
	const entry = 360
	b := make([]byte, 8+entry, 8+entry+len(ies))
	b = append(b, ies...)
	le := binary.LittleEndian
	le.PutUint32(b, uint32(len(b)))
	le.PutUint32(b[4:], 1)
	e := b[8:]
	le.PutUint32(e, uint32(len(ssid)))
	copy(e[4:], ssid)
	copy(e[40:], []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, last})
	le.PutUint32(e[56:], uint32(rssi))
	if privacy {
		le.PutUint16(e[88:], 0x0010)
	}
	le.PutUint32(e[92:], khz)
	le.PutUint32(e[352:], entry)
	le.PutUint32(e[356:], uint32(len(ies)))
	return b
}

func TestParseBSSNetworks(t *testing.T) {
	ies := append(append(append([]byte{}, rsnPSK...), ie(61, 36, 0x05, 0, 0, 0)...), ie(192, 1, 42, 0)...)
	ies = append(ies, ie(221, 0x00, 0x50, 0xf2, 0x04)...)
	n := parseBSSList(bssEntry("Büro", 1, -52, 5180000, true, ies))
	want := Network{SSID: "Büro", BSSID: "aa:bb:cc:dd:ee:01", Signal: -52, Channel: 36, Band: "5 GHz", Width: 80, Security: "wpa2", WPS: "on"}
	if len(n) != 1 || n[0] != want {
		t.Fatalf("%+v", n)
	}
	// A damaged list must not panic or invent entries.
	b := bssEntry("x", 1, -52, 2412000, false, nil)
	binary.LittleEndian.PutUint32(b[4:], 1<<30)
	binary.LittleEndian.PutUint32(b[8:], 4000) // SSID length
	binary.LittleEndian.PutUint32(b[8+356:], 1<<31)
	if n := parseBSSList(b); len(n) != 1 || len(n[0].SSID) > 32 || n[0].Security != "open" {
		t.Fatalf("%+v", n)
	}
	parseBSSList(b[:5])
}

func TestSecurityFromElements(t *testing.T) {
	rsn := func(pair, akm byte) []byte {
		return ie(48, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, pair, 1, 0, 0, 0x0f, 0xac, akm)
	}
	wpa := ie(221, 0x00, 0x50, 0xf2, 0x01, 1, 0)
	for name, c := range map[string]struct {
		ies     []byte
		privacy bool
		want    string
	}{
		"open": {nil, false, "open"}, "wep": {nil, true, "wep"}, "wpa": {wpa, true, "wpa"}, "tkip only": {rsn(2, 2), true, "wpa"},
		"wpa2": {rsn(4, 2), true, "wpa2"}, "mixed": {append(append([]byte{}, wpa...), rsn(4, 2)...), true, "wpa-mixed"},
		"wpa3": {rsn(4, 8), true, "wpa3"}, "truncated rsn": {ie(48, 1, 0, 0, 0x0f), true, "wpa2"},
	} {
		s := parseIEs(c.ies)
		s.Privacy = c.privacy
		if got := s.name(); got != c.want {
			t.Errorf("%s: %s, want %s", name, got, c.want)
		}
	}
}

func TestChannelWidthFromElements(t *testing.T) {
	he6 := func(control byte) []byte { return ie(255, 36, 0, 0, 2, 1, 0, 0, 5, control, 15, 0, 0) }
	for name, c := range map[string]struct {
		ies  []byte
		want int
	}{
		"nothing": {nil, 20}, "HT 20": {ie(61, 6, 0), 20}, "HT 40": {ie(61, 6, 0x07), 40},
		"VHT 80": {ie(192, 1, 42, 0), 80}, "VHT 160 new style": {ie(192, 1, 42, 50), 160}, "VHT 160 old style": {ie(192, 2, 50, 0), 160},
		"HE 6 GHz 80": {he6(2), 80}, "HE 6 GHz 160": {he6(3), 160},
		"EHT 320":   {ie(255, 106, 1, 0, 0, 0, 0, 4, 31, 63), 320},
		"truncated": {ie(255, 36, 0), 20},
	} {
		if got := channelWidth(c.ies); got != c.want {
			t.Errorf("%s: %d, want %d", name, got, c.want)
		}
	}
}

func TestParseWLANConnection(t *testing.T) {
	b := make([]byte, 604)
	le := binary.LittleEndian
	le.PutUint32(b, 1) // connected
	for i, r := range utf16.Encode([]rune("Profile")) {
		le.PutUint16(b[8+2*i:], r)
	}
	le.PutUint32(b[520:], 4)
	copy(b[524:], "Home")
	copy(b[560:], []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x02})
	le.PutUint32(b[576:], 80)     // quality
	le.PutUint32(b[584:], 866700) // transmit kbit/s
	le.PutUint32(b[596:], 7)      // WPA2 personal
	c, ok := parseWLANConnection(b)
	if !ok || c.SSID != "Home" || c.BSSID != "aa:bb:cc:dd:ee:02" || c.RateMbps != 866.7 || c.Security != "wpa2" || c.Signal != -60 {
		t.Fatalf("%+v %v", c, ok)
	}
	if _, ok := parseWLANConnection(b[:300]); ok {
		t.Error("short buffer accepted")
	}
	le.PutUint32(b, 0)
	if _, ok := parseWLANConnection(b); ok {
		t.Error("disconnected accepted")
	}
	// The beacon of the same access point is more precise than the summary.
	w := wlanWiFi(&c, []Network{{SSID: "Home", BSSID: c.BSSID, Signal: -48, Channel: 44, Band: "5 GHz", Width: 80, Security: "wpa3", WPS: "off"}})
	if w.Current == nil || w.Current.Signal != -48 || w.Current.Width != 80 || w.Current.Rate != 866.7 || w.Current.Security != "wpa3" {
		t.Fatalf("%+v", w.Current)
	}
	if w := wlanWiFi(&c, nil); w.Current == nil || w.Current.Signal != -60 {
		t.Fatalf("%+v", w.Current)
	}
	if w := wlanWiFi(nil, nil); w.Current != nil {
		t.Fatal("invented a connection")
	}
}

func TestParseIwScanNetworks(t *testing.T) {
	out := "BSS aa:bb:cc:dd:ee:01(on wlan0) -- associated\n\tfreq: 5180\n\tcapability: ESS Privacy (0x0411)\n\tsignal: -47.00 dBm\n\tSSID: Caf\\xc3\\xa9\n" +
		"\tRSN:\t * Version: 1\n\t\t * Pairwise ciphers: CCMP\n\t\t * Authentication suites: PSK\n" +
		"\tHT operation:\n\t\t * primary channel: 36\n\t\t * secondary channel offset: above\n" +
		"\tVHT operation:\n\t\t * channel width: 1 (80 MHz)\n\t\t * center freq segment 1: 42\n\t\t * center freq segment 2: 0\n" +
		"BSS aa:bb:cc:dd:ee:02(on wlan0)\n\tfreq: 2437.0\n\tsignal: -80.00 dBm\n\tSSID: Old\n\tcapability: ESS (0x0401)\n" +
		"\tHT operation:\n\t\t * secondary channel offset: no secondary\n"
	n := parseIwScanNetworks(out)
	want := []Network{
		{SSID: "Café", BSSID: "aa:bb:cc:dd:ee:01", Signal: -47, Channel: 36, Band: "5 GHz", Width: 80, Security: "wpa2", WPS: "off"},
		{SSID: "Old", BSSID: "aa:bb:cc:dd:ee:02", Signal: -80, Channel: 6, Band: "2.4 GHz", Width: 20, Security: "open", WPS: "off"},
	}
	if len(n) != 2 || n[0] != want[0] || n[1] != want[1] {
		t.Fatalf("%+v", n)
	}
}

func TestParseCoreWLAN(t *testing.T) {
	// system_profiler gave no hardware addresses; CoreWLAN fills them in.
	w := WiFiInfo{Current: &Network{SSID: "Home", Channel: 36, Band: "5 GHz", Signal: -50, Security: "wpa2"},
		Nearby: []Network{{SSID: "Home", Channel: 36, Band: "5 GHz", Security: "wpa2"}}}
	parseCoreWLAN([]byte(`{"ssid":"Home","bssid":"A8:FF:BA:D4:36:90","rssi":-51,"rate":866,"channel":36,"width":3,"band":2,
		"scan":[{"ssid":"Home","bssid":"a8:ff:ba:d4:36:90","rssi":-51,"channel":36,"width":3,"band":2},
		        {"ssid":"Home","bssid":"a8:ff:ba:d4:36:99","rssi":-38,"channel":1,"width":1,"band":1}]}`), &w)
	if c := w.Current; c.BSSID != "a8:ff:ba:d4:36:90" || c.Width != 80 || c.Security != "wpa2" {
		t.Fatalf("%+v", c)
	}
	if len(w.Nearby) != 2 || w.Nearby[1].BSSID != "a8:ff:ba:d4:36:99" || w.Nearby[1].Signal != -38 || w.Nearby[0].Security != "wpa2" || w.Nearby[1].Band != "2.4 GHz" {
		t.Fatalf("%+v", w.Nearby)
	}
	// Without Location Services the addresses are empty: keep what there was.
	before := WiFiInfo{Current: &Network{SSID: "Home", Width: 40}, Nearby: []Network{{SSID: "Home"}}}
	parseCoreWLAN([]byte(`{"ssid":"","bssid":"","width":0,"scan":[{"bssid":""}]}`), &before)
	parseCoreWLAN([]byte(`not json`), &before)
	if before.Current.Width != 40 || before.Current.BSSID != "" || len(before.Nearby) != 1 {
		t.Fatalf("%+v", before)
	}
	if got := parseIpconfigBSSID("  SSID : Home\n  BSSID : a8:f:ba:d4:36:90\n"); got != "a8:0f:ba:d4:36:90" {
		t.Error(got)
	}
	if got := parseIpconfigBSSID("  BSSID : <redacted>\n"); got != "" {
		t.Error(got)
	}
}
