package platform

// Wi-Fi protection details that the usual scan tools leave out: whether WPS is
// enabled, and whether WPA1 is still accepted next to WPA2. Linux reads them
// from "iw scan", Windows from the raw information elements (parse_wlan.go).

import (
	"encoding/binary"
	"slices"
	"strings"
)

// bssSecurity is what one access point advertises.
type bssSecurity struct{ WPS, WPA1, RSN, SAE, TKIPOnly, Privacy bool }

// name grades the protection on offer.
func (s bssSecurity) name() string {
	switch {
	case s.SAE:
		return "wpa3"
	case s.RSN && s.TKIPOnly:
		return "wpa"
	case s.RSN && s.WPA1:
		return "wpa-mixed"
	case s.RSN:
		return "wpa2"
	case s.WPA1:
		return "wpa"
	case s.Privacy:
		return "wep"
	}
	return "open"
}

// applyBSSSecurity adds the details to every network found by its BSSID. A
// network that was not looked at keeps an empty WPS: unknown, not off.
func applyBSSSecurity(w *WiFiInfo, m map[string]bssSecurity) {
	apply := func(n *Network) {
		s, ok := m[strings.ToLower(n.BSSID)]
		if !ok {
			return
		}
		n.WPS = "off"
		if s.WPS {
			n.WPS = "on"
		}
		if n.Security == "" { // only iw saw this link
			n.Security = s.name()
		}
		if s.WPA1 && s.RSN && n.Security == "wpa2" {
			n.Security = "wpa-mixed"
		}
	}
	if w.Current != nil {
		apply(w.Current)
	}
	for i := range w.Nearby {
		apply(&w.Nearby[i])
	}
}

// parseIwScan reads "iw dev <iface> scan dump", keyed by BSSID. Elements are
// the lines indented by exactly one tab, so an SSID cannot pose as one.
func parseIwScan(out string) map[string]bssSecurity {
	m := map[string]bssSecurity{}
	bssid, elem := "", ""
	for _, l := range strings.Split(out, "\n") {
		if rest, ok := strings.CutPrefix(l, "BSS "); ok {
			bssid, _, _ = strings.Cut(rest, "(")
			bssid, elem = strings.ToLower(strings.TrimSpace(bssid)), ""
			if bssid != "" {
				m[bssid] = bssSecurity{}
			}
			continue
		}
		if bssid == "" {
			continue
		}
		s := m[bssid]
		if rest, ok := strings.CutPrefix(l, "\t"); ok && !strings.HasPrefix(rest, "\t") {
			elem, _, _ = strings.Cut(rest, ":")
			switch elem {
			case "WPS":
				s.WPS = true
			case "WPA":
				s.WPA1 = true
			case "RSN":
				s.RSN = true
			case "capability":
				s.Privacy = strings.Contains(rest, "Privacy")
			}
		} else if elem == "RSN" && strings.Contains(l, "Authentication suites") && strings.Contains(l, "SAE") {
			s.SAE = true
		}
		m[bssid] = s
	}
	return m
}

// parseIEs walks 802.11 information elements.
func parseIEs(b []byte) (s bssSecurity) {
	for len(b) >= 2 {
		id, n := b[0], int(b[1])
		if len(b) < 2+n {
			break
		}
		body := b[2 : 2+n]
		b = b[2+n:]
		switch {
		case id == 48:
			s.RSN = true
			s.parseRSN(body)
		case id == 221 && n >= 4 && string(body[:3]) == "\x00\x50\xf2": // Microsoft vendor elements
			switch body[3] {
			case 1:
				s.WPA1 = true
			case 4:
				s.WPS = true
			}
		}
	}
	return s
}

// parseRSN reads the ciphers and key management of an RSN element: version,
// group cipher, then two counted lists of four-byte suites.
func (s *bssSecurity) parseRSN(b []byte) {
	suites := func(at int) (types []byte, next int) {
		if at+2 > len(b) {
			return nil, len(b)
		}
		n := int(binary.LittleEndian.Uint16(b[at:]))
		for at += 2; n > 0 && at+4 <= len(b); n, at = n-1, at+4 {
			if string(b[at:at+3]) == "\x00\x0f\xac" {
				types = append(types, b[at+3])
			}
		}
		return types, at
	}
	pairwise, next := suites(6)
	s.TKIPOnly = len(pairwise) > 0 && !slices.ContainsFunc(pairwise, func(t byte) bool { return t != 2 })
	akms, _ := suites(next)
	for _, t := range akms {
		switch t {
		case 8, 9, 11, 12, 13, 18, 24, 25: // SAE, suite B and OWE
			s.SAE = true
		}
	}
}
