package platform

// Wi-Fi protection details that the usual scan tools leave out: whether WPS is
// enabled, and whether WPA1 is still accepted next to WPA2. Linux reads them
// from "iw scan dump", Windows from the raw information elements.

import (
	"encoding/binary"
	"fmt"
	"strings"
)

// bssSecurity is what one access point advertises.
type bssSecurity struct{ WPS, WPA1, RSN, SAE, Privacy bool }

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
			switch {
			case s.SAE:
				n.Security = "wpa3"
			case s.RSN:
				n.Security = "wpa2"
			case s.WPA1:
				n.Security = "wpa"
			case s.Privacy:
				n.Security = "wep"
			default:
				n.Security = "open"
			}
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

// parseBSSList reads a Windows WLAN_BSS_LIST as returned by
// WlanGetNetworkBssList: an 8-byte header and fixed-size entries, each
// pointing at its information elements relative to its own start.
func parseBSSList(b []byte) map[string]bssSecurity {
	const header, entry = 8, 360
	m := map[string]bssSecurity{}
	if len(b) < header {
		return m
	}
	le := binary.LittleEndian
	count := int(le.Uint32(b[4:]))
	for i := 0; i < count && header+(i+1)*entry <= len(b); i++ {
		start := header + i*entry
		e := b[start : start+entry]
		var s bssSecurity
		off, size := uint64(le.Uint32(e[352:])), uint64(le.Uint32(e[356:]))
		if from := uint64(start) + off; from+size <= uint64(len(b)) {
			s = parseIEs(b[from : from+size])
		}
		s.Privacy = le.Uint16(e[88:])&0x0010 != 0
		mac := e[40:46]
		m[fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5])] = s
	}
	return m
}
