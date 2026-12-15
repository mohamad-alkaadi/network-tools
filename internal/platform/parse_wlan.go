package platform

// Wi-Fi structures returned by the Windows WLAN API, the output of "iw scan"
// and of CoreWLAN. None of it depends on the system language.

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

func macString(b []byte) string {
	return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", b[0], b[1], b[2], b[3], b[4], b[5])
}

// ssidString reads a DOT11_SSID: a length and 32 bytes.
func ssidString(b []byte) string {
	n := min(int(binary.LittleEndian.Uint32(b)), 32)
	return strings.ToValidUTF8(string(b[4:4+max(n, 0)]), "?")
}

// parseBSSList reads a WLAN_BSS_LIST as returned by WlanGetNetworkBssList: an
// 8-byte header and fixed-size entries, each pointing at its information
// elements relative to its own start.
func parseBSSList(b []byte) []Network {
	const header, entry = 8, 360
	var out []Network
	if len(b) < header {
		return out
	}
	le := binary.LittleEndian
	count := int(le.Uint32(b[4:]))
	for i := 0; i < count && header+(i+1)*entry <= len(b); i++ {
		start := header + i*entry
		e := b[start : start+entry]
		var ies []byte
		off, size := uint64(le.Uint32(e[352:])), uint64(le.Uint32(e[356:]))
		if from := uint64(start) + off; from+size <= uint64(len(b)) {
			ies = b[from : from+size]
		}
		s := parseIEs(ies)
		s.Privacy = le.Uint16(e[88:])&0x0010 != 0
		freq := float64(le.Uint32(e[92:]) / 1000) // kHz
		n := Network{SSID: ssidString(e), BSSID: macString(e[40:46]), Signal: float64(int32(le.Uint32(e[56:]))),
			Channel: channelOf(freq), Band: band(freq), Width: channelWidth(ies), Security: s.name(), WPS: "off"}
		if s.WPS {
			n.WPS = "on"
		}
		out = append(out, n)
	}
	return out
}

// vhtWidth reads a VHT operation information field.
func vhtWidth(b []byte) int {
	switch {
	case len(b) < 3:
	case b[0] == 1 && b[2] != 0:
		return 160
	case b[0] == 1:
		return 80
	case b[0] == 2 || b[0] == 3:
		return 160
	}
	return 0
}

// channelWidth is the widest operation any element announces, in MHz.
func channelWidth(ies []byte) int {
	width := 20
	for len(ies) >= 2 {
		id, n := ies[0], int(ies[1])
		if len(ies) < 2+n {
			break
		}
		b := ies[2 : 2+n]
		ies = ies[2+n:]
		switch {
		case id == 61 && n >= 2 && b[1]&0x03 != 0 && b[1]&0x04 != 0: // HT operation
			width = max(width, 40)
		case id == 192: // VHT operation
			width = max(width, vhtWidth(b))
		case id == 255 && n >= 7 && b[0] == 36: // HE operation
			params := uint32(b[1]) | uint32(b[2])<<8 | uint32(b[3])<<16
			at := 7 // extension ID, parameters, BSS colour, basic MCS
			if params&(1<<14) != 0 && at+3 <= n {
				width = max(width, vhtWidth(b[at:]))
				at += 3
			}
			if params&(1<<15) != 0 {
				at++
			}
			if params&(1<<17) != 0 && at+5 <= n { // 6 GHz information
				width = max(width, []int{20, 40, 80, 160}[b[at+1]&0x03])
			}
		case id == 255 && n >= 7 && b[0] == 106 && b[1]&0x01 != 0: // EHT operation
			if v := int(b[6] & 0x07); v <= 4 {
				width = max(width, []int{20, 40, 80, 160, 320}[v])
			}
		}
	}
	return width
}

// wlanConnection is what WLAN_CONNECTION_ATTRIBUTES says about the link.
type wlanConnection struct {
	SSID, BSSID, Security string
	Signal, RateMbps      float64
}

var dot11Auth = map[uint32]string{1: "open", 2: "wep", 3: "wpa", 4: "wpa", 6: "wpa2", 7: "wpa2", 8: "wpa3", 9: "wpa3", 10: "wpa3", 11: "wpa3"}

func parseWLANConnection(b []byte) (c wlanConnection, ok bool) {
	const size, assoc = 604, 520
	le := binary.LittleEndian
	if len(b) < size || le.Uint32(b) != 1 { // wlan_interface_state_connected
		return c, false
	}
	c.SSID = ssidString(b[assoc:])
	c.BSSID = macString(b[assoc+40:])
	// Signal quality 0..100 maps to -100..-50 dBm.
	c.Signal = float64(min(le.Uint32(b[assoc+56:]), 100))/2 - 100
	c.RateMbps = float64(le.Uint32(b[assoc+64:])) / 1000
	c.Security = dot11Auth[le.Uint32(b[596:])]
	return c, true
}

// wlanWiFi joins the current link with the beacons heard around it.
func wlanWiFi(c *wlanConnection, nearby []Network) WiFiInfo {
	w := WiFiInfo{Nearby: nearby}
	if c == nil {
		return w
	}
	cur := Network{SSID: c.SSID, BSSID: c.BSSID, Signal: c.Signal, Security: c.Security}
	if i := slices.IndexFunc(nearby, func(n Network) bool { return n.BSSID == c.BSSID }); i >= 0 {
		cur = nearby[i]
	}
	cur.Rate = c.RateMbps
	w.Current = &cur
	return w
}

// iwText undoes the \xNN escapes iw uses for bytes it will not print.
func iwText(s string) string {
	var out []byte
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) && s[i+1] == 'x' {
			if v, err := strconv.ParseUint(s[i+2:i+4], 16, 8); err == nil {
				out, i = append(out, byte(v)), i+3
				continue
			}
		}
		out = append(out, s[i])
	}
	return strings.ToValidUTF8(string(out), "?")
}

// parseIwScanNetworks reads "iw dev <iface> scan" for systems without nmcli.
func parseIwScanNetworks(out string) []Network {
	var list []Network
	section, wide := "", false // wide: VHT announced 80 MHz
	for _, l := range strings.Split(out, "\n") {
		if rest, ok := strings.CutPrefix(l, "BSS "); ok {
			mac, _, _ := strings.Cut(rest, "(")
			if m := normMAC(strings.TrimSpace(mac)); m != "" {
				list, section, wide = append(list, Network{BSSID: m, Width: 20}), "", false
			}
			continue
		}
		if len(list) == 0 {
			continue
		}
		n := &list[len(list)-1]
		rest, ok := strings.CutPrefix(l, "\t")
		if !ok {
			continue
		}
		k, v, _ := strings.Cut(strings.TrimLeft(rest, "\t *"), ":")
		v = strings.TrimSpace(v)
		if !strings.HasPrefix(rest, "\t") {
			section = k
			switch k {
			case "freq":
				f := leadingFloat(v)
				n.Channel, n.Band = channelOf(f), band(f)
			case "signal":
				n.Signal = leadingFloat(v)
			case "SSID":
				n.SSID = iwText(v)
			}
			continue
		}
		switch {
		case section == "HT operation" && k == "secondary channel offset" && (v == "above" || v == "below"):
			n.Width = max(n.Width, 40)
		case section == "VHT operation" && k == "channel width" && !strings.HasPrefix(v, "0"):
			wide = true
			n.Width = max(n.Width, 80)
			if strings.HasPrefix(v, "2") || strings.HasPrefix(v, "3") {
				n.Width = 160
			}
		case section == "VHT operation" && k == "center freq segment 2" && wide && v != "0":
			n.Width = 160
		}
	}
	security := parseIwScan(out)
	for i := range list {
		s := security[list[i].BSSID]
		list[i].Security, list[i].WPS = s.name(), "off"
		if s.WPS {
			list[i].WPS = "on"
		}
	}
	return list
}

type coreNetwork struct {
	SSID    string  `json:"ssid"`
	BSSID   string  `json:"bssid"`
	RSSI    float64 `json:"rssi"`
	Channel int     `json:"channel"`
	Width   int     `json:"width"` // CWChannelWidth
	Band    int     `json:"band"`  // CWChannelBand
}

func (c coreNetwork) network() Network {
	n := Network{SSID: c.SSID, BSSID: normMAC(c.BSSID), Signal: c.RSSI, Channel: c.Channel}
	if c.Width >= 1 && c.Width <= 4 {
		n.Width = 10 << c.Width // 20, 40, 80, 160
	}
	if c.Band >= 1 && c.Band <= 3 {
		n.Band = []string{"2.4 GHz", "5 GHz", "6 GHz"}[c.Band-1]
	}
	return n
}

// parseCoreWLAN adds what only CoreWLAN knows to the system_profiler result.
// macOS leaves the addresses empty without Location Services permission.
func parseCoreWLAN(out []byte, w *WiFiInfo) {
	var in struct {
		coreNetwork
		Scan []coreNetwork `json:"scan"`
	}
	if json.Unmarshal(out, &in) != nil {
		return
	}
	cur := in.network()
	if w.Current != nil {
		if cur.BSSID != "" {
			w.Current.BSSID = cur.BSSID
		}
		if cur.Width > 0 {
			w.Current.Width = cur.Width
		}
	}
	var seen []Network
	for _, s := range in.Scan {
		n := s.network()
		if n.BSSID == "" {
			continue
		}
		for _, old := range w.Nearby {
			if old.SSID == n.SSID && old.Channel == n.Channel {
				n.Security = old.Security
				break
			}
		}
		seen = append(seen, n)
	}
	if len(seen) > 0 {
		w.Nearby = seen
	}
}

// parseIpconfigBSSID reads "ipconfig getsummary <iface>".
func parseIpconfigBSSID(out string) string {
	for _, l := range strings.Split(out, "\n") {
		if k, v, ok := strings.Cut(l, " : "); ok && strings.TrimSpace(k) == "BSSID" {
			return normMAC(strings.TrimSpace(v))
		}
	}
	return ""
}
