package platform

import (
	"encoding/binary"
	"net/netip"
	"strconv"
	"strings"
)

// parseProcRoute returns the lowest-metric default gateway from /proc/net/route.
func parseProcRoute(s string) netip.Addr {
	best, metric := netip.Addr{}, int64(1<<62)
	for _, l := range strings.Split(s, "\n") {
		f := strings.Fields(l)
		if len(f) < 8 || f[1] != "00000000" {
			continue
		}
		v, err1 := strconv.ParseUint(f[2], 16, 32)
		m, err2 := strconv.ParseInt(f[6], 10, 64)
		if err1 != nil || err2 != nil || v == 0 || m >= metric {
			continue
		}
		var b [4]byte
		binary.LittleEndian.PutUint32(b[:], uint32(v))
		best, metric = netip.AddrFrom4(b), m
	}
	return best
}

func parseProcARP(s string) []Neighbor {
	var res []Neighbor
	for _, l := range strings.Split(s, "\n") {
		if f := strings.Fields(l); len(f) >= 4 && f[2] != "0x0" {
			if n, ok := neighbor(f[0], f[3]); ok {
				res = append(res, n)
			}
		}
	}
	return res
}

// nmcliFields splits terse nmcli output, where ':' inside a value is escaped.
func nmcliFields(l string) []string {
	var f []string
	var b strings.Builder
	for i := 0; i < len(l); i++ {
		switch {
		case l[i] == '\\' && i+1 < len(l):
			i++
			b.WriteByte(l[i])
		case l[i] == ':':
			f = append(f, b.String())
			b.Reset()
		default:
			b.WriteByte(l[i])
		}
	}
	return append(f, b.String())
}

// Field order for parseNmcli.
const nmcliColumns = "IN-USE,BSSID,SSID,CHAN,FREQ,RATE,SIGNAL,SECURITY,WPA-FLAGS,RSN-FLAGS,BANDWIDTH,DEVICE"

func parseNmcli(out, device string) WiFiInfo {
	var w WiFiInfo
	for _, l := range strings.Split(out, "\n") {
		f := nmcliFields(l)
		if len(f) < 12 || (device != "" && f[11] != device) {
			continue
		}
		freq := leadingFloat(f[4])
		n := Network{BSSID: strings.ToLower(f[1]), SSID: f[2], Channel: int(leadingFloat(f[3])), Band: band(freq),
			Width: int(leadingFloat(f[10])), Signal: leadingFloat(f[6])/2 - 100, Security: "open"}
		sec := f[7]
		switch {
		case strings.Contains(sec, "WPA3"):
			n.Security = "wpa3"
		case strings.Contains(sec, "WPA2") && strings.Contains(f[9], "pair_ccmp"):
			n.Security = "wpa2"
			if strings.Contains(sec, "WPA1") {
				n.Security = "wpa-mixed"
			}
		case strings.Contains(sec, "WPA"):
			n.Security = "wpa" // WPA1 or TKIP only
		case strings.Contains(sec, "WEP"):
			n.Security = "wep"
		}
		w.Nearby = append(w.Nearby, n)
		if f[0] == "*" {
			c := n
			w.Current = &c
		}
	}
	return w
}

// parseIwLink refines the current network with the precise values from iw.
func parseIwLink(out string, n *Network) {
	for _, l := range strings.Split(out, "\n") {
		if rest, ok := strings.CutPrefix(l, "Connected to "); ok {
			mac, _, _ := strings.Cut(rest, " ")
			n.BSSID = strings.ToLower(mac)
			continue
		}
		k, v, ok := strings.Cut(strings.TrimSpace(l), ":")
		if !ok {
			continue
		}
		switch k {
		case "SSID":
			n.SSID = strings.TrimSpace(v)
		case "signal":
			n.Signal = leadingFloat(v)
		case "freq":
			f := leadingFloat(v)
			n.Channel, n.Band = channelOf(f), band(f)
		case "tx bitrate":
			n.Rate = leadingFloat(v)
			for _, w := range []int{320, 160, 80, 40} {
				if strings.Contains(v, strconv.Itoa(w)+"MHz") {
					n.Width = w
					break
				}
			}
		}
	}
}
