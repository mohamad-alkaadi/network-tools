package platform

import (
	"net/netip"
	"strconv"
	"strings"
)

// parseRoutePrint reads the IPv4 default route from Windows "route print".
func parseRoutePrint(s string) netip.Addr {
	best, metric := netip.Addr{}, 1<<30
	for _, l := range strings.Split(s, "\n") {
		f := strings.Fields(l)
		if len(f) != 5 || f[0] != "0.0.0.0" || f[1] != "0.0.0.0" {
			continue
		}
		gw, err := netip.ParseAddr(f[2])
		m, _ := strconv.Atoi(f[4])
		if err == nil && m < metric {
			best, metric = gw, m
		}
	}
	return best
}

func winSecurity(auth, cipher string) string {
	a, c := strings.ToUpper(auth), strings.ToUpper(cipher)
	switch {
	case strings.Contains(a, "WPA3"):
		return "wpa3"
	case strings.Contains(c, "WEP"):
		return "wep"
	case strings.Contains(a, "WPA2") && !strings.Contains(c, "TKIP"):
		return "wpa2"
	case strings.Contains(a, "WPA"):
		return "wpa"
	}
	return "open"
}

func netshLine(l string) (key, val string, ok bool) {
	k, v, ok := strings.Cut(l, ":")
	return strings.ToLower(strings.TrimSpace(k)), strings.TrimSpace(v), ok
}

func netshSet(n *Network, k, v string) {
	switch {
	case strings.HasSuffix(v, "%"):
		n.Signal = leadingFloat(v)/2 - 100
	case k == "channel" || k == "kanal" || k == "canal":
		n.Channel = int(leadingFloat(v))
		switch {
		case n.Band != "":
		case n.Channel <= 14:
			n.Band = "2.4 GHz"
		default:
			n.Band = "5 GHz"
		}
	case k == "band" || k == "bande" || k == "banda":
		n.Band = strings.Replace(v, ",", ".", 1)
	}
}

// parseNetsh combines "netsh wlan show interfaces" and "... networks mode=bssid".
func parseNetsh(iface, networks string) WiFiInfo {
	var w WiFiInfo
	cur := Network{}
	var auth, cipher string
	rates := 0
	for _, l := range strings.Split(iface, "\n") {
		k, v, ok := netshLine(l)
		if !ok {
			continue
		}
		switch {
		case k == "ssid":
			cur.SSID = v
		case strings.HasSuffix(k, "bssid"):
			cur.BSSID = strings.ToLower(v)
		case strings.HasPrefix(k, "authenti") || strings.HasPrefix(k, "autenti"):
			auth = v
		case strings.HasPrefix(v, "CCMP") || strings.HasPrefix(v, "TKIP") || strings.HasPrefix(v, "GCMP") || v == "WEP":
			cipher = v
		case strings.Contains(k, "(mb"):
			// Receive is listed before transmit; keep the transmit rate.
			if rates++; rates <= 2 {
				cur.Rate = leadingFloat(v)
			}
		default:
			netshSet(&cur, k, v)
		}
	}
	if cur.SSID != "" {
		cur.Security = winSecurity(auth, cipher)
		w.Current = &cur
	}
	var ssid string
	auth, cipher = "", ""
	for _, l := range strings.Split(networks, "\n") {
		k, v, ok := netshLine(l)
		if !ok {
			continue
		}
		switch {
		case strings.HasPrefix(k, "ssid "):
			ssid, auth, cipher = v, "", ""
		case strings.HasPrefix(k, "authenti") || strings.HasPrefix(k, "autenti"):
			auth = v
		case strings.HasPrefix(v, "CCMP") || strings.HasPrefix(v, "TKIP") || strings.HasPrefix(v, "GCMP") || v == "WEP":
			cipher = v
		case strings.HasPrefix(k, "bssid "):
			w.Nearby = append(w.Nearby, Network{SSID: ssid, BSSID: strings.ToLower(v), Security: winSecurity(auth, cipher)})
		default:
			if n := len(w.Nearby); n > 0 {
				netshSet(&w.Nearby[n-1], k, v)
			}
		}
	}
	return w
}
