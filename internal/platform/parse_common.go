package platform

import (
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

var (
	rePingIP   = regexp.MustCompile(`(\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){2,7})`)
	rePingTime = regexp.MustCompile(`[=<]\s*(\d+(?:[.,]\d+)?)\s*ms`)
	reMAC      = regexp.MustCompile(`^[0-9a-fA-F]{1,2}([:-][0-9a-fA-F]{1,2}){5}$`)
)

// parsePing reads single-packet ping output from Linux, macOS or Windows in any
// language: a reply line carries the responder's address; timing means success.
func parsePing(out, target string) PingReply {
	var r PingReply
	lines := strings.Split(strings.ReplaceAll(out, "\r", ""), "\n")
	header := true
	for _, l := range lines {
		low := strings.ToLower(l)
		if strings.TrimSpace(l) == "" {
			if header {
				continue
			}
			break // statistics follow
		}
		if strings.Contains(low, "message too long") || strings.Contains(low, "frag needed") ||
			strings.Contains(low, "fragment") || strings.Contains(low, "fragmentiert") || strings.Contains(low, "too big") {
			return PingReply{TooBig: true}
		}
		if strings.Contains(low, "unreachable") || strings.Contains(low, "nicht erreichbar") ||
			strings.Contains(low, "inaccessible") || strings.Contains(low, "inaccesible") {
			return PingReply{}
		}
		if header {
			header = false // "PING x ..." / "Pinging x with ..."
			continue
		}
		if strings.HasPrefix(l, "---") {
			break
		}
		ip := rePingIP.FindString(l)
		if !strings.HasSuffix(ip, "::") {
			ip = strings.TrimSuffix(ip, ":") // the punctuation after an IPv6 address
		}
		from, err := netip.ParseAddr(ip)
		if err != nil {
			continue
		}
		r.From = from
		if m := rePingTime.FindStringSubmatch(l); m != nil {
			r.RTT, _ = strconv.ParseFloat(strings.Replace(m[1], ",", ".", 1), 64)
			r.OK = true
		} else if ip != target {
			r.Hop = true
		}
		break
	}
	if !r.OK && !r.Hop {
		return PingReply{}
	}
	return r
}

func normMAC(s string) string {
	if !reMAC.MatchString(s) {
		return ""
	}
	p := strings.FieldsFunc(strings.ToLower(s), func(r rune) bool { return r == ':' || r == '-' })
	for i := range p {
		if len(p[i]) == 1 {
			p[i] = "0" + p[i]
		}
	}
	return strings.Join(p, ":")
}

// neighbor validates one ARP entry, dropping broadcast and multicast.
func neighbor(ip, mac string) (Neighbor, bool) {
	a, err := netip.ParseAddr(ip)
	m := normMAC(mac)
	if err != nil || m == "" || a.IsMulticast() || m == "ff:ff:ff:ff:ff:ff" || m == "00:00:00:00:00:00" {
		return Neighbor{}, false
	}
	return Neighbor{IP: a.String(), MAC: m}, true
}

// parseARPa reads "arp -a" output from macOS and Windows.
func parseARPa(out string) []Neighbor {
	var res []Neighbor
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		var ip, mac string
		switch {
		case len(f) >= 4 && f[2] == "at":
			ip, mac = strings.Trim(f[1], "()"), f[3]
		case len(f) >= 2:
			ip, mac = f[0], f[1]
		}
		if n, ok := neighbor(ip, mac); ok {
			res = append(res, n)
		}
	}
	return res
}

func band(freqMHz float64) string {
	switch {
	case freqMHz >= 5925:
		return "6 GHz"
	case freqMHz >= 4900:
		return "5 GHz"
	case freqMHz >= 2400:
		return "2.4 GHz"
	}
	return ""
}

func channelOf(freqMHz float64) int {
	switch f := int(freqMHz); {
	case f == 2484:
		return 14
	case f >= 2412 && f < 2484:
		return (f - 2407) / 5
	case f >= 5955:
		return (f - 5950) / 5
	case f >= 5000:
		return (f - 5000) / 5
	}
	return 0
}

func leadingFloat(s string) float64 {
	f := strings.Fields(strings.TrimSpace(s))
	if len(f) == 0 {
		return 0
	}
	v, _ := strconv.ParseFloat(strings.Replace(strings.TrimRight(f[0], "%"), ",", ".", 1), 64)
	return v
}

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
