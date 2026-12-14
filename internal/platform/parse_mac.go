package platform

import (
	"encoding/json"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

func parseRouteGet(s string) netip.Addr {
	for _, l := range strings.Split(s, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(l), "gateway:"); ok {
			a, _ := netip.ParseAddr(strings.TrimSpace(v))
			return a
		}
	}
	return netip.Addr{}
}

var reMedia = regexp.MustCompile(`\((\d+)(G?)[Bb]ase`)

// parseMediaSpeed reads the negotiated speed from "ifconfig <if>".
func parseMediaSpeed(s string) int {
	m := reMedia.FindStringSubmatch(s)
	if m == nil {
		return 0
	}
	v, _ := strconv.Atoi(m[1])
	if m[2] == "G" {
		v *= 1000
	}
	return v
}

// parseNetstatIB reads the link-layer row of "netstat -ibn -I <if>".
func parseNetstatIB(out, iface string) (Counters, error) {
	var head []string
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) == 0 {
			continue
		}
		if f[0] == "Name" {
			head = f
			continue
		}
		if f[0] != iface || !strings.Contains(l, "<Link#") {
			continue
		}
		// Columns are counted from the right because the MAC may be absent.
		get := func(col string) uint64 {
			for i, h := range head {
				if h == col {
					if j := len(f) - (len(head) - i); j >= 0 {
						v, _ := strconv.ParseUint(f[j], 10, 64)
						return v
					}
				}
			}
			return 0
		}
		return Counters{RxErrors: get("Ierrs"), TxErrors: get("Oerrs"), RxBytes: get("Ibytes"), TxBytes: get("Obytes")}, nil
	}
	return Counters{}, ErrUnsupported
}

type spNetwork struct {
	Name     string  `json:"_name"`
	Channel  string  `json:"spairport_network_channel"`
	Security string  `json:"spairport_security_mode"`
	Signal   string  `json:"spairport_signal_noise"`
	Rate     float64 `json:"spairport_network_rate"`
}

func (s spNetwork) network() Network {
	n := Network{SSID: s.Name, Rate: s.Rate, Signal: leadingFloat(s.Signal), Channel: int(leadingFloat(s.Channel)), Security: "open"}
	switch {
	case strings.Contains(s.Channel, "6GHz"):
		n.Band = "6 GHz"
	case strings.Contains(s.Channel, "5GHz"):
		n.Band = "5 GHz"
	case strings.Contains(s.Channel, "2GHz"):
		n.Band = "2.4 GHz"
	}
	for _, w := range []int{320, 160, 80, 40, 20} {
		if strings.Contains(s.Channel, strconv.Itoa(w)+"MHz") {
			n.Width = w
			break
		}
	}
	switch m := s.Security; {
	case strings.Contains(m, "wpa3"):
		n.Security = "wpa3"
	case strings.Contains(m, "wpa") && strings.Contains(m, "mixed"):
		n.Security = "wpa-mixed"
	case strings.Contains(m, "wpa2"):
		n.Security = "wpa2"
	case strings.Contains(m, "wpa"):
		n.Security = "wpa"
	case strings.Contains(m, "wep"):
		n.Security = "wep"
	}
	return n
}

// parseSystemProfiler reads "system_profiler SPAirPortDataType -json".
func parseSystemProfiler(out []byte, iface string) (WiFiInfo, error) {
	var d struct {
		Data []struct {
			Ifaces []struct {
				Name    string      `json:"_name"`
				Current *spNetwork  `json:"spairport_current_network_information"`
				Other   []spNetwork `json:"spairport_airport_other_local_wireless_networks"`
			} `json:"spairport_airport_interfaces"`
		} `json:"SPAirPortDataType"`
	}
	var w WiFiInfo
	if err := json.Unmarshal(out, &d); err != nil {
		return w, err
	}
	for _, e := range d.Data {
		for _, i := range e.Ifaces {
			if iface != "" && i.Name != iface {
				continue
			}
			if i.Current != nil {
				n := i.Current.network()
				w.Current = &n
				w.Nearby = append(w.Nearby, n)
			}
			for _, o := range i.Other {
				w.Nearby = append(w.Nearby, o.network())
			}
			return w, nil
		}
	}
	return w, ErrUnsupported
}
