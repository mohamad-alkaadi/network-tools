package probes

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"netpulse/internal/model"
	"netpulse/internal/platform"
)

// sameAir reports whether two networks compete for airtime.
func sameAir(a, b platform.Network) bool {
	if a.Band != b.Band || b.Channel == 0 {
		return false
	}
	if a.Band == "2.4 GHz" {
		d := a.Channel - b.Channel
		return d < 5 && d > -5
	}
	return a.Channel == b.Channel
}

func wifiProbe(ctx context.Context, r *run) (s model.Section) {
	w, err := platform.WiFi(ctx, r.iface.Name)
	if err != nil && w.Current == nil && len(w.Nearby) == 0 {
		s.Skip("Wi-Fi information is not available (no wireless adapter, missing tool or missing permission).")
		return
	}
	t := model.Table{Title: "Nearby access points", Columns: []string{"SSID", "BSSID", "Band", "Channel", "Width", "Signal", "Security", "WPS"}}
	for _, n := range w.Nearby {
		if n.SSID != "" {
			r.env.SSIDs = appendUnique(r.env.SSIDs, n.SSID)
		}
		width, signal := "-", "-"
		if n.Width > 0 {
			width = fmt.Sprintf("%d MHz", n.Width)
		}
		if n.Signal != 0 {
			signal = fmt.Sprintf("%.0f dBm", n.Signal)
		}
		t.Rows = append(t.Rows, []string{n.SSID, n.BSSID, n.Band, fmt.Sprint(n.Channel), width, signal, strings.ToUpper(n.Security), wpsCell(n.WPS)})
	}
	if c := w.Current; c != nil && r.wifi {
		if c.SSID != "" {
			r.env.SSIDs = appendUnique(r.env.SSIDs, c.SSID)
		}
		if c.Signal != 0 {
			s.Add("wifi.rssi", c.Signal, fmt.Sprintf("%.0f dBm", c.Signal))
		}
		if c.Band == "2.4 GHz" && c.Channel > 0 {
			token := "overlap"
			if c.Channel == 1 || c.Channel == 6 || c.Channel == 11 {
				token = "ok"
			}
			s.AddToken("wifi.channel", token, fmt.Sprintf("Channel %d", c.Channel))
		}
		congestion(&s, w)
		if c.Band != "2.4 GHz" && c.Width > 0 {
			s.Add("wifi.width", float64(c.Width), fmt.Sprintf("%d MHz", c.Width))
		}
		if c.Rate > 0 {
			s.Add("wifi.link_rate", c.Rate, fmt.Sprintf("%.0f Mbps", c.Rate))
		}
		securityAudit(&s, w)
		if c.BSSID == "" {
			s.Skip("The system withholds the access point's hardware address (on macOS, allow Location Services), so clinging to a weak access point could not be checked.")
		}
		if c.Signal < -67 && c.Signal != 0 && c.BSSID != "" {
			for _, o := range w.Nearby {
				if o.SSID == c.SSID && o.BSSID != c.BSSID && o.Signal > c.Signal+10 {
					s.Notes = append(s.Notes, "A much stronger access point of your own network is in range; this device is clinging to a weak one. Turn Wi-Fi off and on.")
					break
				}
			}
		}
	} else if !r.wifi {
		s.Skip("This computer is connected by cable. Use the room test on a Wi-Fi laptop to measure signal.")
	}
	if len(t.Rows) > 0 {
		s.Tables = append(s.Tables, t)
	}
	return
}

// congestion counts the other networks competing for the current channel.
func congestion(s *model.Section, w platform.WiFiInfo) {
	c := w.Current
	if c == nil || c.Channel <= 0 {
		return
	}
	// A working scan always lists at least our own access point.
	if len(w.Nearby) == 0 {
		s.Skip("Nearby networks could not be listed, so channel crowding is unknown.")
		return
	}
	n := 0
	for _, o := range w.Nearby {
		if o.BSSID != c.BSSID && o.SSID != c.SSID && sameAir(*c, o) {
			n++
		}
	}
	s.Add("wifi.congestion", float64(n), fmt.Sprintf("%d on channel %d", n, c.Channel))
}

var securityNames = map[string]string{
	"open": "Open (no password)", "wep": "WEP (broken)", "wpa": "WPA1 or TKIP (outdated)",
	"wpa-mixed": "WPA/WPA2 mixed (WPA1 still accepted)", "wpa2": "WPA2", "wpa3": "WPA3",
}

func wpsCell(v string) string {
	if v == "" {
		return "-"
	}
	return strings.ToUpper(v)
}

// securityAudit grades the protection of the network this computer uses.
// Neighbours' networks are listed but never graded.
func securityAudit(s *model.Section, w platform.WiFiInfo) {
	c := w.Current
	if c == nil {
		return
	}
	if c.Security != "" {
		s.AddToken("wifi.encryption", c.Security, securityNames[c.Security])
	}
	// One router may offer WPS on only one of its radios.
	state := c.WPS
	for _, n := range w.Nearby {
		if c.SSID != "" && n.SSID == c.SSID && n.WPS == "on" {
			state = "on"
		}
	}
	switch state {
	case "on":
		s.AddToken("wifi.wps", "on", "Enabled")
	case "off":
		s.AddToken("wifi.wps", "off", "Not advertised")
	default:
		s.Skip("WPS (Wi-Fi Protected Setup) could not be read on this computer. Check that it is off in your router's wireless settings.")
	}
}

func appendUnique(s []string, v string) []string {
	if slices.Contains(s, v) {
		return s
	}
	return append(s, v)
}

// MeasureRoom records signal, link rate and router latency from this computer.
func MeasureRoom(ctx context.Context, room string) model.RoomTest {
	t := model.RoomTest{Time: time.Now(), Room: room, Source: "this computer"}
	if f, err := platform.ActiveInterface(); err == nil && platform.IsWiFi(ctx, f.Name) {
		if w, _ := platform.WiFi(ctx, f.Name); w.Current != nil {
			t.RSSI, t.Link = w.Current.Signal, w.Current.Rate
		}
	}
	if gw, err := platform.Gateway(ctx); err == nil {
		st, _ := pingSeries(ctx, gw, 10, 100*time.Millisecond, 80)
		t.Ping, t.Loss = st.Median, st.Loss
	}
	return t
}
