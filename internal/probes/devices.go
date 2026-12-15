package probes

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"netpulse/internal/model"
	"netpulse/internal/platform"
)

func (r *run) kind(h *Host) string {
	has := func(s ...string) bool {
		for _, v := range s {
			for _, x := range h.Services {
				if x == v {
					return true
				}
			}
		}
		return false
	}
	switch {
	case h.IP == r.gw:
		return "Router"
	case h.IP.String() == r.iface.IP:
		return "This computer (" + r.env.LinkType + ")"
	case has("_ipp", "_ipps", "_printer", "_pdl-datastream"):
		return "Printer"
	case has("_airplay", "_googlecast"):
		return "TV / speaker"
	case has("_hap"):
		return "Smart home"
	case has("_smb", "_ssh"):
		return "Computer / server"
	}
	return "Device"
}

// wanRates samples the router's traffic counters over d, in Mbps.
func wanRates(ctx context.Context, g *igd, d time.Duration) (down, up float64, err error) {
	if g == nil {
		return 0, 0, errors.New("the router does not offer UPnP traffic counters")
	}
	rx, tx, err := g.totals(ctx)
	if err != nil {
		return 0, 0, err
	}
	start := time.Now()
	sleep(ctx, d)
	rx2, tx2, err := g.totals(ctx)
	if err != nil {
		return 0, 0, err
	}
	secs := time.Since(start).Seconds()
	// 32-bit counters wrap; unsigned subtraction handles one wrap.
	return float64(uint32(rx2-rx)) * 8 / secs / 1e6, float64(uint32(tx2-tx)) * 8 / secs / 1e6, nil
}

func devicesProbe(ctx context.Context, r *run) (s model.Section) {
	hosts := r.devices(ctx)
	speeds := map[string]model.DeviceSpeed{}
	for _, d := range r.Speeds {
		speeds[d.IP] = d
	}
	t := model.Table{Title: "Devices on your network", Columns: []string{"IP", "Name", "Vendor", "MAC", "Type", "Down Mbps", "Up Mbps"}}
	for _, h := range hosts {
		down, up := "-", "-"
		if d, ok := speeds[h.IP.String()]; ok {
			down, up = fmt.Sprintf("%.0f", d.LANDown), fmt.Sprintf("%.0f", d.LANUp)
		}
		t.Rows = append(t.Rows, []string{h.IP.String(), h.Name, h.Vendor, h.MAC, r.kind(h), down, up})
	}
	s.Add("devices.count", float64(len(hosts)), fmt.Sprint(len(hosts)))
	s.Tables = append(s.Tables, t)
	r.router(ctx).addDevices(&s)
	if !r.LANScan {
		s.Skip("Active network sweep is turned off, so idle devices may be missing.")
	}
	if down, up, err := wanRates(ctx, r.gateway(ctx), 2*time.Second); err == nil {
		s.Add("devices.wan_down", down, fmt.Sprintf("%.1f Mbps", down))
		s.Add("devices.wan_up", up, fmt.Sprintf("%.1f Mbps", up))
	} else {
		s.Skip("Internet traffic right now is unknown: " + err.Error() + ".")
	}
	s.Notes = append(s.Notes, "Down/Up are measured when a device runs the speed page. Most home routers do not share per-device traffic without a login.")
	return
}

// Hog is the result of the opt-in bandwidth check.
type Hog struct {
	RouterDown, RouterUp float64 // whole household, Mbps
	ThisDown, ThisUp     float64 // this computer
	Verdict              string
}

// FindHog compares the router's traffic with this computer's own. Other
// devices' traffic is not visible individually without router support.
func FindHog(ctx context.Context) (Hog, error) {
	r := &run{}
	if gw, err := platform.Gateway(ctx); err == nil {
		r.gw = gw
	}
	g := r.gateway(ctx)
	if g == nil {
		return Hog{}, errors.New("your router does not offer UPnP traffic counters, so usage cannot be attributed. Pause devices one at a time and re-run the speed test")
	}
	f, err := platform.ActiveInterface()
	if err != nil {
		return Hog{}, err
	}
	a, errA := platform.NICCounters(ctx, f.Name)
	start := time.Now()
	var h Hog
	h.RouterDown, h.RouterUp, err = wanRates(ctx, g, 6*time.Second)
	if err != nil {
		return Hog{}, err
	}
	b, errB := platform.NICCounters(ctx, f.Name)
	if errA == nil && errB == nil {
		secs := time.Since(start).Seconds()
		h.ThisDown, h.ThisUp = float64(b.RxBytes-a.RxBytes)*8/secs/1e6, float64(b.TxBytes-a.TxBytes)*8/secs/1e6
	}
	var parts []string
	for _, d := range []struct {
		name        string
		total, mine float64
	}{{"download", h.RouterDown, h.ThisDown}, {"upload", h.RouterUp, h.ThisUp}} {
		switch {
		case d.total < 2:
			parts = append(parts, "The internet "+d.name+" is quiet.")
		case d.mine > d.total*0.5:
			parts = append(parts, fmt.Sprintf("This computer (%s) is using most of the %s.", f.IP, d.name))
		default:
			parts = append(parts, fmt.Sprintf("Another device is using about %.0f Mbps of %s.", d.total-d.mine, d.name))
		}
	}
	if ip, v := r.router(ctx).busiest(); v.Rx+v.Tx >= 1 {
		parts = append(parts, fmt.Sprintf("The router counts %s as busiest: %.1f Mbps received and %.1f Mbps sent.", ip, v.Rx, v.Tx))
	}
	h.Verdict = strings.Join(parts, " ")
	return h, nil
}
