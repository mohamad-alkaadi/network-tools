package probes

// Optional router telemetry over UPnP IGD and TR-064. Only unauthenticated
// "Get" actions are sent; anything the router will not tell a stranger is
// simply left out. Requests use localClient (2 s timeout) and every XML reply
// is capped at 64 KB.

import (
	"context"
	"encoding/xml"
	"fmt"
	"math"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"netpulse/internal/model"
)

const (
	maxRouterXML  = 64 << 10
	maxRouterTime = 8 * time.Second // for one router, however slow it is
	maxRouterHost = 128
)

type hostBytes struct{ Rx, Tx uint64 }

// routerInfo is what the router volunteers. Zero values mean "not reported".
type routerInfo struct {
	LinkStatus     string
	DSL            bool    // the router reports a DSL line in sync
	MaxDown, MaxUp float64 // Mbps the line or WAN port can carry
	CurDown, CurUp float64 // current DSL sync, Mbps
	Uptime         time.Duration
	Rx, Tx         uint64
	HaveTotals     bool
	Wide           bool // totals are 64-bit and do not wrap at 4.3 GB
	Hosts          map[string]hostBytes
	Rates          map[string]hostRate // per device, over a short poll
	hostsService   service
}

// hostRate is a device's traffic as the router counted it, in Mbps.
type hostRate struct{ Rx, Tx float64 }

// pollGap separates the two readings of the per-device counters.
const pollGap = 2 * time.Second

func (ri routerInfo) found() bool {
	return ri.LinkStatus != "" || ri.MaxDown > 0 || ri.CurDown > 0 || ri.Uptime > 0 || ri.HaveTotals || len(ri.Hosts) > 0
}

type service struct{ control, typ string }

// services indexes a device tree by short service name, such as "Hosts".
func (d upnpDevice) services(base *url.URL, out map[string]service) {
	for _, s := range d.Services {
		u, err := base.Parse(s.Control)
		if err != nil || u.Scheme != base.Scheme || u.Host != base.Host { // control must stay on the router
			continue
		}
		parts := strings.Split(s.Type, ":") // urn:vendor:service:Name:1
		if len(parts) < 2 {
			continue
		}
		if name := parts[len(parts)-2]; out[name].control == "" {
			out[name] = service{u.String(), s.Type}
		}
	}
	for _, c := range d.Devices {
		c.services(base, out)
	}
}

// readRouter asks each device description for whatever it offers.
func readRouter(ctx context.Context, descriptions []*url.URL) (ri routerInfo) {
	ctx, cancel := context.WithTimeout(ctx, maxRouterTime)
	defer cancel()
	found := map[string]service{}
	for _, u := range descriptions {
		res, body, err := get(ctx, localClient, u.String(), maxRouterXML)
		if err != nil || res.StatusCode != 200 {
			continue
		}
		var root struct {
			Device upnpDevice `xml:"device"`
		}
		if xml.Unmarshal(body, &root) == nil {
			root.Device.services(u, found)
		}
	}
	// ask returns nil when the service is missing or wants a login.
	ask := func(name, action, args string) map[string]string {
		s := found[name]
		m, err := soap(ctx, s.control, s.typ, action, args)
		if err != nil {
			return nil
		}
		return m
	}
	number := func(m map[string]string, key string) uint64 {
		n, _ := strconv.ParseUint(strings.TrimSpace(m[key]), 10, 64)
		return n
	}

	link := ask("WANCommonInterfaceConfig", "GetCommonLinkProperties", "")
	if v := strings.TrimSpace(link["NewPhysicalLinkStatus"]); v == "Up" || v == "Down" || v == "Initializing" {
		ri.LinkStatus = v
	}
	ri.MaxDown = float64(number(link, "NewLayer1DownstreamMaxBitRate")) / 1e6
	ri.MaxUp = float64(number(link, "NewLayer1UpstreamMaxBitRate")) / 1e6

	if dsl := ask("WANDSLInterfaceConfig", "GetInfo", ""); number(dsl, "NewDownstreamCurrRate") > 0 { // kbit/s
		ri.DSL = true
		ri.CurDown = float64(number(dsl, "NewDownstreamCurrRate")) / 1000
		ri.CurUp = float64(number(dsl, "NewUpstreamCurrRate")) / 1000
		if v := number(dsl, "NewDownstreamMaxRate"); v > 0 {
			ri.MaxDown, ri.MaxUp = float64(v)/1000, float64(number(dsl, "NewUpstreamMaxRate"))/1000
		}
	}

	up := number(ask("DeviceInfo", "GetInfo", ""), "NewUpTime")
	for _, name := range []string{"WANIPConnection", "WANPPPConnection"} {
		if up == 0 {
			up = number(ask(name, "GetStatusInfo", ""), "NewUptime")
		}
	}
	ri.Uptime = time.Duration(min(up, 1<<31)) * time.Second

	addon := ask("WANCommonInterfaceConfig", "GetAddonInfos", "")
	if rx, tx := number(addon, "NewX_AVM_DE_TotalBytesReceived64"), number(addon, "NewX_AVM_DE_TotalBytesSent64"); rx > 0 || tx > 0 {
		ri.Rx, ri.Tx, ri.HaveTotals, ri.Wide = rx, tx, true, true
	} else {
		rm := ask("WANCommonInterfaceConfig", "GetTotalBytesReceived", "")
		tm := ask("WANCommonInterfaceConfig", "GetTotalBytesSent", "")
		ri.Rx, ri.Tx = number(rm, "NewTotalBytesReceived"), number(tm, "NewTotalBytesSent")
		ri.HaveTotals = rm != nil && tm != nil && (ri.Rx > 0 || ri.Tx > 0)
	}

	ri.hostsService = found["Hosts"]
	ri.Hosts = readHosts(ctx, ri.hostsService)
	return ri
}

// readHosts returns the per-device byte counters, a vendor extension that few
// routers have.
func readHosts(ctx context.Context, svc service) (hosts map[string]hostBytes) {
	ask := func(action, args string) map[string]string {
		m, err := soap(ctx, svc.control, svc.typ, action, args)
		if err != nil {
			return nil
		}
		return m
	}
	number := func(m map[string]string, key string) uint64 {
		n, _ := strconv.ParseUint(strings.TrimSpace(m[key]), 10, 64)
		return n
	}
	count := number(ask("GetHostNumberOfEntries", ""), "NewHostNumberOfEntries")
	for i := range min(count, maxRouterHost) {
		m := ask("GetGenericHostEntry", "<NewIndex>"+strconv.FormatUint(i, 10)+"</NewIndex>")
		var b hostBytes
		exposed := false
		for k := range m {
			switch {
			case strings.HasSuffix(k, "BytesReceived"):
				b.Rx, exposed = number(m, k), true
			case strings.HasSuffix(k, "BytesSent"):
				b.Tx, exposed = number(m, k), true
			}
		}
		if !exposed {
			break // this router does not count per device
		}
		if ip, err := netip.ParseAddr(strings.TrimSpace(m["NewIPAddress"])); err == nil {
			if hosts == nil {
				hosts = map[string]hostBytes{}
			}
			hosts[ip.String()] = b
		}
	}
	return hosts
}

// hostRates turns two readings secs apart into Mbps. A counter that went back
// is a wrapped 32-bit one, or else was reset and says nothing.
func hostRates(before, after map[string]hostBytes, secs float64) map[string]hostRate {
	delta := func(a, b uint64) (float64, bool) {
		if b < a && a > math.MaxUint32 {
			return 0, false
		}
		d := b - a
		if b < a {
			d = uint64(uint32(b) - uint32(a))
		}
		return float64(d) * 8 / secs / 1e6, true
	}
	out := map[string]hostRate{}
	for ip, now := range after {
		old, ok := before[ip]
		if !ok {
			continue
		}
		rx, okRx := delta(old.Rx, now.Rx)
		tx, okTx := delta(old.Tx, now.Tx)
		if okRx && okTx {
			out[ip] = hostRate{rx, tx}
		}
	}
	return out
}

// pollHosts reads the counters again after gap, if the router has any.
func (ri *routerInfo) pollHosts(ctx context.Context, gap time.Duration) {
	if len(ri.Hosts) == 0 || !sleep(ctx, gap) {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, maxRouterTime)
	defer cancel()
	start := time.Now()
	again := readHosts(ctx, ri.hostsService)
	// The time between the two readings, including fetching the second.
	ri.Rates = hostRates(ri.Hosts, again, (gap + time.Since(start)/2).Seconds())
}

// router finds and reads the home router once per scan.
func (r *run) router(ctx context.Context) routerInfo {
	r.routerOnce.Do(func() {
		var urls []*url.URL
		r.gateway(ctx) // records the IGD description
		if r.igdURL != nil {
			urls = append(urls, r.igdURL)
		}
		for _, rep := range ssdpSearch(ctx, "urn:dslforum-org:device:InternetGatewayDevice:1", 1500*time.Millisecond) {
			if u := locationOn(rep); u != nil && (!r.gw.IsValid() || rep.From == r.gw) {
				urls = append(urls, u)
				break
			}
		}
		r.telemetry = readRouter(ctx, urls)
		r.telemetry.pollHosts(ctx, pollGap)
	})
	return r.telemetry
}

func byteSize(n uint64) string {
	if n >= 1e9 {
		return fmt.Sprintf("%.2f GB", float64(n)/1e9)
	}
	return fmt.Sprintf("%.1f MB", float64(n)/1e6)
}

func (ri routerInfo) addTotals(s *model.Section, prefix string) {
	if !ri.HaveTotals {
		return
	}
	for _, v := range []struct {
		id, label string
		n         uint64
	}{{"total_down", "Total downloaded (router counter)", ri.Rx}, {"total_up", "Total uploaded (router counter)", ri.Tx}} {
		s.Metrics = append(s.Metrics, model.Metric{ID: prefix + v.id, Label: v.label, Value: float64(v.n), Display: byteSize(v.n)})
	}
	if !ri.Wide {
		s.Notes = append(s.Notes, "This router's traffic totals start again from zero after about 4.3 GB.")
	}
}

// addWAN reports the line as the router sees it. online is whether this
// computer reached the internet.
func (ri routerInfo) addWAN(s *model.Section, online bool) {
	switch {
	case ri.LinkStatus == "Down" && online:
		s.Notes = append(s.Notes, "The router says its internet line is down, but the internet answers, so that reading was ignored.")
	case ri.LinkStatus == "Up" || ri.LinkStatus == "Down":
		s.AddToken("wan.link_status", strings.ToLower(ri.LinkStatus), ri.LinkStatus)
	}
	for _, v := range []struct {
		id, label string
		mbps      float64
	}{
		{"wan.sync_down", "Line sync speed, download", ri.CurDown}, {"wan.sync_up", "Line sync speed, upload", ri.CurUp},
		{"wan.max_down", "Line maximum, download", ri.MaxDown}, {"wan.max_up", "Line maximum, upload", ri.MaxUp},
	} {
		if v.mbps > 0 {
			s.Metrics = append(s.Metrics, model.Metric{ID: v.id, Label: v.label, Value: v.mbps, Display: fmt.Sprintf("%.0f Mbps", v.mbps)})
		}
	}
	if ri.Uptime > 0 {
		d := ri.Uptime.Hours() / 24
		s.Add("wan.router_uptime", d, fmt.Sprintf("%.1f days", d))
	}
	ri.addTotals(s, "wan.")
}

// addDevices adds household totals, and per-device columns when there are any.
func (ri routerInfo) addDevices(s *model.Section) {
	ri.addTotals(s, "devices.")
	if len(ri.Hosts) == 0 || len(s.Tables) == 0 {
		return
	}
	t := &s.Tables[0] // the device list; its first column is the IP address
	t.Columns = append(slices.Clip(t.Columns), "Router: received", "Router: sent")
	for i, row := range t.Rows {
		rx, tx := "-", "-"
		if b, ok := ri.Hosts[row[0]]; ok {
			rx, tx = byteSize(b.Rx), byteSize(b.Tx)
		}
		t.Rows[i] = append(row, rx, tx)
	}
	if len(ri.Rates) == 0 {
		return
	}
	t.Columns = append(t.Columns, "Router: receiving now", "Router: sending now")
	for i, row := range t.Rows {
		rx, tx := "-", "-"
		if v, ok := ri.Rates[row[0]]; ok {
			rx, tx = fmt.Sprintf("%.1f Mbps", v.Rx), fmt.Sprintf("%.1f Mbps", v.Tx)
		}
		t.Rows[i] = append(row, rx, tx)
	}
}

// busiest is the device moving the most right now.
func (ri routerInfo) busiest() (ip string, rate hostRate) {
	for k, v := range ri.Rates {
		if total := v.Rx + v.Tx; total > rate.Rx+rate.Tx || (total == rate.Rx+rate.Tx && k < ip) {
			ip, rate = k, v
		}
	}
	return ip, rate
}
