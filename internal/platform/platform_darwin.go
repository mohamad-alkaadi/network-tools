package platform

import (
	"context"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"
)

// Gateway returns the default IPv4 gateway.
func Gateway(ctx context.Context) (netip.Addr, error) {
	out, err := run(ctx, 5*time.Second, "route", "-n", "get", "default")
	if err != nil {
		return netip.Addr{}, err
	}
	if a := parseRouteGet(out); a.IsValid() {
		return a, nil
	}
	return netip.Addr{}, ErrUnsupported
}

// IsWiFi reports whether iface is the wireless hardware port.
func IsWiFi(ctx context.Context, iface string) bool {
	out, err := run(ctx, 5*time.Second, "networksetup", "-listallhardwareports")
	if err != nil {
		return false
	}
	port := ""
	for _, l := range strings.Split(out, "\n") {
		if v, ok := strings.CutPrefix(l, "Hardware Port: "); ok {
			port = v
		}
		if v, ok := strings.CutPrefix(l, "Device: "); ok && v == iface {
			return port == "Wi-Fi" || port == "AirPort"
		}
	}
	return false
}

// LinkSpeed returns the negotiated wired speed in Mbps.
func LinkSpeed(ctx context.Context, iface string) (int, error) {
	out, err := run(ctx, 5*time.Second, "ifconfig", iface)
	if err != nil {
		return 0, err
	}
	if v := parseMediaSpeed(out); v > 0 {
		return v, nil
	}
	return 0, ErrUnsupported
}

// NICCounters returns cumulative interface statistics.
func NICCounters(ctx context.Context, iface string) (Counters, error) {
	out, err := run(ctx, 5*time.Second, "netstat", "-ibn", "-I", iface)
	if err != nil {
		return Counters{}, err
	}
	return parseNetstatIB(out, iface)
}

// ARPTable returns known neighbours.
func ARPTable(ctx context.Context) ([]Neighbor, error) {
	out, err := run(ctx, 10*time.Second, "arp", "-an")
	return parseARPa(out), err
}

// WiFi reads system_profiler, which needs no root (macOS may redact SSIDs).
func WiFi(ctx context.Context, iface string) (WiFiInfo, error) {
	out, err := run(ctx, 30*time.Second, "system_profiler", "SPAirPortDataType", "-json")
	if err != nil {
		return WiFiInfo{}, err
	}
	wireless := IsWiFi(ctx, iface)
	if !wireless {
		iface = ""
	}
	w, err := parseSystemProfiler([]byte(out), iface)
	if err != nil || !wireless {
		return w, err
	}
	// system_profiler leaves out the access point's address. CoreWLAN, reached
	// through the system's script bridge, has it and the channel width.
	if core, e := run(ctx, 10*time.Second, "osascript", "-l", "JavaScript", "-e", coreWLANScript, iface); e == nil {
		parseCoreWLAN([]byte(core), &w)
	}
	if w.Current != nil && w.Current.BSSID == "" {
		if sum, e := run(ctx, 5*time.Second, "ipconfig", "getsummary", iface); e == nil {
			w.Current.BSSID = parseIpconfigBSSID(sum)
		}
	}
	return w, nil
}

// The script is constant; the interface arrives as an argument.
const coreWLANScript = `ObjC.import('CoreWLAN');
function run(argv) {
  const text = (v) => { const s = ObjC.unwrap(v); return s ? String(s) : ''; };
  const net = (n) => {
    const c = n.wlanChannel;
    return { ssid: text(n.ssid), bssid: text(n.bssid), rssi: Number(n.rssiValue),
      channel: Number(c.channelNumber), width: Number(c.channelWidth), band: Number(c.channelBand) };
  };
  const i = $.CWWiFiClient.sharedWiFiClient.interfaceWithName(argv[0]);
  const out = net(i);
  out.scan = [];
  const seen = i.cachedScanResults.allObjects;
  for (let k = 0; k < Math.min(Number(seen.count), 64); k++) out.scan.push(net(seen.objectAtIndex(k)));
  return JSON.stringify(out);
}`

func pingCommand(host netip.Addr, o PingOptions) (string, []string) {
	name, a := "ping", []string{"-n", "-c", "1"}
	if host.Is6() {
		if o.TTL > 0 {
			a = append(a, "-h", strconv.Itoa(o.TTL))
		}
		if o.DontFragment {
			a = append(a, "-m", "-D")
		}
		if o.Size > 0 {
			a = append(a, "-s", strconv.Itoa(o.Size))
		}
		return "ping6", append(a, host.String())
	}
	a = append(a, "-W", "1000")
	if o.TTL > 0 {
		a = append(a, "-m", strconv.Itoa(o.TTL))
	}
	if o.DontFragment {
		a = append(a, "-D")
	}
	if o.Size > 0 {
		a = append(a, "-s", strconv.Itoa(o.Size))
	}
	return name, append(a, host.String())
}

// OpenBrowser opens url in the desktop browser.
func OpenBrowser(url string) error {
	_, err := run(context.Background(), 10*time.Second, "open", url)
	return err
}

// Privileged reports whether the process runs as root.
func Privileged() bool { return os.Geteuid() == 0 }

// IPv6MTUSupported reports whether ping can forbid IPv6 fragmentation.
const IPv6MTUSupported = true
