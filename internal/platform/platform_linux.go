package platform

import (
	"cmp"
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func sysfs(iface string, file ...string) (string, error) {
	// Interface names cannot contain separators; refuse anything that tries.
	if iface == "" || iface != filepath.Base(iface) || iface == ".." {
		return "", ErrUnsupported
	}
	b, err := os.ReadFile(filepath.Join(append([]string{"/sys/class/net", iface}, file...)...))
	return strings.TrimSpace(string(b)), err
}

// Gateway returns the default IPv4 gateway.
func Gateway(context.Context) (netip.Addr, error) {
	b, err := os.ReadFile("/proc/net/route")
	if err != nil {
		return netip.Addr{}, err
	}
	if a := parseProcRoute(string(b)); a.IsValid() {
		return a, nil
	}
	return netip.Addr{}, ErrUnsupported
}

// IsWiFi reports whether iface is a wireless interface.
func IsWiFi(_ context.Context, iface string) bool {
	if iface == "" || iface != filepath.Base(iface) {
		return false
	}
	_, err := os.Stat(filepath.Join("/sys/class/net", iface, "wireless"))
	return err == nil
}

// LinkSpeed returns the negotiated wired speed in Mbps.
func LinkSpeed(_ context.Context, iface string) (int, error) {
	s, err := sysfs(iface, "speed")
	if err != nil {
		return 0, ErrUnsupported
	}
	v, err := strconv.Atoi(s)
	if err != nil || v <= 0 {
		return 0, ErrUnsupported
	}
	return v, nil
}

// NICCounters returns cumulative interface statistics.
func NICCounters(_ context.Context, iface string) (Counters, error) {
	var err error
	get := func(name string) uint64 {
		s, e := sysfs(iface, "statistics", name)
		if e != nil {
			err = e
		}
		v, _ := strconv.ParseUint(s, 10, 64)
		return v
	}
	c := Counters{RxErrors: get("rx_errors"), TxErrors: get("tx_errors"), RxDropped: get("rx_dropped"), TxDropped: get("tx_dropped"),
		CRC: get("rx_crc_errors"), RxBytes: get("rx_bytes"), TxBytes: get("tx_bytes")}
	return c, err
}

// ARPTable returns known neighbours.
func ARPTable(context.Context) ([]Neighbor, error) {
	b, err := os.ReadFile("/proc/net/arp")
	if err != nil {
		return nil, err
	}
	return parseProcARP(string(b)), nil
}

// WiFi scans using nmcli, or iw when nmcli is not there, refined by iw for the
// current link.
func WiFi(ctx context.Context, iface string) (WiFiInfo, error) {
	var w WiFiInfo
	wireless := IsWiFi(ctx, iface)
	out, err := run(ctx, 15*time.Second, "nmcli", "-t", "-f", nmcliColumns, "dev", "wifi", "list", "--rescan", "auto")
	if err == nil {
		dev := ""
		if wireless {
			dev = iface
		}
		w = parseNmcli(out, dev)
	}
	if !wireless {
		return w, err
	}
	if link, e := run(ctx, 5*time.Second, "iw", "dev", iface, "link"); e == nil && strings.HasPrefix(link, "Connected") {
		if w.Current == nil {
			w.Current = &Network{}
		}
		parseIwLink(link, w.Current)
	}
	// A fresh scan needs root; the cached one does not. nmcli has just
	// refreshed it, so without nmcli a fresh one is tried first.
	var scan string
	scanned := false
	if err != nil {
		s, e := run(ctx, 15*time.Second, "iw", "dev", iface, "scan")
		scan, scanned = s, e == nil
	}
	if !scanned {
		s, e := run(ctx, 10*time.Second, "iw", "dev", iface, "scan", "dump")
		scan, scanned = s, e == nil
	}
	if scanned {
		if err != nil {
			w.Nearby = parseIwScanNetworks(scan)
		}
		applyBSSSecurity(&w, parseIwScan(scan))
		if c := w.Current; c != nil {
			for _, n := range w.Nearby {
				if n.BSSID == c.BSSID {
					c.Width, c.Security = max(c.Width, n.Width), cmp.Or(c.Security, n.Security)
				}
			}
		}
	}
	if w.Current != nil || len(w.Nearby) > 0 {
		err = nil
	}
	return w, err
}

func pingCommand(host netip.Addr, o PingOptions) (string, []string) {
	a := []string{"-n", "-c", "1", "-W", "1"}
	if o.TTL > 0 {
		a = append(a, "-t", strconv.Itoa(o.TTL))
	}
	if o.DontFragment {
		a = append(a, "-M", "do")
	}
	if o.Size > 0 {
		a = append(a, "-s", strconv.Itoa(o.Size))
	}
	return "ping", append(a, host.String())
}

// OpenBrowser opens url in the desktop browser.
func OpenBrowser(url string) error {
	_, err := run(context.Background(), 10*time.Second, "xdg-open", url)
	return err
}

// Privileged reports whether the process runs as root.
func Privileged() bool { return os.Geteuid() == 0 }

// IPv6MTUSupported reports whether ping can forbid IPv6 fragmentation.
const IPv6MTUSupported = true
