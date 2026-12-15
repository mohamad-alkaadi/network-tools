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
	out, err := run(ctx, 10*time.Second, "route", "print", "-4", "0.0.0.0")
	if err != nil {
		return netip.Addr{}, err
	}
	if a := parseRoutePrint(out); a.IsValid() {
		return a, nil
	}
	return netip.Addr{}, ErrUnsupported
}

// The script is constant: interface names are matched in Go, never interpolated.
const adapterScript = `Get-NetAdapter | ForEach-Object { $s = Get-NetAdapterStatistics -Name $_.Name -ErrorAction SilentlyContinue; [pscustomobject]@{Name=$_.Name; Speed=$_.ReceiveLinkSpeed; ReceivedPacketErrors=$s.ReceivedPacketErrors; OutboundPacketErrors=$s.OutboundPacketErrors; ReceivedDiscardedPackets=$s.ReceivedDiscardedPackets; OutboundDiscardedPackets=$s.OutboundDiscardedPackets; ReceivedBytes=$s.ReceivedBytes; SentBytes=$s.SentBytes} } | ConvertTo-Json -Compress`

func queryAdapter(ctx context.Context, iface string) (*adapterInfo, error) {
	out, err := run(ctx, 20*time.Second, "powershell", "-NoProfile", "-NonInteractive", "-Command", adapterScript)
	if err != nil {
		return nil, err
	}
	if a := parseAdapters([]byte(out), iface); a != nil {
		return a, nil
	}
	return nil, ErrUnsupported
}

// IsWiFi reports whether iface appears in the WLAN interface list.
func IsWiFi(ctx context.Context, iface string) bool {
	out, err := run(ctx, 10*time.Second, "netsh", "wlan", "show", "interfaces")
	if err != nil {
		return false
	}
	for _, l := range strings.Split(out, "\n") {
		if _, v, ok := netshLine(l); ok && v == iface {
			return true
		}
	}
	return false
}

// LinkSpeed returns the negotiated speed in Mbps.
func LinkSpeed(ctx context.Context, iface string) (int, error) {
	a, err := queryAdapter(ctx, iface)
	if err != nil {
		return 0, err
	}
	if a.SpeedMbps <= 0 {
		return 0, ErrUnsupported
	}
	return a.SpeedMbps, nil
}

// NICCounters returns cumulative interface statistics.
func NICCounters(ctx context.Context, iface string) (Counters, error) {
	a, err := queryAdapter(ctx, iface)
	if err != nil {
		return Counters{}, err
	}
	return a.Counters, nil
}

// ARPTable returns known neighbours.
func ARPTable(ctx context.Context) ([]Neighbor, error) {
	out, err := run(ctx, 10*time.Second, "arp", "-a")
	return parseARPa(out), err
}

// WiFi uses netsh. Windows 11 may require location permission for it.
func WiFi(ctx context.Context, _ string) (WiFiInfo, error) {
	iface, err := run(ctx, 15*time.Second, "netsh", "wlan", "show", "interfaces")
	if err != nil {
		return WiFiInfo{}, err
	}
	networks, _ := run(ctx, 15*time.Second, "netsh", "wlan", "show", "networks", "mode=bssid")
	w := parseNetsh(iface, networks)
	// netsh says nothing about WPS; the WLAN API gives the raw beacons.
	applyBSSSecurity(&w, bssList())
	return w, nil
}

func pingCommand(host netip.Addr, o PingOptions) (string, []string) {
	a := []string{"-n", "1", "-w", "1000"}
	if o.TTL > 0 {
		a = append(a, "-i", strconv.Itoa(o.TTL))
	}
	if o.DontFragment {
		a = append(a, "-f")
	}
	if o.Size > 0 {
		a = append(a, "-l", strconv.Itoa(o.Size))
	}
	return "ping", append(a, host.String())
}

// OpenBrowser opens url in the desktop browser.
func OpenBrowser(url string) error {
	_, err := run(context.Background(), 10*time.Second, "rundll32", "url.dll,FileProtocolHandler", url)
	return err
}

// Privileged reports whether the process has Administrator rights.
func Privileged() bool {
	f, err := os.Open(`\\.\PHYSICALDRIVE0`)
	if err != nil {
		return false
	}
	f.Close()
	return true
}

// IPv6MTUSupported reports whether ping can forbid IPv6 fragmentation.
const IPv6MTUSupported = false
