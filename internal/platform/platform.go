// Package platform isolates everything that differs between operating systems.
// Commands are always run with argument slices, never through a shell.
package platform

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"time"
)

// ErrUnsupported means the information is not available on this system.
var ErrUnsupported = errors.New("not available on this system")

// Iface is the interface carrying the default route.
type Iface struct {
	Name, IP, MAC string
	Prefix        netip.Prefix
}

// Neighbor is one ARP table entry.
type Neighbor struct{ IP, MAC string }

// Counters are cumulative interface statistics.
type Counters struct {
	RxErrors, TxErrors, RxDropped, TxDropped, CRC uint64
	RxBytes, TxBytes                              uint64
}

// Errors counts the packets the card lost or damaged. CRC errors are part of
// RxErrors, except on a driver that reports only them.
func (c Counters) Errors() uint64 { return max(c.RxErrors, c.CRC) + c.TxErrors + c.TxDropped }

// Network is one Wi-Fi access point.
type Network struct {
	SSID, BSSID string
	Signal      float64 // dBm, 0 if unknown
	Channel     int
	Band        string  // "2.4 GHz", "5 GHz", "6 GHz"
	Width       int     // MHz, 0 if unknown
	Rate        float64 // Mbps, 0 if unknown
	Security    string  // open, wep, wpa (WPA1 or TKIP), wpa-mixed, wpa2, wpa3
	WPS         string  // on, off, or "" if it cannot be read
}

// WiFiInfo is the radio environment.
type WiFiInfo struct {
	Current *Network
	Nearby  []Network
}

// PingReply is the outcome of a single echo request.
type PingReply struct {
	OK     bool       // echo reply received
	Hop    bool       // an intermediate router answered
	TooBig bool       // packet exceeded the path MTU
	RTT    float64    // milliseconds
	From   netip.Addr // responder
}

// PingOptions tunes a single echo request.
type PingOptions struct {
	TTL          int
	Size         int // ICMP payload bytes
	DontFragment bool
}

// run executes a command in the C locale with a deadline.
func run(ctx context.Context, timeout time.Duration, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(os.Environ(), "LC_ALL=C", "LANG=C")
	cmd.WaitDelay = time.Second
	out, err := cmd.Output()
	return string(out), err
}

// ActiveInterface finds the interface used to reach the internet. No packet is
// sent; if there is no default route the first private address is used.
func ActiveInterface() (Iface, error) {
	var local net.IP
	if c, err := net.Dial("udp", "1.1.1.1:53"); err == nil {
		local = c.LocalAddr().(*net.UDPAddr).IP
		c.Close()
	}
	ifs, err := net.Interfaces()
	if err != nil {
		return Iface{}, err
	}
	var fallback *Iface
	for _, i := range ifs {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			n, ok := a.(*net.IPNet)
			if !ok || n.IP.To4() == nil {
				continue
			}
			ip, _ := netip.AddrFromSlice(n.IP.To4())
			bits, _ := n.Mask.Size()
			f := Iface{Name: i.Name, IP: ip.String(), MAC: i.HardwareAddr.String(), Prefix: netip.PrefixFrom(ip, bits).Masked()}
			if n.IP.Equal(local) {
				return f, nil
			}
			if fallback == nil && ip.IsPrivate() && len(i.HardwareAddr) > 0 && !virtual(i.Name) {
				fallback = &f
			}
		}
	}
	if fallback != nil {
		return *fallback, nil
	}
	return Iface{}, errors.New("no active network interface")
}

func virtual(name string) bool {
	for _, p := range []string{"docker", "br-", "veth", "virbr", "vmnet", "vEthernet", "utun", "tun", "tap"} {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// Ping sends one echo request using the system ping tool, which needs no root.
func Ping(ctx context.Context, host netip.Addr, o PingOptions) (PingReply, error) {
	if !host.IsValid() {
		return PingReply{}, errors.New("invalid address")
	}
	name, args := pingCommand(host, o)
	out, err := run(ctx, 4*time.Second, name, args...)
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) && out == "" {
		return PingReply{}, err // ping is missing or could not start
	}
	if exit != nil {
		out += string(exit.Stderr)
	}
	return parsePing(out, host.String()), nil
}
