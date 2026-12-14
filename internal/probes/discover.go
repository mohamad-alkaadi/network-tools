package probes

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"netpulse/internal/platform"
)

// Host is a device seen on the home network.
type Host struct {
	IP       netip.Addr
	MAC      string
	Name     string
	Vendor   string
	Services []string // mDNS service types
}

var mdnsServices = []string{"_ipp._tcp.local", "_ipps._tcp.local", "_printer._tcp.local", "_pdl-datastream._tcp.local",
	"_airplay._tcp.local", "_googlecast._tcp.local", "_smb._tcp.local", "_http._tcp.local", "_ssh._tcp.local", "_hap._tcp.local"}

// mdns asks for the common service types and maps responders to services.
func mdns(ctx context.Context, wait time.Duration) map[netip.Addr]*Host {
	found := map[netip.Addr]*Host{}
	c, err := net.ListenPacket("udp4", ":0")
	if err != nil {
		return found
	}
	defer c.Close()
	group := &net.UDPAddr{IP: net.IPv4(224, 0, 0, 251), Port: 5353}
	for i, s := range mdnsServices {
		c.WriteTo(dnsQuery(uint16(i), s, typePTR, true), group)
	}
	c.SetReadDeadline(time.Now().Add(wait))
	buf := make([]byte, 4096)
	for ctx.Err() == nil && len(found) < 256 {
		n, from, err := c.ReadFrom(buf)
		if err != nil {
			break
		}
		ap, _ := netip.ParseAddrPort(from.String())
		ip := ap.Addr().Unmap()
		m, err := parseDNS(buf[:n])
		if err != nil {
			continue
		}
		h := found[ip]
		if h == nil {
			h = &Host{IP: ip}
			found[ip] = h
		}
		for _, r := range m.Records {
			if r.Type != typePTR {
				continue
			}
			for _, s := range mdnsServices {
				if strings.EqualFold(r.Name, s) {
					h.Services = appendUnique(h.Services, strings.TrimSuffix(s, "._tcp.local"))
					if h.Name == "" {
						h.Name, _, _ = strings.Cut(r.Target, "._")
					}
				}
			}
		}
	}
	return found
}

// subnet lists the host addresses to sweep, never more than a /24.
func subnet(p netip.Prefix, self netip.Addr) []netip.Addr {
	if !p.IsValid() || !self.Is4() || !self.IsPrivate() {
		return nil
	}
	if p.Bits() < 24 {
		p = netip.PrefixFrom(self, 24).Masked()
	}
	var out []netip.Addr
	for a := p.Addr().Next(); p.Contains(a) && p.Contains(a.Next()); a = a.Next() {
		if a != self {
			out = append(out, a)
		}
	}
	return out
}

// devices finds hosts once per run. Without LANScan only passive sources (the
// ARP table and multicast discovery) are used.
func (r *run) devices(ctx context.Context) []*Host {
	r.hostsOnce.Do(func() {
		if r.LANScan {
			self, _ := netip.ParseAddr(r.iface.IP)
			all := subnet(r.iface.Prefix, self)
			parallel(ctx, len(all), func(i int) { platform.Ping(ctx, all[i], platform.PingOptions{}) })
		}
		hosts := mdns(ctx, 2*time.Second)
		names := map[netip.Addr]*Host{}
		for ip, h := range hosts {
			if r.iface.Prefix.Contains(ip) || len(h.Services) > 0 {
				names[ip] = h
			}
		}
		for _, rep := range ssdpSearch(ctx, "ssdp:all", 1500*time.Millisecond) {
			if rep.From.IsValid() && r.iface.Prefix.Contains(rep.From) && names[rep.From] == nil {
				names[rep.From] = &Host{IP: rep.From}
			}
		}
		arp, _ := platform.ARPTable(ctx)
		for _, n := range arp {
			ip, err := netip.ParseAddr(n.IP)
			if err != nil || !r.iface.Prefix.Contains(ip) {
				continue
			}
			if names[ip] == nil {
				names[ip] = &Host{IP: ip}
			}
			names[ip].MAC = n.MAC
			names[ip].Vendor = strings.Clone(r.oui.Vendor(n.MAC))
		}
		if self, err := netip.ParseAddr(r.iface.IP); err == nil && names[self] == nil {
			names[self] = &Host{IP: self, MAC: r.iface.MAC, Name: "This computer", Vendor: strings.Clone(r.oui.Vendor(r.iface.MAC))}
		}
		for _, h := range names {
			r.hosts = append(r.hosts, h)
		}
		slices.SortFunc(r.hosts, func(a, b *Host) int { return a.IP.Compare(b.IP) })
		parallel(ctx, len(r.hosts), func(i int) {
			h := r.hosts[i]
			if h.Name != "" {
				return
			}
			c, cancel := context.WithTimeout(ctx, 700*time.Millisecond)
			defer cancel()
			if n, err := net.DefaultResolver.LookupAddr(c, h.IP.String()); err == nil && len(n) > 0 {
				h.Name = strings.TrimSuffix(n[0], ".")
			}
		})
	})
	return r.hosts
}
