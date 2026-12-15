package probes

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"netpulse/internal/model"
)

var printPorts = []int{631, 9100, 515, 445}

const printerTable = "Printers"

func portOpen(ctx context.Context, ip netip.Addr, port int) bool {
	d := net.Dialer{Timeout: 700 * time.Millisecond}
	c, err := d.DialContext(ctx, "tcp", netip.AddrPortFrom(ip, uint16(port)).String())
	if err != nil {
		return false
	}
	c.Close()
	return true
}

// ParsePrinterTarget accepts a private IPv4 address or a subnet of at most 254
// hosts; "" is no target.
func ParsePrinterTarget(v string) (netip.Prefix, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return netip.Prefix{}, nil
	}
	p, err := netip.ParsePrefix(v)
	if err != nil {
		a, e := netip.ParseAddr(v)
		p, err = netip.PrefixFrom(a, 32), e
	}
	if err != nil || !p.Addr().Is4() || !p.Addr().IsPrivate() || p.Bits() < 24 {
		return netip.Prefix{}, errors.New("enter a private IPv4 address such as 192.168.2.40, or a subnet such as 192.168.2.0/24")
	}
	return p.Masked(), nil
}

// printerDiagnosis explains a printer the user pointed at.
func printerDiagnosis(found, announced, sameSubnet bool) (token, display, note string) {
	switch {
	case !found:
		return "unreachable", "Not reachable", "Nothing answered on the printing ports at the address you entered. Either the printer is off, or its network (often Guest) blocks this one completely."
	case announced:
		return "announced", "Found automatically", ""
	case !sameSubnet:
		return "isolated", "Guest / VLAN isolation", "The printer answers by address but never announces itself here: Guest or VLAN isolation stops multicast crossing from its network. Move the printer to your main network."
	}
	return "filtered", "Announcements blocked", "The printer is on this network but its announcements (multicast/mDNS) do not arrive. Turn off AP isolation and check IGMP snooping in the router."
}

// targetPrinters probes the address or subnet the user entered.
func (r *run) targetPrinters(ctx context.Context, p netip.Prefix) (found []netip.Addr, swept bool) {
	addrs := []netip.Addr{p.Addr()}
	if !p.IsSingleIP() {
		if !r.LANScan {
			return nil, false
		}
		addrs = subnet(p, p.Addr()) // every host but the network address itself
	}
	open := make([]bool, len(addrs))
	parallel(ctx, len(addrs), func(i int) {
		for _, port := range []int{631, 9100, 515} {
			if portOpen(ctx, addrs[i], port) {
				open[i] = true
				return
			}
		}
	})
	for i, ok := range open {
		if ok {
			found = append(found, addrs[i])
		}
	}
	return found, true
}

func printersProbe(ctx context.Context, r *run) (s model.Section) {
	type printer struct {
		h    *Host
		open []string
		adv  bool
	}
	hosts := r.devices(ctx)
	found := make([]*printer, len(hosts))
	parallel(ctx, len(hosts), func(i int) {
		h := hosts[i]
		adv := r.kind(h) == "Printer"
		if h.IP == r.gw || h.IP.String() == r.iface.IP || (!adv && !r.LANScan) {
			return
		}
		p := &printer{h: h, adv: adv}
		for _, port := range printPorts {
			if r.LANScan && portOpen(ctx, h.IP, port) {
				p.open = append(p.open, strconv.Itoa(port))
			}
		}
		// Port 445 alone is just file sharing, not a printer.
		printing := slices.ContainsFunc(p.open, func(v string) bool { return v != "445" })
		if adv || printing {
			found[i] = p
		}
	})
	previous := map[string]string{} // name -> IP
	if r.Previous != nil {
		if old := r.Previous.Section("printers"); old != nil {
			for _, t := range old.Tables {
				for _, row := range t.Rows {
					if t.Title == printerTable && len(row) > 1 {
						previous[row[0]] = row[1]
					}
				}
			}
		}
	}
	t := model.Table{Title: printerTable, Columns: []string{"Name", "IP", "Vendor", "Open ports", "Announced"}}
	unreachable, subnetBad, drift := 0, 0, []string{}
	for _, p := range found {
		if p == nil {
			continue
		}
		name := p.h.Name
		if name == "" {
			name = "Printer at " + p.h.IP.String()
		}
		if len(p.open) == 0 && r.LANScan {
			unreachable++
		}
		if r.iface.Prefix.IsValid() && !r.iface.Prefix.Contains(p.h.IP) {
			subnetBad++
		}
		if old, ok := previous[name]; ok && old != p.h.IP.String() {
			drift = append(drift, name+" moved from "+old+" to "+p.h.IP.String())
		}
		announced := "No"
		if p.adv {
			announced = "Yes"
		}
		t.Rows = append(t.Rows, []string{name, p.h.IP.String(), p.h.Vendor, strings.Join(p.open, " "), announced})
	}
	// The user's own address or subnet, for printers this network cannot hear.
	if target, err := ParsePrinterTarget(r.PrinterTarget); err == nil && target.IsValid() {
		announced := map[netip.Addr]bool{}
		listed := map[string]bool{}
		for _, p := range found {
			if p != nil {
				listed[p.h.IP.String()], announced[p.h.IP] = true, p.adv
			}
		}
		at, looked := r.targetPrinters(ctx, target)
		token, shown, note := printerDiagnosis(false, false, false)
		for _, ip := range at {
			token, shown, note = printerDiagnosis(true, announced[ip], r.iface.Prefix.Contains(ip))
			if !listed[ip.String()] {
				t.Rows = append(t.Rows, []string{"Printer at " + ip.String(), ip.String(), "", "", "No"})
			}
			if token != "announced" {
				break
			}
		}
		if looked {
			s.AddToken("printer.discovery", token, shown)
			if note != "" {
				s.Notes = append(s.Notes, note)
			}
		} else {
			s.Skip("The subnet you entered was not swept because the network sweep is off.")
		}
	}
	if len(t.Rows) == 0 {
		s.Notes = append(s.Notes, "No printer was found. If you have one, check it is switched on and on the same network (not Guest) and that AP isolation is off. If it sits on another network, enter its address on the Printers card and check again.")
		if !r.LANScan {
			s.Skip("Only printers that announce themselves were looked for, because the network sweep is off.")
		}
		return
	}
	if r.LANScan {
		s.Add("printer.unreachable", float64(unreachable), fmt.Sprint(unreachable))
	} else {
		s.Skip("Printer ports were not checked (--no-lan-scan).")
	}
	if subnetBad > 0 {
		s.AddToken("printer.subnet", "different", fmt.Sprintf("%d on another subnet", subnetBad))
	} else {
		s.AddToken("printer.subnet", "same", "Same network")
	}
	if len(previous) > 0 {
		if len(drift) > 0 {
			s.AddToken("printer.ip_drift", "changed", "Address changed")
			s.Notes = append(s.Notes, drift...)
		} else {
			s.AddToken("printer.ip_drift", "stable", "Unchanged")
		}
	}
	s.Tables = append(s.Tables, t)
	return
}
