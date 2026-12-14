package probes

import (
	"context"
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
	if len(t.Rows) == 0 {
		s.Notes = append(s.Notes, "No printer was found. If you have one, check it is switched on and on the same network (not Guest) and that AP isolation is off.")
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
