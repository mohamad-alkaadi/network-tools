package probes

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"sync/atomic"
	"time"

	"netpulse/internal/model"
	"netpulse/internal/platform"
)

// broadcastRate counts discovery multicast and broadcast datagrams heard.
func broadcastRate(ctx context.Context, d time.Duration) (float64, bool) {
	var n atomic.Int64
	var conns []*net.UDPConn
	for _, a := range []string{"224.0.0.251:5353", "239.255.255.250:1900", "224.0.0.252:5355"} {
		addr, _ := net.ResolveUDPAddr("udp4", a)
		if c, err := net.ListenMulticastUDP("udp4", nil, addr); err == nil {
			conns = append(conns, c)
		}
	}
	if len(conns) == 0 {
		return 0, false
	}
	done := make(chan struct{})
	for _, c := range conns {
		c.SetReadDeadline(time.Now().Add(d))
		go func() {
			defer func() { c.Close(); done <- struct{}{} }()
			buf := make([]byte, 1500)
			for {
				if _, _, err := c.ReadFromUDP(buf); err != nil {
					return
				}
				n.Add(1)
			}
		}()
	}
	for range conns {
		<-done
	}
	return float64(n.Load()) / d.Seconds(), true
}

// dhcpServers sends a DHCPDISCOVER and counts distinct server identifiers.
// Binding port 68 usually needs administrator rights and no other DHCP client.
func dhcpServers(ctx context.Context, mac net.HardwareAddr) ([]netip.Addr, error) {
	if len(mac) != 6 {
		return nil, platform.ErrUnsupported
	}
	c, err := net.ListenPacket("udp4", ":68")
	if err != nil {
		return nil, err
	}
	defer c.Close()
	p := make([]byte, 240, 300)
	p[0], p[1], p[2] = 1, 1, 6 // BOOTREQUEST, Ethernet
	xid := make([]byte, 4)
	rand.Read(xid)
	copy(p[4:], xid)
	p[10] = 0x80 // ask for a broadcast reply
	copy(p[28:], mac)
	copy(p[236:], []byte{99, 130, 83, 99})
	p = append(p, 53, 1, 1, 255) // DHCPDISCOVER
	dst := &net.UDPAddr{IP: net.IPv4bcast, Port: 67}
	if _, err := c.WriteTo(p, dst); err != nil {
		return nil, err
	}
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	seen := map[netip.Addr]bool{}
	var out []netip.Addr
	buf := make([]byte, 1500)
	for ctx.Err() == nil {
		n, _, err := c.ReadFrom(buf)
		if err != nil {
			break
		}
		if id, ok := dhcpServerID(buf[:n], binary.BigEndian.Uint32(xid)); ok && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out, nil
}

func dhcpServerID(b []byte, xid uint32) (netip.Addr, bool) {
	if len(b) < 240 || b[0] != 2 || binary.BigEndian.Uint32(b[4:]) != xid {
		return netip.Addr{}, false
	}
	for i := 240; i+1 < len(b) && b[i] != 255; {
		if b[i] == 0 {
			i++
			continue
		}
		n := int(b[i+1])
		if i+2+n > len(b) {
			break
		}
		if b[i] == 54 && n == 4 {
			return netip.AddrFrom4([4]byte(b[i+2:])), true
		}
		i += 2 + n
	}
	return netip.Addr{}, false
}

var isolationWords = map[string]string{"suspected": "Suspected", "filtered": "Broadcasts filtered", "firewall": "Firewall",
	"subnet": "Different network", "isolated": "Isolated ports"}

func cableProbe(ctx context.Context, r *run) (s model.Section) {
	rows := [][]string{{"Interface", r.iface.Name}, {"Connection", r.env.LinkType}}
	if r.iface.Name != "" && !r.wifi {
		if v, err := platform.LinkSpeed(ctx, r.iface.Name); err == nil {
			s.Add("cable.link_speed", float64(v), fmt.Sprintf("%d Mbps", v))
		} else {
			s.Skip("The negotiated link speed is not reported by this system.")
		}
		if c, err := platform.NICCounters(ctx, r.iface.Name); err == nil {
			total := c.Errors()
			s.Add("cable.nic_errors", float64(total), fmt.Sprint(total))
			rows = append(rows, []string{"RX errors / CRC", fmt.Sprintf("%d / %d", c.RxErrors, c.CRC)},
				[]string{"TX errors / dropped", fmt.Sprintf("%d / %d", c.TxErrors, c.TxDropped)},
				[]string{"RX dropped", fmt.Sprint(c.RxDropped)})
		}
	} else if r.wifi {
		s.Skip("This computer is on Wi-Fi: plug in a cable to check the wired link.")
	}
	if rate, ok := broadcastRate(ctx, 4*time.Second); ok {
		s.Add("lan.broadcast_rate", rate, fmt.Sprintf("%.1f /s", rate))
	}
	if f, err := net.InterfaceByName(r.iface.Name); err == nil {
		servers, err := dhcpServers(ctx, f.HardwareAddr)
		switch {
		case err != nil:
			s.Skip("Duplicate DHCP server check needs administrator rights and a free DHCP port.")
		case len(servers) == 0:
			s.Skip("No DHCP server answered the discovery broadcast.")
		default:
			s.Add("lan.dhcp_servers", float64(len(servers)), fmt.Sprint(len(servers)))
			for _, a := range servers {
				rows = append(rows, []string{"DHCP server", a.String()})
			}
		}
	}
	if p := r.Peer; p != nil {
		if !p.Found {
			s.AddToken("cable.peer", "missing", "Not found")
			s.Notes = append(s.Notes, p.Error)
			if shown := isolationWords[p.Isolation]; shown != "" {
				s.AddToken("cable.isolation", p.Isolation, shown)
			}
		} else {
			s.AddToken("cable.peer", "found", p.Peer.Name)
			if p.Error == "" {
				s.Add("cable.throughput_down", p.DownMbps, fmt.Sprintf("%.0f Mbps", p.DownMbps))
				s.Add("cable.throughput_up", p.UpMbps, fmt.Sprintf("%.0f Mbps", p.UpMbps))
				s.Add("cable.udp_loss", p.UDPLoss, fmt.Sprintf("%.1f%%", p.UDPLoss))
				jitter := max(p.JitterDown, p.JitterUp)
				s.Add("cable.udp_jitter", jitter, fmt.Sprintf("%.1f ms", jitter))
			} else {
				s.Notes = append(s.Notes, p.Error)
			}
			if p.Error == "" || p.DownMbps > 0 { // otherwise nothing was measured
				s.Tables = append(s.Tables, model.Table{Title: "Two-laptop wall port test (" + p.Time.Format("2006-01-02 15:04") + ")",
					Columns: []string{"Item", "This laptop", "Other laptop"}, Rows: [][]string{
						{"Negotiated speed (Mbps)", fmt.Sprint(p.LocalLink), fmt.Sprint(p.Peer.LinkMbps)},
						{"New NIC errors during test", fmt.Sprint(p.LocalErrors), fmt.Sprint(p.PeerErrors)},
						{"Throughput received (Mbps)", fmt.Sprintf("%.0f", p.DownMbps), fmt.Sprintf("%.0f", p.UpMbps)},
						{"Datagram loss at 50 Mbps", fmt.Sprintf("%.1f%%", p.LossDown), fmt.Sprintf("%.1f%%", p.LossUp)},
						{"Datagram jitter (ms)", fmt.Sprintf("%.1f", p.JitterDown), fmt.Sprintf("%.1f", p.JitterUp)},
					}})
			}
		}
	}
	s.Tables = append(s.Tables, model.Table{Title: "Network card", Columns: []string{"Item", "Value"}, Rows: rows})
	return
}
