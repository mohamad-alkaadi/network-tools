package probes

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"netpulse/internal/model"
)

var auditPorts = []int{21, 22, 23, 53, 80, 443, 445, 631, 1900, 3389, 5900, 8080}

var portNames = map[int]string{21: "FTP", 22: "SSH", 23: "Telnet", 53: "DNS", 80: "HTTP", 443: "HTTPS", 445: "SMB", 631: "IPP printing",
	1900: "UPnP", 3389: "Remote Desktop", 5900: "VNC", 8080: "Web admin"}

// gradeService judges an open port from what the service said.
func gradeService(port int, banner, tlsVersion string) (detail string, safe bool) {
	switch port {
	case 21:
		return "Unencrypted file transfer", false
	case 23:
		return "Unencrypted remote login", false
	case 22:
		if strings.HasPrefix(banner, "SSH-2.0") {
			return banner, true
		}
		return "Old SSH protocol " + banner, false
	case 80, 8080:
		if banner == "login" {
			return "Password page without encryption", false
		}
		if banner == "redirect-https" {
			return "Redirects to HTTPS", true
		}
		return "Web page without a login form", true
	case 443:
		if tlsVersion == "" {
			return "No TLS 1.0+ handshake", false
		}
		return tlsVersion, tlsVersion == "TLS 1.2" || tlsVersion == "TLS 1.3"
	case 445:
		if banner == "" {
			return "No SMB 2/3 reply (possibly SMB 1)", false
		}
		return banner, strings.HasPrefix(banner, "SMB 3")
	case 5900:
		return "Screen sharing without TLS " + banner, false
	}
	return "Open", true
}

// sortBySafety lists unsafe services first.
func sortBySafety(rows [][]string) {
	slices.SortStableFunc(rows, func(a, b []string) int { return strings.Compare(b[4], a[4]) })
}

// smbDialect performs an SMB2 NEGOTIATE and returns the chosen dialect.
func smbDialect(c net.Conn) string {
	h := make([]byte, 64)
	copy(h, "\xfeSMB")
	h[4] = 64 // header size; command 0 = NEGOTIATE
	dialects := []uint16{0x0202, 0x0210, 0x0300, 0x0302}
	body := make([]byte, 36, 36+2*len(dialects))
	body[0], body[2], body[4] = 36, byte(len(dialects)), 1
	for _, d := range dialects {
		body = binary.LittleEndian.AppendUint16(body, d)
	}
	msg := append(h, body...)
	frame := binary.BigEndian.AppendUint32(nil, uint32(len(msg)))
	if _, err := c.Write(append(frame, msg...)); err != nil {
		return ""
	}
	r := make([]byte, 4+64+6)
	if _, err := io.ReadFull(c, r); err != nil || string(r[4:8]) != "\xfeSMB" {
		return ""
	}
	d := binary.LittleEndian.Uint16(r[4+64+4:])
	return fmt.Sprintf("SMB %d.%d", d>>8, d>>4&0x0f)
}

func inspect(ctx context.Context, ip netip.Addr, port int) (banner, version string) {
	addr := netip.AddrPortFrom(ip, uint16(port)).String()
	switch port {
	case 80, 8080:
		res, body, err := get(ctx, localClient, "http://"+addr+"/", 64<<10)
		if err != nil {
			return
		}
		if res.Request.URL.Scheme == "https" || strings.HasPrefix(res.Header.Get("Location"), "https://") {
			return "redirect-https", ""
		}
		if res.StatusCode == 401 || strings.Contains(strings.ToLower(string(body)), `type="password"`) {
			return "login", ""
		}
		return
	}
	d := net.Dialer{Timeout: time.Second}
	c, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * time.Second))
	switch port {
	case 22, 5900:
		l, _ := bufio.NewReader(io.LimitReader(c, 256)).ReadString('\n')
		return strings.TrimSpace(l), ""
	case 443:
		// Only the negotiated version is read; nothing is sent, so the
		// device's self-signed certificate is not verified.
		t := tls.Client(c, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10})
		if t.HandshakeContext(ctx) == nil {
			return "", tls.VersionName(t.ConnectionState().Version)
		}
	case 445:
		return smbDialect(c), ""
	}
	return
}

func securityProbe(ctx context.Context, r *run) (s model.Section) {
	var targets []netip.Addr
	if r.gw.IsValid() && r.LANScan {
		targets = append(targets, r.gw)
	}
	if r.LANScan {
		for _, h := range r.devices(ctx) {
			if h.IP != r.gw && h.IP.String() != r.iface.IP && len(targets) < 64 {
				targets = append(targets, h.IP)
			}
		}
	} else {
		s.Skip("Port checks are turned off (--no-lan-scan).")
	}
	open := make([]bool, len(targets)*len(auditPorts))
	parallel(ctx, len(open), func(i int) {
		open[i] = portOpen(ctx, targets[i/len(auditPorts)], auditPorts[i%len(auditPorts)])
	})
	t := model.Table{Title: "Open ports", Columns: []string{"Device", "Port", "Service", "Detail", "Safety"}}
	unsafe := 0
	for i, ok := range open {
		if !ok {
			continue
		}
		ip, port := targets[i/len(auditPorts)], auditPorts[i%len(auditPorts)]
		banner, version := inspect(ctx, ip, port)
		detail, safe := gradeService(port, banner, version)
		grade := "Safe"
		if !safe {
			grade, unsafe = "UNSAFE", unsafe+1
		}
		t.Rows = append(t.Rows, []string{ip.String(), fmt.Sprint(port), portNames[port], detail, grade})
	}
	sortBySafety(t.Rows)
	if len(targets) > 0 {
		s.Add("security.unsafe", float64(unsafe), fmt.Sprint(unsafe))
		s.Tables = append(s.Tables, t)
	} else {
		if r.LANScan {
			s.Skip("No devices to check.")
		}
	}
	if g := r.gateway(ctx); g != nil && g.wan != "" {
		m := g.mappings(ctx)
		s.Add("security.upnp_forwards", float64(len(m)), fmt.Sprint(len(m)))
		if len(m) > 0 {
			f := model.Table{Title: "Ports forwarded from the internet", Columns: []string{"Protocol", "External port", "Internal port", "Device", "Description"}}
			for _, p := range m {
				f.Rows = append(f.Rows, []string{p.Protocol, p.External, p.Internal, p.Client, p.Description})
			}
			s.Tables = append(s.Tables, f)
		}
	} else {
		s.Skip("The router does not offer UPnP, so forwarded ports could not be listed.")
	}
	return
}
