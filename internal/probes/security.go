package probes

import (
	"bufio"
	"context"
	"crypto/tls"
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

// Safety grades of an open port.
const (
	gradeSafe     = "Safe"
	gradeUnsafe   = "UNSAFE"
	gradeExposed  = "Review / Exposed"
	gradeAdmin    = "Review / Unencrypted Admin"
	gradeCrypto   = "Review / Weak Crypto"
	gradeNoSMBEnc = "Review / No SMB Encryption"
)

// gradeService judges an open port from what the service said. banner and extra
// come from inspect; router marks the default gateway.
func gradeService(ip netip.Addr, port int, banner, extra string, router bool) (detail, grade string) {
	switch port {
	case 21:
		return "Unencrypted file transfer", gradeUnsafe
	case 23:
		return "Unencrypted remote login", gradeUnsafe
	case 22:
		switch {
		case !strings.HasPrefix(banner, "SSH-2.0"):
			return "Old SSH protocol " + banner, gradeUnsafe
		case extra != "":
			return banner + " offers deprecated " + extra, gradeCrypto
		}
		return banner, gradeSafe
	case 80, 8080:
		switch {
		case banner == "login":
			return "Password page without encryption", gradeUnsafe
		case banner == "redirect-https":
			return "Redirects to HTTPS", gradeSafe
		case router:
			// A sign-in form drawn by JavaScript is invisible here, so any
			// plain page on the router counts.
			return "Router administration page without encryption", gradeAdmin
		}
		return "Web page without a login form", gradeSafe
	case 443:
		switch extra {
		case "":
			return "No TLS 1.0+ handshake", gradeUnsafe
		case "TLS 1.2", "TLS 1.3":
			return extra, gradeSafe
		}
		return extra, gradeUnsafe
	case 445:
		switch {
		case banner == "":
			return "No SMB 2/3 reply (possibly SMB 1)", gradeUnsafe
		case strings.HasPrefix(banner, "SMB 2"):
			return banner, gradeUnsafe
		case banner == "SMB 3.1.1" && extra != "":
			return banner + " with encryption", gradeSafe
		case extra != "":
			return banner + " (encryption, but not the tamper-proof 3.1.1 dialect)", gradeNoSMBEnc
		}
		return banner + " with no encryption offered", gradeNoSMBEnc
	case 3389:
		if ip.IsLoopback() {
			return "Remote Desktop, reachable from this computer only", gradeSafe
		}
		return "Remote Desktop is open to the network", gradeExposed
	case 5900:
		return "Screen sharing without TLS " + banner, gradeUnsafe
	}
	return "Open", gradeSafe
}

// sortBySafety lists unsafe services first, then those to review.
func sortBySafety(rows [][]string) {
	rank := func(g string) int {
		switch {
		case g == gradeUnsafe:
			return 0
		case g == gradeSafe:
			return 2
		}
		return 1
	}
	slices.SortStableFunc(rows, func(a, b []string) int { return rank(a[4]) - rank(b[4]) })
}

func inspect(ctx context.Context, ip netip.Addr, port int) (banner, extra string) {
	addr := netip.AddrPortFrom(ip, uint16(port)).String()
	switch port {
	case 80, 8080:
		res, body, err := get(ctx, localClient, "http://"+addr+"/", 64<<10)
		if err != nil {
			return "unreadable", ""
		}
		if res.Request.URL.Scheme == "https" || strings.HasPrefix(res.Header.Get("Location"), "https://") {
			return "redirect-https", ""
		}
		if res.StatusCode == 401 || strings.Contains(strings.ToLower(string(body)), `type="password"`) {
			return "login", ""
		}
		return "page", ""
	}
	d := net.Dialer{Timeout: time.Second}
	c, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * time.Second))
	switch port {
	case 22:
		banner, weak := readSSH(bufio.NewReader(c), c)
		return banner, strings.Join(weak, ", ")
	case 5900:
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
		dialect, encrypted := smbNegotiate(c)
		if encrypted {
			return dialect, "encrypted"
		}
		return dialect, ""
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
	unsafe, review := 0, 0
	for i, ok := range open {
		if !ok {
			continue
		}
		ip, port := targets[i/len(auditPorts)], auditPorts[i%len(auditPorts)]
		banner, extra := inspect(ctx, ip, port)
		detail, grade := gradeService(ip, port, banner, extra, ip == r.gw)
		switch grade {
		case gradeUnsafe:
			unsafe++
		case gradeSafe:
		default:
			review++
		}
		t.Rows = append(t.Rows, []string{ip.String(), fmt.Sprint(port), portNames[port], detail, grade})
	}
	sortBySafety(t.Rows)
	if len(targets) > 0 {
		s.Add("security.unsafe", float64(unsafe), fmt.Sprint(unsafe))
		s.Add("security.review", float64(review), fmt.Sprint(review))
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
