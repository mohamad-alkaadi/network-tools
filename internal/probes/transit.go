package probes

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"netpulse/internal/model"
	"netpulse/internal/platform"
)

// zone labels a hop as part of the home, the provider or global transit.
func zone(ip netip.Addr, hopASN, ownASN uint32) string {
	switch {
	case cgnat.Contains(ip):
		return "ISP"
	case ip.IsPrivate() || ip.IsLinkLocalUnicast():
		return "Home"
	case ownASN != 0 && hopASN == ownASN:
		return "ISP"
	}
	return "Transit"
}

// publicCAs are organisations that operate publicly trusted roots used by the
// sites checked. Anything else means something in between re-signed the chain.
var publicCAs = []string{"digicert", "google trust", "internet security research", "let's encrypt", "sectigo", "usertrust",
	"comodo", "globalsign", "amazon", "microsoft", "baltimore", "ssl corp", "starfield", "godaddy", "entrust"}

func publicIssuer(org string) bool {
	org = strings.ToLower(org)
	return slices.ContainsFunc(publicCAs, func(c string) bool { return strings.Contains(org, c) })
}

// Results of checking a site's certificate chain.
const (
	certPublic    = "public authority"
	certLocal     = "UNEXPECTED: trusted only by this computer (proxy certificate)"
	certUntrusted = "UNEXPECTED: not trusted by this computer"
)

// classifyRoot judges a chain the system store accepted by who signed its root.
func classifyRoot(org string) string {
	if publicIssuer(org) {
		return certPublic
	}
	return certLocal
}

// checkTLS verifies the chain of addr against roots, the operating system's
// certificate store. A proxy that reads HTTPS must add its own root to that
// store, so an accepted chain is also checked for a public signer.
func checkTLS(ctx context.Context, addr, name string, roots *x509.CertPool) (issuer, result string, err error) {
	d := tls.Dialer{NetDialer: &net.Dialer{Timeout: 4 * time.Second}, Config: &tls.Config{ServerName: name, RootCAs: roots}}
	c, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		var ce *tls.CertificateVerificationError
		if errors.As(err, &ce) && len(ce.UnverifiedCertificates) > 0 {
			return strings.Join(ce.UnverifiedCertificates[0].Issuer.Organization, ", "), certUntrusted, nil
		}
		return "", "", err
	}
	defer c.Close()
	chains := c.(*tls.Conn).ConnectionState().VerifiedChains
	if len(chains) == 0 {
		return "", "", errors.New("no verified chain")
	}
	root := chains[0][len(chains[0])-1]
	issuer = strings.Join(root.Subject.Organization, ", ")
	if issuer == "" {
		issuer = root.Subject.CommonName
	}
	return issuer, classifyRoot(issuer), nil
}

// mtuSearch finds the largest ping payload between lo and hi that fits, and
// returns it with the headers added.
func mtuSearch(fits func(int) bool, lo, hi, header int) (int, bool) {
	if fits(hi) {
		return hi + header, true
	}
	if !fits(lo) {
		return 0, false
	}
	for hi-lo > 1 {
		mid := (lo + hi) / 2
		if fits(mid) {
			lo = mid
		} else {
			hi = mid
		}
	}
	return lo + header, true
}

// pathMTU finds the largest unfragmented packet to dst.
func pathMTU(ctx context.Context, dst netip.Addr) (int, bool) {
	fits := func(size int) bool {
		for range 2 {
			r, err := platform.Ping(ctx, dst, platform.PingOptions{Size: size, DontFragment: true})
			if err != nil || r.TooBig {
				return false
			}
			if r.OK {
				return true
			}
		}
		return false
	}
	if dst.Is6() {
		return mtuSearch(fits, 1232, 1452, 48) // IPv6 + ICMPv6 headers; 1280 is the minimum
	}
	return mtuSearch(fits, 1172, 1472, 28)
}

var internet6 = netip.MustParseAddr("2606:4700:4700::1111")

// zone6 labels an IPv6 hop; own is the prefix the provider gave this home.
func zone6(ip netip.Addr, own netip.Prefix) string {
	if ip.IsPrivate() || ip.IsLinkLocalUnicast() || own.Contains(ip) {
		return "Home"
	}
	return "Beyond your home"
}

// checkIPv6 traces the IPv6 route and measures its largest packet.
func (r *run) checkIPv6(ctx context.Context, s *model.Section) {
	var own netip.Prefix
	if a, err := netip.ParseAddr(r.env.PublicIP6); err == nil {
		own, _ = a.Prefix(56)
	}
	route := model.Table{Title: "IPv6 route", Columns: []string{"Hop", "IP", "Zone"}}
	answered := 0
	for _, h := range traceroute(ctx, internet6) {
		row := []string{fmt.Sprint(h.TTL), "no reply", "-"}
		if h.IP.IsValid() {
			answered++
			row[1], row[2] = h.IP.String(), zone6(h.IP, own)
		}
		route.Rows = append(route.Rows, row)
	}
	if answered > 0 {
		s.Tables = append(s.Tables, route)
	} else {
		s.Skip("Routers on the IPv6 path do not answer, so it could not be traced.")
	}
	if !platform.IPv6MTUSupported {
		s.Skip("The IPv6 path MTU is not measured on Windows: its ping cannot forbid IPv6 fragmentation.")
	} else if mtu, ok := pathMTU(ctx, internet6); ok {
		s.Add("transit.mtu6", float64(mtu), fmt.Sprintf("%d bytes", mtu))
	} else {
		s.Skip("The IPv6 path MTU could not be measured.")
	}
}

var stableNames = []string{"one.one.one.one", "dns.google", "dns.quad9.net"}

func addrs(m dnsMessage) []string {
	var out []string
	for _, r := range m.Records {
		if r.Addr.IsValid() {
			out = append(out, r.Addr.String())
		}
	}
	slices.Sort(out)
	return out
}

func transitProbe(ctx context.Context, r *run) (s model.Section) {
	// ARP spoofing can be checked offline.
	gwMAC := func() string {
		t, _ := platform.ARPTable(ctx)
		for _, n := range t {
			if n.IP == r.env.Gateway {
				return n.MAC
			}
		}
		return ""
	}
	first := gwMAC()
	if first != "" {
		token, shown := "clean", "Consistent"
		for range 3 {
			sleep(ctx, 700*time.Millisecond)
			if m := gwMAC(); m != "" && m != first {
				token, shown = "spoofed", "Router address is changing"
			}
		}
		if r.Previous != nil && r.Previous.Env.Gateway == r.env.Gateway {
			if old := r.Previous.Section("transit_interception"); old != nil {
				for _, t := range old.Tables {
					for _, row := range t.Rows {
						if len(row) == 2 && row[0] == "Router hardware address" && row[1] != first {
							s.Notes = append(s.Notes, "The router's hardware address differs from the last scan. That is expected only if you replaced the router.")
						}
					}
				}
			}
		}
		s.AddToken("transit.arp", token, shown)
		s.Tables = append(s.Tables, model.Table{Title: "Router identity", Columns: []string{"Item", "Value"},
			Rows: [][]string{{"Router address", r.env.Gateway}, {"Router hardware address", first}}})
	} else {
		s.Skip("The router is not in the ARP table, so impersonation could not be checked.")
	}
	if !r.online {
		s.Skip("No internet connection: route and interception checks were not run.")
		return
	}

	path := r.path(ctx)
	route := model.Table{Title: "Route by network", Columns: []string{"Hop", "IP", "Zone", "ASN", "Network", "Country"}}
	answered := 0
	for _, h := range path {
		row := []string{fmt.Sprint(h.TTL), "no reply", "-", "-", "-", "-"}
		if h.IP.IsValid() {
			answered++
			as, _ := r.asn.Lookup(h.IP)
			row[1], row[2] = h.IP.String(), zone(h.IP, as.Number, r.env.ASN)
			if as.Number != 0 {
				row[3], row[4], row[5] = fmt.Sprintf("AS%d", as.Number), as.Name, as.Country
			}
		}
		route.Rows = append(route.Rows, row)
	}
	if len(path) > 0 && path[len(path)-1].IP == internetA && answered > 1 {
		s.Add("transit.hops", float64(len(path)), fmt.Sprint(len(path)))
	} else {
		s.Skip("Routers on the path do not answer, so hops could not be counted.")
	}
	if len(route.Rows) > 0 {
		s.Tables = append(s.Tables, route)
	}

	switch {
	case r.env.PublicIP6 != "":
		a, _ := netip.ParseAddr(r.env.PublicIP6)
		v6, _ := tcpRTT(ctx, netip.MustParseAddrPort("[2606:4700:4700::1111]:443"))
		v4, _ := tcpRTT(ctx, netip.AddrPortFrom(internetA, 443))
		s.AddToken("transit.ipv6", "working", "Working")
		r.checkIPv6(ctx, &s)
		s.Tables = append(s.Tables, model.Table{Title: "Dual stack", Columns: []string{"Protocol", "Address", "Connect ms"},
			Rows: [][]string{{"IPv4", r.env.PublicIP, fmt.Sprintf("%.1f", v4)}, {"IPv6", a.String(), fmt.Sprintf("%.1f", v6)}}})
	case globalV6():
		s.AddToken("transit.ipv6", "broken", "Configured but not working")
	default:
		s.AddToken("transit.ipv6", "none", "Not offered")
	}

	if mtu, ok := pathMTU(ctx, internetA); ok {
		s.Add("transit.mtu", float64(mtu), fmt.Sprintf("%d bytes", mtu))
	} else {
		s.Skip("Path MTU could not be measured.")
	}

	certs := model.Table{Title: "Secure connection certificates", Columns: []string{"Site", "Root authority", "Result"}}
	token := "unverified"
	roots, err := x509.SystemCertPool()
	if err != nil {
		roots = nil // the verifier then uses the system's own store anyway
	}
	for _, host := range []string{"cloudflare.com", "google.com", "github.com"} {
		issuer, result, err := checkTLS(ctx, host+":443", host, roots)
		switch {
		case err != nil:
			certs.Rows = append(certs.Rows, []string{host, "-", "could not connect"})
			continue
		case result != certPublic:
			token = "intercepted"
		case token == "unverified":
			token = "clean"
		}
		certs.Rows = append(certs.Rows, []string{host, issuer, result})
	}
	s.AddToken("transit.tls", token, map[string]string{"clean": "Genuine", "unverified": "Not verified", "intercepted": "Intercepted"}[token])
	s.Tables = append(s.Tables, certs)

	dns := model.Table{Title: "Ordinary DNS vs encrypted DNS", Columns: []string{"Name", "UDP 53 via router", "UDP 53 via 1.1.1.1", "Encrypted (DoH)"}}
	compared, differs := 0, false
	for _, name := range stableNames {
		secure, err := doh(ctx, name)
		if err != nil {
			continue
		}
		want := addrs(secure)
		row := []string{name, "-", "-", strings.Join(want, " ")}
		for i, srv := range []netip.Addr{r.gw, internetA} {
			if !srv.IsValid() {
				continue
			}
			m, _, err := udpQuery(ctx, srv, name)
			if err != nil {
				continue
			}
			got := addrs(m)
			row[i+1] = strings.Join(got, " ")
			compared++
			if !slices.ContainsFunc(got, func(a string) bool { return slices.Contains(want, a) }) {
				differs = true
			}
		}
		dns.Rows = append(dns.Rows, row)
	}
	if compared > 0 {
		if differs {
			s.AddToken("transit.dns_hijack", "differs", "Answers differ")
		} else {
			s.AddToken("transit.dns_hijack", "clean", "Matching")
		}
		s.Tables = append(s.Tables, dns)
	} else {
		s.Skip("Encrypted DNS was unreachable, so answers could not be compared.")
	}

	noRedirect := &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if res, _, err := get(ctx, noRedirect, "http://cp.cloudflare.com/generate_204", 1024); err == nil {
		var seen []string
		for _, h := range []string{"Via", "X-Cache", "X-Cache-Lookup", "Proxy-Connection", "X-Squid-Error"} {
			if v := res.Header.Get(h); v != "" {
				seen = append(seen, h+": "+v)
			}
		}
		if len(seen) > 0 || res.StatusCode != 204 {
			s.AddToken("transit.proxy", "proxy", "Proxy or captive portal")
			s.Notes = append(s.Notes, fmt.Sprintf("Plain web test returned status %d. %s", res.StatusCode, strings.Join(seen, "; ")))
		} else {
			s.AddToken("transit.proxy", "none", "None detected")
		}
	}
	return
}

// globalV6 reports whether any interface holds a public IPv6 address.
func globalV6() bool {
	list, _ := net.InterfaceAddrs()
	for _, a := range list {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() == nil && n.IP.IsGlobalUnicast() && !n.IP.IsPrivate() {
			return true
		}
	}
	return false
}
