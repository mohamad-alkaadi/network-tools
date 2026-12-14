package probes

// UPnP Internet Gateway Device client: external address, uptime, traffic
// counters and the list of port forwards.

import (
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type ssdpReply struct {
	From             netip.Addr
	Location, Server string
	ST               string
}

// ssdpSearch multicasts an M-SEARCH and collects replies.
func ssdpSearch(ctx context.Context, st string, wait time.Duration) []ssdpReply {
	c, err := net.ListenPacket("udp4", ":0")
	if err != nil {
		return nil
	}
	defer c.Close()
	msg := "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: " + st + "\r\n\r\n"
	if _, err := c.WriteTo([]byte(msg), &net.UDPAddr{IP: net.IPv4(239, 255, 255, 250), Port: 1900}); err != nil {
		return nil
	}
	c.SetReadDeadline(time.Now().Add(wait))
	var out []ssdpReply
	buf := make([]byte, 2048)
	for ctx.Err() == nil && len(out) < 128 {
		n, from, err := c.ReadFrom(buf)
		if err != nil {
			break
		}
		ap, _ := netip.ParseAddrPort(from.String())
		r := ssdpReply{From: ap.Addr().Unmap()}
		for _, l := range strings.Split(string(buf[:n]), "\r\n") {
			k, v, _ := strings.Cut(l, ":")
			switch strings.ToUpper(k) {
			case "LOCATION":
				r.Location = strings.TrimSpace(v)
			case "SERVER":
				r.Server = strings.TrimSpace(v)
			case "ST":
				r.ST = strings.TrimSpace(v)
			}
		}
		out = append(out, r)
	}
	return out
}

type upnpDevice struct {
	Services []struct {
		Type    string `xml:"serviceType"`
		Control string `xml:"controlURL"`
	} `xml:"serviceList>service"`
	Devices []upnpDevice `xml:"deviceList>device"`
}

type igd struct{ wan, common, wanType, commonType string }

func (d upnpDevice) collect(base *url.URL, g *igd) {
	for _, s := range d.Services {
		u, err := base.Parse(s.Control)
		if err != nil || u.Host != base.Host { // control must stay on the router
			continue
		}
		switch {
		case strings.Contains(s.Type, "WANIPConnection") || strings.Contains(s.Type, "WANPPPConnection"):
			g.wan, g.wanType = u.String(), s.Type
		case strings.Contains(s.Type, "WANCommonInterfaceConfig"):
			g.common, g.commonType = u.String(), s.Type
		}
	}
	for _, c := range d.Devices {
		c.collect(base, g)
	}
}

// locationOn accepts a description URL only if it points at the private host
// that sent it, so a rogue reply cannot make us fetch anything else.
func locationOn(r ssdpReply) *url.URL {
	u, err := url.Parse(r.Location)
	if err != nil || u.Scheme != "http" {
		return nil
	}
	h, err := netip.ParseAddr(u.Hostname())
	if err != nil || h != r.From || !h.IsPrivate() {
		return nil
	}
	return u
}

// gateway finds the router's IGD once per run.
func (r *run) gateway(ctx context.Context) *igd {
	r.igdOnce.Do(func() {
		for _, rep := range ssdpSearch(ctx, "urn:schemas-upnp-org:device:InternetGatewayDevice:1", 1500*time.Millisecond) {
			u := locationOn(rep)
			if u == nil || (r.gw.IsValid() && rep.From != r.gw) {
				continue
			}
			_, body, err := get(ctx, localClient, u.String(), 256<<10)
			if err != nil {
				continue
			}
			var root struct {
				Device upnpDevice `xml:"device"`
			}
			if xml.Unmarshal(body, &root) != nil {
				continue
			}
			g := &igd{}
			root.Device.collect(u, g)
			if g.wan != "" || g.common != "" {
				r.igd = g
				return
			}
		}
	})
	return r.igd
}

// soap calls an argument-free or index action and returns the reply fields.
func soap(ctx context.Context, control, service, action, args string) (map[string]string, error) {
	if control == "" {
		return nil, fmt.Errorf("router does not offer %s", action)
	}
	var svc strings.Builder
	xml.EscapeText(&svc, []byte(service))
	body := `<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body><u:` +
		action + ` xmlns:u="` + svc.String() + `">` + args + `</u:` + action + `></s:Body></s:Envelope>`
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, control, strings.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", `text/xml; charset="utf-8"`)
	req.Header["SOAPAction"] = []string{`"` + service + "#" + action + `"`}
	res, err := localClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return nil, fmt.Errorf("%s: %s", action, res.Status)
	}
	out := map[string]string{}
	d := xml.NewDecoder(io.LimitReader(res.Body, 64<<10))
	name := ""
	for {
		t, err := d.Token()
		if err != nil {
			return out, nil
		}
		switch v := t.(type) {
		case xml.StartElement:
			name = v.Name.Local
		case xml.CharData:
			if name != "" {
				out[name] += string(v)
			}
		case xml.EndElement:
			name = ""
		}
	}
}

func (g *igd) externalIP(ctx context.Context) netip.Addr {
	m, err := soap(ctx, g.wan, g.wanType, "GetExternalIPAddress", "")
	if err != nil {
		return netip.Addr{}
	}
	a, _ := netip.ParseAddr(strings.TrimSpace(m["NewExternalIPAddress"]))
	return a
}

func (g *igd) uptime(ctx context.Context) time.Duration {
	m, err := soap(ctx, g.wan, g.wanType, "GetStatusInfo", "")
	if err != nil {
		return 0
	}
	s, _ := strconv.ParseInt(strings.TrimSpace(m["NewUptime"]), 10, 64)
	return time.Duration(s) * time.Second
}

// totals returns the router's WAN byte counters.
func (g *igd) totals(ctx context.Context) (rx, tx uint64, err error) {
	for i, action := range []string{"GetTotalBytesReceived", "GetTotalBytesSent"} {
		m, e := soap(ctx, g.common, g.commonType, action, "")
		if e != nil {
			return 0, 0, e
		}
		for _, v := range m {
			if n, e := strconv.ParseUint(strings.TrimSpace(v), 10, 64); e == nil {
				if i == 0 {
					rx = n
				} else {
					tx = n
				}
			}
		}
	}
	return rx, tx, nil
}

type portMapping struct{ Protocol, External, Internal, Client, Description string }

func (g *igd) mappings(ctx context.Context) []portMapping {
	var out []portMapping
	for i := range 64 {
		m, err := soap(ctx, g.wan, g.wanType, "GetGenericPortMappingEntry", "<NewPortMappingIndex>"+strconv.Itoa(i)+"</NewPortMappingIndex>")
		if err != nil {
			break
		}
		out = append(out, portMapping{m["NewProtocol"], m["NewExternalPort"], m["NewInternalPort"], m["NewInternalClient"], m["NewPortMappingDescription"]})
	}
	return out
}
