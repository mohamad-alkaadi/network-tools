package probes

import (
	"context"
	"crypto/tls"
	"fmt"
	"html"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"netpulse/internal/model"
)

type wanSignals struct {
	Page, ISP   string
	RTT, Jitter float64 // to the first provider router
	CGNAT       bool
	DSL         bool // the router reports a DSL line in sync
}

var (
	reCoaxPage     = regexp.MustCompile(`(?i)docsis|dbmv|cable modem`)
	reDSLPage      = regexp.MustCompile(`(?i)\b(v|a)dsl2?\b|line attenuation|sync rate`)
	reFiberPage    = regexp.MustCompile(`(?i)\bg?pon\b|\bont\b|optical|xgs-pon`)
	reWirelessPage = regexp.MustCompile(`(?i)\brsrp\b|\brsrq\b|\bsinr\b|5g nr`)
	reWirelessISP  = regexp.MustCompile(`(?i)starlink|spacex|viasat|hughes|wireless|mobile|cellular`)
	reFiberISP     = regexp.MustCompile(`(?i)fib(er|re)|ftth`)
	reCoaxISP      = regexp.MustCompile(`(?i)\bcable\b|comcast|charter|virgin media|vodafone kabel`)
)

// classifyMedium guesses the access technology and says on what evidence.
func classifyMedium(s wanSignals) (medium, evidence string) {
	for _, c := range []struct {
		ok        bool
		medium, e string
	}{
		{reCoaxPage.MatchString(s.Page), "coax", "modem status page reports DOCSIS signal levels"},
		{reDSLPage.MatchString(s.Page), "dsl", "modem status page reports DSL line data"},
		{reFiberPage.MatchString(s.Page), "fiber", "status page reports an optical terminal"},
		{reWirelessPage.MatchString(s.Page), "wireless", "status page reports cellular signal data"},
		{s.DSL, "dsl", "router reports DSL line sync"},
		{reWirelessISP.MatchString(s.ISP), "wireless", "provider name indicates mobile, fixed wireless or satellite"},
		{reFiberISP.MatchString(s.ISP), "fiber", "provider name indicates fiber"},
		{reCoaxISP.MatchString(s.ISP), "coax", "provider is primarily a cable operator"},
		{s.CGNAT && s.Jitter > 15, "wireless", "carrier-grade NAT with high jitter"},
		{s.RTT > 0 && s.RTT < 5 && s.Jitter < 2, "fiber", "very low, steady delay to the provider"},
	} {
		if c.ok {
			return c.medium, c.e
		}
	}
	return "", "not enough evidence; choose your connection type in the dashboard"
}

type modemReading struct {
	DownPower, UpPower, SNR, Uncorrectable, OpticalRx *float64
}

var (
	reScript = regexp.MustCompile(`(?is)<(script|style)\b.*?</(script|style)>`)
	reTag    = regexp.MustCompile(`<[^>]*>`)
	reDBmV   = regexp.MustCompile(`(?i)([-+]?\d+(?:\.\d+)?)\s*dBmV`)
	reDB     = regexp.MustCompile(`(?i)(\d+(?:\.\d+)?)\s*dB\b`)
	reDBm    = regexp.MustCompile(`(?i)(-\d+(?:\.\d+)?)\s*dBm\b`)
	reRow    = regexp.MustCompile(`(?is)<tr\b.*?</tr>`)
	reCell   = regexp.MustCompile(`(?is)<t[dh]\b[^>]*>(.*?)</t[dh]>`)
	reTable  = regexp.MustCompile(`(?i)</table>`)
	// What a dB figure measures. The captured group is anything but SNR.
	reDBLabel = regexp.MustCompile(`(?i)\bsnr|signal[- ]to[- ]noise|noise margin|\bmer\b|(attenuation|power|gain)`)
)

func worst(cur *float64, v float64, further func(a, b float64) bool) *float64 {
	if cur == nil || further(v, *cur) {
		return &v
	}
	return cur
}

// snrLabel reads the last label in text; found is false if there is none.
func snrLabel(text string) (snr, found bool) {
	all := reDBLabel.FindAllStringSubmatch(text, -1)
	if len(all) == 0 {
		return false, false
	}
	return all[len(all)-1][1] == "", true
}

// snrValues picks the dB figures that a status page labels as signal-to-noise,
// by the nearest label before them or else by their column heading. Line
// attenuation is also in dB, so an unlabelled figure is not used.
func snrValues(page string) (out []float64) {
	var label, labelled bool // the last label seen in this row or text
	see := func(text string) {
		if s, found := snrLabel(text); found {
			label, labelled = s, true
		}
	}
	// take reads the figures in text, looking at each part of it only once.
	take := func(text string, column bool) {
		from := 0
		for _, x := range reDB.FindAllStringSubmatchIndex(text, -1) {
			see(text[from:x[0]])
			from = x[1]
			if (labelled && label) || (!labelled && column) {
				v, _ := strconv.ParseFloat(text[x[2]:x[3]], 64)
				out = append(out, v)
			}
		}
		see(text[from:])
	}
	plain := func(s string) string { return html.UnescapeString(reTag.ReplaceAllString(s, " ")) }
	for _, table := range reTable.Split(page, -1) {
		heading := map[int]bool{}
		for _, row := range reRow.FindAllString(table, -1) {
			var cells []string
			for _, c := range reCell.FindAllStringSubmatch(row, -1) {
				cells = append(cells, plain(c[1]))
			}
			isHeading := !reDB.MatchString(strings.Join(cells, " | "))
			labelled = false
			for i, c := range cells {
				if s, found := snrLabel(c); isHeading && found {
					heading[i] = s
				}
				take(c, heading[i])
			}
		}
	}
	labelled = false
	take(plain(reRow.ReplaceAllString(page, " ")), false)
	return out
}

// parseModem extracts signal readings from a status page, keeping the worst
// channel of each kind. Power below 25 dBmV is downstream, above is upstream.
func parseModem(page string) (m modemReading) {
	page = reScript.ReplaceAllString(page, "")
	text := html.UnescapeString(reTag.ReplaceAllString(page, " "))
	num := func(s string) float64 { v, _ := strconv.ParseFloat(s, 64); return v }
	abs := func(a, b float64) bool { return max(a, -a) > max(b, -b) }
	for _, x := range reDBmV.FindAllStringSubmatch(text, -1) {
		if v := num(x[1]); v < 25 {
			m.DownPower = worst(m.DownPower, v, abs)
		} else {
			m.UpPower = worst(m.UpPower, v, func(a, b float64) bool { return max(a-42, 42-a) > max(b-42, 42-b) })
		}
	}
	for _, v := range snrValues(page) {
		if v > 0 && v < 60 {
			m.SNR = worst(m.SNR, v, func(a, b float64) bool { return a < b })
		}
	}
	if reFiberPage.MatchString(text) {
		if x := reDBm.FindStringSubmatch(text); x != nil {
			v := num(x[1])
			m.OpticalRx = &v
		}
	}
	col := -1
	for _, row := range reRow.FindAllString(page, -1) {
		cells := reCell.FindAllStringSubmatch(row, -1)
		for i, c := range cells {
			v := strings.TrimSpace(reTag.ReplaceAllString(c[1], ""))
			if strings.Contains(strings.ToLower(v), "uncorrect") {
				col = i
				break
			}
			if i == col {
				if n, err := strconv.ParseFloat(v, 64); err == nil {
					if m.Uncorrectable == nil {
						m.Uncorrectable = new(float64)
					}
					*m.Uncorrectable += n
				}
			}
		}
	}
	return
}

// localClient talks to equipment on the home network. Their certificates are
// self-signed and no credentials or personal data are ever sent.
var localClient = &http.Client{
	Timeout:   2 * time.Second,
	Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true, TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
	// A device may redirect only to itself, so it cannot aim our requests at
	// another host.
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		a, err := netip.ParseAddr(req.URL.Hostname())
		if err != nil || !a.IsPrivate() || req.URL.Hostname() != via[0].URL.Hostname() {
			return http.ErrUseLastResponse
		}
		return nil
	},
}

var modemPaths = []string{"/", "/DocsisStatus.htm", "/cmSignalData.htm", "/MotoConnection.asp", "/RgConnect.asp"}

func modemPage(ctx context.Context, gw netip.Addr) (url, page string) {
	hosts := []string{"192.168.100.1", "192.168.1.254", "192.168.0.1"}
	if gw.IsValid() {
		hosts = append(hosts, gw.String())
	}
	for _, h := range hosts {
		for _, p := range modemPaths {
			u := "http://" + h + p
			res, body, err := get(ctx, localClient, u, 256<<10)
			if err != nil {
				break // host is not there
			}
			t := string(body)
			if res.StatusCode == 200 && (reDBmV.MatchString(t) || reDBm.MatchString(t) || reDSLPage.MatchString(t)) {
				return u, t
			}
		}
		if ctx.Err() != nil {
			break
		}
	}
	return "", ""
}

func wanProbe(ctx context.Context, r *run) (s model.Section) {
	path := r.path(ctx)
	sig := wanSignals{ISP: r.env.ISP}
	private, seenPublic, isCGNAT := 0, false, false
	for _, h := range path {
		switch {
		case !h.IP.IsValid():
		case cgnat.Contains(h.IP):
			isCGNAT = true
		case h.IP.IsPrivate():
			if !seenPublic && !isCGNAT {
				private++
			}
		default:
			seenPublic = true
		}
	}
	external := netip.Addr{}
	if g := r.gateway(ctx); g != nil {
		external = g.externalIP(ctx)
	}
	if external.IsValid() && cgnat.Contains(external) {
		isCGNAT = true
	}
	sig.CGNAT = isCGNAT
	if isp := ispHop(path); isp.IsValid() {
		st, _ := pingSeries(ctx, isp, 8, 150*time.Millisecond, 0)
		if st.N > 0 {
			sig.RTT, sig.Jitter = st.Median, st.Jitter
		}
	}
	url, page := modemPage(ctx, r.gw)
	sig.Page = page
	ri := r.router(ctx)
	sig.DSL = ri.DSL
	medium, evidence := classifyMedium(sig)
	if r.Medium != "" {
		medium, evidence = r.Medium, "selected by you"
	}
	r.env.Medium = medium

	names := map[string]string{"fiber": "Fiber", "coax": "Coax cable (DOCSIS)", "dsl": "DSL / landline", "wireless": "5G / fixed wireless / satellite", "": "Unknown"}
	s.AddToken("wan.medium", medium, names[medium])
	ri.addWAN(&s, r.online)
	if !ri.found() {
		s.Skip("The router does not share its line status or traffic counters without a login (UPnP / TR-064).")
	}
	if r.online {
		if isCGNAT {
			s.AddToken("wan.cgnat", "yes", "Yes")
		} else if len(path) > 1 || external.IsValid() {
			s.AddToken("wan.cgnat", "no", "Not detected")
		}
		if private > 1 || (external.IsValid() && external.IsPrivate()) {
			s.AddToken("wan.double_nat", "yes", "Yes")
		} else if len(path) > 1 && seenPublic {
			s.AddToken("wan.double_nat", "no", "No")
		}
	}
	m := parseModem(page)
	for _, v := range []struct {
		id, format string
		v          *float64
	}{{"wan.ds_power", "%.1f dBmV", m.DownPower}, {"wan.us_power", "%.1f dBmV", m.UpPower}, {"wan.snr", "%.1f dB", m.SNR},
		{"wan.uncorrectables", "%.0f", m.Uncorrectable}, {"wan.optical_rx", "%.1f dBm", m.OpticalRx}} {
		if v.v != nil {
			s.Add(v.id, *v.v, fmt.Sprintf(v.format, *v.v))
		}
	}
	if url == "" {
		s.Skip("No readable modem status page (many require a login), so line signal levels were not checked.")
	}
	ext := "not reported"
	if external.IsValid() {
		ext = external.String()
	}
	if url == "" {
		url = "none"
	}
	delay := "not measured (the provider's router does not answer ping)"
	if sig.RTT > 0 {
		delay = fmt.Sprintf("%.1f ms / %.1f ms", sig.RTT, sig.Jitter)
	}
	s.Tables = append(s.Tables, model.Table{Title: "Connection evidence", Columns: []string{"Item", "Value"}, Rows: [][]string{
		{"Connection type evidence", evidence}, {"Provider", fmt.Sprintf("AS%d %s", r.env.ASN, r.env.ISP)},
		{"Public IP", r.env.PublicIP}, {"Router WAN address", ext},
		{"Provider hop delay / jitter", delay}, {"Modem status page", url},
	}})
	return
}
