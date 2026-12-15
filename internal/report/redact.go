package report

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"netpulse/internal/engine"
	"netpulse/internal/model"
)

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

var (
	reMAC = regexp.MustCompile(`\b([0-9A-Fa-f]{2}[:-][0-9A-Fa-f]{2}[:-][0-9A-Fa-f]{2})([:-][0-9A-Fa-f]{2}){3}\b`)
	reV6  = regexp.MustCompile(`[0-9a-fA-F]{1,4}(:[0-9a-fA-F]{0,4}){2,7}`)
	// The folder after home, Users or media is the account name.
	reHome = regexp.MustCompile(`(?i)([/\\](?:home|users|media)[/\\])[^/\\]+`)
)

// Tables whose "Name" column holds the names of devices at home.
var deviceTables = []string{"Devices on your network", "Printers"}

// genericNames are device names that identify nobody.
var genericNames = []string{"router", "gateway", "_gateway", "modem", "printer", "computer", "laptop", "phone", "device", "localhost"}

// minName is the shortest name also masked inside a sentence; anything shorter
// would blank ordinary words.
const minName = 3

// wordAt reports whether s[i:j] is not part of a longer word.
func wordAt(s string, i, j int) bool {
	letter := func(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) }
	before, _ := utf8.DecodeLastRuneInString(s[:i])
	after, _ := utf8.DecodeRuneInString(s[j:])
	return !letter(before) && !letter(after)
}

// maskNames replaces every name in v, preferring the longest at each place.
func maskNames(v string, names []string, masks map[string]string) string {
	if m, ok := masks[v]; ok {
		return m
	}
	var out strings.Builder
	done := 0
	for i := 0; i < len(v); i++ {
		for _, n := range names {
			if len(n) >= minName && strings.HasPrefix(v[i:], n) && wordAt(v, i, i+len(n)) {
				out.WriteString(v[done:i])
				out.WriteString(masks[n])
				done = i + len(n)
				i = done - 1
				break
			}
		}
	}
	out.WriteString(v[done:])
	return out.String()
}

// redact returns copies of s and compare with the public address, Wi-Fi and
// device names, account names and the device-specific half of every MAC address
// masked.
func redact(s *model.Scan, compare []engine.Delta) (*model.Scan, []engine.Delta, error) {
	b, err := json.Marshal(s)
	if err != nil {
		return nil, nil, err
	}
	c := &model.Scan{}
	if err := json.Unmarshal(b, c); err != nil {
		return nil, nil, err
	}
	var names []string
	masks := map[string]string{}
	name := func(n, mask string) {
		if _, ok := masks[n]; !ok && n != "" {
			names, masks[n] = append(names, n), mask
		}
	}
	for i, n := range s.Env.SSIDs {
		name(n, fmt.Sprintf("Network %d", i+1))
	}
	devices := 0
	device := func(n string) {
		if _, ok := masks[n]; ok || n == "" || n == "-" || n == "This computer" || slices.Contains(genericNames, strings.ToLower(n)) || strings.HasPrefix(n, "Printer at ") {
			return
		}
		devices++
		name(n, fmt.Sprintf("Device %d", devices))
	}
	for _, sec := range s.Sections {
		for _, t := range sec.Tables {
			if col := slices.Index(t.Columns, "Name"); col >= 0 && slices.Contains(deviceTables, t.Title) {
				for _, row := range t.Rows {
					if col < len(row) {
						device(row[col])
					}
				}
			}
		}
		for _, m := range sec.Metrics {
			if m.ID == "cable.peer" && m.Token == "found" {
				device(m.Display)
			}
		}
	}
	slices.SortStableFunc(names, func(a, b string) int { return len(b) - len(a) })
	var own netip.Prefix // our IPv6 delegation
	if a, err := netip.ParseAddr(s.Env.PublicIP6); err == nil {
		own, _ = a.Prefix(56)
	}
	// A merged partial scan may hold addresses from an earlier run.
	public := []string{}
	for _, v := range []string{s.Env.PublicIP, s.Env.PublicIP6} {
		if v != "" {
			public = append(public, v)
		}
	}
	for _, sec := range s.Sections {
		for _, t := range sec.Tables {
			for _, row := range t.Rows {
				if len(row) < 2 || !slices.Contains([]string{"Public IP", "Router WAN address", "IPv4", "IPv6"}, row[0]) {
					continue
				}
				for _, cell := range row[1:] {
					if a, err := netip.ParseAddr(cell); err == nil && a.IsGlobalUnicast() && !a.IsPrivate() && !cgnat.Contains(a) {
						public = append(public, cell)
					}
				}
			}
		}
	}
	scrub := func(v string) string {
		v = maskNames(v, names, masks)
		for _, ip := range public {
			mask := "203.0.113.xxx"
			if strings.Contains(ip, ":") {
				mask = "2001:db8::xxxx"
			}
			v = strings.ReplaceAll(v, ip, mask)
		}
		v = reMAC.ReplaceAllString(v, "$1:xx:xx:xx")
		v = reHome.ReplaceAllString(v, "${1}user")
		if own.IsValid() {
			v = reV6.ReplaceAllStringFunc(v, func(m string) string {
				if a, err := netip.ParseAddr(m); err == nil && own.Contains(a) {
					return "2001:db8::xxxx"
				}
				return m
			})
		}
		return v
	}
	c.Env.PublicIP, c.Env.PublicIP6, c.Env.SSIDs = scrub(c.Env.PublicIP), scrub(c.Env.PublicIP6), nil
	for i := range c.Sections {
		sec := &c.Sections[i]
		for j := range sec.Metrics {
			sec.Metrics[j].Display = scrub(sec.Metrics[j].Display)
		}
		for j := range sec.Notes {
			sec.Notes[j] = scrub(sec.Notes[j])
		}
		for j := range sec.Skipped {
			sec.Skipped[j] = scrub(sec.Skipped[j])
		}
		sec.Host = nil // the tables below carry the same facts, masked
		if sec.Timeline != nil {
			for j := range sec.Timeline.Outages {
				sec.Timeline.Outages[j].Target = scrub(sec.Timeline.Outages[j].Target)
			}
		}
		for _, t := range sec.Tables {
			account := slices.Index(t.Columns, "User")
			for _, row := range t.Rows {
				for k := range row {
					if k == account && !slices.Contains([]string{"", "-", "root", "SYSTEM"}, row[k]) {
						row[k] = "user"
					}
					row[k] = scrub(row[k])
				}
			}
		}
	}
	for i := range c.Issues {
		c.Issues[i].Detail = scrub(c.Issues[i].Detail)
	}
	changes := slices.Clone(compare)
	for i := range changes {
		x := &changes[i]
		for _, v := range []*string{&x.Before, &x.After} {
			// The other laptop's name may be from an older scan.
			if x.ID == "cable.peer" && *v != "Not found" {
				*v = "Other laptop"
			}
			*v = scrub(*v)
		}
	}
	return c, changes, nil
}
