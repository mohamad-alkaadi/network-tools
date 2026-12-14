package report

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"netpulse/internal/model"
)

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

var (
	reMAC = regexp.MustCompile(`\b([0-9A-Fa-f]{2}[:-][0-9A-Fa-f]{2}[:-][0-9A-Fa-f]{2})([:-][0-9A-Fa-f]{2}){3}\b`)
	reV6  = regexp.MustCompile(`[0-9a-fA-F]{1,4}(:[0-9a-fA-F]{0,4}){2,7}`)
	// The folder after home, Users or media is the account name.
	reHome = regexp.MustCompile(`(?i)([/\\](?:home|users|media)[/\\])[^/\\]+`)
)

// redact returns a copy of s with the public address, Wi-Fi names, account names
// and the device-specific half of every MAC address masked.
func redact(s *model.Scan) (*model.Scan, error) {
	b, err := json.Marshal(s)
	if err != nil {
		return nil, err
	}
	c := &model.Scan{}
	if err := json.Unmarshal(b, c); err != nil {
		return nil, err
	}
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
		if i := slices.Index(s.Env.SSIDs, v); i >= 0 {
			return fmt.Sprintf("Network %d", i+1)
		}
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
	return c, nil
}
