package probes

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"netpulse/internal/bench"
	"netpulse/internal/engine"
	"netpulse/internal/lookup"
	"netpulse/internal/model"
	"netpulse/internal/platform"
	"netpulse/internal/tables"
)

// Limits that keep a busy machine from growing the report without bound.
const (
	maxProcesses = 200
	maxPorts     = 40
	maxConns     = 50
	maxLookups   = 64
	rateWindow   = 1500 * time.Millisecond
)

const hiddenOwner = "Hidden (system or another user)"

// CollectHost looks at this computer's sockets and grades what it finds.
func CollectHost(ctx context.Context, online bool) (*model.HostReport, error) {
	sample, err := platform.SampleHost(ctx, rateWindow)
	if err != nil {
		return nil, err
	}
	if d, err := bench.Load(); err == nil {
		sample.HighUploads = sustained(sample, d.HostParams.UploadKBs, d.HostParams.UploadSamples, func() (platform.HostSample, error) {
			return platform.SampleHost(ctx, rateWindow)
		})
	}
	return buildHost(ctx, sample, tables.ASN(), online), nil
}

// sustained counts, for each program over limit in first, how many samples in a
// row stayed over it, taking up to want samples. Quiet machines are read once.
func sustained(first platform.HostSample, limit float64, want int, again func() (platform.HostSample, error)) map[int]int {
	over := func(h platform.HostSample, pid int) bool {
		return pid != 0 && h.Seconds > 0 && float64(h.Traffic[pid].Out)/h.Seconds/1000 > limit
	}
	count, running := map[int]int{}, map[int]bool{}
	for pid := range first.Traffic {
		if over(first, pid) {
			count[pid], running[pid] = 1, true
		}
	}
	for n := 1; n < want && len(running) > 0; n++ {
		next, err := again()
		if err != nil {
			break
		}
		for pid := range running {
			if over(next, pid) {
				count[pid]++
			} else {
				delete(running, pid)
			}
		}
	}
	return count
}

// Reverse DNS answers, kept between live refreshes. "" = the address has none.
var (
	namesMu sync.Mutex
	names   = map[string]string{}
)

// resolve asks for the names of the addresses the system cache did not know.
func resolve(ctx context.Context, ips []string) map[string]string {
	res := map[string]string{}
	var ask []string
	namesMu.Lock()
	for _, ip := range ips {
		if n, ok := names[ip]; ok {
			res[ip] = n
		} else if len(ask) < maxLookups {
			ask = append(ask, ip)
		}
	}
	namesMu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var mu sync.Mutex
	parallel(ctx, len(ask), func(i int) {
		found, err := net.DefaultResolver.LookupAddr(ctx, ask[i])
		var dns *net.DNSError
		name := ""
		switch {
		case err == nil && len(found) > 0:
			name = strings.TrimSuffix(found[0], ".")
		case errors.As(err, &dns) && dns.IsNotFound:
		default:
			return // no answer proves nothing
		}
		mu.Lock()
		res[ask[i]] = name
		mu.Unlock()
	})
	namesMu.Lock()
	defer namesMu.Unlock()
	if len(names) > 512 {
		clear(names)
	}
	for _, ip := range ask {
		if n, ok := res[ip]; ok {
			names[ip] = n
		}
	}
	return res
}

func isPublic(ip string) bool {
	a, err := netip.ParseAddr(ip)
	return err == nil && a.IsGlobalUnicast() && !a.IsPrivate() && !netip.MustParsePrefix("100.64.0.0/10").Contains(a)
}

// buildHost groups sockets by program, names the far ends and grades them.
func buildHost(ctx context.Context, sample platform.HostSample, asn lookup.ASN, online bool) *model.HostReport {
	h := &model.HostReport{Time: time.Now(), Processes: []model.HostProcess{}, Rates: sample.Traffic != nil,
		RateNote: sample.RateNote, Resolved: online, Notes: sample.Notes}

	var unnamed []string
	for _, s := range sample.Sockets {
		if !s.Listen && isPublic(s.RemoteIP) && sample.DNS[s.RemoteIP] == "" && !slices.Contains(unnamed, s.RemoteIP) {
			unnamed = append(unnamed, s.RemoteIP)
		}
	}
	found := map[string]string{}
	if online {
		found = resolve(ctx, unnamed)
	}

	index := map[int]int{}
	seen := map[string]bool{}
	for _, s := range sample.Sockets {
		i, ok := index[s.PID]
		if !ok {
			p := model.HostProcess{PID: s.PID, Name: cmp.Or(s.Process, "Unknown program"), Path: s.Path, User: s.User,
				Self: s.PID == os.Getpid(), HighUploads: sample.HighUploads[s.PID], Ports: []model.HostSocket{}, Conns: []model.HostSocket{}}
			if s.PID == 0 {
				p.Name, p.Path, p.User = hiddenOwner, "", ""
			}
			if t, ok := sample.Traffic[s.PID]; ok && sample.Seconds > 0 && s.PID != 0 {
				p.DownKBs = round1(float64(t.In) / sample.Seconds / 1000)
				p.UpKBs = round1(float64(t.Out) / sample.Seconds / 1000)
			}
			i = len(h.Processes)
			index[s.PID], h.Processes = i, append(h.Processes, p)
		}
		out := model.HostSocket{Proto: s.Proto, LocalIP: s.LocalIP, LocalPort: s.LocalPort, Listen: s.Listen}
		key := ""
		if s.Listen {
			a, _ := netip.ParseAddr(s.LocalIP)
			key = fmt.Sprint(s.PID, s.Proto, s.LocalPort, a.IsLoopback(), a.IsMulticast())
		} else {
			out.RemoteIP, out.RemotePort = s.RemoteIP, s.RemotePort
			key = fmt.Sprint(s.PID, s.Proto, s.RemoteIP, s.RemotePort)
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		if s.Listen {
			h.Processes[i].Ports = append(h.Processes[i].Ports, out)
			continue
		}
		if a, err := netip.ParseAddr(s.RemoteIP); err == nil && isPublic(s.RemoteIP) {
			if as, ok := asn.Lookup(a); ok {
				out.ASN, out.Owner = as.Number, strings.Clone(as.Name)
			}
			name, answered := found[s.RemoteIP]
			out.Name = cmp.Or(sample.DNS[s.RemoteIP], name)
			out.NameUnknown = out.Name == "" && !answered
		}
		h.Processes[i].Conns = append(h.Processes[i].Conns, out)
	}
	if err := engine.ScoreHost(h); err != nil {
		h.Notes = append(h.Notes, "The rules could not be loaded, so nothing was graded.")
	}

	trim := func(l []model.HostSocket, n int) []model.HostSocket {
		// Flagged entries first, so a limit can never hide them.
		slices.SortStableFunc(l, func(a, b model.HostSocket) int {
			return cmp.Or(cmp.Compare(len(b.Reasons), len(a.Reasons)), cmp.Compare(a.LocalPort, b.LocalPort))
		})
		if len(l) > n {
			h.Notes = append(h.Notes, "Very long lists were shortened.")
			return l[:n]
		}
		return l
	}
	for i := range h.Processes {
		h.Processes[i].Ports = trim(h.Processes[i].Ports, maxPorts)
		h.Processes[i].Conns = trim(h.Processes[i].Conns, maxConns)
	}
	if len(h.Processes) > maxProcesses {
		h.Processes = h.Processes[:maxProcesses]
		h.Notes = append(h.Notes, "Only the first 200 programs are listed.")
	}
	slices.Sort(h.Notes)
	h.Notes = slices.Compact(h.Notes)
	return h
}

func round1(v float64) float64 { return math.Round(v*10) / 10 }

// mbps shows kilobytes per second as megabits per second.
func mbps(kbs float64) string { return fmt.Sprintf("%.1f Mbps", kbs*8/1000) }

var verdictWords = map[string]string{model.Normal: "Normal", model.Review: "Review", model.Suspicious: "Suspicious"}

// hostSection turns a graded report into metrics and report tables.
func hostSection(h *model.HostReport) (s model.Section) {
	s.Host = h
	var bad []string
	review, exposed := 0, 0
	var down, up float64
	apps := model.Table{Title: "Programs using the network", Columns: []string{"Program", "PID", "Verdict", "Why", "Down", "Up", "Location", "User"}}
	ports := model.Table{Title: "Listening ports", Columns: []string{"Program", "Protocol", "Address", "Port", "Reachable from", "Verdict"}}
	conns := model.Table{Title: "Active connections", Columns: []string{"Program", "Remote address", "Port", "Owner", "Name", "Verdict"}}
	why := func(codes []string) string {
		d, err := bench.Load()
		if err != nil {
			return strings.Join(codes, ", ")
		}
		var out []string
		for _, c := range codes {
			out = append(out, d.HostRules[c].Label)
		}
		return strings.Join(out, "; ")
	}
	rate := func(v float64) string {
		if !h.Rates {
			return "-"
		}
		return fmt.Sprintf("%.1f KB/s", v)
	}
	for _, p := range h.Processes {
		switch p.Level {
		case model.Suspicious:
			bad = append(bad, p.Name)
		case model.Review:
			review++
		}
		down, up = down+p.DownKBs, up+p.UpKBs
		pid := "-"
		if p.PID > 0 {
			pid = fmt.Sprint(p.PID)
		}
		apps.Rows = append(apps.Rows, []string{p.Name, pid, verdictWords[p.Level], why(p.Reasons), rate(p.DownKBs), rate(p.UpKBs), cmp.Or(p.Path, "-"), cmp.Or(p.User, "-")})
		for _, o := range p.Ports {
			from := "This computer only"
			if a, err := netip.ParseAddr(o.LocalIP); err == nil && a.IsMulticast() {
				from = "Multicast group"
			}
			if o.Exposed {
				from = "Other devices"
				if o.Level != model.Normal {
					exposed++
				}
			}
			ports.Rows = append(ports.Rows, []string{p.Name, o.Proto, o.LocalIP, fmt.Sprint(o.LocalPort), from, verdictWords[o.Level]})
		}
		for _, c := range p.Conns {
			conns.Rows = append(conns.Rows, []string{p.Name, c.RemoteIP, fmt.Sprint(c.RemotePort), cmp.Or(c.Owner, "-"), cmp.Or(c.Name, "-"), verdictWords[c.Level]})
		}
	}
	display := fmt.Sprint(len(bad))
	if len(bad) > 0 {
		display += " (" + strings.Join(bad[:min(len(bad), 3)], ", ") + ")"
	}
	s.Add("host.suspicious", float64(len(bad)), display)
	s.Add("host.review", float64(review), fmt.Sprint(review))
	s.Add("host.exposed_ports", float64(exposed), fmt.Sprint(exposed))
	if h.Rates {
		s.Add("host.download", down, mbps(down))
		s.Add("host.upload", up, mbps(up))
	}
	s.Tables = []model.Table{apps, ports, conns}
	if h.RateNote != "" {
		s.Notes = append(s.Notes, h.RateNote)
	}
	s.Notes = append(s.Notes, "A flag means a program is worth checking; it is not proof of infection. Firewall rules are not examined.")
	for _, n := range h.Notes {
		s.Skip(n)
	}
	if !h.Resolved {
		s.Skip("The internet is unreachable, so remote addresses were not looked up by name.")
	}
	return
}

func hostProbe(ctx context.Context, r *run) model.Section {
	h, err := CollectHost(ctx, r.online)
	if err != nil {
		var s model.Section
		s.Skip("This computer's sockets could not be listed: " + err.Error())
		return s
	}
	return hostSection(h)
}
