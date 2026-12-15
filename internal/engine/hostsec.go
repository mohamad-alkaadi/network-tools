package engine

import (
	"cmp"
	"net/netip"
	"path"
	"slices"
	"strings"

	"netpulse/internal/bench"
	"netpulse/internal/model"
)

var levelRank = map[string]int{model.Normal: 0, model.Review: 1, model.Suspicious: 2}

// ScoreHost grades every program and socket with fixed rules and sorts the
// programs worst first. It may be applied more than once.
func ScoreHost(h *model.HostReport) error {
	d, err := bench.Load()
	if err != nil {
		return err
	}
	for i := range h.Processes {
		scoreProcess(d, &h.Processes[i], h.Resolved)
	}
	slices.SortStableFunc(h.Processes, func(a, b model.HostProcess) int {
		return cmp.Or(cmp.Compare(levelRank[b.Level], levelRank[a.Level]),
			cmp.Compare(b.DownKBs+b.UpKBs, a.DownKBs+a.UpKBs),
			cmp.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)), cmp.Compare(a.PID, b.PID))
	})
	return nil
}

func scoreProcess(d *bench.Dictionary, p *model.HostProcess, resolved bool) {
	p.Level, p.Reasons = model.Normal, nil
	flag := func(level *string, reasons *[]string, code string) {
		if !slices.Contains(*reasons, code) {
			*reasons = append(*reasons, code)
		}
		if l := d.HostRules[code].Level; levelRank[l] > levelRank[*level] {
			*level = l
		}
	}
	whole := func(code string) { flag(&p.Level, &p.Reasons, code) }
	if code := pathRule(p.Path); code != "" && !p.Self {
		whole(code)
	}
	rawIP := false
	for _, list := range [][]model.HostSocket{p.Ports, p.Conns} {
		for i := range list {
			s := &list[i]
			s.Level, s.Reasons = model.Normal, nil
			var code string
			if s.Listen {
				s.Exposed = exposed(s.LocalIP)
				if s.Exposed && !p.Self {
					code = listenRule(d.HostParams, p, s)
				}
			} else {
				code = connRule(d.HostParams, p, s, resolved)
			}
			if code == "" {
				continue
			}
			rawIP = rawIP || code == "raw_ip"
			flag(&s.Level, &s.Reasons, code)
			whole(code)
		}
	}
	if p.HighUploads >= d.HostParams.UploadSamples && !p.Self && !(installed(p.Path) && knownUploader(d.HostParams, p.Name)) {
		whole("upload")
		if rawIP { // heavy sending to an address nobody can name
			p.Level = model.Suspicious
		}
	}
}

// pathRule judges where a program was started from.
func pathRule(path string) string {
	p := strings.ToLower(strings.ReplaceAll(path, `\`, "/"))
	switch {
	case strings.HasPrefix(p, "/tmp/.mount_"): // AppImage
		return "app_mount"
	case strings.HasPrefix(p, "/tmp/"), strings.HasPrefix(p, "/var/tmp/"), strings.HasPrefix(p, "/dev/shm/"),
		strings.HasPrefix(p, "/private/tmp/"), strings.HasPrefix(p, "/private/var/tmp/"),
		strings.HasPrefix(p, "/private/var/folders/") && !strings.Contains(p, "/apptranslocation/"),
		strings.Contains(p, "/appdata/local/temp/"), strings.Contains(p, ":/windows/temp/"):
		return "temp_exec"
	case strings.Contains(p, "/downloads/"), strings.Contains(p, "/apptranslocation/"):
		return "download_exec"
	}
	return ""
}

// installDirs are where installers put programs and ordinary users cannot write.
var installDirs = []string{"/usr/", "/bin/", "/sbin/", "/opt/", "/snap/", "/app/", "/var/lib/flatpak/",
	"/applications/", "/system/library/", "/system/applications/"}

var windowsInstallDirs = []string{"/program files/", "/program files (x86)/", "/windows/system32/"}

// installed reports whether a program runs from a system or application folder.
// A name is free to borrow; writing to these folders needs an administrator.
func installed(exe string) bool {
	p := path.Clean(strings.ToLower(strings.ReplaceAll(exe, `\`, "/")))
	dirs := installDirs
	if len(p) > 2 && p[1] == ':' { // Windows drive letter
		p, dirs = p[2:], windowsInstallDirs
	}
	return slices.ContainsFunc(dirs, func(d string) bool { return strings.HasPrefix(p, d) })
}

// exposed reports whether other devices can reach a socket bound to ip.
func exposed(ip string) bool {
	a, err := netip.ParseAddr(ip)
	return err == nil && !a.IsLoopback() && !a.IsMulticast()
}

func listenRule(params bench.HostParams, p *model.HostProcess, s *model.HostSocket) string {
	port := s.LocalPort
	// An unconnected UDP socket on a high port is a client waiting for replies.
	if slices.Contains(params.ExpectedPorts, port) || (s.Proto == "udp" && port >= 32768) || windowsOwn(params, p, port) {
		return ""
	}
	switch {
	case slices.Contains(params.C2Ports, port):
		return "c2_listen"
	case slices.Contains(params.RiskyPorts, port):
		return "risky_port"
	}
	return "exposed_port"
}

// windowsOwn matches services Windows itself opens. A program that only
// borrows the name gives itself away by its location.
func windowsOwn(params bench.HostParams, p *model.HostProcess, port int) bool {
	if !slices.Contains(params.SystemNames, strings.ToLower(p.Name)) ||
		!(slices.Contains(params.SystemPorts, port) || (port >= 49664 && port <= 49700)) {
		return false
	}
	path := strings.ToLower(p.Path)
	return path == "" || strings.Contains(path, `:\windows\system32\`)
}

func connRule(params bench.HostParams, p *model.HostProcess, s *model.HostSocket, resolved bool) string {
	a, err := netip.ParseAddr(s.RemoteIP)
	if err != nil || a.IsLoopback() || p.Self {
		return ""
	}
	public := a.IsGlobalUnicast() && !a.IsPrivate() && !cgnat.Contains(a)
	// A connection to one of our own listening ports was opened by the peer,
	// so the remote port number says nothing.
	inbound := slices.ContainsFunc(p.Ports, func(l model.HostSocket) bool { return l.Proto == s.Proto && l.LocalPort == s.LocalPort })
	switch {
	case !inbound && slices.Contains(params.C2Ports, s.RemotePort):
		if public {
			return "c2_port"
		}
		return "c2_lan"
	case !inbound && resolved && public && s.Name == "" && !s.NameUnknown && !slices.Contains(params.TrustedASNs, s.ASN) &&
		!(s.RemotePort == 443 && provider(params, s.Owner)):
		return "raw_ip"
	}
	return ""
}

// provider reports whether the address owner is a large cloud, CDN or software
// company, whose servers often have no reverse-DNS name.
func provider(params bench.HostParams, owner string) bool {
	owner = strings.ToLower(owner)
	return slices.ContainsFunc(params.TrustedOrgs, func(o string) bool { return strings.Contains(owner, o) })
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// knownUploader matches browsers, sync and call programs by name.
func knownUploader(params bench.HostParams, name string) bool {
	name = strings.ToLower(name)
	return slices.ContainsFunc(params.Uploaders, func(u string) bool {
		rest, ok := strings.CutPrefix(name, u)
		// "chrome" and "Chrome Helper", not "chromedriver-x".
		return ok && (rest == "" || strings.ContainsAny(rest[:1], " -_."))
	}) || strings.HasPrefix(name, "google chrome") || strings.HasPrefix(name, "microsoft ")
}
