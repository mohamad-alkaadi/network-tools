package probes

import (
	"context"
	"os"
	"strings"
	"testing"

	"netpulse/data"
	"netpulse/internal/lookup"
	"netpulse/internal/model"
	"netpulse/internal/platform"
)

func hostSample() platform.HostSample {
	s := func(pid int, name, path string, port int, remote string, rport int) platform.Socket {
		return platform.Socket{Proto: "tcp", PID: pid, Process: name, Path: path, LocalIP: "192.168.1.5", LocalPort: port, RemoteIP: remote, RemotePort: rport, Listen: remote == ""}
	}
	listen := func(pid int, name string, port int, ip string) platform.Socket {
		return platform.Socket{Proto: "tcp", PID: pid, Process: name, LocalIP: ip, LocalPort: port, Listen: true}
	}
	return platform.HostSample{
		Sockets: []platform.Socket{
			s(10, "web", "/usr/bin/web", 40000, "1.1.1.1", 443),
			s(10, "web", "/usr/bin/web", 40001, "1.1.1.1", 443), // same far end: listed once
			s(20, "evil", "/tmp/evil", 40002, "9.9.9.9", 4444),
			listen(30, "srv", 23, "0.0.0.0"), listen(30, "srv", 23, "::"),
			listen(os.Getpid(), "netpulse", 8080, "::"),
			listen(0, "", 22, "0.0.0.0"),
		},
		DNS:     map[string]string{"1.1.1.1": "one.one.one.one", "9.9.9.9": "dns9.example"},
		Traffic: map[int]platform.Traffic{10: {In: 300_000, Out: 3000}},
		Seconds: 1.5,
	}
}

func TestBuildHostReport(t *testing.T) {
	asn := lookup.NewASN(data.ASN)
	h := buildHost(context.Background(), hostSample(), asn, false)
	by := map[string]model.HostProcess{}
	for _, p := range h.Processes {
		by[p.Name] = p
	}
	if len(h.Processes) != 5 || h.Processes[0].Name != "evil" {
		t.Fatalf("%+v", h.Processes)
	}
	web := by["web"]
	if len(web.Conns) != 1 || web.DownKBs != 200 || web.UpKBs != 2 || !h.Rates {
		t.Errorf("web %+v", web)
	}
	if c := web.Conns[0]; c.Name != "one.one.one.one" || c.ASN != 13335 || !strings.Contains(strings.ToLower(c.Owner), "cloudflare") {
		t.Errorf("owner %+v", c)
	}
	if len(by["srv"].Ports) != 1 || by["srv"].Level != model.Review {
		t.Errorf("srv %+v", by["srv"])
	}
	if p := by["netpulse"]; !p.Self || p.Level != model.Normal {
		t.Errorf("self %+v", p)
	}
	if _, ok := by["Hidden (system or another user)"]; !ok {
		t.Errorf("hidden owner missing: %v", by)
	}
}

func TestHostSection(t *testing.T) {
	sample := hostSample()
	sample.Notes = []string{"run as root"}
	s := hostSection(buildHost(context.Background(), sample, lookup.NewASN(data.ASN), false))
	got := map[string]model.Metric{}
	for _, m := range s.Metrics {
		got[m.ID] = m
	}
	if got["host.suspicious"].Value != 1 || got["host.suspicious"].Display != "1 (evil)" || got["host.exposed_ports"].Value != 2 {
		t.Errorf("%+v", s.Metrics)
	}
	if got["host.download"].Display != "1.6 Mbps" || len(s.Tables) != 3 || s.Host == nil || len(s.Skipped) == 0 {
		t.Errorf("%+v", s)
	}
}

func TestHostSectionWithoutRates(t *testing.T) {
	sample := hostSample()
	sample.Traffic, sample.RateNote = nil, "no counters"
	for _, m := range hostSection(buildHost(context.Background(), sample, lookup.NewASN(data.ASN), false)).Metrics {
		if m.ID == "host.download" || m.ID == "host.upload" {
			t.Errorf("unmeasured speed reported: %+v", m)
		}
	}
}
