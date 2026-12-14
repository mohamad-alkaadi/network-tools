package engine

import (
	"slices"
	"testing"

	"netpulse/internal/model"
)

func conn(ip string, port int, name string, asn uint32) model.HostSocket {
	return model.HostSocket{Proto: "tcp", LocalIP: "192.168.1.5", LocalPort: 50000, RemoteIP: ip, RemotePort: port, Name: name, ASN: asn}
}

func listen(proto, ip string, port int) model.HostSocket {
	return model.HostSocket{Proto: proto, LocalIP: ip, LocalPort: port, Listen: true}
}

func TestHostRules(t *testing.T) {
	named := conn("93.184.216.34", 443, "example.com", 64500)
	bare := conn("203.0.113.9", 443, "", 64500)
	for _, c := range []struct {
		name  string
		p     model.HostProcess
		level string
		codes []string
	}{
		{"plain browser", model.HostProcess{Name: "firefox", Path: "/usr/lib/firefox/firefox", Conns: []model.HostSocket{named}}, model.Normal, nil},
		{"browser to CDN without a name", model.HostProcess{Name: "firefox", Path: "/usr/bin/firefox", Conns: []model.HostSocket{conn("104.16.0.1", 443, "", 13335)}}, model.Normal, nil},
		{"linux tmp", model.HostProcess{Name: "x", Path: "/tmp/x", Conns: []model.HostSocket{named}}, model.Suspicious, []string{"temp_exec"}},
		{"shm", model.HostProcess{Name: "x", Path: "/dev/shm/.x"}, model.Suspicious, []string{"temp_exec"}},
		{"windows temp", model.HostProcess{Name: "x", Path: `C:\Users\Jo Smith\AppData\Local\Temp\x.exe`}, model.Suspicious, []string{"temp_exec"}},
		{"mac temp", model.HostProcess{Name: "x", Path: "/private/var/folders/ab/T/x"}, model.Suspicious, []string{"temp_exec"}},
		{"appimage", model.HostProcess{Name: "x", Path: "/tmp/.mount_Obsid1/obsidian"}, model.Review, []string{"app_mount"}},
		{"downloads", model.HostProcess{Name: "x", Path: "/home/a/Downloads/tool"}, model.Review, []string{"download_exec"}},
		{"downloads windows", model.HostProcess{Name: "x", Path: `C:\Users\a\downloads\tool.exe`}, model.Review, []string{"download_exec"}},
		{"c2 public", model.HostProcess{Name: "x", Conns: []model.HostSocket{conn("93.184.216.34", 4444, "example.com", 1)}}, model.Suspicious, []string{"c2_port"}},
		{"c2 on the LAN", model.HostProcess{Name: "adb", Conns: []model.HostSocket{conn("192.168.1.20", 5555, "", 0)}}, model.Review, []string{"c2_lan"}},
		{"c2 on loopback", model.HostProcess{Name: "x", Conns: []model.HostSocket{conn("127.0.0.1", 6667, "", 0)}}, model.Normal, nil},
		{"raw ip", model.HostProcess{Name: "x", Conns: []model.HostSocket{bare}}, model.Review, []string{"raw_ip"}},
		{"unknown uploader", model.HostProcess{Name: "x", UpKBs: 900, Conns: []model.HostSocket{named}}, model.Review, []string{"upload"}},
		{"sync uploader", model.HostProcess{Name: "Dropbox", UpKBs: 900, Conns: []model.HostSocket{named}}, model.Normal, nil},
		{"small upload", model.HostProcess{Name: "x", UpKBs: 400, Conns: []model.HostSocket{named}}, model.Normal, nil},
		{"upload to a raw ip", model.HostProcess{Name: "x", UpKBs: 900, Conns: []model.HostSocket{bare}}, model.Suspicious, []string{"raw_ip", "upload"}},
		{"telnet open", model.HostProcess{Name: "telnetd", Ports: []model.HostSocket{listen("tcp", "0.0.0.0", 23)}}, model.Review, []string{"risky_port"}},
		{"web server open", model.HostProcess{Name: "node", Ports: []model.HostSocket{listen("tcp", "::", 3000)}}, model.Review, []string{"exposed_port"}},
		{"bound to the LAN address", model.HostProcess{Name: "node", Ports: []model.HostSocket{listen("tcp", "192.168.1.5", 3000)}}, model.Review, []string{"exposed_port"}},
		{"local only", model.HostProcess{Name: "node", Ports: []model.HostSocket{listen("tcp", "127.0.0.1", 3000), listen("tcp", "::1", 23)}}, model.Normal, nil},
		{"mdns", model.HostProcess{Name: "avahi", Ports: []model.HostSocket{listen("udp", "0.0.0.0", 5353)}}, model.Normal, nil},
		{"udp client socket", model.HostProcess{Name: "x", Ports: []model.HostSocket{listen("udp", "0.0.0.0", 51000)}}, model.Normal, nil},
		{"udp service", model.HostProcess{Name: "x", Ports: []model.HostSocket{listen("udp", "0.0.0.0", 1194)}}, model.Review, []string{"exposed_port"}},
		{"multicast group", model.HostProcess{Name: "x", Ports: []model.HostSocket{listen("udp", "239.255.255.250", 3702)}}, model.Normal, nil},
		{"backdoor port waiting", model.HostProcess{Name: "x", Ports: []model.HostSocket{listen("tcp", "0.0.0.0", 31337)}}, model.Review, []string{"c2_listen"}},
		{"windows file sharing", model.HostProcess{Name: "System", PID: 4, Ports: []model.HostSocket{listen("tcp", "0.0.0.0", 445)}}, model.Normal, nil},
		{"fake svchost", model.HostProcess{Name: "svchost", Path: `C:\Users\a\AppData\Roaming\svchost.exe`, Ports: []model.HostSocket{listen("tcp", "0.0.0.0", 135)}}, model.Review, []string{"risky_port"}},
		{"netpulse itself", model.HostProcess{Name: "netpulse", Self: true, Path: "/tmp/go-build/netpulse", Ports: []model.HostSocket{listen("tcp", "::", 8080)}}, model.Normal, nil},
	} {
		h := &model.HostReport{Processes: []model.HostProcess{c.p}, Resolved: true}
		if err := ScoreHost(h); err != nil {
			t.Fatal(err)
		}
		p := h.Processes[0]
		if p.Level != c.level || !slices.Equal(p.Reasons, c.codes) {
			t.Errorf("%s: %s %v, want %s %v", c.name, p.Level, p.Reasons, c.level, c.codes)
		}
	}
}

func TestHostRulesMarkSocketsAndOrder(t *testing.T) {
	h := &model.HostReport{Resolved: true, Processes: []model.HostProcess{
		{Name: "calm", DownKBs: 9000},
		{Name: "odd", Ports: []model.HostSocket{listen("tcp", "0.0.0.0", 23), listen("tcp", "127.0.0.1", 9)}},
		{Name: "bad", Path: "/tmp/bad", Conns: []model.HostSocket{conn("93.184.216.34", 1337, "e.com", 1)}},
	}}
	ScoreHost(h)
	ScoreHost(h) // grading twice changes nothing
	if h.Processes[0].Name != "bad" || h.Processes[1].Name != "odd" || h.Processes[2].Name != "calm" {
		t.Fatalf("order: %+v", h.Processes)
	}
	odd := h.Processes[1]
	if !odd.Ports[0].Exposed || odd.Ports[0].Level != model.Review || odd.Ports[1].Exposed || odd.Ports[1].Level != model.Normal {
		t.Errorf("ports %+v", odd.Ports)
	}
	if c := h.Processes[0].Conns[0]; c.Level != model.Suspicious || !slices.Equal(c.Reasons, []string{"c2_port"}) {
		t.Errorf("conn %+v", c)
	}
}

func TestOfflineSkipsRawIPRule(t *testing.T) {
	h := &model.HostReport{Processes: []model.HostProcess{{Name: "x", Conns: []model.HostSocket{conn("203.0.113.9", 443, "", 64500)}}}}
	ScoreHost(h)
	if h.Processes[0].Level != model.Normal {
		t.Fatal(h.Processes[0].Reasons)
	}
}

// A browser's name buys nothing when it runs from a temporary or download folder.
func TestBorrowedNameIsNotTrusted(t *testing.T) {
	h := &model.HostReport{Processes: []model.HostProcess{{Name: "chrome", Path: "/home/a/Downloads/chrome", UpKBs: 900}}}
	ScoreHost(h)
	if !slices.Equal(h.Processes[0].Reasons, []string{"download_exec", "upload"}) {
		t.Fatal(h.Processes[0].Reasons)
	}
}
