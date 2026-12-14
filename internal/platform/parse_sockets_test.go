package platform

import (
	"testing"
)

func find(t *testing.T, list []Socket, proto string, port int) Socket {
	t.Helper()
	for _, s := range list {
		if s.Proto == proto && s.LocalPort == port {
			return s
		}
	}
	t.Fatalf("no %s socket on port %d in %+v", proto, port, list)
	return Socket{}
}

func TestParseSS(t *testing.T) {
	out := "udp UNCONN 0 0 0.0.0.0%virbr0:67 0.0.0.0:*\n" +
		"tcp LISTEN 0 4096 127.0.0.1:631 0.0.0.0:* users:((\"cupsd\",pid=900,fd=7))\n" +
		"tcp LISTEN 0 128 [::]:22 [::]:* users:((\"sshd\",pid=801,fd=3),(\"systemd\",pid=1,fd=40))\n" +
		"tcp LISTEN 0 128 *:8000 *:* users:((\"my app\",pid=44,fd=3))\n" +
		"tcp ESTAB 0 0 10.0.0.5:45378 160.79.104.10:443 users:((\"firefox\",pid=55,fd=9))\n" +
		"\t cubic rtt:17/7 bytes_sent:2456579 bytes_retrans:2751 bytes_acked:2453829 bytes_received:4527048 segs_out:4005\n" +
		"tcp ESTAB 0 0 [::ffff:10.0.0.5]:5000 [::ffff:203.0.113.9]:4444 users:((\"x\",pid=56,fd=1)) cubic bytes_acked:10 bytes_received:20\n" +
		"tcp TIME-WAIT 0 0 10.0.0.5:40000 1.1.1.1:443\n"
	s := parseSS(out)
	if len(s) != 6 {
		t.Fatalf("got %d: %+v", len(s), s)
	}
	if d := find(t, s, "udp", 67); !d.Listen || d.LocalIP != "0.0.0.0" || d.PID != 0 {
		t.Errorf("udp %+v", d)
	}
	if d := find(t, s, "tcp", 22); !d.Listen || d.LocalIP != "::" || d.PID != 801 || d.Process != "sshd" {
		t.Errorf("ssh %+v", d)
	}
	if d := find(t, s, "tcp", 8000); d.LocalIP != "::" || d.Process != "my app" {
		t.Errorf("wildcard %+v", d)
	}
	if d := find(t, s, "tcp", 45378); d.Listen || d.RemoteIP != "160.79.104.10" || d.RemotePort != 443 || d.Sent != 2456579 || d.Received != 4527048 {
		t.Errorf("estab %+v", d)
	}
	if d := find(t, s, "tcp", 5000); d.RemoteIP != "203.0.113.9" || d.Sent != 10 || d.Received != 20 {
		t.Errorf("oneline %+v", d)
	}
}

func TestParseProcNet(t *testing.T) {
	out := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" +
		"   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 111 1\n" +
		"   1: 0500000A:B142 0A684FA0:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 222 1\n" +
		"   2: 0500000A:B143 0A684FA0:01BB 06 00000000:00000000 00:00000000 00000000     0        0 0 1\n"
	s := parseProcNet(out, "tcp")
	if len(s) != 2 || s[0].Inode != 111 || !s[0].Listen || s[0].LocalPort != 22 || s[0].LocalIP != "0.0.0.0" {
		t.Fatalf("%+v", s)
	}
	if s[1].LocalIP != "10.0.0.5" || s[1].RemoteIP != "160.79.104.10" || s[1].RemotePort != 443 {
		t.Fatalf("%+v", s[1])
	}
	v6 := "h\n 0: 00000000000000000000000001000000:1F90 00000000000000000000000000000000:0000 0A 0:0 0:0 0 0 0 333 1\n"
	if s := parseProcNet(v6, "tcp"); len(s) != 1 || s[0].LocalIP != "::1" || s[0].LocalPort != 8080 {
		t.Fatalf("v6 %+v", s)
	}
}

func TestParseWindowsSockets(t *testing.T) {
	out := `{"tcp":[{"LocalAddress":"0.0.0.0","LocalPort":445,"RemoteAddress":"0.0.0.0","RemotePort":0,"State":"Listen","OwningProcess":4},
{"LocalAddress":"10.0.0.5","LocalPort":50000,"RemoteAddress":"52.1.2.3","RemotePort":443,"State":"Established","OwningProcess":77}],
"udp":{"LocalAddress":"0.0.0.0","LocalPort":5353,"OwningProcess":77},
"proc":[{"Id":4,"ProcessName":"System","Path":null},{"Id":77,"ProcessName":"app","Path":"C:\\Users\\Jo Smith\\AppData\\Local\\Temp\\app.exe"}],
"dns":[{"Data":"52.1.2.3","Entry":"api.example.com"}]}`
	s, dns, err := parseWindowsSockets([]byte(out))
	if err != nil || len(s) != 3 {
		t.Fatal(err, s)
	}
	if d := find(t, s, "tcp", 445); !d.Listen || d.Process != "System" || d.RemoteIP != "" {
		t.Errorf("%+v", d)
	}
	if d := find(t, s, "tcp", 50000); d.Listen || d.Path != `C:\Users\Jo Smith\AppData\Local\Temp\app.exe` {
		t.Errorf("%+v", d)
	}
	if d := find(t, s, "udp", 5353); !d.Listen || d.PID != 77 {
		t.Errorf("%+v", d)
	}
	if dns["52.1.2.3"] != "api.example.com" {
		t.Error(dns)
	}
	if _, _, err := parseWindowsSockets([]byte("oops")); err == nil {
		t.Error("garbage accepted")
	}
}

func TestParseNetstatANO(t *testing.T) {
	s := parseNetstatANO("\r\nActive Connections\r\n  Proto  Local Address  Foreign Address  State  PID\r\n" +
		"  TCP    0.0.0.0:135       0.0.0.0:0          LISTENING       900\r\n" +
		"  TCP    [::]:445          [::]:0             ABHOEREN        4\r\n" +
		"  TCP    10.0.0.5:50001    52.1.2.3:443       ESTABLISHED     77\r\n" +
		"  TCP    10.0.0.5:50002    52.1.2.3:443       TIME_WAIT       0\r\n" +
		"  UDP    0.0.0.0:5353      *:*                                77\r\n")
	if len(s) != 4 || !find(t, s, "tcp", 135).Listen || !find(t, s, "tcp", 445).Listen || find(t, s, "tcp", 50001).PID != 77 || find(t, s, "udp", 5353).PID != 77 {
		t.Fatalf("%+v", s)
	}
	n := parseTasklist("\"svchost.exe\",\"900\",\"Services\",\"0\",\"9,000 K\"\r\n\"app, v2.exe\",\"77\",\"Console\",\"1\",\"1 K\"\r\n")
	if n[900] != "svchost" || n[77] != "app, v2" {
		t.Fatal(n)
	}
}

func TestParseLsof(t *testing.T) {
	out := "p501\ncGoogle Chrome Helper\nLalice\nf10\ntIPv4\nPTCP\nn10.0.0.5:52000->142.250.1.1:443\nTST=ESTABLISHED\n" +
		"f11\ntIPv6\nPTCP\nn*:8000\nTST=LISTEN\nf12\ntIPv4\nPUDP\nn*:5353\nf13\nPUDP\nn*:*\nf14\nPTCP\nn10.0.0.5:52001->1.1.1.1:443\nTST=CLOSE_WAIT\n" +
		"p88\ncrapportd\nLalice\nf3\ntIPv6\nPTCP\nn[::1]:49000\nTST=LISTEN\n"
	s := parseLsof(out)
	if len(s) != 4 {
		t.Fatalf("%+v", s)
	}
	if d := find(t, s, "tcp", 52000); d.Process != "Google Chrome Helper" || d.PID != 501 || d.User != "alice" || d.RemoteIP != "142.250.1.1" {
		t.Errorf("%+v", d)
	}
	if d := find(t, s, "tcp", 8000); !d.Listen || d.LocalIP != "::" {
		t.Errorf("%+v", d)
	}
	if d := find(t, s, "tcp", 49000); d.LocalIP != "::1" || d.PID != 88 {
		t.Errorf("%+v", d)
	}
}

func TestParseNetstatListen(t *testing.T) {
	s := parseNetstatListen("Active Internet connections (including servers)\nProto Recv-Q Send-Q Local Address Foreign Address (state)\n" +
		"tcp4  0 0  *.22   *.*   LISTEN\ntcp6  0 0  ::1.631  *.*  LISTEN\ntcp4  0 0  10.0.0.5.52000 1.1.1.1.443 ESTABLISHED\nudp4  0 0  *.5353  *.*\nudp4  0 0  *.*  *.*\n")
	if len(s) != 3 || find(t, s, "tcp", 22).LocalIP != "0.0.0.0" || find(t, s, "tcp", 631).LocalIP != "::1" || !find(t, s, "udp", 5353).Listen {
		t.Fatalf("%+v", s)
	}
}

func TestParseNettopAndPS(t *testing.T) {
	n := parseNettop(",bytes_in,bytes_out,\nGoogle Chrome H.501,1000,200,\nmDNSResponder.88,5,6,\nbroken,1,2,\n")
	if len(n) != 2 || n[501] != (Traffic{1000, 200}) || n[88] != (Traffic{5, 6}) {
		t.Fatal(n)
	}
	p := parsePS("  501 /Applications/Google Chrome.app/Contents/MacOS/Google Chrome\n   88 /usr/sbin/mDNSResponder\n")
	if p[501] != "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" || len(p) != 2 {
		t.Fatal(p)
	}
}

func TestSumTraffic(t *testing.T) {
	a := []Socket{{Proto: "tcp", PID: 5, LocalPort: 1, RemoteIP: "1.1.1.1", RemotePort: 443, Sent: 100, Received: 1000}}
	b := []Socket{
		{Proto: "tcp", PID: 5, LocalPort: 1, RemoteIP: "1.1.1.1", RemotePort: 443, Sent: 300, Received: 5000},
		{Proto: "tcp", PID: 5, LocalPort: 2, RemoteIP: "1.1.1.1", RemotePort: 443, Sent: 999, Received: 999}, // new: ignored
		{Proto: "tcp", PID: 6, LocalPort: 3, RemoteIP: "2.2.2.2", RemotePort: 80},
	}
	got := socketDelta(a, b)
	if len(got) != 1 || got[5] != (Traffic{In: 4000, Out: 200}) {
		t.Fatal(got)
	}
}

// A quote in a program's own name must not hide it from the list.
func TestParseSSQuotedName(t *testing.T) {
	s := parseSS("tcp LISTEN 0 1 0.0.0.0:9 0.0.0.0:* users:((\"a\"b\",pid=7,fd=3))\n")
	if len(s) != 1 || s[0].PID != 7 || s[0].Process != `a"b` {
		t.Fatalf("%+v", s)
	}
}
