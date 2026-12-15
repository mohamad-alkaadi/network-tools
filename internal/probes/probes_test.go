package probes

import (
	"context"
	"io"
	"math"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestBloatGrade(t *testing.T) {
	for ms, want := range map[float64]string{0: "A+", 4.9: "A+", 5: "A", 29: "A", 30: "B", 60: "C", 150: "D", 300: "F", 900: "F"} {
		if got := bloatGrade(ms); got != want {
			t.Errorf("bloatGrade(%v) = %s, want %s", ms, got, want)
		}
	}
}

func TestStats(t *testing.T) {
	s := summarize([]float64{10, 20, 12}, 4)
	if s.Loss != 25 || s.Avg != 14 || s.Worst != 20 || s.Jitter != 9 || s.Median != 12 {
		t.Fatalf("%+v", s)
	}
	if e := summarize(nil, 5); e.Loss != 100 || e.Avg != 0 {
		t.Fatalf("%+v", e)
	}
}

// Loss at a middle hop that does not continue to the destination is only that
// router de-prioritising ping, not real loss.
func TestForwardLoss(t *testing.T) {
	got := forwardLoss([]float64{0, 60, 0, 10})
	for i, want := range []float64{0, 0, 0, 10} {
		if got[i] != want {
			t.Fatalf("got %v", got)
		}
	}
	got = forwardLoss([]float64{20, 30, 25})
	if got[0] != 20 || got[1] != 25 || got[2] != 25 {
		t.Fatalf("got %v", got)
	}
}

func TestMOS(t *testing.T) {
	good, poor := mos(20, 2, 0), mos(300, 40, 10)
	if good < 4.2 || good > 4.5 || poor > 3 || poor < 1 {
		t.Fatalf("good=%v poor=%v", good, poor)
	}
	if m := mos(5000, 500, 100); math.IsNaN(m) || m != 1 {
		t.Fatalf("dead link mos=%v", m)
	}
}

func TestDNSCodec(t *testing.T) {
	q := dnsQuery(0x1234, "example.com", typeA, false)
	if len(q) != 29 {
		t.Fatalf("query length %d", len(q))
	}
	// Response: same question, one compressed A answer.
	r := append([]byte{}, q...)
	r[2], r[3], r[7] = 0x81, 0x80, 1
	r = append(r, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 216, 34)
	m, err := parseDNS(r)
	if err != nil || m.ID != 0x1234 || m.RCode != 0 || len(m.Records) != 1 || m.Records[0].Addr.String() != "93.184.216.34" || m.Records[0].Name != "example.com" {
		t.Fatalf("%+v %v", m, err)
	}
	// Hostile input must not panic or loop.
	for _, bad := range [][]byte{nil, r[:13], r[:len(r)-3], {0, 0, 0x81, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 12, 0, 1, 0, 1}} {
		parseDNS(bad)
	}
}

func TestClassifyMedium(t *testing.T) {
	for _, c := range []struct {
		name string
		in   wanSignals
		want string
	}{
		{"docsis page", wanSignals{Page: "Downstream power 2.1 dBmV DOCSIS 3.1"}, "coax"},
		{"dsl page", wanSignals{Page: "VDSL2 line attenuation 14 dB"}, "dsl"},
		{"ont page", wanSignals{Page: "GPON ONT optical rx -18 dBm"}, "fiber"},
		{"starlink", wanSignals{ISP: "SPACEX-STARLINK"}, "wireless"},
		{"fibre isp", wanSignals{ISP: "ACME Fibre Networks", RTT: 20}, "fiber"},
		{"low rtt", wanSignals{RTT: 3, Jitter: 0.5}, "fiber"},
		{"cgnat jitter", wanSignals{CGNAT: true, RTT: 45, Jitter: 25}, "wireless"},
		{"unknown", wanSignals{RTT: 18, Jitter: 3}, ""},
	} {
		if got, _ := classifyMedium(c.in); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

func TestParseModem(t *testing.T) {
	r := parseModem(`<h1>DOCSIS status</h1><table><tr><th>Channel</th><th>Power</th><th>SNR</th><th>Uncorrectables</th></tr>
<tr><td>1</td><td>2.5 dBmV</td><td>38.9 dB</td><td>12</td></tr><tr><td>2</td><td>-3.0 dBmV</td><td>36.0 dB</td><td>8</td></tr></table>
<table><tr><td>US 1</td><td>44.0 dBmV</td></tr></table><script>var x="99 dBmV"</script>`)
	if r.DownPower == nil || *r.DownPower != -3 || r.UpPower == nil || *r.UpPower != 44 || r.SNR == nil || *r.SNR != 36 || r.Uncorrectable == nil || *r.Uncorrectable != 20 {
		t.Fatalf("%+v", r)
	}
	o := parseModem("GPON optical receive power: -19.5 dBm")
	if o.OpticalRx == nil || *o.OpticalRx != -19.5 {
		t.Fatalf("%+v", o)
	}
	if n := parseModem("<html>Login</html>"); n.DownPower != nil || n.SNR != nil || n.OpticalRx != nil {
		t.Fatalf("%+v", n)
	}
}

func TestGradeService(t *testing.T) {
	for _, c := range []struct {
		port        int
		banner, tls string
		safe        bool
	}{
		{22, "SSH-2.0-OpenSSH_9.6", "", true}, {22, "SSH-1.99-old", "", false},
		{23, "", "", false}, {21, "220 ftp", "", false}, {80, "login", "", false}, {80, "redirect-https", "", true}, {80, "", "", true},
		{443, "", "TLS 1.3", true}, {443, "", "TLS 1.0", false}, {445, "SMB 3.1.1", "", true}, {445, "SMB 2.1", "", false},
		{443, "", "", false}, {5900, "RFB 003.008", "", false}, {53, "", "", true},
	} {
		if _, safe := gradeService(c.port, c.banner, c.tls); safe != c.safe {
			t.Errorf("port %d %q %q safe=%v, want %v", c.port, c.banner, c.tls, safe, c.safe)
		}
	}
}

func TestZone(t *testing.T) {
	for ip, want := range map[string]string{"192.168.1.1": "Home", "10.0.0.1": "Home", "100.64.3.1": "ISP", "8.8.8.8": "Transit"} {
		if got := zone(netip.MustParseAddr(ip), 15169, 7922); got != want {
			t.Errorf("zone(%s) = %s, want %s", ip, got, want)
		}
	}
	if zone(netip.MustParseAddr("68.85.1.1"), 7922, 7922) != "ISP" {
		t.Error("own ASN is ISP")
	}
}

func TestLANTester(t *testing.T) {
	l, err := Listen(context.Background(), "127.0.0.1:0", "127.0.0.1:0", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	res, err := runPeerTest(context.Background(), Peer{Addr: netip.MustParseAddr("127.0.0.1"), TCPPort: l.TCPPort, UDPPort: l.UDPPort}, l.PIN, 300*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	if res.DownMbps < 10 || res.UpMbps < 10 || res.UDPLoss > 50 {
		t.Fatalf("%+v", res)
	}
}

func TestEndlessReaderStops(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	n, err := io.Copy(io.Discard, &payload{ctx: ctx})
	if err != nil || n == 0 {
		t.Fatal(n, err)
	}
}

// The HTTP transport reads with its own buffer sizes; the payload must end
// exactly at the declared length.
func TestPayloadRespectsLength(t *testing.T) {
	p := &payload{ctx: context.Background(), max: 100_001}
	var total int
	buf := make([]byte, 7000)
	for {
		n, err := p.Read(buf)
		total += n
		if err != nil {
			break
		}
	}
	if total != 100_001 {
		t.Fatalf("read %d bytes", total)
	}
}

func TestSortUnsafeFirst(t *testing.T) {
	rows := [][]string{{"a", "", "", "", "Safe"}, {"b", "", "", "", "UNSAFE"}}
	sortBySafety(rows)
	if rows[0][0] != "b" {
		t.Fatal(rows)
	}
}

// A network that blocks ping must not be reported as total packet loss.
func TestSilentNetworkIsNotLoss(t *testing.T) {
	s := hopResults([]*target{{key: "router", name: "Router", ip: netip.MustParseAddr("192.168.1.1"), sent: 10}})
	if len(s.Metrics) != 0 || len(s.Skipped) == 0 {
		t.Fatalf("%+v", s)
	}
}

func TestParseModemSNRIsNotAttenuation(t *testing.T) {
	for _, c := range []struct {
		name, page string
		want       float64 // 0 = no reading
	}{
		{"dsl text", "<p>VDSL2 Line Attenuation: 3.5 dB / 4.0 dB SNR Margin: 11.2 dB / 9.8 dB</p>", 9.8},
		{"label rows", "<table><tr><td>Line Attenuation</td><td>3.5 dB</td></tr><tr><td>SNR Margin</td><td>6.2 dB</td></tr></table>", 6.2},
		{"columns", "<table><tr><th>Direction</th><th>Attenuation</th><th>Noise Margin</th></tr><tr><td>Down</td><td>3.5 dB</td><td>7.0 dB</td></tr></table>", 7},
		{"transposed", "<table><tr><td>SNR/MER</td><td>38 dB</td><td>36 dB</td></tr></table>", 36},
		{"attenuation only", "<p>Line attenuation 14 dB</p>", 0},
		{"unlabelled", "<p>Antenna 3 dB</p>", 0},
	} {
		got := 0.0
		if m := parseModem(c.page); m.SNR != nil {
			got = *m.SNR
		}
		if got != c.want {
			t.Errorf("%s: SNR %v, want %v", c.name, got, c.want)
		}
	}
}

// Packets that miss the 60 ms jitter buffer are never played.
func TestCallLatePackets(t *testing.T) {
	rtt := make([]float64, 100)
	for i := range rtt {
		rtt[i] = 20
	}
	steady := callStats(rtt)
	for i := 0; i < 100; i += 10 {
		rtt[i] = 200
	}
	late := callStats(rtt)
	if steady.Late != 0 || late.Late != 10 || late.Loss != 0 {
		t.Fatalf("steady=%+v late=%+v", steady, late)
	}
	// Same delay and jitter, so only the late share can explain the difference.
	onTime := late
	onTime.Late = 0
	if callQuality(late) >= callQuality(onTime) {
		t.Fatalf("late packets did not lower the score: %v", callQuality(late))
	}
}

// The page comes from a device on the network, so its size must not stall a scan.
func TestParseModemLongRow(t *testing.T) {
	page := "<table><tr><td>SNR</td>" + strings.Repeat("<td>38 dB</td>", 15000) + "<td>30 dB</td></tr></table>"
	start := time.Now()
	m := parseModem(page)
	if m.SNR == nil || *m.SNR != 30 {
		t.Fatalf("%+v", m.SNR)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("took %v", d)
	}
}
