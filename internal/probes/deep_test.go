package probes

import (
	"context"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestUDPStats(t *testing.T) {
	var steady, shaky udpStats
	for i := range 100 {
		at := int64(i) * 1e6
		steady.add(at, at+5e6)
		shaky.add(at, at+5e6+int64(i%2)*4e6)
	}
	if steady.n != 100 || steady.jitterMs() != 0 || shaky.jitterMs() < 3 || shaky.jitterMs() > 4.1 {
		t.Fatalf("steady %v shaky %v", steady.jitterMs(), shaky.jitterMs())
	}
}

func TestDiagnoseIsolation(t *testing.T) {
	lan := netip.MustParsePrefix("192.168.1.0/24")
	near, far := netip.MustParseAddr("192.168.1.40"), netip.MustParseAddr("192.168.50.40")
	for name, c := range map[string]struct {
		f     isolationFacts
		token string
		says  string
	}{
		"own link down":  {isolationFacts{peer: near, prefix: lan}, "", "cannot reach the router"},
		"no address":     {isolationFacts{gateway: true, prefix: lan}, "suspected", "address shown"},
		"answers ping":   {isolationFacts{gateway: true, peer: near, prefix: lan, ping: true}, "filtered", "not isolating"},
		"other subnet":   {isolationFacts{gateway: true, peer: far, prefix: lan}, "subnet", "different network"},
		"resolves only":  {isolationFacts{gateway: true, peer: near, prefix: lan, arp: true}, "firewall", "firewall"},
		"nothing at all": {isolationFacts{gateway: true, peer: near, prefix: lan}, "isolated", "isolation"},
	} {
		token, note := diagnoseIsolation(c.f)
		if token != c.token || !strings.Contains(note, c.says) {
			t.Errorf("%s: %q %q", name, token, note)
		}
	}
}

func TestSTUNCodec(t *testing.T) {
	session := [10]byte{1, 2, 3}
	q := stunRequest(session, 513)
	if len(q) != 60 || int(binary.BigEndian.Uint16(q[2:])) != 40 {
		t.Fatalf("request is %d bytes", len(q))
	}
	reply := append([]byte{1, 1, 0, 0}, q[4:20]...)
	if i, ok := stunSeq(session, reply); !ok || i != 513 {
		t.Fatal(i, ok)
	}
	for name, bad := range map[string][]byte{"request": q, "short": reply[:19], "other session": append([]byte{1, 1, 0, 0}, make([]byte, 16)...)} {
		if _, ok := stunSeq(session, bad); ok {
			t.Error(name, "accepted")
		}
	}
}

func TestVoiceStreamOverSTUN(t *testing.T) {
	srv, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	go func() {
		buf := make([]byte, 100)
		for {
			n, from, err := srv.ReadFrom(buf)
			if err != nil {
				return
			}
			if n == 60 {
				srv.WriteTo(append([]byte{1, 1, 0, 0}, buf[4:20]...), from)
			}
		}
	}()
	st, err := stunStream(context.Background(), srv.LocalAddr().String(), 200*time.Millisecond)
	if err != nil || st.N != 10 || st.Loss != 0 {
		t.Fatalf("%+v %v", st, err)
	}
}

func TestPickStream(t *testing.T) {
	src := func(kind string, n int, loss float64) voiceSource {
		return voiceSource{kind, func() (stats, error) {
			if n < 0 {
				return stats{}, errors.New("blocked")
			}
			return stats{N: n, Loss: loss}, nil
		}}
	}
	for name, c := range map[string]struct {
		in   []voiceSource
		kind string
		loss float64
	}{
		"first answers":        {[]voiceSource{src("STUN", 500, 0), src("DNS", 500, 0)}, "STUN", 0},
		"loss is confirmed":    {[]voiceSource{src("STUN", 400, 20), src("STUN", 500, 0.5)}, "STUN", 0.5},
		"udp echo blocked":     {[]voiceSource{src("STUN", 0, 100), src("STUN", -1, 0), src("DNS", 500, 0)}, "DNS", 0},
		"all udp blocked":      {[]voiceSource{src("STUN", 0, 100), src("DNS", 0, 100), src("TCP", 20, 0)}, "TCP", 0},
		"lossy, no second try": {[]voiceSource{src("STUN", 400, 20), src("DNS", 500, 0)}, "STUN", 20},
		"nothing":              {[]voiceSource{src("STUN", 0, 100)}, "", 0},
	} {
		st, kind := pickStream(c.in)
		if kind != c.kind || (kind != "" && st.Loss != c.loss) {
			t.Errorf("%s: %s %v", name, kind, st.Loss)
		}
	}
}

func TestQUICVerdict(t *testing.T) {
	tcp := []float64{20, 21, 19, 20, 22}
	for name, c := range map[string]struct {
		udp  []float64
		want string
	}{
		"similar":      {[]float64{21, 22, 20, 23, 21}, "open"},
		"slower UDP":   {[]float64{90, 95, 92, 99, 91}, "slow"},
		"dropped UDP":  {[]float64{20, 21, 20}, "slow"},
		"one lost":     {[]float64{20, 21, 20, 22}, "open"},
		"no UDP reply": {nil, "blocked"},
	} {
		if got := quicVerdict(c.udp, tcp, 5); got != c.want {
			t.Errorf("%s: %s", name, got)
		}
	}
}

func TestParsePrinterTarget(t *testing.T) {
	for in, want := range map[string]string{
		"": "", " 192.168.2.40 ": "192.168.2.40/32", "10.0.5.7/24": "10.0.5.0/24", "172.16.1.0/28": "172.16.1.0/28",
		"8.8.8.8": "error", "192.168.0.0/16": "error", "127.0.0.1": "error", "printer.local": "error", "fd00::1": "error", "169.254.1.1": "error",
	} {
		p, err := ParsePrinterTarget(in)
		got := ""
		switch {
		case err != nil:
			got = "error"
		case p.IsValid():
			got = p.String()
		}
		if got != want {
			t.Errorf("%q = %q, want %q", in, got, want)
		}
	}
}

func TestPrinterDiagnosis(t *testing.T) {
	for _, c := range []struct {
		found, announced, same bool
		token                  string
	}{
		{true, true, true, "announced"}, {true, true, false, "announced"}, {true, false, false, "isolated"},
		{true, false, true, "filtered"}, {false, false, false, "unreachable"},
	} {
		if token, _, note := printerDiagnosis(c.found, c.announced, c.same); token != c.token || note == "" && token != "announced" {
			t.Errorf("%+v: %s %q", c, token, note)
		}
	}
}

func TestMTUSearch(t *testing.T) {
	for _, mtu := range []int{1280, 1400, 1492, 1500} {
		got, ok := mtuSearch(func(size int) bool { return size+48 <= mtu }, 1232, 1452, 48)
		if !ok || got != mtu {
			t.Errorf("mtu %d: %d %v", mtu, got, ok)
		}
	}
	if _, ok := mtuSearch(func(int) bool { return false }, 1232, 1452, 48); ok {
		t.Error("nothing fits")
	}
}

func TestZone6(t *testing.T) {
	own := netip.MustParsePrefix("2001:db8:12:3400::/56")
	for ip, want := range map[string]string{"fe80::1": "Home", "fd00::1": "Home", "2001:db8:12:3401::1": "Home", "2606:4700::1": "Beyond your home"} {
		if got := zone6(netip.MustParseAddr(ip), own); got != want {
			t.Error(ip, got)
		}
	}
}

func TestCheckTLSAgainstSystemRoots(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	addr := srv.Listener.Addr().String()
	trusted := x509.NewCertPool()
	trusted.AddCert(srv.Certificate())
	for name, c := range map[string]struct {
		pool   *x509.CertPool
		result string
	}{"locally installed root": {trusted, certLocal}, "unknown root": {x509.NewCertPool(), certUntrusted}} {
		issuer, result, err := checkTLS(context.Background(), addr, "example.com", c.pool)
		if err != nil || result != c.result || !strings.Contains(issuer, "Acme") {
			t.Errorf("%s: %q %q %v", name, issuer, result, err)
		}
	}
	if _, _, err := checkTLS(context.Background(), "127.0.0.1:1", "example.com", trusted); err == nil {
		t.Error("unreachable must be an error, not a finding")
	}
	for org, want := range map[string]string{"DigiCert Inc": certPublic, "Corp Proxy CA": certLocal} {
		if got := classifyRoot(org); got != want {
			t.Error(org, got)
		}
	}
}
