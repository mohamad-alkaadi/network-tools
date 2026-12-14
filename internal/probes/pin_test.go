package probes

import (
	"errors"
	"io"
	"net"
	"net/netip"
	"regexp"
	"strings"
	"testing"
	"time"
)

func pinListener(t *testing.T) *Listener {
	l, err := Listen(t.Context(), "127.0.0.1:0", "127.0.0.1:0", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(l.Close)
	return l
}

func wrongPIN(l *Listener) string {
	if l.PIN == "0000" {
		return "0001"
	}
	return "0000"
}

// send writes one command line and returns whatever comes back.
func send(t *testing.T, l *Listener, line string) string {
	c, err := net.Dial("tcp4", netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(l.TCPPort)).String())
	if err != nil {
		return ""
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * time.Second))
	io.WriteString(c, line+"\n")
	b, _ := io.ReadAll(io.LimitReader(c, 4096))
	return string(b)
}

func TestInvalidPINIsRejected(t *testing.T) {
	l := pinListener(t)
	if !regexp.MustCompile(`^\d{4}$`).MatchString(l.PIN) {
		t.Fatalf("PIN = %q", l.PIN)
	}
	for name, line := range map[string]func(*Listener) string{
		"no PIN on INFO":  func(*Listener) string { return "INFO" },
		"wrong PIN, INFO": func(l *Listener) string { return "INFO 0 " + wrongPIN(l) },
		"download":        func(l *Listener) string { return "DOWN 100 " + wrongPIN(l) },
		"upload":          func(l *Listener) string { return "UP 100 " + wrongPIN(l) },
		"reset":           func(l *Listener) string { return "RESET 0 " + wrongPIN(l) },
		"count":           func(l *Listener) string { return "COUNT 0 " + wrongPIN(l) },
		"short PIN":       func(l *Listener) string { return "INFO 0 " + l.PIN[:3] },
		"long PIN":        func(l *Listener) string { return "INFO 0 " + l.PIN + "0" },
	} {
		l := pinListener(t)
		if got := send(t, l, line(l)); got != "DENIED\n" {
			t.Errorf("%s: got %d bytes %.20q", name, len(got), got)
		}
	}
	if got := send(t, l, "INFO 0 "+l.PIN); !strings.Contains(got, `"link"`) {
		t.Fatalf("right PIN refused: %q", got)
	}
}

func TestDiscoveryRevealsNoCounters(t *testing.T) {
	l := pinListener(t)
	u, err := net.Dial("udp4", netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(l.UDPPort)).String())
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	u.SetDeadline(time.Now().Add(2 * time.Second))
	io.WriteString(u, probeMsg)
	buf := make([]byte, 512)
	n, err := u.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	reply := string(buf[:n])
	if strings.Contains(reply, "link_mbps") || strings.Contains(reply, "errors") || strings.Contains(reply, "pin") {
		t.Errorf("discovery reply %s", reply)
	}
	// Loss-test datagrams only count with the PIN.
	io.WriteString(u, dataMsg+wrongPIN(l))
	io.WriteString(u, dataMsg)
	io.WriteString(u, dataMsg+l.PIN)
	time.Sleep(100 * time.Millisecond)
	if got := send(t, l, "COUNT 0 "+l.PIN); got != "1\n" {
		t.Errorf("counted %q, want only the datagram with the PIN", got)
	}
}

func TestPINGuessingIsStopped(t *testing.T) {
	l := pinListener(t)
	for range maxPINFailures {
		send(t, l, "INFO 0 "+wrongPIN(l))
	}
	// One address is shut out even if it then guesses right.
	if got := send(t, l, "INFO 0 "+l.PIN); got != "DENIED\n" {
		t.Fatalf("guesser still served: %q", got)
	}
	// Guesses from many addresses end the session.
	l = pinListener(t)
	for i := range maxPINFailuresTotal {
		l.checkPIN(netip.AddrFrom4([4]byte{192, 168, 1, byte(i)}), wrongPIN(l))
	}
	select {
	case <-l.Done:
	case <-time.After(time.Second):
		t.Fatal("still listening after many wrong PINs")
	}
	if !l.Locked() {
		t.Fatal("not reported as locked")
	}
}

func TestPeerTestNeedsPIN(t *testing.T) {
	l := pinListener(t)
	p := Peer{Addr: netip.MustParseAddr("127.0.0.1"), TCPPort: l.TCPPort, UDPPort: l.UDPPort}
	if _, err := runPeerTest(t.Context(), p, wrongPIN(l), 100*time.Millisecond); !errors.Is(err, errBadPIN) {
		t.Fatalf("wrong PIN: %v", err)
	}
	res, err := runPeerTest(t.Context(), p, l.PIN, 100*time.Millisecond)
	if err != nil || res.DownMbps <= 0 || res.UpMbps <= 0 || res.UDPLoss > 90 {
		t.Fatalf("right PIN: %+v %v", res, err)
	}
}

func TestRejectedWallTestPrintsNoZeroTable(t *testing.T) {
	s := cableProbe(t.Context(), &run{Options: Options{Peer: &PeerResult{Found: true, Error: errBadPIN.Error()}}})
	for _, tb := range s.Tables {
		if strings.HasPrefix(tb.Title, "Two-laptop") {
			t.Errorf("table of unmeasured values: %v", tb.Rows)
		}
	}
}
