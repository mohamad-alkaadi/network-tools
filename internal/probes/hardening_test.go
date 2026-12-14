package probes

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestListenerDropsOverlongCommand(t *testing.T) {
	l, err := Listen(t.Context(), "127.0.0.1:0", "127.0.0.1:0", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	c, err := net.Dial("tcp4", netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(l.TCPPort)).String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * time.Second))
	io.WriteString(c, strings.Repeat("a", 1<<20)) // no newline
	_, err = c.Read(make([]byte, 1))
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("listener kept buffering a command that never ends")
	}
}

func TestRogueReceiverReplyIsBounded(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				br := bufio.NewReader(c)
				switch line, _ := br.ReadString('\n'); {
				case strings.HasPrefix(line, "INFO"):
					io.WriteString(c, "{}\n")
				case strings.HasPrefix(line, "UP"):
					io.Copy(io.Discard, br)
					io.WriteString(c, strings.Repeat("9", 1<<20))
					<-stop
				}
			}()
		}
	}()
	start := time.Now()
	_, err = runPeerTest(t.Context(), Peer{Addr: netip.MustParseAddr("127.0.0.1"), TCPPort: ln.Addr().(*net.TCPAddr).Port}, "1234", 100*time.Millisecond)
	if err == nil || time.Since(start) > 3*time.Second {
		t.Fatalf("endless reply not cut off: %v after %v", err, time.Since(start))
	}
}

func TestDeviceRedirectStaysOnSameHost(t *testing.T) {
	first, _ := http.NewRequest("GET", "http://192.168.1.5/desc.xml", nil)
	for to, follow := range map[string]bool{
		"http://192.168.1.5:81/x": true, "https://192.168.1.5/": true,
		"http://192.168.1.9/admin?reboot=1": false, "http://8.8.8.8/": false, "http://router.lan/": false,
	} {
		next, _ := http.NewRequest("GET", to, nil)
		if got := localClient.CheckRedirect(next, []*http.Request{first}) == nil; got != follow {
			t.Errorf("redirect to %s followed = %v", to, got)
		}
	}
}

// Everything here parses bytes sent by other devices: none of it may panic.
func FuzzNetworkParsers(f *testing.F) {
	f.Add(dnsQuery(1, "_ipp._tcp.local", typePTR, false))
	f.Add([]byte("<tr><td>Uncorrectable</td></tr><tr><td>5</td></tr> 3 dBmV"))
	f.Fuzz(func(t *testing.T, b []byte) {
		parseDNS(b)
		dhcpServerID(b, 0)
		parseModem(string(b))
	})
}
