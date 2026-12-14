package probes

// The two-laptop wall-port tester. One laptop listens, the other discovers it
// by UDP broadcast and measures throughput and loss across the wiring.
//
// The listener shows a 4-digit PIN that the tester must send with every command
// and datagram. It keeps other devices on the LAN from using the listener; it
// is not encryption. The PIN is never broadcast.

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"netpulse/internal/platform"
)

// LAN tester ports.
const (
	LANUDPPort = 49152
	LANTCPPort = 49153
)

const (
	probeMsg = "NPLT2?"
	dataMsg  = "NPLT2D"
	udpCount = 500
	denied   = "DENIED"

	// Wrong PINs before one address, or the whole listening session, is cut off.
	maxPINFailures      = 5
	maxPINFailuresTotal = 20
)

var errBadPIN = errors.New("the PIN was not accepted: type the PIN shown on the listening laptop (after several wrong tries, press Listen there again)")

// Peer is a listening NetPulse instance.
type Peer struct {
	Name     string     `json:"name"`
	Addr     netip.Addr `json:"addr"`
	TCPPort  int        `json:"tcp_port"`
	UDPPort  int        `json:"udp_port"`
	LinkMbps int        `json:"link_mbps,omitempty"` // learned after the PIN
}

// PeerResult is the outcome of a wall-port test.
type PeerResult struct {
	Time        time.Time `json:"time"`
	Found       bool      `json:"found"`
	Peer        Peer      `json:"peer"`
	LocalLink   int       `json:"local_link_mbps"`
	PeerErrors  uint64    `json:"peer_errors"`
	LocalErrors uint64    `json:"local_errors"`
	DownMbps    float64   `json:"down_mbps"`
	UpMbps      float64   `json:"up_mbps"`
	UDPLoss     float64   `json:"udp_loss_pct"`
	Error       string    `json:"error,omitempty"`
}

type nicInfo struct {
	Link   int    `json:"link"`
	Errors uint64 `json:"errors"`
}

func localNIC(ctx context.Context) (n nicInfo) {
	f, err := platform.ActiveInterface()
	if err != nil {
		return
	}
	n.Link, _ = platform.LinkSpeed(ctx, f.Name)
	if c, err := platform.NICCounters(ctx, f.Name); err == nil {
		n.Errors = c.RxErrors + c.TxErrors + c.CRC + c.TxDropped
	}
	return
}

// Listener answers discovery and speed requests until closed or expired.
type Listener struct {
	TCPPort, UDPPort int
	PIN              string
	mu               sync.Mutex
	failures         map[netip.Addr]int
	totalFailures    int
	tcp              net.Listener
	udp              net.PacketConn
	cancel           context.CancelFunc
	Done             <-chan struct{}
}

// Close stops listening.
func (l *Listener) Close() { l.cancel(); l.tcp.Close(); l.udp.Close() }

func newPIN() string {
	n, _ := rand.Int(rand.Reader, big.NewInt(10000)) // crypto/rand does not fail
	return fmt.Sprintf("%04d", n)
}

// checkPIN verifies a command from ip and counts wrong guesses.
func (l *Listener) checkPIN(ip netip.Addr, pin string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.failures[ip] >= maxPINFailures || l.totalFailures >= maxPINFailuresTotal {
		return false
	}
	if l.pinMatches(pin) {
		return true
	}
	l.failures[ip]++
	if l.totalFailures++; l.totalFailures >= maxPINFailuresTotal {
		l.cancel()
	}
	return false
}

func (l *Listener) pinMatches(pin string) bool {
	return subtle.ConstantTimeCompare([]byte(pin), []byte(l.PIN)) == 1
}

// Locked reports that too many wrong PINs ended the session.
func (l *Listener) Locked() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.totalFailures >= maxPINFailuresTotal
}

func localPeer(a net.Addr) bool {
	ap, err := netip.ParseAddrPort(a.String())
	ip := ap.Addr().Unmap()
	return err == nil && (ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast())
}

// Listen starts the receiving side and stops by itself after ttl.
func Listen(parent context.Context, udpAddr, tcpAddr string, ttl time.Duration) (*Listener, error) {
	udp, err := net.ListenPacket("udp4", udpAddr)
	if err != nil {
		return nil, err
	}
	tcp, err := net.Listen("tcp4", tcpAddr)
	if err != nil {
		udp.Close()
		return nil, err
	}
	ctx, cancel := context.WithTimeout(parent, ttl)
	l := &Listener{TCPPort: tcp.Addr().(*net.TCPAddr).Port, UDPPort: udp.LocalAddr().(*net.UDPAddr).Port, tcp: tcp, udp: udp, cancel: cancel, Done: ctx.Done(), PIN: newPIN(), failures: map[netip.Addr]int{}}
	go func() { <-ctx.Done(); tcp.Close(); udp.Close() }()

	var received atomic.Int64
	name, _ := os.Hostname()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := udp.ReadFrom(buf)
			if err != nil {
				return
			}
			if !localPeer(from) {
				continue
			}
			switch msg := string(buf[:min(n, len(probeMsg))]); msg {
			case probeMsg:
				b, _ := json.Marshal(Peer{Name: name, TCPPort: l.TCPPort, UDPPort: l.UDPPort})
				udp.WriteTo(b, from)
			case dataMsg:
				if n >= len(dataMsg)+4 && l.pinMatches(string(buf[len(dataMsg):len(dataMsg)+4])) {
					received.Add(1)
				}
			}
		}
	}()
	go func() {
		slots := make(chan struct{}, 4)
		for {
			c, err := tcp.Accept()
			if err != nil {
				return
			}
			if !localPeer(c.RemoteAddr()) {
				c.Close()
				continue
			}
			select {
			case slots <- struct{}{}:
				go func() {
					defer func() { c.Close(); <-slots }()
					l.serve(ctx, c, &received)
				}()
			default:
				c.Close()
			}
		}
	}()
	return l, nil
}

// serve handles one command line, "<command> <ms> <pin>", where command is
// INFO, RESET, COUNT, DOWN or UP.
func (l *Listener) serve(ctx context.Context, c net.Conn, received *atomic.Int64) {
	// Short until the PIN is verified, so strangers cannot hold the few slots.
	c.SetDeadline(time.Now().Add(3 * time.Second))
	// ReadSlice fails once the small buffer fills, so a peer that never sends a
	// newline cannot make us hold more than this.
	br := bufio.NewReaderSize(c, 64)
	line, err := br.ReadSlice('\n')
	if err != nil {
		return
	}
	f := strings.Fields(string(line))
	ap, _ := netip.ParseAddrPort(c.RemoteAddr().String())
	if len(f) != 3 || !l.checkPIN(ap.Addr().Unmap(), f[2]) {
		io.WriteString(c, denied+"\n")
		return
	}
	c.SetDeadline(time.Now().Add(20 * time.Second))
	cmd := f[0]
	ms, _ := strconv.Atoi(f[1])
	d := time.Duration(min(max(ms, 100), 10000)) * time.Millisecond
	switch cmd {
	case "INFO":
		json.NewEncoder(c).Encode(localNIC(ctx))
	case "RESET":
		received.Store(0)
		io.WriteString(c, "OK\n")
	case "COUNT":
		fmt.Fprintf(c, "%d\n", received.Load())
	case "DOWN": // we send
		c.SetWriteDeadline(time.Now().Add(d))
		for {
			if _, err := c.Write(noise()); err != nil {
				return
			}
		}
	case "UP": // we receive and report the byte count
		var n atomic.Int64
		c.SetReadDeadline(time.Now().Add(d + 5*time.Second))
		buf := buffers.Get().(*[]byte)
		defer buffers.Put(buf)
		io.CopyBuffer(counter{&n}, br, *buf)
		fmt.Fprintf(c, "%d\n", n.Load())
	}
}

// Discover broadcasts for listeners on every local segment.
func Discover(ctx context.Context, wait time.Duration) ([]Peer, error) {
	c, err := net.ListenPacket("udp4", ":0")
	if err != nil {
		return nil, err
	}
	defer c.Close()
	self := map[netip.Addr]bool{}
	targets := []netip.Addr{netip.AddrFrom4([4]byte{255, 255, 255, 255})}
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagBroadcast == 0 {
			continue
		}
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			n, ok := a.(*net.IPNet)
			if !ok || n.IP.To4() == nil {
				continue
			}
			ip4 := n.IP.To4()
			own, _ := netip.AddrFromSlice(ip4)
			self[own] = true
			var b [4]byte
			for k := range b {
				b[k] = ip4[k] | ^n.Mask[len(n.Mask)-4+k]
			}
			targets = append(targets, netip.AddrFrom4(b))
		}
	}
	for _, t := range targets {
		c.WriteTo([]byte(probeMsg), net.UDPAddrFromAddrPort(netip.AddrPortFrom(t, LANUDPPort)))
	}
	c.SetReadDeadline(time.Now().Add(wait))
	var peers []Peer
	seen := map[netip.Addr]bool{}
	buf := make([]byte, 1024)
	for ctx.Err() == nil && len(peers) < 16 {
		n, from, err := c.ReadFrom(buf)
		if err != nil {
			break
		}
		ap, _ := netip.ParseAddrPort(from.String())
		ip := ap.Addr().Unmap()
		var p Peer
		if self[ip] || seen[ip] || !localPeer(from) || json.Unmarshal(buf[:n], &p) != nil || p.TCPPort <= 0 || p.TCPPort > 65535 {
			continue
		}
		p.Addr, seen[ip] = ip, true
		p.Name = p.Name[:min(len(p.Name), 64)]
		peers = append(peers, p)
	}
	return peers, nil
}

func dialPeer(ctx context.Context, p Peer, pin, cmd string, ms int) (net.Conn, error) {
	d := net.Dialer{Timeout: 3 * time.Second}
	c, err := d.DialContext(ctx, "tcp4", netip.AddrPortFrom(p.Addr, uint16(p.TCPPort)).String())
	if err != nil {
		return nil, err
	}
	c.SetDeadline(time.Now().Add(20 * time.Second))
	if _, err := fmt.Fprintf(c, "%s %d %s\n", cmd, ms, pin); err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

func ask(ctx context.Context, p Peer, pin, cmd string) (string, error) {
	c, err := dialPeer(ctx, p, pin, cmd, 0)
	if err != nil {
		return "", err
	}
	defer c.Close()
	line, err := bufio.NewReader(io.LimitReader(c, 1024)).ReadString('\n')
	if strings.TrimSpace(line) == denied {
		return "", errBadPIN
	}
	return line, err
}

func runPeerTest(ctx context.Context, p Peer, pin string, each time.Duration) (PeerResult, error) {
	res := PeerResult{Time: time.Now(), Found: true, Peer: p}
	before := localNIC(ctx)
	res.LocalLink = before.Link
	var remote nicInfo
	line, err := ask(ctx, p, pin, "INFO")
	if errors.Is(err, errBadPIN) {
		return res, err
	}
	if err != nil {
		return res, fmt.Errorf("found the other laptop but could not connect (check its firewall): %w", err)
	}
	json.Unmarshal([]byte(line), &remote)
	res.Peer.LinkMbps = remote.Link
	ms := int(each / time.Millisecond)

	// Receive.
	c, err := dialPeer(ctx, p, pin, "DOWN", ms)
	if err != nil {
		return res, err
	}
	var n atomic.Int64
	buf := buffers.Get().(*[]byte)
	start := time.Now()
	c.SetReadDeadline(start.Add(each + 3*time.Second))
	io.CopyBuffer(counter{&n}, c, *buf)
	res.DownMbps = float64(n.Load()) * 8 / time.Since(start).Seconds() / 1e6
	c.Close()

	// Send.
	c, err = dialPeer(ctx, p, pin, "UP", ms)
	if err != nil {
		buffers.Put(buf)
		return res, err
	}
	defer c.Close()
	start = time.Now()
	c.SetWriteDeadline(start.Add(each))
	for {
		if _, err := c.Write(noise()); err != nil {
			break
		}
	}
	buffers.Put(buf)
	c.(*net.TCPConn).CloseWrite()
	c.SetReadDeadline(time.Now().Add(8 * time.Second))
	reply, err := bufio.NewReader(io.LimitReader(c, 64)).ReadString('\n')
	got, convErr := strconv.ParseInt(strings.TrimSpace(reply), 10, 64)
	if err != nil || convErr != nil {
		return res, errors.New("the other laptop did not confirm the upload")
	}
	res.UpMbps = float64(got) * 8 / time.Since(start).Seconds() / 1e6

	// Datagram loss.
	if _, err := ask(ctx, p, pin, "RESET"); err == nil && p.UDPPort > 0 {
		u, err := net.Dial("udp4", netip.AddrPortFrom(p.Addr, uint16(p.UDPPort)).String())
		if err == nil {
			pkt := make([]byte, 1200)
			copy(pkt, dataMsg+pin)
			for range udpCount {
				u.Write(pkt)
				time.Sleep(time.Millisecond)
			}
			u.Close()
			time.Sleep(200 * time.Millisecond)
			if line, err := ask(ctx, p, pin, "COUNT"); err == nil {
				got, _ := strconv.Atoi(strings.TrimSpace(line))
				res.UDPLoss = max(0, 100*float64(udpCount-got)/udpCount)
			}
		}
	}
	after := localNIC(ctx)
	res.LocalErrors = after.Errors - min(before.Errors, after.Errors)
	if line, err := ask(ctx, p, pin, "INFO"); err == nil {
		var end nicInfo
		if json.Unmarshal([]byte(line), &end) == nil {
			res.PeerErrors = end.Errors - min(remote.Errors, end.Errors)
		}
	}
	return res, nil
}

// TestWallPort finds a listener and measures the path to it.
func TestWallPort(ctx context.Context, pin string) PeerResult {
	peers, err := Discover(ctx, 3*time.Second)
	if err != nil || len(peers) == 0 {
		r := PeerResult{Time: time.Now(), LocalLink: localNIC(ctx).Link,
			Error: "No listening laptop was found. If both are online, something is separating them: AP/client isolation, a Guest network, a VLAN, or an unbridged switch."}
		if err != nil {
			r.Error = err.Error()
		}
		return r
	}
	// Several laptops may be listening; the PIN picks the one meant.
	var res PeerResult
	for _, p := range peers {
		if res, err = runPeerTest(ctx, p, pin, 5*time.Second); !errors.Is(err, errBadPIN) {
			break
		}
	}
	if err != nil {
		res.Error = err.Error()
	}
	return res
}
