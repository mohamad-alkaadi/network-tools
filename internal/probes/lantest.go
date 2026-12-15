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
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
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
	probeMsg = "NPLT3?"
	dataMsg  = "NPLT3D"
	oldProbe = "NPLT2?" // sent only to recognise an older release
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
	UDPLoss     float64   `json:"udp_loss_pct"` // worse of the two directions
	LossDown    float64   `json:"udp_loss_down_pct"`
	LossUp      float64   `json:"udp_loss_up_pct"`
	JitterDown  float64   `json:"udp_jitter_down_ms"`
	JitterUp    float64   `json:"udp_jitter_up_ms"`
	Error       string    `json:"error,omitempty"`
	// Isolation is set when no listener was found; IsolationNote explains it.
	Isolation     string `json:"isolation,omitempty"`
	IsolationNote string `json:"isolation_note,omitempty"`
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
		n.Errors = c.Errors()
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
	sessions         map[netip.Addr]*udpStats // UDP streams being received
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
	l := &Listener{TCPPort: tcp.Addr().(*net.TCPAddr).Port, UDPPort: udp.LocalAddr().(*net.UDPAddr).Port, tcp: tcp, udp: udp, cancel: cancel, Done: ctx.Done(), PIN: newPIN(), failures: map[netip.Addr]int{}, sessions: map[netip.Addr]*udpStats{}}
	go func() { <-ctx.Done(); tcp.Close(); udp.Close() }()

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
				if at, ok := dataStamp(buf[:n], l.PIN); ok {
					ap, _ := netip.ParseAddrPort(from.String())
					l.mu.Lock()
					if st := l.sessions[ap.Addr().Unmap()]; st != nil {
						st.add(at, time.Now().UnixNano())
					}
					l.mu.Unlock()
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
					l.serve(ctx, c)
				}()
			default:
				c.Close()
			}
		}
	}()
	return l, nil
}

// serve handles one command line, "<command> <ms> <pin>", where command is
// INFO, DOWN, UP or UDP:<port>.
func (l *Listener) serve(ctx context.Context, c net.Conn) {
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
	cmd, port, _ := strings.Cut(f[0], ":")
	ms, _ := strconv.Atoi(f[1])
	d := time.Duration(min(max(ms, 100), 10000)) * time.Millisecond
	switch cmd {
	case "INFO":
		json.NewEncoder(c).Encode(localNIC(ctx))
	case "UDP": // both ways at once
		// Datagrams go only to the address of this PIN-checked TCP connection,
		// so a forged source cannot aim the stream at someone else.
		to, err := strconv.ParseUint(port, 10, 16)
		if err != nil || to == 0 {
			return
		}
		ip := ap.Addr().Unmap()
		st := &udpStats{}
		l.mu.Lock()
		l.sessions[ip] = st
		l.mu.Unlock()
		defer func() {
			l.mu.Lock()
			delete(l.sessions, ip)
			l.mu.Unlock()
		}()
		if _, err := io.WriteString(c, "GO\n"); err != nil {
			return
		}
		dst := net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, uint16(to)))
		sent := paceUDP(ctx, l.PIN, d, func(p []byte) error { _, err := l.udp.WriteTo(p, dst); return err })
		sleep(ctx, udpGrace)
		l.mu.Lock()
		rep := udpReport{Sent: sent, Received: st.n, JitterMs: st.jitterMs()}
		l.mu.Unlock()
		json.NewEncoder(c).Encode(rep)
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

const (
	udpMbps   = 50
	udpSize   = 1200
	udpHeader = 6 + 4 + 4 + 8 // magic, PIN, sequence, send time
	udpGrace  = 300 * time.Millisecond
)

// udpStats counts one direction of a stream.
type udpStats struct {
	n               int
	transit, jitter float64 // ns, smoothed as RFC 3550 does
}

// add records a datagram. The two clocks need not agree: only changes in the
// time of flight count.
func (s *udpStats) add(sent, arrived int64) {
	t := float64(arrived - sent)
	if s.n > 0 {
		s.jitter += (math.Abs(t-s.transit) - s.jitter) / 16
	}
	s.transit = t
	s.n++
}

func (s *udpStats) jitterMs() float64 { return s.jitter / 1e6 }

type udpReport struct {
	Sent     int     `json:"sent"`
	Received int     `json:"received"`
	JitterMs float64 `json:"jitter_ms"`
}

// dataStamp returns the send time of a datagram carrying the PIN.
func dataStamp(b []byte, pin string) (int64, bool) {
	if len(b) < udpHeader || string(b[:6]) != dataMsg || subtle.ConstantTimeCompare(b[6:10], []byte(pin)) != 1 {
		return 0, false
	}
	return int64(binary.BigEndian.Uint64(b[14:])), true
}

// paceUDP sends udpMbps of datagrams for d and returns how many left. It
// catches up after each sleep, so coarse system timers do not lower the rate.
func paceUDP(ctx context.Context, pin string, d time.Duration, send func([]byte) error) (sent int) {
	p := make([]byte, udpSize)
	copy(p, dataMsg+pin)
	const gap = time.Duration(udpSize * 8 * 1000 / udpMbps) // ns between datagrams
	start := time.Now()
	for seq := 0; ctx.Err() == nil; {
		elapsed := min(time.Since(start), d)
		for ; seq <= int(elapsed/gap); seq++ {
			binary.BigEndian.PutUint32(p[10:], uint32(seq))
			binary.BigEndian.PutUint64(p[14:], uint64(time.Now().UnixNano()))
			if send(p) == nil {
				sent++
			}
		}
		if elapsed == d {
			break
		}
		time.Sleep(time.Millisecond)
	}
	return sent
}

// udpBoth streams datagrams in both directions at once.
func udpBoth(ctx context.Context, p Peer, pin string, d time.Duration, res *PeerResult) error {
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "udp4", netip.AddrPortFrom(p.Addr, uint16(p.UDPPort)).String())
	if err != nil {
		return err
	}
	u := conn.(*net.UDPConn)
	defer u.Close()
	u.SetReadBuffer(4 << 20)
	port := u.LocalAddr().(*net.UDPAddr).Port
	c, err := dialPeer(ctx, p, pin, "UDP:"+strconv.Itoa(port), int(d/time.Millisecond))
	if err != nil {
		return err
	}
	defer c.Close()
	r := bufio.NewReader(io.LimitReader(c, 512))
	if line, err := r.ReadString('\n'); err != nil || line != "GO\n" {
		return errors.New("the other laptop refused the datagram test")
	}
	var got udpStats
	done := make(chan struct{})
	u.SetReadDeadline(time.Now().Add(d + 2*udpGrace))
	go func() {
		defer close(done)
		buf := make([]byte, 2048)
		for {
			n, err := u.Read(buf)
			if err != nil {
				return
			}
			if at, ok := dataStamp(buf[:n], pin); ok {
				got.add(at, time.Now().UnixNano())
			}
		}
	}()
	sent := paceUDP(ctx, pin, d, func(b []byte) error { _, err := u.Write(b); return err })
	<-done
	line, err := r.ReadString('\n')
	var far udpReport
	if err != nil || json.Unmarshal([]byte(line), &far) != nil {
		return errors.New("the other laptop did not report the datagram test")
	}
	loss := func(received, sent int) float64 {
		if sent <= 0 {
			return 100
		}
		return max(0, 100*float64(sent-received)/float64(sent))
	}
	res.LossUp, res.JitterUp = loss(far.Received, sent), far.JitterMs
	res.LossDown, res.JitterDown = loss(got.n, far.Sent), got.jitterMs()
	res.UDPLoss = max(res.LossUp, res.LossDown)
	return nil
}

// tcpDown counts what the other laptop sends for each.
func tcpDown(ctx context.Context, p Peer, pin string, each time.Duration) (float64, error) {
	c, err := dialPeer(ctx, p, pin, "DOWN", int(each/time.Millisecond))
	if err != nil {
		return 0, err
	}
	defer c.Close()
	var n atomic.Int64
	buf := buffers.Get().(*[]byte)
	defer buffers.Put(buf)
	start := time.Now()
	c.SetReadDeadline(start.Add(each + 3*time.Second))
	io.CopyBuffer(counter{&n}, c, *buf)
	return float64(n.Load()) * 8 / time.Since(start).Seconds() / 1e6, nil
}

// tcpUp sends for each and asks the other laptop how much arrived.
func tcpUp(ctx context.Context, p Peer, pin string, each time.Duration) (float64, error) {
	c, err := dialPeer(ctx, p, pin, "UP", int(each/time.Millisecond))
	if err != nil {
		return 0, err
	}
	defer c.Close()
	start := time.Now()
	c.SetWriteDeadline(start.Add(each))
	for {
		if _, err := c.Write(noise()); err != nil {
			break
		}
	}
	c.(*net.TCPConn).CloseWrite()
	c.SetReadDeadline(time.Now().Add(8 * time.Second))
	reply, err := bufio.NewReader(io.LimitReader(c, 64)).ReadString('\n')
	got, convErr := strconv.ParseInt(strings.TrimSpace(reply), 10, 64)
	if err != nil || convErr != nil {
		return 0, errors.New("the other laptop did not confirm the upload")
	}
	return float64(got) * 8 / time.Since(start).Seconds() / 1e6, nil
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

	// Both directions at once, so a half-duplex link shows itself.
	var wg sync.WaitGroup
	var upErr error
	wg.Add(1)
	go func() {
		defer wg.Done()
		res.UpMbps, upErr = tcpUp(ctx, p, pin, each)
	}()
	res.DownMbps, err = tcpDown(ctx, p, pin, each)
	wg.Wait()
	if err = errors.Join(err, upErr); err != nil {
		return res, err
	}

	if p.UDPPort > 0 {
		if err := udpBoth(ctx, p, pin, each, &res); err != nil {
			return res, err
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

// isolationFacts is what can be learned about a laptop that was not discovered.
type isolationFacts struct {
	gateway   bool // this laptop reaches its router
	peer      netip.Addr
	prefix    netip.Prefix // this laptop's subnet
	ping, arp bool
}

// diagnoseIsolation names what separates the two laptops; an empty token means
// nothing can be concluded.
func diagnoseIsolation(f isolationFacts) (token, note string) {
	switch {
	case !f.gateway:
		return "", "This laptop cannot reach the router either, so fix its own connection first."
	case !f.peer.IsValid():
		return "suspected", "This laptop reaches the router but cannot find the other one. To confirm what separates them, type the address shown on the listening laptop and test again."
	case f.ping:
		return "filtered", "The other laptop answers directly, so the wiring is not isolating them. Its firewall, or broadcast filtering, is blocking the test."
	case !f.prefix.Contains(f.peer):
		return "subnet", "Confirmed: the other laptop is on a different network (another subnet, VLAN or Guest network) from this one."
	case f.arp:
		return "firewall", "The other laptop is on this network segment but refuses connections: allow NetPulse through its firewall."
	}
	return "isolated", "Confirmed: this laptop reaches the router, but the other one does not even answer at the network level. Switch port isolation, a VLAN or AP client isolation separates these two ports."
}

// gatewayReachable reports whether this computer's router or the internet answers.
func gatewayReachable(ctx context.Context) bool {
	if gw, err := platform.Gateway(ctx); err == nil {
		if rep, err := platform.Ping(ctx, gw, platform.PingOptions{}); err == nil && rep.OK {
			return true
		}
	}
	return reachable(ctx, "1.1.1.1:443")
}

// Station describes this computer to the person setting up the other one.
func Station(ctx context.Context) (address string, reachesRouter bool) {
	if f, err := platform.ActiveInterface(); err == nil {
		address = f.IP
	}
	return address, gatewayReachable(ctx)
}

// investigate explains a failed discovery.
func investigate(ctx context.Context, peer netip.Addr) (string, string) {
	f := isolationFacts{gateway: gatewayReachable(ctx), peer: peer}
	if i, err := platform.ActiveInterface(); err == nil {
		f.prefix = i.Prefix
	}
	if peer.IsValid() {
		if rep, err := platform.Ping(ctx, peer, platform.PingOptions{}); err == nil && rep.OK {
			f.ping = true
		}
		arp, _ := platform.ARPTable(ctx)
		for _, n := range arp {
			f.arp = f.arp || n.IP == peer.String()
		}
	}
	return diagnoseIsolation(f)
}

// TestWallPort finds a listener and measures the path to it. peer is the
// address shown on the listening laptop, if the user typed it.
func TestWallPort(ctx context.Context, pin string, peer netip.Addr) PeerResult {
	none := PeerResult{Time: time.Now(), LocalLink: localNIC(ctx).Link}
	peers, err := Discover(ctx, 3*time.Second)
	if err != nil {
		none.Error = err.Error()
		return none
	}
	// Broadcasts may be filtered where a direct connection is not.
	if len(peers) == 0 && peer.IsValid() && portOpen(ctx, peer, LANTCPPort) {
		peers = []Peer{{Name: "Other laptop", Addr: peer, TCPPort: LANTCPPort, UDPPort: LANUDPPort}}
	}
	if len(peers) == 0 {
		if olderListener(ctx, peer) {
			none.Error = "The other laptop runs an older NetPulse. Both laptops must run the same release."
			return none
		}
		none.Isolation, none.IsolationNote = investigate(ctx, peer)
		none.Error = "No listening laptop was found. " + none.IsolationNote
		return none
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

// olderListener reports whether a previous release answers discovery.
func olderListener(ctx context.Context, peer netip.Addr) bool {
	var lc net.ListenConfig
	c, err := lc.ListenPacket(ctx, "udp4", ":0")
	if err != nil {
		return false
	}
	defer c.Close()
	targets := []netip.Addr{netip.AddrFrom4([4]byte{255, 255, 255, 255})}
	if peer.IsValid() {
		targets = append(targets, peer)
	}
	for _, t := range targets {
		c.WriteTo([]byte(oldProbe), net.UDPAddrFromAddrPort(netip.AddrPortFrom(t, LANUDPPort)))
	}
	c.SetReadDeadline(time.Now().Add(time.Second))
	n, from, err := c.ReadFrom(make([]byte, 1024))
	return err == nil && n > 0 && localPeer(from)
}
