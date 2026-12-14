package platform

// Parsers for the socket and per-process traffic tools of every system. They
// carry no build tags so all of them are tested everywhere.

import (
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// Socket is one listening port or connection of this computer.
type Socket struct {
	Proto                 string // tcp or udp
	LocalIP, RemoteIP     string
	LocalPort, RemotePort int
	Listen                bool
	PID                   int // 0 = the owner is hidden from this user
	Process, Path, User   string
	Inode                 uint64 // Linux fallback only
	Sent, Received        uint64 // cumulative bytes, Linux TCP only
}

// Traffic is a byte count in each direction.
type Traffic struct{ In, Out uint64 }

// HostSample is what one look at this computer's sockets found.
type HostSample struct {
	Sockets  []Socket
	DNS      map[string]string // address -> name, from the system's own cache
	Traffic  map[int]Traffic   // bytes moved per process during Seconds; nil = unavailable
	Seconds  float64
	RateNote string   // what the speeds include, or why there are none
	Notes    []string // checks that could not run
}

// cmdTimeout bounds every host inspection command.
const cmdTimeout = 3 // seconds

// address normalises an IP as the tools print it. "*" and "" mean any.
func address(s string) string {
	s = strings.Trim(s, "[]")
	s, _, _ = strings.Cut(s, "%")
	if s == "*" || s == "" {
		return "::"
	}
	a, err := netip.ParseAddr(strings.Trim(s, "[]"))
	if err != nil {
		return ""
	}
	return a.Unmap().String()
}

// endpoint splits "address<sep>port".
func endpoint(s string, sep byte) (string, int) {
	i := strings.LastIndexByte(s, sep)
	if i < 0 {
		return "", 0
	}
	port, _ := strconv.Atoi(s[i+1:])
	return address(s[:i]), port
}

var (
	reSSUser  = regexp.MustCompile(`\("(.*?)",pid=(\d+)`)
	reSSBytes = regexp.MustCompile(`\bbytes_(sent|acked|received):(\d+)`)
)

// parseSS reads "ss -H -tuanpi" (Linux). Details may follow on indented lines.
func parseSS(out string) []Socket {
	var res []Socket
	keep := false // the last socket line was kept, so details belong to it
	bytes := func(s *Socket, l string) {
		var acked uint64
		for _, m := range reSSBytes.FindAllStringSubmatch(l, -1) {
			v, _ := strconv.ParseUint(m[2], 10, 64)
			switch m[1] {
			case "sent":
				s.Sent = v
			case "acked":
				acked = v
			default:
				s.Received = v
			}
		}
		if s.Sent == 0 {
			s.Sent = acked
		}
	}
	for l := range strings.Lines(out) {
		if l = strings.TrimRight(l, "\r\n"); l == "" {
			continue
		}
		if l[0] == ' ' || l[0] == '\t' {
			if keep {
				bytes(&res[len(res)-1], l)
			}
			continue
		}
		keep = false
		f := strings.Fields(l)
		if len(f) < 6 || (f[0] != "tcp" && f[0] != "udp") {
			continue
		}
		s := Socket{Proto: f[0]}
		switch f[1] {
		case "LISTEN", "UNCONN":
			s.Listen = true
		case "ESTAB", "SYN-SENT":
		default:
			continue
		}
		s.LocalIP, s.LocalPort = endpoint(f[4], ':')
		if !s.Listen {
			s.RemoteIP, s.RemotePort = endpoint(f[5], ':')
		}
		for _, m := range reSSUser.FindAllStringSubmatch(l, -1) {
			pid, _ := strconv.Atoi(m[2])
			// With socket activation systemd shares the socket; name the service.
			if s.PID == 0 || s.PID == 1 {
				s.PID, s.Process = pid, m[1]
			}
		}
		bytes(&s, l)
		res, keep = append(res, s), true
	}
	return res
}

// procAddr decodes the little-endian hex addresses of /proc/net.
func procAddr(s string) (string, int) {
	h, p, ok := strings.Cut(s, ":")
	b, err := hex.DecodeString(h)
	if !ok || err != nil || (len(b) != 4 && len(b) != 16) {
		return "", 0
	}
	for i := 0; i < len(b); i += 4 {
		b[i], b[i+1], b[i+2], b[i+3] = b[i+3], b[i+2], b[i+1], b[i]
	}
	a, _ := netip.AddrFromSlice(b)
	port, _ := strconv.ParseUint(p, 16, 16)
	return a.Unmap().String(), int(port)
}

// parseProcNet reads /proc/net/{tcp,tcp6,udp,udp6}, the fallback without ss.
func parseProcNet(out, proto string) []Socket {
	var res []Socket
	for l := range strings.Lines(out) {
		f := strings.Fields(l)
		if len(f) < 10 || !strings.HasSuffix(f[0], ":") {
			continue
		}
		s := Socket{Proto: proto}
		s.LocalIP, s.LocalPort = procAddr(f[1])
		ip, port := procAddr(f[2])
		switch {
		case proto == "tcp" && f[3] == "0A", proto == "udp" && port == 0:
			s.Listen = true
		case f[3] == "01" || f[3] == "02": // established, connecting
			s.RemoteIP, s.RemotePort = ip, port
		default:
			continue
		}
		s.Inode, _ = strconv.ParseUint(f[9], 10, 64)
		res = append(res, s)
	}
	return res
}

// oneOrMany accepts PowerShell's habit of unwrapping one-element arrays.
type oneOrMany[T any] []T

func (o *oneOrMany[T]) UnmarshalJSON(b []byte) error {
	if len(b) > 0 && b[0] == '[' {
		return json.Unmarshal(b, (*[]T)(o))
	}
	var one T
	if err := json.Unmarshal(b, &one); err != nil {
		return err
	}
	*o = oneOrMany[T]{one}
	return nil
}

type winConn struct {
	LocalAddress, RemoteAddress, State   string
	LocalPort, RemotePort, OwningProcess int
}

// parseWindowsSockets reads the JSON of the PowerShell socket query.
func parseWindowsSockets(out []byte) ([]Socket, map[string]string, error) {
	var in struct {
		TCP  oneOrMany[winConn] `json:"tcp"`
		UDP  oneOrMany[winConn] `json:"udp"`
		Proc oneOrMany[struct {
			Id          int
			ProcessName string
			Path        string
		}] `json:"proc"`
		DNS oneOrMany[struct{ Data, Entry string }] `json:"dns"`
	}
	if err := json.Unmarshal(out, &in); err != nil {
		return nil, nil, err
	}
	names, paths := map[int]string{}, map[int]string{}
	for _, p := range in.Proc {
		names[p.Id], paths[p.Id] = p.ProcessName, p.Path
	}
	var res []Socket
	add := func(proto string, c winConn, listen bool) {
		s := Socket{Proto: proto, LocalIP: address(c.LocalAddress), LocalPort: c.LocalPort, Listen: listen,
			PID: c.OwningProcess, Process: names[c.OwningProcess], Path: paths[c.OwningProcess]}
		if !listen {
			s.RemoteIP, s.RemotePort = address(c.RemoteAddress), c.RemotePort
		}
		res = append(res, s)
	}
	for _, c := range in.TCP {
		switch c.State {
		case "Listen":
			add("tcp", c, true)
		case "Established", "SynSent":
			add("tcp", c, false)
		}
	}
	for _, c := range in.UDP {
		add("udp", c, true)
	}
	dns := map[string]string{}
	for _, d := range in.DNS {
		if a := address(d.Data); a != "" && a != "::" {
			dns[a] = d.Entry
		}
	}
	return res, dns, nil
}

// parseNetstatANO reads "netstat -ano" (Windows fallback). State names are
// translated, so a zero remote port is what marks a listener.
func parseNetstatANO(out string) []Socket {
	var res []Socket
	for l := range strings.Lines(out) {
		f := strings.Fields(l)
		if len(f) < 4 || (f[0] != "TCP" && f[0] != "UDP") {
			continue
		}
		s := Socket{Proto: strings.ToLower(f[0]), Listen: true}
		s.LocalIP, s.LocalPort = endpoint(f[1], ':')
		s.PID, _ = strconv.Atoi(f[len(f)-1])
		if s.Proto == "tcp" {
			if ip, port := endpoint(f[2], ':'); port != 0 {
				if s.PID == 0 { // TIME_WAIT leftovers have no owner
					continue
				}
				s.Listen, s.RemoteIP, s.RemotePort = false, ip, port
			}
		}
		res = append(res, s)
	}
	return res
}

// parseTasklist reads "tasklist /fo csv /nh" into PID -> name.
func parseTasklist(out string) map[int]string {
	res := map[int]string{}
	r := csv.NewReader(strings.NewReader(out))
	r.FieldsPerRecord = -1
	r.LazyQuotes = true
	rows, _ := r.ReadAll()
	for _, f := range rows {
		if len(f) < 2 {
			continue
		}
		if pid, err := strconv.Atoi(f[1]); err == nil {
			res[pid] = strings.TrimSuffix(f[0], ".exe")
		}
	}
	return res
}

// parseLsof reads "lsof -nP -i +c 0 -F pcLftPnT" (macOS).
func parseLsof(out string) []Socket {
	var res []Socket
	var pid int
	var name, user, kind, proto, addr, state string
	flush := func() {
		defer func() { kind, proto, addr, state = "", "", "", "" }()
		if addr == "" || (proto != "TCP" && proto != "UDP") {
			return
		}
		local, remote, connected := strings.Cut(addr, "->")
		s := Socket{Proto: strings.ToLower(proto), PID: pid, Process: name, User: user, Listen: !connected}
		s.LocalIP, s.LocalPort = endpoint(local, ':')
		if strings.HasPrefix(local, "*:") && kind == "IPv4" {
			s.LocalIP = "0.0.0.0"
		}
		if connected {
			s.RemoteIP, s.RemotePort = endpoint(remote, ':')
		}
		if s.LocalPort == 0 {
			return
		}
		if proto == "TCP" {
			switch state {
			case "LISTEN":
			case "ESTABLISHED", "SYN_SENT":
				if !connected {
					return
				}
			default:
				return
			}
		}
		res = append(res, s)
	}
	for l := range strings.Lines(out) {
		l = strings.TrimRight(l, "\r\n")
		if l == "" {
			continue
		}
		v := l[1:]
		switch l[0] {
		case 'p':
			flush()
			pid, _ = strconv.Atoi(v)
			name, user = "", ""
		case 'c':
			name = v
		case 'L':
			user = v
		case 'f':
			flush()
		case 't':
			kind = v
		case 'P':
			proto = v
		case 'n':
			addr = v
		case 'T':
			if s, ok := strings.CutPrefix(v, "ST="); ok {
				state = s
			}
		}
	}
	flush()
	return res
}

// parseNetstatListen reads listening ports from macOS "netstat -an".
func parseNetstatListen(out string) []Socket {
	var res []Socket
	for l := range strings.Lines(out) {
		f := strings.Fields(l)
		if len(f) < 5 {
			continue
		}
		proto := ""
		switch {
		case strings.HasPrefix(f[0], "tcp") && len(f) >= 6 && f[5] == "LISTEN":
			proto = "tcp"
		case strings.HasPrefix(f[0], "udp") && f[4] == "*.*":
			proto = "udp"
		default:
			continue
		}
		s := Socket{Proto: proto, Listen: true}
		s.LocalIP, s.LocalPort = endpoint(f[3], '.')
		if s.LocalPort == 0 {
			continue
		}
		if strings.HasPrefix(f[3], "*.") && strings.HasSuffix(f[0], "4") && !strings.HasSuffix(f[0], "46") {
			s.LocalIP = "0.0.0.0"
		}
		res = append(res, s)
	}
	return res
}

// parseNettop reads "nettop -P -L 1 -J bytes_in,bytes_out" (macOS).
func parseNettop(out string) map[int]Traffic {
	res := map[int]Traffic{}
	for l := range strings.Lines(out) {
		f := strings.Split(strings.TrimSpace(l), ",")
		if len(f) < 3 {
			continue
		}
		i := strings.LastIndexByte(f[0], '.')
		pid, err := strconv.Atoi(f[0][i+1:])
		in, err1 := strconv.ParseUint(f[1], 10, 64)
		sent, err2 := strconv.ParseUint(f[2], 10, 64)
		if i < 0 || err != nil || err1 != nil || err2 != nil {
			continue
		}
		res[pid] = Traffic{in, sent}
	}
	return res
}

// parsePS reads "ps -axo pid=,comm=" into PID -> executable path.
func parsePS(out string) map[int]string {
	res := map[int]string{}
	for l := range strings.Lines(out) {
		id, path, ok := strings.Cut(strings.TrimSpace(l), " ")
		if pid, err := strconv.Atoi(id); ok && err == nil {
			res[pid] = strings.TrimSpace(path)
		}
	}
	return res
}

// counterDelta subtracts two cumulative per-process samples.
func counterDelta(a, b map[int]Traffic) map[int]Traffic {
	res := map[int]Traffic{}
	for pid, now := range b {
		if was, ok := a[pid]; ok && now.In >= was.In && now.Out >= was.Out {
			res[pid] = Traffic{now.In - was.In, now.Out - was.Out}
		}
	}
	return res
}

// socketDelta adds up, per process, what connections present in both samples
// moved in between.
func socketDelta(a, b []Socket) map[int]Traffic {
	type key struct {
		pid, local, remote int
		ip                 string
	}
	was := map[key]Socket{}
	for _, s := range a {
		if !s.Listen && s.Proto == "tcp" {
			was[key{s.PID, s.LocalPort, s.RemotePort, s.RemoteIP}] = s
		}
	}
	res := map[int]Traffic{}
	for _, s := range b {
		o, ok := was[key{s.PID, s.LocalPort, s.RemotePort, s.RemoteIP}]
		if !ok || s.PID == 0 || s.Received < o.Received || s.Sent < o.Sent {
			continue
		}
		t := res[s.PID]
		res[s.PID] = Traffic{t.In + s.Received - o.Received, t.Out + s.Sent - o.Sent}
	}
	return res
}
