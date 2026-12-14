package platform

import (
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"syscall"
	"time"
	"unsafe"
)

// Per-connection byte counters from the IP Helper API (TCP ESTATS).

var (
	iphlpapi = syscall.NewLazyDLL("iphlpapi.dll")
	setStats = iphlpapi.NewProc("SetPerTcpConnectionEStats")
	getStats = iphlpapi.NewProc("GetPerTcpConnectionEStats")
	setStat6 = iphlpapi.NewProc("SetPerTcp6ConnectionEStats")
	getStat6 = iphlpapi.NewProc("GetPerTcp6ConnectionEStats")
)

const statsData = 1 // TcpConnectionEstatsData

// dataRod mirrors TCP_ESTATS_DATA_ROD_v0.
type dataRod struct {
	DataBytesOut, DataSegsOut, DataBytesIn, DataSegsIn, SegsOut, SegsIn uint64
	SoftErrors, SoftErrorReason, SndUna, SndNxt, SndMax                 uint32
	ThruBytesAcked                                                      uint64
	RcvNxt                                                              uint32
	ThruBytesReceived                                                   uint64
}

const stateEstablished = 5

// tcpRow builds MIB_TCPROW or MIB_TCP6ROW for a connection.
func tcpRow(s Socket) (row []byte, v6, ok bool) {
	local, err1 := netip.ParseAddr(s.LocalIP)
	remote, err2 := netip.ParseAddr(s.RemoteIP)
	if err1 != nil || err2 != nil || local.Is4() != remote.Is4() {
		return nil, false, false
	}
	port := func(b []byte, p int) { binary.BigEndian.PutUint16(b, uint16(p)) }
	if local.Is4() {
		row = make([]byte, 20) // state, localAddr, localPort, remoteAddr, remotePort
		binary.LittleEndian.PutUint32(row, stateEstablished)
		l, r := local.As4(), remote.As4()
		copy(row[4:], l[:])
		port(row[8:], s.LocalPort)
		copy(row[12:], r[:])
		port(row[16:], s.RemotePort)
		return row, false, true
	}
	row = make([]byte, 52) // state, localAddr, scope, localPort, remoteAddr, scope, remotePort
	binary.LittleEndian.PutUint32(row, stateEstablished)
	l, r := local.As16(), remote.As16()
	copy(row[4:], l[:])
	port(row[24:], s.LocalPort)
	copy(row[28:], r[:])
	port(row[48:], s.RemotePort)
	return row, true, true
}

// collect switches byte counting on or off for one connection.
func collect(row []byte, v6, on bool) error {
	rw := byte(0)
	if on {
		rw = 1
	}
	p := setStats
	if v6 {
		p = setStat6
	}
	r, _, _ := p.Call(uintptr(unsafe.Pointer(&row[0])), statsData, uintptr(unsafe.Pointer(&rw)), 0, 1, 0)
	if r != 0 {
		return syscall.Errno(r)
	}
	return nil
}

func read(row []byte, v6 bool) (Traffic, bool) {
	var d dataRod
	p := getStats
	if v6 {
		p = getStat6
	}
	r, _, _ := p.Call(uintptr(unsafe.Pointer(&row[0])), statsData, 0, 0, 0, 0, 0, 0,
		uintptr(unsafe.Pointer(&d)), 0, unsafe.Sizeof(d))
	return Traffic{In: d.DataBytesIn, Out: d.DataBytesOut}, r == 0
}

// tcpStats measures per-process TCP traffic over wait. It needs Administrator.
func tcpStats(ctx context.Context, sockets []Socket, wait time.Duration) (map[int]Traffic, float64, error) {
	if err := getStats.Find(); err != nil {
		return nil, 0, err
	}
	type conn struct {
		pid    int
		row    []byte
		v6     bool
		before Traffic
	}
	var list []conn
	for _, s := range sockets {
		if s.Proto != "tcp" || s.Listen || len(list) >= 1024 {
			continue
		}
		row, v6, ok := tcpRow(s)
		if !ok || collect(row, v6, true) != nil {
			continue
		}
		before, ok := read(row, v6)
		if ok {
			list = append(list, conn{s.PID, row, v6, before})
		}
	}
	if len(list) == 0 {
		return nil, 0, errors.New("no connection could be measured")
	}
	start := time.Now()
	select {
	case <-ctx.Done():
	case <-time.After(wait):
	}
	seconds := time.Since(start).Seconds()
	res := map[int]Traffic{}
	for _, c := range list {
		if now, ok := read(c.row, c.v6); ok && now.In >= c.before.In && now.Out >= c.before.Out {
			t := res[c.pid]
			res[c.pid] = Traffic{t.In + now.In - c.before.In, t.Out + now.Out - c.before.Out}
		}
		collect(c.row, c.v6, false)
	}
	return res, seconds, ctx.Err()
}
