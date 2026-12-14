package probes

// A minimal DNS wire codec for queries, mDNS discovery and DoH comparison.

import (
	"context"
	"encoding/binary"
	"errors"
	"math/rand/v2"
	"net"
	"net/netip"
	"strings"
	"time"
)

const (
	typeA    = 1
	typePTR  = 12
	typeTXT  = 16
	typeAAAA = 28
	typeSRV  = 33
)

var errDNS = errors.New("malformed DNS message")

type dnsRecord struct {
	Name   string
	Type   uint16
	Addr   netip.Addr // A, AAAA
	Target string     // PTR, SRV
	Port   uint16     // SRV
}

type dnsMessage struct {
	ID      uint16
	RCode   int
	Records []dnsRecord
}

// dnsQuery encodes one question. unicast sets the mDNS "QU" bit.
func dnsQuery(id uint16, name string, qtype uint16, unicast bool) []byte {
	b := []byte{byte(id >> 8), byte(id), 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, l := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		b = append(append(b, byte(min(len(l), 63))), l[:min(len(l), 63)]...)
	}
	class := byte(1)
	if unicast {
		b[2] = 0
		return append(b, 0, byte(qtype>>8), byte(qtype), 0x80, class)
	}
	return append(b, 0, byte(qtype>>8), byte(qtype), 0, class)
}

// dnsName reads a possibly compressed name and returns the next offset.
func dnsName(b []byte, off int) (string, int, error) {
	var sb strings.Builder
	next := -1
	for jumps := 0; ; {
		if off >= len(b) {
			return "", 0, errDNS
		}
		n := int(b[off])
		switch {
		case n == 0:
			if next < 0 {
				next = off + 1
			}
			return sb.String(), next, nil
		case n&0xc0 == 0xc0:
			if off+1 >= len(b) || jumps > 16 {
				return "", 0, errDNS
			}
			if next < 0 {
				next = off + 2
			}
			off, jumps = (n&0x3f)<<8|int(b[off+1]), jumps+1
		default:
			if off+1+n > len(b) || sb.Len()+n > 255 {
				return "", 0, errDNS
			}
			if sb.Len() > 0 {
				sb.WriteByte('.')
			}
			sb.Write(b[off+1 : off+1+n])
			off += 1 + n
		}
	}
}

func parseDNS(b []byte) (dnsMessage, error) {
	var m dnsMessage
	if len(b) < 12 {
		return m, errDNS
	}
	be := binary.BigEndian
	m.ID, m.RCode = be.Uint16(b), int(b[3]&0x0f)
	off := 12
	for range be.Uint16(b[4:]) {
		_, n, err := dnsName(b, off)
		if err != nil {
			return m, err
		}
		off = n + 4
	}
	count := int(be.Uint16(b[6:])) + int(be.Uint16(b[8:])) + int(be.Uint16(b[10:]))
	for range count {
		name, n, err := dnsName(b, off)
		if err != nil || n+10 > len(b) {
			return m, errDNS
		}
		r := dnsRecord{Name: name, Type: be.Uint16(b[n:])}
		size := int(be.Uint16(b[n+8:]))
		data := n + 10
		if data+size > len(b) {
			return m, errDNS
		}
		switch {
		case r.Type == typeA && size == 4:
			r.Addr = netip.AddrFrom4([4]byte(b[data:]))
		case r.Type == typeAAAA && size == 16:
			r.Addr = netip.AddrFrom16([16]byte(b[data:]))
		case r.Type == typePTR:
			r.Target, _, _ = dnsName(b, data)
		case r.Type == typeSRV && size > 6:
			r.Port = be.Uint16(b[data+4:])
			r.Target, _, _ = dnsName(b, data+6)
		}
		m.Records = append(m.Records, r)
		off = data + size
	}
	return m, nil
}

// udpQuery asks one server and returns the answer and round-trip time.
func udpQuery(ctx context.Context, server netip.Addr, name string) (dnsMessage, time.Duration, error) {
	d := net.Dialer{Timeout: time.Second}
	c, err := d.DialContext(ctx, "udp", netip.AddrPortFrom(server, 53).String())
	if err != nil {
		return dnsMessage{}, 0, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(1500 * time.Millisecond))
	id := uint16(rand.Uint32())
	start := time.Now()
	if _, err := c.Write(dnsQuery(id, name, typeA, false)); err != nil {
		return dnsMessage{}, 0, err
	}
	buf := make([]byte, 1232)
	for {
		n, err := c.Read(buf)
		if err != nil {
			return dnsMessage{}, 0, err
		}
		if m, err := parseDNS(buf[:n]); err == nil && m.ID == id {
			return m, time.Since(start), nil
		}
	}
}
