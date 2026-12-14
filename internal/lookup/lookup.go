// Package lookup searches the embedded binary OUI and ASN tables in place.
//
// oui.bin: "OUI1", u32 count, count x {prefix[3], u32 nameOffset}, strings.
// asn.bin: "ASN1", u32 v4, u32 v6, u32 as,
//
//	v4 x {u32 start, u32 end, u32 asIndex},
//	v6 x {u64 startHi, u64 endHi, u32 asIndex},
//	as x {u32 number, u32 nameOffset, country[2]}, strings.
//
// Strings are a length byte followed by that many bytes. All integers big-endian.
package lookup

import (
	"encoding/binary"
	"net/netip"
	"sort"
	"unsafe"
)

var be = binary.BigEndian

// str returns the length-prefixed string at off without copying.
func str(blob []byte, off uint32) string {
	if uint64(off) >= uint64(len(blob)) {
		return ""
	}
	n := int(blob[off])
	if n == 0 || int(off)+1+n > len(blob) {
		return ""
	}
	return unsafe.String(&blob[off+1], n)
}

// OUI resolves MAC address prefixes to vendor names.
type OUI struct{ recs, strs []byte }

// NewOUI wraps an oui.bin image; a damaged image yields an empty table.
func NewOUI(b []byte) OUI {
	if len(b) < 8 || string(b[:4]) != "OUI1" {
		return OUI{}
	}
	end := 8 + uint64(be.Uint32(b[4:]))*7
	if end > uint64(len(b)) {
		return OUI{}
	}
	return OUI{recs: b[8:end], strs: b[end:]}
}

func unhex(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

func prefix(mac string) (p [3]byte, ok bool) {
	n := 0
	for i := 0; i < len(mac) && n < 6; i++ {
		if mac[i] == ':' || mac[i] == '-' || mac[i] == '.' {
			continue
		}
		v, ok := unhex(mac[i])
		if !ok {
			return p, false
		}
		p[n/2] = p[n/2]<<4 | v
		n++
	}
	return p, n == 6
}

// Len is the number of prefixes.
func (o OUI) Len() int { return len(o.recs) / 7 }

// Vendor returns the manufacturer for mac, or "" if unknown.
func (o OUI) Vendor(mac string) string {
	p, ok := prefix(mac)
	if !ok {
		return ""
	}
	if p[0]&0x02 != 0 {
		return "Private (randomised) address"
	}
	key := uint32(p[0])<<16 | uint32(p[1])<<8 | uint32(p[2])
	at := func(i int) uint32 {
		r := o.recs[i*7:]
		return uint32(r[0])<<16 | uint32(r[1])<<8 | uint32(r[2])
	}
	n := len(o.recs) / 7
	i := sort.Search(n, func(i int) bool { return at(i) >= key })
	if i == n || at(i) != key {
		return ""
	}
	return str(o.strs, be.Uint32(o.recs[i*7+3:]))
}

// AS describes an autonomous system.
type AS struct {
	Number  uint32
	Name    string
	Country string
}

// ASN resolves public IP addresses to autonomous systems.
type ASN struct{ v4, v6, as, strs []byte }

// NewASN wraps an asn.bin image; a damaged image yields an empty table.
func NewASN(b []byte) ASN {
	if len(b) < 16 || string(b[:4]) != "ASN1" {
		return ASN{}
	}
	e4 := 16 + uint64(be.Uint32(b[4:]))*12
	e6 := e4 + uint64(be.Uint32(b[8:]))*20
	ea := e6 + uint64(be.Uint32(b[12:]))*10
	if ea > uint64(len(b)) {
		return ASN{}
	}
	return ASN{v4: b[16:e4], v6: b[e4:e6], as: b[e6:ea], strs: b[ea:]}
}

func (a ASN) info(idx uint32) (AS, bool) {
	if uint64(idx)*10+10 > uint64(len(a.as)) {
		return AS{}, false
	}
	r := a.as[idx*10:]
	return AS{Number: be.Uint32(r), Name: str(a.strs, be.Uint32(r[4:])), Country: unsafe.String(&r[8], 2)}, true
}

// Len is the number of address ranges.
func (a ASN) Len() int { return len(a.v4)/12 + len(a.v6)/20 }

// Lookup returns the AS announcing ip. Private and unrouted space misses.
func (a ASN) Lookup(ip netip.Addr) (AS, bool) {
	ip = ip.Unmap()
	if ip.Is4() {
		b := ip.As4()
		key := be.Uint32(b[:])
		// First record starting after key; the candidate is the one before it.
		i := sort.Search(len(a.v4)/12, func(i int) bool { return be.Uint32(a.v4[i*12:]) > key })
		if i == 0 || be.Uint32(a.v4[(i-1)*12+4:]) < key {
			return AS{}, false
		}
		return a.info(be.Uint32(a.v4[(i-1)*12+8:]))
	}
	if !ip.Is6() {
		return AS{}, false
	}
	b := ip.As16()
	key := be.Uint64(b[:8])
	i := sort.Search(len(a.v6)/20, func(i int) bool { return be.Uint64(a.v6[i*20:]) > key })
	if i == 0 || be.Uint64(a.v6[(i-1)*20+8:]) < key {
		return AS{}, false
	}
	return a.info(be.Uint32(a.v6[(i-1)*20+16:]))
}
