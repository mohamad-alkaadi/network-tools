// Package dbbuild converts the public IEEE and iptoasn files into the compact
// tables that package lookup searches. It streams, so it can run inside the
// application's memory budget: the source is read once and never held.
package dbbuild

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/csv"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

var be = binary.BigEndian

// clip trims a name to what the tables hold.
func clip(v string) string {
	v = strings.TrimSpace(v)
	for len(v) > 60 || !utf8.ValidString(v) {
		_, n := utf8.DecodeLastRuneInString(v)
		v = v[:len(v)-n]
	}
	return v
}

// blob is a deduplicating table of length-prefixed strings.
type blob struct {
	b    bytes.Buffer
	seen map[string]uint32
}

func (s *blob) add(v string) uint32 {
	v = clip(v)
	if off, ok := s.seen[v]; ok {
		return off
	}
	if s.seen == nil {
		s.seen = map[string]uint32{}
	}
	off := uint32(s.b.Len())
	s.seen[strings.Clone(v)] = off
	s.b.WriteByte(byte(len(v)))
	s.b.WriteString(v)
	return off
}

// spool collects output on disk instead of in memory.
type spool struct {
	file *os.File
	w    *bufio.Writer
	size uint32
}

func newSpool(dir string) (*spool, error) {
	f, err := os.CreateTemp(dir, "spool-*.tmp")
	if err != nil {
		return nil, err
	}
	return &spool{file: f, w: bufio.NewWriter(f)}, nil
}

// Write appends p. A failure is reported by rewind.
func (s *spool) Write(p []byte) (int, error) {
	n, err := s.w.Write(p)
	s.size += uint32(n)
	return n, err
}

// rewind makes the spool readable from the start.
func (s *spool) rewind() error {
	if err := s.w.Flush(); err != nil {
		return err
	}
	_, err := s.file.Seek(0, io.SeekStart)
	return err
}

func (s *spool) close() {
	s.file.Close()
	os.Remove(s.file.Name())
}

// OUI converts the IEEE MA-L CSV and returns the number of vendor prefixes.
func OUI(r io.Reader, w io.Writer) (int, error) {
	c := csv.NewReader(r)
	c.FieldsPerRecord = -1
	c.LazyQuotes = true
	c.ReuseRecord = true
	s := &blob{}
	recs := make(map[[3]byte]uint32, 40_000)
	for {
		row, err := c.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return 0, err
		}
		if len(row) < 3 || row[0] != "MA-L" {
			continue
		}
		p, err := hex.DecodeString(row[1])
		if err != nil || len(p) != 3 {
			continue
		}
		recs[[3]byte(p)] = s.add(row[2])
	}
	keys := make([][3]byte, 0, len(recs))
	for k := range recs {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b [3]byte) int { return bytes.Compare(a[:], b[:]) })
	out := be.AppendUint32(append(make([]byte, 0, 8+7*len(keys)), "OUI1"...), uint32(len(keys)))
	for _, k := range keys {
		out = be.AppendUint32(append(out, k[:]...), recs[k])
	}
	if _, err := w.Write(out); err != nil {
		return 0, err
	}
	_, err := w.Write(s.b.Bytes())
	return len(keys), err
}

type span struct {
	start, end uint64
	as         uint32
}

// family joins the sorted ranges of one address family.
type family struct {
	*spool
	v6      bool
	n       int
	pending span
	have    bool
	last    uint64 // start of the previous input range
}

func newFamily(dir string, v6 bool) (*family, error) {
	s, err := newSpool(dir)
	if err != nil {
		return nil, err
	}
	return &family{spool: s, v6: v6}, nil
}

// flush writes the pending range.
func (f *family) flush() error {
	if !f.have {
		return nil
	}
	var b [20]byte
	rec := b[:0]
	if f.v6 {
		rec = be.AppendUint64(be.AppendUint64(rec, f.pending.start), f.pending.end)
	} else {
		rec = be.AppendUint32(be.AppendUint32(rec, uint32(f.pending.start)), uint32(f.pending.end))
	}
	f.n++
	_, err := f.Write(be.AppendUint32(rec, f.pending.as))
	return err
}

// add takes ranges in ascending order, joining neighbours of the same AS.
func (f *family) add(s span) error {
	if s.start < f.last {
		return errors.New("address ranges are not sorted")
	}
	f.last = s.start
	if f.have {
		p := &f.pending
		if s.as == p.as && (s.start <= p.end || s.start-p.end == 1) {
			p.end = max(p.end, s.end)
			return nil
		}
		if s.start <= p.end { // truncated IPv6 ranges may collide
			if s.end <= p.end {
				return nil
			}
			s.start = p.end + 1
		}
		if err := f.flush(); err != nil {
			return err
		}
	}
	f.pending, f.have = s, true
	return nil
}

func (f *family) finish() error {
	if err := f.flush(); err != nil {
		return err
	}
	f.have = false
	return f.rewind()
}

// ASN converts iptoasn's ip2asn-combined TSV, which is sorted by address, and
// returns the number of ranges. tmp holds the spool files while it runs.
func ASN(r io.Reader, w io.Writer, tmp string) (int, error) {
	v4, err := newFamily(tmp, false)
	if err != nil {
		return 0, err
	}
	defer v4.close()
	v6, err := newFamily(tmp, true)
	if err != nil {
		return 0, err
	}
	defer v6.close()

	// The AS table and its names go to disk too: only the numbers seen stay
	// in memory.
	table, err := newSpool(tmp)
	if err != nil {
		return 0, err
	}
	defer table.close()
	names, err := newSpool(tmp)
	if err != nil {
		return 0, err
	}
	defer names.close()
	index := make(map[uint32]uint32, 90_000)
	sc := bufio.NewScanner(r)
	for line := 1; sc.Scan(); line++ {
		// Fields are cut from the scanner's buffer; the short conversions below
		// stay on the stack, so half a million lines cost almost no garbage.
		var f [5][]byte
		rest, n := sc.Bytes(), 0
		for ; n < 4; n++ {
			head, tail, ok := bytes.Cut(rest, []byte{'\t'})
			if !ok {
				break
			}
			f[n], rest = head, tail
		}
		if n < 4 {
			continue
		}
		f[4] = rest
		asn, err := strconv.ParseUint(string(f[2]), 10, 32)
		if err != nil || asn == 0 {
			continue
		}
		a, err1 := netip.ParseAddr(string(f[0]))
		b, err2 := netip.ParseAddr(string(f[1]))
		if err1 != nil || err2 != nil {
			continue
		}
		i, ok := index[uint32(asn)]
		if !ok {
			i = uint32(len(index))
			index[uint32(asn)] = i
			cc := (string(f[3]) + "??")[:2]
			rec := be.AppendUint32(be.AppendUint32(make([]byte, 0, 10), uint32(asn)), names.size)
			table.Write(append(rec, cc...))
			name := clip(string(f[4]))
			names.Write([]byte{byte(len(name))})
			names.Write([]byte(name))
		}
		if a.Is4() {
			x, y := a.As4(), b.As4()
			err = v4.add(span{uint64(be.Uint32(x[:])), uint64(be.Uint32(y[:])), i})
		} else {
			x, y := a.As16(), b.As16()
			err = v6.add(span{be.Uint64(x[:8]), be.Uint64(y[:8]), i})
		}
		if err != nil {
			return 0, fmt.Errorf("line %d: %w", line, err)
		}
	}
	if err := sc.Err(); err != nil {
		return 0, err
	}
	if err := errors.Join(v4.finish(), v6.finish(), table.rewind(), names.rewind()); err != nil {
		return 0, err
	}
	head := be.AppendUint32([]byte("ASN1"), uint32(v4.n))
	head = be.AppendUint32(head, uint32(v6.n))
	head = be.AppendUint32(head, uint32(len(index)))
	_, err = io.Copy(w, io.MultiReader(bytes.NewReader(head), v4.file, v6.file, table.file, names.file))
	return v4.n + v6.n, err
}
