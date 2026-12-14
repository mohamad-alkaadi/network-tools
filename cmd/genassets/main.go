// Command genassets builds data/oui.bin, data/asn.bin and data/benchmarks.json.
//
//	go run ./cmd/genassets -oui /usr/share/ieee-data/oui.csv -asn ip2asn-combined.tsv.gz
//
// OUI source: IEEE MA-L CSV. ASN source: https://iptoasn.com (public domain).
// Without -oui / -asn only benchmarks.json is rewritten.
package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"encoding/csv"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

var be = binary.BigEndian

// blob is a deduplicating table of length-prefixed strings.
type blob struct {
	b    bytes.Buffer
	seen map[string]uint32
}

func (s *blob) add(v string) uint32 {
	v = strings.TrimSpace(v)
	for len(v) > 60 || !utf8.ValidString(v) {
		_, n := utf8.DecodeLastRuneInString(v)
		v = v[:len(v)-n]
	}
	if off, ok := s.seen[v]; ok {
		return off
	}
	if s.seen == nil {
		s.seen = map[string]uint32{}
	}
	off := uint32(s.b.Len())
	s.seen[v] = off
	s.b.WriteByte(byte(len(v)))
	s.b.WriteString(v)
	return off
}

func buildOUI(r io.Reader) ([]byte, int, error) {
	c := csv.NewReader(r)
	c.FieldsPerRecord = -1
	c.LazyQuotes = true
	recs := map[[3]byte]string{}
	for {
		row, err := c.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, 0, err
		}
		if len(row) < 3 || row[0] != "MA-L" {
			continue
		}
		p, err := hex.DecodeString(row[1])
		if err != nil || len(p) != 3 {
			continue
		}
		recs[[3]byte(p)] = row[2]
	}
	keys := make([][3]byte, 0, len(recs))
	for k := range recs {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b [3]byte) int { return bytes.Compare(a[:], b[:]) })
	var s blob
	out := be.AppendUint32([]byte("OUI1"), uint32(len(keys)))
	for _, k := range keys {
		out = be.AppendUint32(append(out, k[:]...), s.add(recs[k]))
	}
	return append(out, s.b.Bytes()...), len(keys), nil
}

type span struct {
	start, end uint64
	as         uint32
}

// merge sorts spans, drops overlaps and joins neighbours of the same AS.
func merge(in []span) []span {
	slices.SortFunc(in, func(a, b span) int {
		switch {
		case a.start < b.start:
			return -1
		case a.start > b.start:
			return 1
		}
		return 0
	})
	out := in[:0]
	for _, s := range in {
		if n := len(out); n > 0 {
			last := &out[n-1]
			if s.as == last.as && s.start <= last.end+1 {
				last.end = max(last.end, s.end)
				continue
			}
			if s.start <= last.end { // truncated IPv6 ranges may collide
				if s.end <= last.end {
					continue
				}
				s.start = last.end + 1
			}
		}
		out = append(out, s)
	}
	return out
}

func buildASN(r io.Reader) ([]byte, int, error) {
	var v4, v6 []span
	var s blob
	var table []byte
	index := map[uint32]uint32{}
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		f := strings.Split(sc.Text(), "\t")
		if len(f) < 5 {
			continue
		}
		asn, err := strconv.ParseUint(f[2], 10, 32)
		if err != nil || asn == 0 {
			continue
		}
		a, err1 := netip.ParseAddr(f[0])
		b, err2 := netip.ParseAddr(f[1])
		if err1 != nil || err2 != nil {
			continue
		}
		i, ok := index[uint32(asn)]
		if !ok {
			i = uint32(len(index))
			index[uint32(asn)] = i
			cc := (f[3] + "??")[:2]
			table = be.AppendUint32(table, uint32(asn))
			table = be.AppendUint32(table, s.add(f[4]))
			table = append(table, cc...)
		}
		if a.Is4() {
			x, y := a.As4(), b.As4()
			v4 = append(v4, span{uint64(be.Uint32(x[:])), uint64(be.Uint32(y[:])), i})
		} else {
			x, y := a.As16(), b.As16()
			v6 = append(v6, span{be.Uint64(x[:8]), be.Uint64(y[:8]), i})
		}
	}
	if err := sc.Err(); err != nil {
		return nil, 0, err
	}
	v4, v6 = merge(v4), merge(v6)
	out := be.AppendUint32([]byte("ASN1"), uint32(len(v4)))
	out = be.AppendUint32(out, uint32(len(v6)))
	out = be.AppendUint32(out, uint32(len(index)))
	for _, x := range v4 {
		out = be.AppendUint32(out, uint32(x.start))
		out = be.AppendUint32(out, uint32(x.end))
		out = be.AppendUint32(out, x.as)
	}
	for _, x := range v6 {
		out = be.AppendUint64(out, x.start)
		out = be.AppendUint64(out, x.end)
		out = be.AppendUint32(out, x.as)
	}
	return append(append(out, table...), s.b.Bytes()...), len(v4) + len(v6), nil
}

func build(src, dst string, fn func(io.Reader) ([]byte, int, error)) error {
	f, err := os.Open(src)
	if err != nil {
		return err
	}
	defer f.Close()
	var r io.Reader = f
	if strings.HasSuffix(src, ".gz") {
		z, err := gzip.NewReader(f)
		if err != nil {
			return err
		}
		defer z.Close()
		r = z
	}
	out, n, err := fn(r)
	if err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("%s: no records parsed", src)
	}
	fmt.Printf("%s: %d records, %d bytes\n", dst, n, len(out))
	return os.WriteFile(dst, out, 0o644)
}

func main() {
	oui := flag.String("oui", "", "IEEE MA-L CSV (oui.csv)")
	asn := flag.String("asn", "", "iptoasn ip2asn-combined.tsv(.gz)")
	dir := flag.String("out", "data", "output directory")
	flag.Parse()
	if *oui != "" {
		if err := build(*oui, filepath.Join(*dir, "oui.bin"), buildOUI); err != nil {
			log.Fatal(err)
		}
	}
	if *asn != "" {
		if err := build(*asn, filepath.Join(*dir, "asn.bin"), buildASN); err != nil {
			log.Fatal(err)
		}
	}
	js, err := benchmarksJSON()
	if err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(*dir, "benchmarks.json"), js, 0o644); err != nil {
		log.Fatal(err)
	}
}
