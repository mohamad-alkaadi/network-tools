// Command genassets builds data/oui.bin, data/asn.bin and data/benchmarks.json.
//
//	go run ./cmd/genassets -oui /usr/share/ieee-data/oui.csv -asn ip2asn-combined.tsv.gz
//
// OUI source: IEEE MA-L CSV. ASN source: https://iptoasn.com (public domain).
// Without -oui / -asn only benchmarks.json is rewritten.
package main

import (
	"bytes"
	"compress/gzip"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"netpulse/internal/dbbuild"
)

func build(src, dst string, fn func(io.Reader, io.Writer) (int, error)) error {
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
	var out bytes.Buffer
	n, err := fn(r, &out)
	if err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("%s: no records parsed", src)
	}
	fmt.Printf("%s: %d records, %d bytes\n", dst, n, out.Len())
	return os.WriteFile(dst, out.Bytes(), 0o644)
}

func main() {
	oui := flag.String("oui", "", "IEEE MA-L CSV (oui.csv)")
	asn := flag.String("asn", "", "iptoasn ip2asn-combined.tsv(.gz)")
	dir := flag.String("out", "data", "output directory")
	flag.Parse()
	if *oui != "" {
		if err := build(*oui, filepath.Join(*dir, "oui.bin"), dbbuild.OUI); err != nil {
			log.Fatal(err)
		}
	}
	if *asn != "" {
		if err := build(*asn, filepath.Join(*dir, "asn.bin"), func(r io.Reader, w io.Writer) (int, error) {
			return dbbuild.ASN(r, w, "")
		}); err != nil {
			log.Fatal(err)
		}
	}
	if *oui != "" || *asn != "" {
		stamp := time.Now().UTC().Format(time.RFC3339) + "\n"
		if err := os.WriteFile(filepath.Join(*dir, "built.txt"), []byte(stamp), 0o644); err != nil {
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
