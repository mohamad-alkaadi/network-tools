package dbbuild

import (
	"bytes"
	"net/netip"
	"strings"
	"testing"

	"netpulse/internal/lookup"
)

const tsv = "1.0.0.0\t1.0.0.255\t13335\tUS\tCLOUDFLARE\n" +
	"1.0.1.0\t1.0.1.255\t13335\tUS\tCLOUDFLARE\n" +
	"1.0.2.0\t1.0.2.255\t0\tNone\tNot routed\n" +
	"8.8.8.0\t8.8.8.255\t15169\tUS\tGOOGLE\n" +
	"2001:4860::\t2001:4860:ffff:ffff:ffff:ffff:ffff:ffff\t15169\tUS\tGOOGLE\n" +
	"2606:4700::\t2606:4700:ffff:ffff:ffff:ffff:ffff:ffff\t13335\tUS\tCLOUDFLARE\n"

func TestASN(t *testing.T) {
	var out bytes.Buffer
	n, err := ASN(strings.NewReader(tsv), &out, t.TempDir())
	if err != nil || n != 4 { // the two neighbouring ranges are joined
		t.Fatal(n, err)
	}
	a := lookup.NewASN(out.Bytes())
	if a.Len() != 4 {
		t.Fatal("len", a.Len())
	}
	for ip, want := range map[string]uint32{"1.0.0.1": 13335, "1.0.1.200": 13335, "1.0.2.1": 0, "8.8.8.8": 15169,
		"2001:4860::8888": 15169, "2606:4700::1111": 13335, "9.9.9.9": 0} {
		as, _ := a.Lookup(netip.MustParseAddr(ip))
		if as.Number != want {
			t.Errorf("%s = %d, want %d", ip, as.Number, want)
		}
	}
	if as, _ := a.Lookup(netip.MustParseAddr("8.8.8.8")); as.Name != "GOOGLE" || as.Country != "US" {
		t.Errorf("%+v", as)
	}
}

func TestASNRejectsUnsortedInput(t *testing.T) {
	in := "8.8.8.0\t8.8.8.255\t15169\tUS\tG\n1.0.0.0\t1.0.0.255\t13335\tUS\tC\n"
	if _, err := ASN(strings.NewReader(in), &bytes.Buffer{}, t.TempDir()); err == nil {
		t.Fatal("accepted")
	}
}

func TestOUI(t *testing.T) {
	in := "Registry,Assignment,Organization Name,Organization Address\nMA-L,AABBCC,\"Zed, Inc.\",x\nMA-L,001122,Acme,y\nMA-M,0011223,Small,z\n"
	var out bytes.Buffer
	n, err := OUI(strings.NewReader(in), &out)
	if err != nil || n != 2 {
		t.Fatal(n, err)
	}
	o := lookup.NewOUI(out.Bytes())
	if o.Len() != 2 || o.Vendor("a8:bb:cc:00:00:00") != "" || o.Vendor("00:11:22:33:44:55") != "Acme" {
		t.Fatal("lookup")
	}
}
