package lookup

import (
	"net/netip"
	"strings"
	"testing"

	"netpulse/data"
)

func TestVendor(t *testing.T) {
	o := NewOUI(data.OUI)
	for mac, want := range map[string]string{
		"b8:27:eb:12:34:56": "Raspberry Pi",
		"B8-27-EB-00-00-01": "Raspberry Pi",
		"da:a1:19:00:00:01": "Private",
		"garbage":           "",
		"":                  "",
	} {
		got := o.Vendor(mac)
		if (want == "" && got != "") || !strings.Contains(got, want) {
			t.Errorf("Vendor(%q) = %q, want %q", mac, got, want)
		}
	}
}

func TestASN(t *testing.T) {
	a := NewASN(data.ASN)
	for ip, want := range map[string]uint32{
		"1.1.1.1": 13335, "8.8.8.8": 15169, "2606:4700:4700::1111": 13335,
		"::ffff:8.8.8.8": 15169, "192.168.1.1": 0, "100.64.0.1": 0, "fe80::1": 0,
	} {
		got, ok := a.Lookup(netip.MustParseAddr(ip))
		if got.Number != want || ok != (want != 0) {
			t.Errorf("Lookup(%s) = AS%d %v, want AS%d", ip, got.Number, ok, want)
		}
	}
}

func TestLookupsDoNotAllocate(t *testing.T) {
	o, a := NewOUI(data.OUI), NewASN(data.ASN)
	ip := netip.MustParseAddr("8.8.8.8")
	if n := testing.AllocsPerRun(100, func() { o.Vendor("b8:27:eb:12:34:56"); a.Lookup(ip) }); n > 0 {
		t.Errorf("allocations per run = %v", n)
	}
}

func TestTruncatedTables(t *testing.T) {
	for _, b := range [][]byte{nil, []byte("OUI1"), data.OUI[:100], data.ASN[:100]} {
		NewOUI(b).Vendor("b8:27:eb:00:00:00")
		NewASN(b).Lookup(netip.MustParseAddr("8.8.8.8"))
	}
}
