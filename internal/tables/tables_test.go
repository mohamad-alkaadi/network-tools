package tables

import (
	"bytes"
	"compress/gzip"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"netpulse/data"
)

func source(t *testing.T, asn, oui []byte) *httptest.Server {
	var z bytes.Buffer
	w := gzip.NewWriter(&z)
	w.Write(asn)
	w.Close()
	s := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/asn":
			rw.Write(z.Bytes())
		case "/short":
			rw.Write(z.Bytes()[:z.Len()-5])
		case "/oui":
			rw.Write(oui)
		case "/portal":
			rw.Write([]byte("<html>Sign in to this network</html>"))
		default:
			http.NotFound(rw, r)
		}
	}))
	t.Cleanup(s.Close)
	return s
}

var (
	asnIn = []byte("203.0.113.0\t203.0.113.255\t64500\tZZ\tTEST-NET\n")
	ouiIn = []byte("Registry,Assignment,Organization Name,Organization Address\nMA-L,001122,Fresh Vendor,x\n")
)

func owner(ip string) string {
	as, _ := ASN().Lookup(netip.MustParseAddr(ip))
	return as.Name
}

func TestUpdateAndPreference(t *testing.T) {
	t.Cleanup(func() { Load("") })
	dir := t.TempDir()
	src := source(t, asnIn, ouiIn)
	Load(dir)
	builtIn := ASN().Len()
	if s := Status(); len(s) != 2 || s[0].Downloaded || !s[0].Date.Equal(data.Built()) {
		t.Fatalf("%+v", s)
	}
	o := Options{Dir: dir, ASNURL: src.URL + "/asn", OUIURL: src.URL + "/oui", MinASN: 1, MinOUI: 1}
	if err := Update(t.Context(), o); err != nil {
		t.Fatal(err)
	}
	if owner("203.0.113.9") != "TEST-NET" || OUI().Vendor("00:11:22:00:00:00") != "Fresh Vendor" {
		t.Fatal("downloaded tables are not in use")
	}
	if s := Status(); !s[0].Downloaded || !s[1].Downloaded {
		t.Fatalf("%+v", s)
	}
	// A second update leaves one file of each and no temporaries, not even
	// ones abandoned by a killed run.
	os.WriteFile(filepath.Join(dir, "spool-123.tmp"), []byte("x"), 0o600)
	if err := Update(t.Context(), o); err != nil {
		t.Fatal(err)
	}
	if f, _ := os.ReadDir(dir); len(f) != 2 {
		t.Fatalf("left %v", f)
	}
	// Loading again, as at the next start, finds them.
	Load("")
	if ASN().Len() != builtIn {
		t.Fatal("empty directory must mean built-in")
	}
	Load(dir)
	if owner("203.0.113.9") != "TEST-NET" {
		t.Fatal("cache not picked up")
	}
}

func TestOldOrDamagedCacheIsIgnored(t *testing.T) {
	t.Cleanup(func() { Load("") })
	dir := t.TempDir()
	Load("")
	builtIn := ASN().Len()
	old := data.Built().Add(-time.Hour).Unix()
	future := data.Built().Add(time.Hour).Unix()
	os.WriteFile(filepath.Join(dir, fileName("asn", old)), data.ASN[:], 0o600)
	os.WriteFile(filepath.Join(dir, fileName("oui", future)), []byte("garbage"), 0o600)
	Load(dir)
	if s := Status(); s[0].Downloaded || s[1].Downloaded || ASN().Len() != builtIn || OUI().Len() == 0 {
		t.Fatalf("%+v", s)
	}
}

func TestFailedUpdateKeepsWhatWasThere(t *testing.T) {
	t.Cleanup(func() { Load("") })
	dir := t.TempDir()
	src := source(t, asnIn, ouiIn)
	Load(dir)
	builtIn := ASN().Len()
	for _, path := range []string{"/short", "/portal", "/missing"} {
		err := Update(t.Context(), Options{Dir: dir, ASNURL: src.URL + path, OUIURL: src.URL + path, MinASN: 1, MinOUI: 1})
		if err == nil {
			t.Errorf("%s accepted", path)
		}
	}
	// Plausible but far too small, with the real limits.
	if err := Update(t.Context(), Options{Dir: dir, ASNURL: src.URL + "/asn", OUIURL: src.URL + "/oui"}); err == nil {
		t.Error("tiny tables accepted")
	}
	if f, _ := os.ReadDir(dir); len(f) != 0 || ASN().Len() != builtIn {
		t.Fatalf("left %v", f)
	}
}
