// Package tables chooses between the built-in OUI and ASN tables and newer
// ones downloaded into the data directory, and downloads them on request.
package tables

import (
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"netpulse/data"
	"netpulse/internal/dbbuild"
	"netpulse/internal/lookup"
	"netpulse/internal/platform"
)

// Public sources of the two tables.
const (
	ASNSource = "https://iptoasn.com/data/ip2asn-combined.tsv.gz" // public domain
	OUISource = "https://standards-oui.ieee.org/oui/oui.csv"
)

// Info describes a table in use.
type Info struct {
	Name       string    `json:"name"`
	Date       time.Time `json:"date"`
	Downloaded bool      `json:"downloaded"`
	Records    int       `json:"records"`
}

type set struct {
	oui      lookup.OUI
	asn      lookup.ASN
	ouiStamp int64 // download time, 0 for built-in
	asnStamp int64
}

var (
	current atomic.Pointer[set]
	mapped  sync.Map // path to mapping: each file is mapped once
)

func builtIn() *set {
	return &set{oui: lookup.NewOUI(data.OUI), asn: lookup.NewASN(data.ASN)}
}

func get() *set {
	if s := current.Load(); s != nil {
		return s
	}
	return builtIn()
}

// OUI is the vendor table in use.
func OUI() lookup.OUI { return get().oui }

// ASN is the network-owner table in use.
func ASN() lookup.ASN { return get().asn }

// Status lists the network-owner and vendor tables, in that order.
func Status() []Info {
	s := get()
	info := func(name string, stamp int64, n int) Info {
		if stamp == 0 {
			return Info{Name: name, Date: data.Built(), Records: n}
		}
		return Info{Name: name, Date: time.Unix(stamp, 0), Downloaded: true, Records: n}
	}
	return []Info{info("Internet providers (iptoasn)", s.asnStamp, s.asn.Len()), info("Device makers (IEEE OUI)", s.ouiStamp, s.oui.Len())}
}

func fileName(kind string, stamp int64) string { return fmt.Sprintf("%s-%d.bin", kind, stamp) }

// cached lists the downloads of one kind by download time.
func cached(dir, kind string) map[int64]string {
	out := map[int64]string{}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		v, ok := strings.CutPrefix(e.Name(), kind+"-")
		v, ok2 := strings.CutSuffix(v, ".bin")
		if n, err := strconv.ParseInt(v, 10, 64); ok && ok2 && err == nil && e.Type().IsRegular() {
			out[n] = filepath.Join(dir, e.Name())
		}
	}
	return out
}

// newest opens the most recent usable download that is newer than the
// built-in table. A file is used only if valid accepts it.
func newest(dir, kind string, valid func([]byte) bool) int64 {
	if dir == "" {
		return 0
	}
	files := cached(dir, kind)
	best := int64(0)
	for stamp, path := range files {
		if stamp <= data.Built().Unix() || stamp <= best {
			continue
		}
		b, ok := mapped.Load(path)
		if !ok {
			m, err := platform.MapFile(path)
			if err != nil {
				continue
			}
			b, _ = mapped.LoadOrStore(path, m)
		}
		if valid(b.([]byte)) {
			best = stamp
		}
	}
	return best
}

// Load picks the tables to use. Call it at start-up and after an update.
func Load(dir string) {
	s := builtIn()
	s.asnStamp = newest(dir, "asn", func(b []byte) bool {
		t := lookup.NewASN(b)
		if t.Len() == 0 {
			return false
		}
		s.asn = t
		return true
	})
	s.ouiStamp = newest(dir, "oui", func(b []byte) bool {
		t := lookup.NewOUI(b)
		if t.Len() == 0 {
			return false
		}
		s.oui = t
		return true
	})
	current.Store(s)
}

// Options says where to download from and to. Zero values mean the public
// sources and sizes well below what they hold today.
type Options struct {
	Dir            string
	ASNURL, OUIURL string
	MinASN, MinOUI int // fewer records than this is a broken download
}

var updating sync.Mutex

// ErrUpdating means an update is already running.
var ErrUpdating = errors.New("an update is already running")

// Update downloads both tables and starts using them. Each is replaced only if
// its download is complete and plausible; otherwise the old one stays.
func Update(ctx context.Context, o Options) error {
	if !updating.TryLock() {
		return ErrUpdating
	}
	defer updating.Unlock()
	if o.ASNURL == "" {
		o.ASNURL = ASNSource
	}
	if o.OUIURL == "" {
		o.OUIURL = OUISource
	}
	if o.MinASN == 0 {
		o.MinASN = 100_000
	}
	if o.MinOUI == 0 {
		o.MinOUI = 20_000
	}
	if err := os.MkdirAll(o.Dir, 0o700); err != nil {
		return err
	}
	// Leftovers of an update that was killed part way.
	for _, pattern := range []string{"asn-*.tmp", "oui-*.tmp", "spool-*.tmp"} {
		old, _ := filepath.Glob(filepath.Join(o.Dir, pattern))
		for _, p := range old {
			os.Remove(p)
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	// Collect eagerly while converting: speed matters less here than staying
	// inside the memory budget. Only one update runs at a time.
	defer debug.SetGCPercent(debug.SetGCPercent(20))
	defer debug.SetMemoryLimit(debug.SetMemoryLimit(24 << 20))
	debug.FreeOSMemory()
	stamp := time.Now().Unix()
	asnErr := install(ctx, o.Dir, "asn", stamp, o.ASNURL, o.MinASN, func(r io.Reader, w io.Writer) (int, error) {
		z, err := gzip.NewReader(r)
		if err != nil {
			return 0, err
		}
		defer z.Close()
		return dbbuild.ASN(limit(z, 512<<20), w, o.Dir)
	})
	debug.FreeOSMemory() // the two conversions need not be in memory together
	ouiErr := install(ctx, o.Dir, "oui", stamp, o.OUIURL, o.MinOUI, dbbuild.OUI)
	Load(o.Dir)
	prune(o.Dir)
	return errors.Join(asnErr, ouiErr)
}

// limit fails, rather than silently stopping, when r is larger than n bytes.
func limit(r io.Reader, n int64) io.Reader { return &limited{r, n} }

type limited struct {
	r    io.Reader
	left int64
}

func (l *limited) Read(p []byte) (int, error) {
	n, err := l.r.Read(p)
	if l.left -= int64(n); l.left < 0 {
		return 0, errors.New("download is far larger than expected")
	}
	return n, err
}

var client = &http.Client{CheckRedirect: func(req *http.Request, via []*http.Request) error {
	if len(via) >= 5 || (via[0].URL.Scheme == "https" && req.URL.Scheme != "https") {
		return errors.New("refused redirect")
	}
	return nil
}}

// install streams url through convert into dir.
func install(ctx context.Context, dir, kind string, stamp int64, url string, least int,
	convert func(io.Reader, io.Writer) (int, error)) (err error) {
	defer func() {
		if err != nil {
			err = fmt.Errorf("updating the %s table: %w", kind, err)
		}
	}()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "netpulse-updater/1.1")
	res, err := client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("server answered %s", res.Status)
	}
	f, err := os.CreateTemp(dir, kind+"-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name()) // does nothing once renamed
	defer f.Close()
	n, err := convert(limit(res.Body, 64<<20), f)
	if err != nil {
		return err
	}
	if n < least {
		return fmt.Errorf("only %d records, so the download looks incomplete or is not the real file", n)
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), filepath.Join(dir, fileName(kind, stamp)))
}

// prune removes superseded downloads. Windows refuses to delete a file that is
// still mapped; it goes at a later update.
func prune(dir string) {
	s := get()
	for kind, keep := range map[string]int64{"asn": s.asnStamp, "oui": s.ouiStamp} {
		for stamp, path := range cached(dir, kind) {
			if stamp < keep {
				os.Remove(path)
			}
		}
	}
}
