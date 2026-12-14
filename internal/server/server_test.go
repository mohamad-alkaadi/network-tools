package server

import (
	"context"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"netpulse/internal/engine"
	"netpulse/internal/model"
	"netpulse/internal/store"
)

func newServer(t *testing.T) *Server {
	st, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	s := New(t.Context(), st, Config{Port: 8080, Token: "secret-token"})
	s.localIPs = func() []string { return []string{"192.168.1.50"} }
	return s
}

type req struct {
	method, url, remote, body string
	header                    map[string]string
}

func do(s *Server, q req) *httptest.ResponseRecorder {
	if q.method == "" {
		q.method = "GET"
	}
	if q.remote == "" {
		q.remote = "127.0.0.1:5000"
	}
	if strings.HasPrefix(q.url, "/") {
		q.url = "http://localhost:8080" + q.url
	}
	r := httptest.NewRequest(q.method, q.url, strings.NewReader(q.body))
	// An accepted event stream never ends by itself.
	ctx, cancel := context.WithTimeout(r.Context(), time.Second)
	defer cancel()
	r = r.WithContext(ctx)
	r.RemoteAddr = q.remote
	for k, v := range q.header {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	return w
}

var post = map[string]string{"X-NetPulse": "1"}

func TestHostHeader(t *testing.T) {
	s := newServer(t)
	for url, want := range map[string]int{
		"http://localhost:8080/api/state": 200, "http://127.0.0.1:8080/api/state": 200, "http://[::1]:8080/api/state": 200,
		"http://192.168.1.50:8080/api/state": 200, "http://evil.example.com:8080/api/state": 403,
		"http://10.9.9.9:8080/api/state": 403, "http://localhost.evil.com/api/state": 403,
	} {
		if got := do(s, req{url: url}).Code; got != want {
			t.Errorf("%s = %d, want %d", url, got, want)
		}
	}
}

func TestPairingToken(t *testing.T) {
	s := newServer(t)
	phone := "192.168.1.77:4000"
	url := "http://192.168.1.50:8080"
	for _, p := range []string{"/", "/api/state", "/api/report/pdf"} {
		if got := do(s, req{url: url + p, remote: phone}).Code; got != 401 {
			t.Errorf("unpaired %s = %d", p, got)
		}
	}
	if got := do(s, req{url: url + "/?token=wrong", remote: phone}).Code; got != 401 {
		t.Errorf("wrong token = %d", got)
	}
	w := do(s, req{url: url + "/speed?token=secret-token", remote: phone})
	if w.Code != 303 || w.Header().Get("Location") != "/speed" || !strings.Contains(w.Header().Get("Set-Cookie"), "HttpOnly") {
		t.Fatalf("pair = %d %v", w.Code, w.Header())
	}
	cookie := map[string]string{"Cookie": "netpulse=secret-token"}
	w = do(s, req{url: url + "/api/state", remote: phone, header: cookie})
	if w.Code != 200 || strings.Contains(w.Body.String(), `"loopback":true`) {
		t.Fatalf("paired state = %d %s", w.Code, w.Body)
	}
}

func TestCrossSiteRequestsRefused(t *testing.T) {
	s := newServer(t)
	body := `{"on":false}`
	for name, h := range map[string]map[string]string{
		"no header":  nil,
		"bad origin": {"X-NetPulse": "1", "Origin": "http://evil.example"},
		"cross site": {"X-NetPulse": "1", "Sec-Fetch-Site": "cross-site"},
	} {
		if got := do(s, req{method: "POST", url: "/api/watchdog", body: body, header: h}).Code; got != 403 {
			t.Errorf("%s = %d", name, got)
		}
	}
	if got := do(s, req{method: "POST", url: "/api/watchdog", body: body, header: post}).Code; got != 200 {
		t.Errorf("same origin = %d", got)
	}
	if got := do(s, req{url: "/api/watchdog"}).Code; got != 405 {
		t.Errorf("GET on an action = %d", got)
	}
}

func TestInputValidation(t *testing.T) {
	s := newServer(t)
	for _, u := range []string{"/api/report/pdf?sections=../etc", "/api/report/pdf?scan_id=abc", "/api/report/pdf?scan_id=-1",
		"/api/report/pdf?redact=maybe", "/api/report/pdf?style=x"} {
		if got := do(s, req{url: u}).Code; got != 400 {
			t.Errorf("%s = %d", u, got)
		}
	}
	if got := do(s, req{url: "/api/report/pdf"}).Code; got != 404 {
		t.Errorf("no scan yet = %d", got)
	}
	for body, want := range map[string]int{`{"room":""}`: 400, `{"room":"` + strings.Repeat("a", 80) + `"}`: 400,
		`{"room":"a\u0000b"}`: 400, `not json`: 400, `{"room":"x","ping_ms":-4}`: 400} {
		if got := do(s, req{method: "POST", url: "/api/room-test", body: body, header: post, remote: "127.0.0.1:1"}).Code; got != want {
			t.Errorf("room %q = %d, want %d", body, got, want)
		}
	}
	if got := do(s, req{method: "POST", url: "/api/scan", body: `{"sections":["nope"]}`, header: post}).Code; got != 400 {
		t.Errorf("bad section = %d", got)
	}
	if got := do(s, req{method: "POST", url: "/api/settings", body: `{"medium":"smoke"}`, header: post}).Code; got != 400 {
		t.Errorf("bad medium = %d", got)
	}
	big := `{"room":"` + strings.Repeat("a", 1<<20) + `"}`
	if got := do(s, req{method: "POST", url: "/api/room-test", body: big, header: post}).Code; got != 400 {
		t.Errorf("huge body = %d", got)
	}
}

func TestReportDownloadAndSecondScanRefused(t *testing.T) {
	s := newServer(t)
	sc := &model.Scan{Time: time.Date(2026, 12, 14, 8, 0, 0, 0, time.UTC), Sections: []model.Section{
		{Key: "wifi", Metrics: []model.Metric{{ID: "wifi.rssi", Value: -50, Display: "-50 dBm"}}}}}
	engine.Evaluate(sc)
	s.store.SaveScan(sc)
	w := do(s, req{url: "/api/report/pdf?sections=wifi&redact=true&scan_id=1"})
	if w.Code != 200 || w.Header().Get("Content-Type") != "application/pdf" ||
		w.Header().Get("Content-Disposition") != `attachment; filename="netpulse-report-wifi-2026-12-14.pdf"` {
		t.Fatalf("%d %v", w.Code, w.Header())
	}
	s.scanning.Store(true)
	if got := do(s, req{method: "POST", url: "/api/scan", body: `{}`, header: post}).Code; got != 409 {
		t.Errorf("concurrent scan = %d", got)
	}
}

func TestSpeedEndpointsAndHeaders(t *testing.T) {
	s := newServer(t)
	w := do(s, req{url: "/api/speed/down?mb=2"})
	if w.Code != 200 || w.Body.Len() != 2<<20 {
		t.Fatalf("down = %d %d", w.Code, w.Body.Len())
	}
	if w := do(s, req{url: "/api/speed/down?mb=9999"}); w.Body.Len() > 32<<20 {
		t.Fatal("download size not capped")
	}
	if w := do(s, req{method: "POST", url: "/api/speed/up", body: strings.Repeat("x", 1000), header: post}); !strings.Contains(w.Body.String(), "1000") {
		t.Fatal(w.Body)
	}
	h := do(s, req{url: "/api/state"}).Header()
	if !strings.Contains(h.Get("Content-Security-Policy"), "script-src 'self'") || h.Get("X-Content-Type-Options") != "nosniff" || h.Get("Access-Control-Allow-Origin") != "" {
		t.Errorf("headers %v", h)
	}
}

func TestWatchdogDataWithoutAScan(t *testing.T) {
	s := newServer(t)
	if w := do(s, req{url: "/api/report/pdf?sections=watchdog"}); w.Code != 404 {
		t.Fatalf("empty = %d", w.Code)
	}
	now := time.Now()
	id, _ := s.store.StartWatch(now.Add(-time.Hour))
	s.store.Beat(id, now)
	if w := do(s, req{url: "/api/report/pdf?sections=watchdog"}); w.Code != 200 || !strings.HasPrefix(w.Body.String(), "%PDF-") {
		t.Fatalf("pdf = %d", w.Code)
	}
	if w := do(s, req{url: "/api/state"}); !strings.Contains(w.Body.String(), `"timeline":{`) || !strings.Contains(w.Body.String(), `"watched":[{`) {
		t.Fatalf("state = %s", w.Body)
	}
}

func TestUpdateDatabases(t *testing.T) {
	s := newServer(t)
	done := make(chan string, 1)
	s.updateDB = func(context.Context) error { done <- "run"; return nil }
	url := "http://192.168.1.50:8080/api/update-db"
	paired := map[string]string{"X-NetPulse": "1", "Cookie": "netpulse=secret-token"}
	if w := do(s, req{method: "POST", url: url, remote: "192.168.1.77:4000", header: paired, body: "{}"}); w.Code != 403 {
		t.Fatalf("phone = %d", w.Code)
	}
	if w := do(s, req{method: "POST", url: "/api/update-db", body: "{}"}); w.Code != 403 {
		t.Fatalf("no header = %d", w.Code)
	}
	if w := do(s, req{url: "/api/update-db"}); w.Code != 405 {
		t.Fatalf("get = %d", w.Code)
	}
	if w := do(s, req{method: "POST", url: "/api/update-db", header: post, body: "{}"}); w.Code != 202 {
		t.Fatalf("host = %d %s", w.Code, w.Body)
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("not run")
	}
	if w := do(s, req{url: "/api/state"}); !strings.Contains(w.Body.String(), `"databases":[{`) {
		t.Fatal("state has no database dates")
	}
}
