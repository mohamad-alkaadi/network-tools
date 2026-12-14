package server

import (
	"strings"
	"testing"
)

func TestCrossSiteAPIReadsRefused(t *testing.T) {
	s := newServer(t)
	for _, site := range []string{"cross-site", "same-site"} {
		h := map[string]string{"Sec-Fetch-Site": site}
		for _, u := range []string{"/api/events", "/api/state", "/api/report/pdf", "/api/speed/down?mb=1"} {
			if got := do(s, req{url: u, header: h}).Code; got != 403 {
				t.Errorf("%s %s = %d, want 403", site, u, got)
			}
		}
		if got := do(s, req{url: "/", header: h}).Code; got != 200 {
			t.Errorf("%s: a link to the dashboard = %d", site, got)
		}
	}
	for _, site := range []string{"same-origin", "none", ""} {
		if got := do(s, req{url: "/api/state", header: map[string]string{"Sec-Fetch-Site": site}}).Code; got != 200 {
			t.Errorf("Sec-Fetch-Site %q = %d", site, got)
		}
	}
}

func TestInternalErrorsStayOnTheHost(t *testing.T) {
	s := newServer(t)
	s.store.Close()
	w := do(s, req{url: "/api/state"})
	if w.Code != 500 || strings.Contains(w.Body.String(), "sql") || strings.Contains(w.Body.String(), "database") {
		t.Fatalf("%d %q", w.Code, w.Body)
	}
}

func TestWallTestNeedsFourDigitPIN(t *testing.T) {
	s := newServer(t)
	for _, body := range []string{`{}`, `{"pin":""}`, `{"pin":"12"}`, `{"pin":"12345"}`, `{"pin":"12a4"}`, `{"pin":1234}`} {
		if got := do(s, req{method: "POST", url: "/api/lan/test", body: body, header: post}).Code; got != 400 {
			t.Errorf("%s = %d", body, got)
		}
	}
}
