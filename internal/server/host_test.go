package server

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"netpulse/internal/model"
)

func TestHostEndpoint(t *testing.T) {
	s := newServer(t)
	calls := 0
	s.collectHost = func(context.Context, bool) (*model.HostReport, error) {
		calls++
		return &model.HostReport{Processes: []model.HostProcess{{Name: "web"}}}, nil
	}
	for range 3 {
		w := do(s, req{url: "/api/host"})
		var h model.HostReport
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &h) != nil || len(h.Processes) != 1 {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
	}
	if calls != 1 {
		t.Errorf("collector ran %d times; quick repeats must share one look", calls)
	}
	if got := do(s, req{url: "http://192.168.1.50:8080/api/host", remote: "192.168.1.77:1"}).Code; got != 401 {
		t.Errorf("unpaired = %d", got)
	}
	if got := do(s, req{url: "/api/host", header: map[string]string{"Sec-Fetch-Site": "cross-site"}}).Code; got != 403 {
		t.Errorf("cross-site = %d", got)
	}
}

func TestHostEndpointHidesErrors(t *testing.T) {
	s := newServer(t)
	s.collectHost = func(context.Context, bool) (*model.HostReport, error) { return nil, errors.New("/home/alice/secret") }
	w := do(s, req{url: "/api/host"})
	if w.Code != 500 || strings.Contains(w.Body.String(), "alice") {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
}
