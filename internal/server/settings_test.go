package server

import (
	"testing"

	"netpulse/internal/probes"
)

func TestSettingsAreRestored(t *testing.T) {
	s := newServer(t)
	for _, q := range []req{
		{method: "POST", url: "/api/settings", body: `{"medium":"dsl"}`, header: post},
		{method: "POST", url: "/api/watchdog", body: `{"on":true}`, header: post},
	} {
		if w := do(s, q); w.Code != 200 {
			t.Fatal(q.url, w.Code, w.Body)
		}
	}
	s.savePeer(probes.PeerResult{Found: true, DownMbps: 940})
	s.SetWatchdog(false) // shutting down must not forget the choice

	again := New(t.Context(), s.store, s.cfg)
	if again.medium != "dsl" || again.peer == nil || again.peer.DownMbps != 940 {
		t.Fatalf("medium %q peer %+v", again.medium, again.peer)
	}
	if !again.watchdogWanted(false) {
		t.Fatal("watchdog choice lost")
	}
	do(s, req{method: "POST", url: "/api/watchdog", body: `{"on":false}`, header: post})
	if again.watchdogWanted(false) || !again.watchdogWanted(true) {
		t.Fatal("off must stick unless --watchdog is given")
	}
}

func TestCorruptSettingsAreIgnored(t *testing.T) {
	s := newServer(t)
	s.store.SetSetting("medium", "<script>")
	s.store.SetSetting("peer", "{not json")
	again := New(t.Context(), s.store, s.cfg)
	if again.medium != "" || again.peer != nil {
		t.Fatalf("medium %q peer %+v", again.medium, again.peer)
	}
}

func TestNewInputsAreValidated(t *testing.T) {
	s := newServer(t)
	for _, c := range []struct {
		url, body string
		code      int
	}{
		{"/api/settings", `{"printer_target":"192.168.2.40"}`, 200},
		{"/api/settings", `{"printer_target":"8.8.8.8"}`, 400},
		{"/api/settings", `{"printer_target":"10.0.0.0/8"}`, 400},
		{"/api/settings", `{"medium":"fiber"}`, 200},
		{"/api/lan/test", `{"pin":"1234","peer_ip":"8.8.8.8"}`, 400},
		{"/api/lan/test", `{"pin":"1234","peer_ip":"host; rm"}`, 400},
	} {
		if w := do(s, req{method: "POST", url: c.url, body: c.body, header: post}); w.Code != c.code {
			t.Errorf("%s %s: %d %s", c.url, c.body, w.Code, w.Body)
		}
	}
	// Saving one choice must not clear another.
	again := New(t.Context(), s.store, s.cfg)
	if again.printer != "192.168.2.40" || again.medium != "fiber" {
		t.Fatalf("printer %q medium %q", again.printer, again.medium)
	}
}
