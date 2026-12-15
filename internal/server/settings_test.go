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
