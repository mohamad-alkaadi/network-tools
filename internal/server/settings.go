package server

import (
	"encoding/json"
	"log"
	"slices"

	"netpulse/internal/probes"
)

// Keys of the choices kept across restarts.
const (
	keyMedium   = "medium"
	keyPeer     = "peer"
	keyWatchdog = "watchdog"
	keyPrinter  = "printer_target"
)

var mediums = []string{"", "fiber", "coax", "dsl", "wireless"}

// load reads a saved choice; one that cannot be read counts as not made.
func (s *Server) load(key string) string {
	v, err := s.store.Setting(key)
	if err != nil {
		log.Printf("reading the saved %s setting: %v", key, err)
	}
	return v
}

func (s *Server) save(key, value string) {
	if err := s.store.SetSetting(key, value); err != nil {
		log.Printf("saving the %s setting: %v", key, err)
	}
}

// restore applies what was saved. Anything out of range is ignored.
func (s *Server) restore() {
	if v := s.load(keyMedium); slices.Contains(mediums, v) {
		s.medium = v
	}
	if v := s.load(keyPrinter); v != "" {
		if _, err := probes.ParsePrinterTarget(v); err == nil {
			s.printer = v
		}
	}
	if v := s.load(keyPeer); v != "" {
		var p probes.PeerResult
		if json.Unmarshal([]byte(v), &p) == nil {
			s.peer = &p
		}
	}
}

func (s *Server) savePeer(p probes.PeerResult) {
	s.mu.Lock()
	s.peer = &p
	s.mu.Unlock()
	if b, err := json.Marshal(p); err == nil {
		s.save(keyPeer, string(b))
	}
}

// watchdogWanted reports whether monitoring should start: asked for on the
// command line, or left on last time.
func (s *Server) watchdogWanted(flag bool) bool { return flag || s.load(keyWatchdog) == "on" }

// RestoreWatchdog starts the monitor if it should be running.
func (s *Server) RestoreWatchdog(flag bool) { s.SetWatchdog(s.watchdogWanted(flag)) }
