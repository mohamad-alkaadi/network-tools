package server

import (
	"context"
	"net/http"
	"time"
)

// hostFresh is how long one look at the sockets is shared between viewers.
const hostFresh = 4 * time.Second

// hostLive reports this computer's programs, ports and speeds right now.
func (s *Server) hostLive(w http.ResponseWriter, r *http.Request) {
	s.hostMu.Lock()
	defer s.hostMu.Unlock()
	if s.host == nil || time.Since(s.host.Time) > hostFresh {
		ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
		defer cancel()
		// Offline, name lookups get no answer, which the rules treat as unknown.
		h, err := s.collectHost(ctx, true)
		if err != nil {
			s.fail(w, err)
			return
		}
		h.Time = time.Now()
		s.host = h
	}
	writeJSON(w, s.host)
}
