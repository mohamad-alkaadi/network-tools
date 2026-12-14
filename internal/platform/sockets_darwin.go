package platform

import (
	"context"
	"errors"
	"strconv"
	"time"
)

// SampleHost lists sockets and measures per-process traffic over wait.
func SampleHost(ctx context.Context, wait time.Duration) (HostSample, error) {
	var h HostSample
	const limit = cmdTimeout * time.Second
	nettop := func() (map[int]Traffic, error) {
		out, err := run(ctx, limit, "nettop", "-P", "-L", "1", "-x", "-J", "bytes_in,bytes_out")
		return parseNettop(out), err
	}
	first, rateErr := nettop()
	start := time.Now()

	// lsof exits non-zero when it could not inspect something; keep what it said.
	out, err := run(ctx, limit, "lsof", "-nP", "-i", "+c", "0", "-F", "pcLftPnT")
	h.Sockets = parseLsof(out)
	netstat, nerr := run(ctx, limit, "netstat", "-an")
	if len(h.Sockets) == 0 && (nerr != nil || netstat == "") {
		return h, errors.Join(errors.New("neither lsof nor netstat could be run"), err, nerr)
	}
	// lsof hides other users' sockets; netstat still shows their ports.
	seen := map[string]bool{}
	key := func(s Socket) string { return s.Proto + ":" + strconv.Itoa(s.LocalPort) }
	for _, s := range h.Sockets {
		if s.Listen {
			seen[key(s)] = true
		}
	}
	hidden := 0
	for _, s := range parseNetstatListen(netstat) {
		if !seen[key(s)] {
			seen[key(s)], hidden = true, hidden+1
			h.Sockets = append(h.Sockets, s)
		}
	}
	if hidden > 0 && !Privileged() {
		h.Notes = append(h.Notes, "Some ports belong to other users or the system; run NetPulse as root to name their programs.")
	}
	ps, _ := run(ctx, limit, "ps", "-axo", "pid=,comm=")
	paths := parsePS(ps)
	for i := range h.Sockets {
		h.Sockets[i].Path = paths[h.Sockets[i].PID]
	}

	if rateErr == nil {
		select {
		case <-ctx.Done():
			return h, ctx.Err()
		case <-time.After(wait - time.Since(start)):
		}
		var second map[int]Traffic
		if second, rateErr = nettop(); rateErr == nil {
			h.Seconds = time.Since(start).Seconds()
			h.Traffic = counterDelta(first, second)
		}
	}
	if rateErr != nil {
		h.RateNote = "Per-app speeds are unavailable because nettop did not run."
		h.Notes = append(h.Notes, h.RateNote)
	}
	return h, nil
}
