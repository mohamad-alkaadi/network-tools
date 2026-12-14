package platform

import (
	"context"
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// SampleHost lists sockets and measures per-process traffic over wait.
func SampleHost(ctx context.Context, wait time.Duration) (HostSample, error) {
	var h HostSample
	ss := func() ([]Socket, error) {
		out, err := run(ctx, cmdTimeout*time.Second, "ss", "-H", "-tuanpi")
		return parseSS(out), err
	}
	first, err := ss()
	if err == nil {
		start := time.Now()
		select {
		case <-ctx.Done():
			return h, ctx.Err()
		case <-time.After(wait):
		}
		if h.Sockets, err = ss(); err == nil {
			h.Seconds = time.Since(start).Seconds()
			h.Traffic = socketDelta(first, h.Sockets)
			h.RateNote = "Speeds count TCP only; UDP traffic such as QUIC is not visible per app."
		}
	}
	if err != nil {
		if h.Sockets = procSockets(); len(h.Sockets) == 0 {
			return h, errors.New("neither ss nor /proc/net could be read")
		}
		h.RateNote = "Per-app speeds need the ss tool (iproute2)."
		h.Notes = append(h.Notes, "The ss tool is unavailable, so sockets were read from /proc and no speeds were measured.")
	}
	hidden := false
	type proc struct{ path, name, user string }
	seen := map[int]proc{}
	for i := range h.Sockets {
		s := &h.Sockets[i]
		if s.PID == 0 {
			hidden = true
			continue
		}
		p, ok := seen[s.PID]
		if !ok {
			dir := "/proc/" + strconv.Itoa(s.PID)
			p.path, _ = os.Readlink(dir + "/exe")
			p.path = strings.TrimSuffix(p.path, " (deleted)") // replaced by an update
			if b, err := os.ReadFile(dir + "/comm"); err == nil {
				p.name = strings.TrimSpace(string(b))
			}
			if fi, err := os.Stat(dir); err == nil {
				if st, ok := fi.Sys().(*syscall.Stat_t); ok {
					p.user = strconv.FormatUint(uint64(st.Uid), 10)
					if u, err := user.LookupId(p.user); err == nil {
						p.user = u.Username
					}
				}
			}
			seen[s.PID] = p
		}
		s.Path, s.User = p.path, p.user
		if s.Process == "" {
			s.Process = p.name
		}
		// The kernel cuts process names at 15 characters.
		if base := filepath.Base(p.path); len(s.Process) == 15 && strings.HasPrefix(base, s.Process) {
			s.Process = base
		}
	}
	if hidden && !Privileged() {
		h.Notes = append(h.Notes, "Some ports belong to other users or the system; run NetPulse as root to name their programs.")
	}
	return h, nil
}

// procSockets reads /proc and matches socket inodes to the processes we may see.
func procSockets() []Socket {
	var res []Socket
	for _, f := range []string{"tcp", "tcp6", "udp", "udp6"} {
		if b, err := os.ReadFile("/proc/net/" + f); err == nil {
			res = append(res, parseProcNet(string(b), f[:3])...)
		}
	}
	owner := map[string]int{}
	fds, _ := filepath.Glob("/proc/[0-9]*/fd/*")
	for _, fd := range fds {
		if l, err := os.Readlink(fd); err == nil && strings.HasPrefix(l, "socket:[") {
			owner[l], _ = strconv.Atoi(strings.Split(fd, "/")[2])
		}
	}
	for i := range res {
		res[i].PID = owner["socket:["+strconv.FormatUint(res[i].Inode, 10)+"]"]
	}
	return res
}
