package platform

import (
	"context"
	"errors"
	"time"
)

// The script is constant; nothing is interpolated into it.
const socketScript = `$ErrorActionPreference='SilentlyContinue'; [Console]::OutputEncoding=[Text.Encoding]::UTF8; [pscustomobject]@{` +
	`tcp=@(Get-NetTCPConnection | Select-Object LocalAddress,LocalPort,RemoteAddress,RemotePort,@{n='State';e={"$($_.State)"}},OwningProcess);` +
	`udp=@(Get-NetUDPEndpoint | Select-Object LocalAddress,LocalPort,OwningProcess);` +
	`proc=@(Get-Process | Select-Object Id,ProcessName,Path);` +
	`dns=@(Get-DnsClientCache -Type A,AAAA | Select-Object Entry,Data)} | ConvertTo-Json -Depth 3 -Compress`

// SampleHost lists sockets and measures per-process traffic over wait.
func SampleHost(ctx context.Context, wait time.Duration) (HostSample, error) {
	var h HostSample
	const limit = cmdTimeout * time.Second
	out, err := run(ctx, limit, "powershell", "-NoProfile", "-NonInteractive", "-Command", socketScript)
	if err == nil {
		h.Sockets, h.DNS, err = parseWindowsSockets([]byte(out))
	}
	if err == nil && len(h.Sockets) == 0 {
		err = errors.New("PowerShell listed no sockets")
	}
	if err != nil {
		ns, nerr := run(ctx, limit, "netstat", "-ano")
		if h.Sockets = parseNetstatANO(ns); len(h.Sockets) == 0 {
			return h, errors.Join(errors.New("sockets could not be listed"), err, nerr)
		}
		tl, _ := run(ctx, limit, "tasklist", "/fo", "csv", "/nh")
		names := parseTasklist(tl)
		for i := range h.Sockets {
			h.Sockets[i].Process = names[h.Sockets[i].PID]
		}
		h.Notes = append(h.Notes, "PowerShell could not list the sockets in time, so program locations were not checked.")
	}
	if !Privileged() {
		h.RateNote = "Windows only counts traffic per app for an Administrator."
		h.Notes = append(h.Notes, "Per-app speeds and some program locations need NetPulse to be run as Administrator.")
		return h, nil
	}
	h.Traffic, h.Seconds, err = tcpStats(ctx, h.Sockets, wait)
	if err != nil {
		h.RateNote = "Windows did not provide TCP traffic counters."
		h.Notes = append(h.Notes, h.RateNote)
		return h, nil
	}
	h.RateNote = "Speeds count TCP only; UDP traffic such as QUIC is not visible per app."
	return h, nil
}
