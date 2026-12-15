package platform

import (
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// processNames lists every process from one snapshot.
func processNames() map[int]string {
	names := map[int]string{}
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return names
	}
	defer windows.CloseHandle(snap)
	e := windows.ProcessEntry32{Size: uint32(unsafe.Sizeof(windows.ProcessEntry32{}))}
	for err = windows.Process32First(snap, &e); err == nil; err = windows.Process32Next(snap, &e) {
		name := windows.UTF16ToString(e.ExeFile[:])
		if ext := filepath.Ext(name); strings.EqualFold(ext, ".exe") {
			name = name[:len(name)-len(ext)]
		}
		names[int(e.ProcessID)] = name
	}
	return names
}

// processPath is the program file of pid, or "" if this user may not ask.
func processPath(pid int) string {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, 1024)
	n := uint32(len(buf))
	if windows.QueryFullProcessImageName(h, 0, &buf[0], &n) != nil {
		return ""
	}
	return windows.UTF16ToString(buf[:n])
}

// describeProcesses fills in the name and location behind each socket.
func describeProcesses(sockets []Socket) {
	names := processNames()
	paths := map[int]string{}
	for i := range sockets {
		s := &sockets[i]
		if s.PID <= 0 {
			continue
		}
		path, seen := paths[s.PID]
		if !seen {
			path = processPath(s.PID)
			paths[s.PID] = path
		}
		s.Process, s.Path = names[s.PID], path
	}
}
