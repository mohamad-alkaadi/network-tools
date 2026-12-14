//go:build linux || darwin

package platform

import (
	"errors"
	"os"
	"syscall"
)

// MapFile maps a file read-only. Its pages stay on disk until they are read and
// do not count against the Go heap. The mapping lasts as long as the process.
func MapFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if st.Size() <= 0 || st.Size() > 1<<28 {
		return nil, errors.New("unexpected file size")
	}
	return syscall.Mmap(int(f.Fd()), 0, int(st.Size()), syscall.PROT_READ, syscall.MAP_PRIVATE)
}
