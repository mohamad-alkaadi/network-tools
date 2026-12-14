package store

import (
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"netpulse/internal/model"
)

// A paired device can post from many addresses; the table must stay bounded.
func TestDeviceSpeedsAreBounded(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for i := range keep + 5 {
		if err := s.AddDeviceSpeed(model.DeviceSpeed{IP: fmt.Sprintf("fd00::%x", i), Time: time.Unix(int64(i), 0)}); err != nil {
			t.Fatal(err)
		}
	}
	var n, oldest int
	if err := s.db.QueryRow("SELECT COUNT(*), MIN(ts) FROM device_speeds").Scan(&n, &oldest); err != nil {
		t.Fatal(err)
	}
	if n != keep || oldest != 5 {
		t.Fatalf("rows = %d, oldest = %d", n, oldest)
	}
}
