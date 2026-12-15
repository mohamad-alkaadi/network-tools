package store

import (
	"path/filepath"
	"testing"
)

func TestSettingsSurviveReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if v, err := s.Setting("medium"); err != nil || v != "" {
		t.Fatalf("unset = %q, %v", v, err)
	}
	for _, v := range []string{"fiber", "coax"} {
		if err := s.SetSetting("medium", v); err != nil {
			t.Fatal(err)
		}
	}
	s.Close()
	if s, err = Open(path); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if v, _ := s.Setting("medium"); v != "coax" {
		t.Fatalf("after reopen = %q", v)
	}
}
