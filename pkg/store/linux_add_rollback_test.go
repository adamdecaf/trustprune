//go:build linux

package store

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAddedFilesRollback(t *testing.T) {
	dir := t.TempDir()
	created := filepath.Join(dir, "new.crt")
	overwritten := filepath.Join(dir, "old.crt")
	if err := os.WriteFile(overwritten, []byte("before\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	undo := &addedFiles{}
	undo.record(created)
	undo.record(overwritten)
	undo.record(overwritten) // recorded once, keeping the original contents
	for _, p := range []string{created, overwritten} {
		if err := os.WriteFile(p, []byte("added\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := undo.rollback(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(created); !os.IsNotExist(err) {
		t.Errorf("created file still exists: %v", err)
	}
	got, err := os.ReadFile(overwritten)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "before\n" {
		t.Errorf("overwritten file = %q, want the previous contents", got)
	}
}
