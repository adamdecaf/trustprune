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
	for _, p := range []string{created, overwritten, overwritten} { // recorded once, keeping the original contents
		if err := undo.record(p); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range []string{created, overwritten} {
		if err := os.WriteFile(p, []byte("added\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		undo.recordWritten(p)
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

func TestAddedFilesRecordUnreadableExistingFile(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read a mode 000 file")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "locked.crt")
	if err := os.WriteFile(path, []byte("keep\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(path, 0o644) })

	undo := &addedFiles{}
	if err := undo.record(path); err == nil {
		t.Fatal("record should fail when an existing file cannot be read")
	}
	// Nothing was recorded, so rollback must not delete the existing file.
	if err := undo.rollback(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(path); err != nil {
		t.Fatalf("existing file was removed: %v", err)
	}
}

func TestAddedFilesRecordRejectsNonRegularAndAcceptsAbsent(t *testing.T) {
	dir := t.TempDir()
	sub := filepath.Join(dir, "adir.crt")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := (&addedFiles{}).record(sub); err == nil {
		t.Error("record should reject a directory")
	}
	undo := &addedFiles{}
	missing := filepath.Join(dir, "missing.crt")
	if err := undo.record(missing); err != nil {
		t.Fatalf("absent file: %v", err)
	}
	if err := os.WriteFile(missing, []byte("new\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	undo.recordWritten(missing)
	if err := undo.rollback(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(missing); !os.IsNotExist(err) {
		t.Errorf("file created by the add should be removed, err=%v", err)
	}
}

// TestAddedFilesRollbackLeavesLaterWriter checks that rollback does not undo a
// file that another add replaced after this run wrote it.
func TestAddedFilesRollbackLeavesLaterWriter(t *testing.T) {
	dir := t.TempDir()
	created := filepath.Join(dir, "new.crt")
	overwritten := filepath.Join(dir, "old.crt")
	if err := os.WriteFile(overwritten, []byte("before\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	undo := &addedFiles{}
	for _, p := range []string{created, overwritten} {
		if err := undo.record(p); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("this run\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		undo.recordWritten(p)
		// A second add installs its own content afterwards.
		if err := os.WriteFile(p, []byte("second run\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := undo.rollback(); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{created, overwritten} {
		got, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		if string(got) != "second run\n" {
			t.Errorf("%s = %q, want the later writer's content", p, got)
		}
	}

	// When nothing changed the file since this run, rollback still undoes it.
	if err := os.Remove(created); err != nil {
		t.Fatal(err)
	}
	undo = &addedFiles{}
	if err := undo.record(created); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(created, []byte("this run\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	undo.recordWritten(created)
	if err := undo.rollback(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(created); !os.IsNotExist(err) {
		t.Errorf("unchanged created file should be removed, err=%v", err)
	}
}
