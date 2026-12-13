//go:build linux

package store

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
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
		undo.recordWritten(p, []byte("added\n"))
	}
	if left := undo.rollback(); len(left) > 0 {
		t.Fatal(left)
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
	if left := undo.rollback(); len(left) > 0 {
		t.Fatal(left)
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
	undo.recordWritten(missing, []byte("new\n"))
	if left := undo.rollback(); len(left) > 0 {
		t.Fatal(left)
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
		undo.recordWritten(p, []byte("added\n"))
		// A second add installs its own content afterwards.
		if err := os.WriteFile(p, []byte("second run\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if left := undo.rollback(); len(left) > 0 {
		t.Fatal(left)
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
	undo.recordWritten(created, []byte("this run\n"))
	if left := undo.rollback(); len(left) > 0 {
		t.Fatal(left)
	}
	if _, err := os.Lstat(created); !os.IsNotExist(err) {
		t.Errorf("unchanged created file should be removed, err=%v", err)
	}
}

func TestLockAddDirExcludesSecondLocker(t *testing.T) {
	dir := t.TempDir()
	unlock, err := lockAddDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	old := addLockWait
	addLockWait = 150 * time.Millisecond
	t.Cleanup(func() { addLockWait = old })

	// A second locker in this process is independent only across processes for
	// flock, so hold the lock from a child process instead.
	cmd := exec.Command(os.Args[0], "-test.run=TestLockAddDirHelperProcess") //nolint:gosec // G702: re-executes this test binary
	cmd.Env = append(os.Environ(), "TRUSTPRUNE_LOCK_HELPER="+dir)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("helper: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "blocked") {
		t.Fatalf("second locker was not blocked: %s", out)
	}
	unlock()

	// Released: the lock can be taken again.
	unlock2, err := lockAddDir(dir)
	if err != nil {
		t.Fatalf("lock after release: %v", err)
	}
	unlock2()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Errorf("locking should not create files in the add directory, found %d", len(entries))
	}
}

// TestLockAddDirHelperProcess tries to take the lock named in the environment
// and prints "blocked" when it cannot within a short wait.
func TestLockAddDirHelperProcess(t *testing.T) {
	path := os.Getenv("TRUSTPRUNE_LOCK_HELPER")
	if path == "" {
		t.Skip("helper process only")
	}
	addLockWait = 150 * time.Millisecond
	_, err := lockAddDir(path)
	if err != nil {
		fmt.Println("blocked")
		return
	}
	fmt.Println("acquired")
}
