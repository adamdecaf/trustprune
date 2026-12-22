//go:build linux

// Copyright 2026 Adam Shannon
//
// SPDX-License-Identifier: GPL-3.0-only
//
// Licensed under the GNU General Public License v3.0 only (GPL-3.0-only).
// You may obtain a copy of the License at
//
//     https://www.gnu.org/licenses/gpl-3.0.html
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package store

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"

	"github.com/adamdecaf/trustprune/pkg/file"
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
	t.Setenv(file.NonInteractiveEnv, "")
	dir := t.TempDir()
	unlock, err := lockStoreDir(dir)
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
	unlock2, err := lockStoreDir(dir)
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
	_, err := lockStoreDir(path)
	if err != nil {
		fmt.Println("blocked")
		return
	}
	fmt.Println("acquired")
}

func TestAddedFilesRollbackReportsUnreadableOverwrite(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read mode 000 files")
	}
	dir := t.TempDir()
	p := filepath.Join(dir, "old.crt")
	if err := os.WriteFile(p, []byte("before\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	undo := &addedFiles{}
	if err := undo.record(p); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("added\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	undo.recordWritten(p, []byte("added\n"))
	if err := os.Chmod(p, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(p, 0o644) })
	left := undo.rollback()
	if len(left) != 1 || left[0] != p {
		t.Errorf("leftovers = %v, want [%s]", left, p)
	}
	err := undo.fail(errors.New("refresh failed"))
	if err == nil || strings.Contains(err.Error(), "\n") || !strings.Contains(err.Error(), "refresh failed; could not undo") || !strings.Contains(err.Error(), p) {
		t.Errorf("fail() = %v, want one line naming the refresh error and %s", err, p)
	}
}

func TestWriteCertAtomic(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "a.crt")
	if err := writeCertAtomic(p, []byte("one\n")); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writeCertAtomic(p, []byte("two\n")); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(p)
	st, _ := os.Stat(p)
	if string(got) != "two\n" || st.Mode().Perm() != 0o644 {
		t.Errorf("content %q mode %o, want two and 644", got, st.Mode().Perm())
	}

	// A failed write leaves the target untouched and no temp file behind.
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	if os.Geteuid() != 0 {
		if err := writeCertAtomic(p, []byte("three\n")); err == nil {
			t.Error("write into a read-only directory should fail")
		}
	}
	_ = os.Chmod(dir, 0o700)
	got, _ = os.ReadFile(p)
	if string(got) != "two\n" {
		t.Errorf("failed write changed the target to %q", got)
	}
	// A rename failure happens after the temp file is written. The target is
	// left as it was and the temp file is removed.
	blocked := filepath.Join(dir, "d.crt")
	if err := os.Mkdir(blocked, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := writeCertAtomic(blocked, []byte("x\n")); err == nil {
		t.Error("renaming a file over an existing directory should fail")
	}
	if st, err := os.Lstat(blocked); err != nil || !st.IsDir() {
		t.Errorf("failed rename changed the target: %v", err)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 2 {
		t.Errorf("temp files left behind: %d entries", len(entries))
	}
}

// TestInteractiveAddWaitsForAddLock checks that an interactive add takes the
// same add-directory lock as an unattended one.
func TestInteractiveAddWaitsForAddLock(t *testing.T) {
	t.Setenv(file.NonInteractiveEnv, "")
	s := linuxTestStore(t)
	file.SetPrivilegeMode(false, false, "add")
	t.Cleanup(func() { file.SetPrivilegeMode(false, false, "") })
	if file.Unattended() {
		t.Fatal("expected interactive mode")
	}
	cert := testCertForAdd(t)
	unlock, err := lockStoreDir(filepath.Dir(s.ca.dir))
	if err != nil {
		t.Fatal(err)
	}
	old := addLockWait
	addLockWait = 150 * time.Millisecond
	t.Cleanup(func() { addLockWait = old })
	err = s.Add([]*x509.Certificate{cert})
	if err == nil || !strings.Contains(err.Error(), "cannot lock") {
		t.Fatalf("interactive add while locked: err=%v, want a lock error", err)
	}
	entries, _ := os.ReadDir(s.ca.add)
	if len(entries) != 0 {
		t.Errorf("add wrote while another run held the lock: %d entries", len(entries))
	}
	unlock()
	if err := s.Add([]*x509.Certificate{cert}); err != nil {
		t.Fatalf("interactive add after release: %v", err)
	}
}

func testCertForAdd(t *testing.T) *x509.Certificate {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "testdata", "example.crt"))
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		t.Fatal("no PEM block in example.crt")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// linuxTestStoreAddInside returns a test store laid out like Fedora/RHEL and
// Arch: the add directory is inside the CA directory that restore swaps.
func linuxTestStoreAddInside(t *testing.T) linuxStore {
	t.Helper()
	s := linuxTestStore(t)
	s.ca.add = filepath.Join(s.ca.dir, "anchors")
	if err := os.MkdirAll(s.ca.add, 0o755); err != nil {
		t.Fatal(err)
	}
	return s
}

// TestAddAfterRestoreSwapStillLocks checks that an add after a restore swapped
// the CA directory, with the add directory inside the swapped tree, still takes
// the store lock and still writes.
func TestAddAfterRestoreSwapStillLocks(t *testing.T) {
	t.Setenv(file.NonInteractiveEnv, "")
	s := linuxTestStoreAddInside(t)
	if err := s.Backup(); err != nil {
		t.Fatalf("backup: %v", err)
	}
	before, err := os.Stat(s.ca.dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Restore(""); err != nil {
		t.Fatalf("restore: %v", err)
	}
	after, err := os.Stat(s.ca.dir)
	if err != nil {
		t.Fatal(err)
	}
	if os.SameFile(before, after) {
		t.Fatal("restore did not replace the CA directory, so this test would not cover the swap")
	}

	old := addLockWait
	addLockWait = 150 * time.Millisecond
	t.Cleanup(func() { addLockWait = old })
	unlock, err := lockStoreDir(filepath.Dir(s.ca.dir))
	if err != nil {
		t.Fatal(err)
	}
	cert := testCertForAdd(t)
	err = s.Add([]*x509.Certificate{cert})
	if err == nil || !strings.Contains(err.Error(), "cannot lock") {
		t.Fatalf("add after the swap while the lock is held: err=%v, want a lock error", err)
	}
	unlock()
	addLockWait = 5 * time.Second
	if err := s.Add([]*x509.Certificate{cert}); err != nil {
		t.Fatalf("add after the swap: %v", err)
	}
	matches, _ := filepath.Glob(filepath.Join(s.ca.add, "*.crt"))
	if len(matches) != 1 {
		t.Errorf("added certificate files = %v, want 1", matches)
	}
}

// TestRestoreWaitsOnPreSwapLock checks that a restore waits on a lock taken
// through the store before any swap, with the add directory inside the
// swapped tree, and then completes once it is released.
func TestRestoreWaitsOnPreSwapLock(t *testing.T) {
	t.Setenv(file.NonInteractiveEnv, "")
	s := linuxTestStoreAddInside(t)
	if err := s.Backup(); err != nil {
		t.Fatalf("backup: %v", err)
	}
	old := addLockWait
	t.Cleanup(func() { addLockWait = old })

	unlock, err := lockStoreDir(filepath.Dir(s.ca.dir))
	if err != nil {
		t.Fatal(err)
	}
	addLockWait = 150 * time.Millisecond
	if err := s.Restore(""); err == nil || !strings.Contains(err.Error(), "cannot lock") {
		t.Fatalf("restore while locked: err=%v, want a lock error", err)
	}

	addLockWait = 10 * time.Second
	done := make(chan error, 1)
	go func() { done <- s.Restore("") }()
	select {
	case err := <-done:
		t.Fatalf("restore finished while the lock was held: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	unlock()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("restore after release: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("restore did not finish after the lock was released")
	}
}
