// Copyright 2026 Adam Shannon
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package store

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// skipIfRoot skips a test that relies on chmod 0555 blocking writes, which
// it does not when the test runs as root, as in FreeBSD CI.
func skipIfRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("chmod 0555 does not block writes as root")
	}
}

func skipOnWindowsSymlinks(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need extra privileges on Windows")
	}
}

func rootPath(root, guest string) string {
	return filepath.Join(root, filepath.FromSlash(guest))
}

func removeDryRun(t *testing.T, root string, fps ...string) AllowlistStats {
	t.Helper()
	ResetAllowlistStats()
	SetDryRun(true)
	defer SetDryRun(false)
	withLinuxRoot(t, root, func(s Store) {
		if err := s.Remove(allowlistOf(fps...)); err != nil {
			t.Fatalf("Remove dry-run: %v", err)
		}
	})
	stats, ok := LastAllowlistStats()
	if !ok {
		t.Fatal("dry-run Remove recorded no allowlist stats")
	}
	return stats
}

func TestOfflineRootWrite_BackupRestoreCoversLocalAndConf(t *testing.T) {
	offlineHome(t)
	root, a, b := debianTestRoot(t)
	local := readTestdata(t, "lots.crt")
	writeRootFile(t, root, "usr/local/share/ca-certificates/extra.crt", local)
	var backup string
	withLinuxRoot(t, root, func(s Store) {
		var err error
		backup, err = BackupWithPath(s)
		if err != nil {
			t.Fatal(err)
		}
	})
	for _, name := range []string{debianBackupLocalName + "/extra.crt", debianBackupConfName} {
		if _, err := os.Stat(filepath.Join(backup, filepath.FromSlash(name))); err != nil {
			t.Errorf("backup lacks %s: %v", name, err)
		}
	}
	// Change every trust source after the backup.
	if err := os.Remove(rootPath(root, "usr/share/ca-certificates/mozilla/Example.crt")); err != nil {
		t.Fatal(err)
	}
	writeRootFile(t, root, "usr/local/share/ca-certificates/other.crt", b)
	if err := os.Remove(rootPath(root, "usr/local/share/ca-certificates/extra.crt")); err != nil {
		t.Fatal(err)
	}
	writeRootFile(t, root, "etc/ca-certificates.conf", []byte("mozilla/Local.crt\n"))
	withLinuxRoot(t, root, func(s Store) {
		if err := s.Restore(backup); err != nil {
			t.Fatalf("Restore: %v", err)
		}
	})
	for guest, want := range map[string][]byte{
		"usr/share/ca-certificates/mozilla/Example.crt": b,
		"usr/local/share/ca-certificates/extra.crt":     local,
		"etc/ca-certificates.conf":                      []byte("mozilla/Local.crt\nmozilla/Example.crt\n"),
	} {
		got, err := os.ReadFile(rootPath(root, guest))
		if err != nil || string(got) != string(want) {
			t.Errorf("%s not restored: %v", guest, err)
		}
	}
	if _, err := os.Stat(rootPath(root, "usr/local/share/ca-certificates/other.crt")); !os.IsNotExist(err) {
		t.Errorf("local certificate added after the backup survived restore: %v", err)
	}
	if got := len(bundleCerts(t, root)); got != 7 {
		t.Errorf("bundle has %d certs after restore, want Local, Example, and 5 from extra", got)
	}
	_ = a
	assertNoRestoreLeftovers(t, root)
}

func assertNoRestoreLeftovers(t *testing.T, root string) {
	t.Helper()
	err := filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if strings.Contains(info.Name(), ".restore-") {
			t.Errorf("restore left %s behind", p)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestOfflineRootWrite_RestoreRemovesLocalDirAbsentAtBackup(t *testing.T) {
	offlineHome(t)
	root, _, _ := debianTestRoot(t)
	var backup string
	withLinuxRoot(t, root, func(s Store) {
		var err error
		backup, err = BackupWithPath(s)
		if err != nil {
			t.Fatal(err)
		}
	})
	if _, err := os.Stat(filepath.Join(backup, debianBackupLocalAbsent)); err != nil {
		t.Fatalf("backup did not record the missing local directory: %v", err)
	}
	writeRootFile(t, root, "usr/local/share/ca-certificates/extra.crt", readTestdata(t, "lots.crt"))
	withLinuxRoot(t, root, func(s Store) {
		if err := s.Restore(backup); err != nil {
			t.Fatalf("Restore: %v", err)
		}
	})
	if _, err := os.Stat(rootPath(root, "usr/local/share/ca-certificates")); !os.IsNotExist(err) {
		t.Errorf("local directory created after the backup survived restore: %v", err)
	}
}

func TestOfflineRootWrite_DisabledCertsAreNotPendingRemovals(t *testing.T) {
	offlineHome(t)
	root, a, b := debianTestRoot(t)
	// Example is disabled, Unlisted is not selected.
	writeRootFile(t, root, "etc/ca-certificates.conf", []byte("mozilla/Local.crt\n!mozilla/Example.crt\n"))
	writeRootFile(t, root, "usr/share/ca-certificates/mozilla/Unlisted.crt", readTestdata(t, "lots.crt"))
	writeRootFile(t, root, "etc/ssl/certs/ca-certificates.crt", a)
	stats := removeDryRun(t, root, fingerprintOf(t, a))
	if stats.Removed != 0 {
		t.Errorf("dry-run counted %d pending removals for already-untrusted certificates, want 0", stats.Removed)
	}
	// A trusted certificate that the allowlist drops is still pending.
	stats = removeDryRun(t, root, fingerprintOf(t, b))
	if stats.Removed != 1 {
		t.Errorf("dry-run counted %d pending removals, want 1 for trusted Local", stats.Removed)
	}
}

func TestOfflineRootWrite_RetainedCertsInUnchangedFilesAreMatched(t *testing.T) {
	offlineHome(t)
	root, a, b := debianTestRoot(t)
	stats := removeDryRun(t, root, fingerprintOf(t, a), fingerprintOf(t, b))
	if stats.Removed != 0 || stats.Kept != 2 {
		t.Errorf("dry-run kept %d removed %d, want kept 2 removed 0", stats.Kept, stats.Removed)
	}
	if len(stats.Unmatched) != 0 {
		t.Errorf("allowlisted certificates in unchanged files reported unmatched: %v", stats.Unmatched)
	}
}

func TestOfflineRootWrite_DirectorySymlinkIsNotACertificate(t *testing.T) {
	skipOnWindowsSymlinks(t)
	offlineHome(t)
	root, a, _ := debianTestRoot(t)
	if err := os.Symlink("mozilla", rootPath(root, "usr/share/ca-certificates/alias")); err != nil {
		t.Fatal(err)
	}
	withLinuxRoot(t, root, func(s Store) {
		if err := s.Remove(allowlistOf(fingerprintOf(t, a))); err != nil {
			t.Fatalf("Remove with a directory symlink in the source tree: %v", err)
		}
	})
	if got := len(bundleCerts(t, root)); got != 1 {
		t.Errorf("bundle has %d certs, want 1", got)
	}
	if target, err := os.Readlink(rootPath(root, "usr/share/ca-certificates/alias")); err != nil || target != "mozilla" {
		t.Errorf("directory symlink changed: %q %v", target, err)
	}
}

func TestOfflineRootWrite_FailedRestoreRollsBackEverySource(t *testing.T) {
	skipOnWindowsSymlinks(t)
	offlineHome(t)
	root, _, b := debianTestRoot(t)
	writeRootFile(t, root, "usr/local/share/ca-certificates/extra.crt", readTestdata(t, "lots.crt"))
	var backup string
	withLinuxRoot(t, root, func(s Store) {
		var err error
		backup, err = BackupWithPath(s)
		if err != nil {
			t.Fatal(err)
		}
	})
	if err := os.Remove(rootPath(root, "usr/share/ca-certificates/mozilla/Example.crt")); err != nil {
		t.Fatal(err)
	}
	writeRootFile(t, root, "usr/local/share/ca-certificates/other.crt", b)
	writeRootFile(t, root, "etc/ca-certificates.conf", []byte("mozilla/Local.crt\n"))
	if err := regenerateInRoot(t, root); err != nil {
		t.Fatal(err)
	}
	before := snapshotRootTree(t, root)
	skipIfRoot(t)
	// Make /etc/ssl/certs unwritable so regeneration fails after the
	// sources are swapped.
	certs := rootPath(root, "etc/ssl/certs")
	if err := os.Chmod(certs, 0o555); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(certs, 0o755) }()
	var rerr error
	withLinuxRoot(t, root, func(s Store) {
		rerr = s.Restore(backup)
	})
	if rerr == nil {
		t.Fatal("Restore succeeded with an unwritable /etc/ssl/certs")
	}
	_ = os.Chmod(certs, 0o755)
	after := snapshotRootTree(t, root)
	for p, v := range before {
		if after[p] != v {
			t.Errorf("failed restore changed %s", p)
		}
	}
	for p := range after {
		if _, ok := before[p]; !ok {
			t.Errorf("failed restore left %s", p)
		}
	}
}

func TestOfflineRootWrite_RestoreRollbackReportsAsidePath(t *testing.T) {
	skipOnWindowsSymlinks(t)
	offlineHome(t)
	root, _, _ := debianTestRoot(t)
	o, err := openOfflineRoot(root)
	if err != nil {
		t.Skipf("openOfflineRoot: %v", err)
	}
	defer func() { _ = o.root.Close() }()
	skipIfRoot(t)
	live := "usr/share/ca-certificates"
	aside := "." + live[len("usr/share/"):] + ".restore-old-test"
	if err := o.root.Rename(live, "usr/share/"+aside); err != nil {
		t.Fatal(err)
	}
	// Put a non-empty directory where the live directory was, and make its
	// parent unwritable so it cannot be removed.
	writeRootFile(t, root, live+"/mozilla/Local.crt", []byte("x"))
	if err := os.Chmod(rootPath(root, "usr/share"), 0o555); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(rootPath(root, "usr/share"), 0o755) }()
	sw := &restoreSwap{live: live, aside: "usr/share/" + aside, replaced: true}
	uerr := sw.undo(o)
	if uerr == nil || !strings.Contains(uerr.Error(), aside) {
		t.Errorf("rollback error %v does not name the aside path %s", uerr, aside)
	}
}

func TestOfflineRootWrite_OpenSSLRestoreChecksRecordedSource(t *testing.T) {
	offlineHome(t)
	root := t.TempDir()
	a := readTestdata(t, "localcert.pem")
	writeRootFile(t, root, "etc/ssl/certs/ca-certificates.crt", a)
	writeRootFile(t, root, "etc/ssl/cert.pem", a)
	s, err := ForAppInRoot("openssl", root)
	if err != nil {
		t.Fatal(err)
	}
	backup, err := BackupWithPath(s)
	_ = CloseOfflineRoot(s)
	if err != nil {
		t.Fatal(err)
	}
	recorded, err := readOpenSSLBackupSource(backup)
	if err != nil || recorded == "" {
		t.Fatalf("backup recorded no source: %q %v", recorded, err)
	}
	// Point the record at another bundle.
	if err := os.WriteFile(filepath.Join(backup, "source"), []byte(recorded+".other\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err = ForAppInRoot("openssl", root)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = CloseOfflineRoot(s) }()
	if err := s.Restore(backup); err == nil || !strings.Contains(err.Error(), "was taken from") {
		t.Errorf("Restore of a backup recorded for another bundle: %v", err)
	}
	SetForceRestore(true)
	defer SetForceRestore(false)
	if err := s.Restore(backup); err != nil {
		t.Errorf("Restore --force: %v", err)
	}
}

func TestOfflineRootWrite_FailedCertsRollbackKeepsSnapshot(t *testing.T) {
	skipOnWindowsSymlinks(t)
	skipIfRoot(t)
	offlineHome(t)
	root, _, b := debianTestRoot(t)
	writeRootFile(t, root, "usr/local/share/ca-certificates/extra.crt", readTestdata(t, "lots.crt"))
	var backup string
	withLinuxRoot(t, root, func(s Store) {
		var err error
		backup, err = BackupWithPath(s)
		if err != nil {
			t.Fatal(err)
		}
	})
	if err := os.Remove(rootPath(root, "usr/share/ca-certificates/mozilla/Example.crt")); err != nil {
		t.Fatal(err)
	}
	writeRootFile(t, root, "usr/local/share/ca-certificates/other.crt", b)
	certs := rootPath(root, "etc/ssl/certs")
	if err := os.Chmod(certs, 0o555); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(certs, 0o755) }()
	orig := restoreCertsSnapshotFn
	restoreCertsSnapshotFn = func(o *offlineRoot, snap, suffix string, mode os.FileMode) error {
		return errors.New("injected snapshot rollback failure; the snapshot is in " + o.abs(snap))
	}
	defer func() { restoreCertsSnapshotFn = orig }()
	var rerr error
	withLinuxRoot(t, root, func(s Store) {
		rerr = s.Restore(backup)
	})
	_ = os.Chmod(certs, 0o755)
	if rerr == nil || !strings.Contains(rerr.Error(), "injected snapshot rollback failure") {
		t.Fatalf("Restore error = %v, want the injected rollback failure", rerr)
	}
	entries, err := os.ReadDir(rootPath(root, "etc/ssl"))
	if err != nil {
		t.Fatal(err)
	}
	kept := 0
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".certs.restore-snapshot-") {
			kept++
			if !strings.Contains(rerr.Error(), e.Name()) {
				t.Errorf("error %v does not name the kept snapshot %s", rerr, e.Name())
			}
		}
	}
	if kept != 1 {
		t.Errorf("found %d kept /etc/ssl/certs snapshots after a failed certs rollback, want 1", kept)
	}
}

func TestOfflineRootWrite_OverlappingRestoresSerialize(t *testing.T) {
	offlineHome(t)
	root, _, b := debianTestRoot(t)
	var oldBackup string
	withLinuxRoot(t, root, func(s Store) {
		var err error
		oldBackup, err = BackupWithPath(s)
		if err != nil {
			t.Fatal(err)
		}
	})
	// A newer state: Example removed from the sources.
	if err := os.Remove(rootPath(root, "usr/share/ca-certificates/mozilla/Example.crt")); err != nil {
		t.Fatal(err)
	}
	var newBackup string
	withLinuxRoot(t, root, func(s Store) {
		var err error
		newBackup, err = BackupWithPath(s)
		if err != nil {
			t.Fatal(err)
		}
	})
	_ = b

	o, err := openOfflineRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	unlock, err := lockOfflineRootWrites(o)
	_ = o.root.Close()
	if err != nil {
		t.Fatal(err)
	}
	before := snapshotRootTree(t, root)

	// While another writer holds the root lock, a restore waits and then
	// fails cleanly instead of swapping the live directories.
	oldWait := offlineRootLockWait
	offlineRootLockWait = 200 * time.Millisecond
	var rerr error
	withLinuxRoot(t, root, func(s Store) {
		rerr = s.Restore(oldBackup)
	})
	offlineRootLockWait = oldWait
	if rerr == nil || !strings.Contains(rerr.Error(), "timed out waiting") {
		t.Errorf("restore while the root is locked: %v, want a timeout", rerr)
	}
	after := snapshotRootTree(t, root)
	for p, v := range before {
		if after[p] != v {
			t.Errorf("restore that could not take the lock changed %s", p)
		}
	}
	unlock()

	// Overlapping restores of two different backups both finish, one after
	// the other, and the root ends as exactly one of the two backups.
	errs := make([]error, 2)
	var wg sync.WaitGroup
	for i, bk := range []string{oldBackup, newBackup} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s, err := PlatformInRoot(root)
			if err != nil {
				errs[i] = err
				return
			}
			defer func() { _ = CloseOfflineRoot(s) }()
			errs[i] = s.Restore(bk)
		}()
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Errorf("overlapping restore %d: %v", i, err)
		}
	}
	// Snapshot keys are host paths, so use the host separator.
	_, oldHasExample := snapshotRootTree(t, root)[filepath.FromSlash("usr/share/ca-certificates/mozilla/Example.crt")]
	got := snapshotRootTree(t, root)
	var want map[string]string
	if oldHasExample {
		withLinuxRoot(t, root, func(s Store) { _ = s.Restore(oldBackup) })
	} else {
		withLinuxRoot(t, root, func(s Store) { _ = s.Restore(newBackup) })
	}
	want = snapshotRootTree(t, root)
	for p, v := range want {
		if got[p] != v {
			t.Errorf("after overlapping restores, %s differs from a single restore of the same backup", p)
		}
	}
	assertNoRestoreLeftovers(t, root)
}

// TestOfflineRootWrite_LockHelperProcess holds the write lock of the root in
// TRUSTPRUNE_ROOT_LOCK_HELPER until stdin closes, signalling readiness by
// creating the file named in TRUSTPRUNE_ROOT_LOCK_READY.
func TestOfflineRootWrite_LockHelperProcess(t *testing.T) {
	root := os.Getenv("TRUSTPRUNE_ROOT_LOCK_HELPER")
	if root == "" {
		t.Skip("helper process only")
	}
	o, err := openOfflineRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = o.root.Close() }()
	unlock, err := lockOfflineRootWrites(o)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	if err := os.WriteFile(os.Getenv("TRUSTPRUNE_ROOT_LOCK_READY"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, os.Stdin)
}

func TestOfflineRootWrite_LockIsSharedAcrossHomeDirectories(t *testing.T) {
	offlineHome(t)
	root, _, _ := debianTestRoot(t)
	var backup string
	withLinuxRoot(t, root, func(s Store) {
		var err error
		backup, err = BackupWithPath(s)
		if err != nil {
			t.Fatal(err)
		}
	})
	if err := os.Remove(rootPath(root, "usr/share/ca-certificates/mozilla/Example.crt")); err != nil {
		t.Fatal(err)
	}
	before := snapshotRootTree(t, root)

	// Another process, with its own home and backup directory, holds the
	// lock of the same root.
	ready := filepath.Join(t.TempDir(), "ready")
	cmd := exec.Command(os.Args[0], "-test.run=^TestOfflineRootWrite_LockHelperProcess$") //nolint:gosec // re-runs this test binary
	otherHome := t.TempDir()
	cmd.Env = append(os.Environ(), "TRUSTPRUNE_ROOT_LOCK_HELPER="+root, "TRUSTPRUNE_ROOT_LOCK_READY="+ready, "HOME="+otherHome, "USERPROFILE="+otherHome)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = stdin.Close()
		_ = cmd.Wait()
	}()
	deadline := time.Now().Add(20 * time.Second)
	for {
		if _, err := os.Stat(ready); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("helper process did not take the root lock")
		}
		time.Sleep(20 * time.Millisecond)
	}

	oldWait := offlineRootLockWait
	offlineRootLockWait = 300 * time.Millisecond
	var rerr error
	withLinuxRoot(t, root, func(s Store) {
		rerr = s.Restore(backup)
	})
	offlineRootLockWait = oldWait
	if rerr == nil || !strings.Contains(rerr.Error(), "timed out waiting") {
		t.Errorf("restore while another process with a different home holds the root lock: %v, want a timeout", rerr)
	}
	after := snapshotRootTree(t, root)
	for p, v := range before {
		if after[p] != v {
			t.Errorf("restore blocked by another process changed %s", p)
		}
	}
	for p := range after {
		if _, ok := before[p]; !ok {
			t.Errorf("restore blocked by another process left %s", p)
		}
	}

	_ = stdin.Close()
	_ = cmd.Wait()
	withLinuxRoot(t, root, func(s Store) {
		if err := s.Restore(backup); err != nil {
			t.Errorf("restore after the other process released the lock: %v", err)
		}
	})
	if _, err := os.Stat(rootPath(root, "usr/share/ca-certificates/mozilla/Example.crt")); err != nil {
		t.Errorf("restore after release did not restore Example.crt: %v", err)
	}
}

func TestOfflineRootWrite_RedetectsSourceDirAfterRacedOpen(t *testing.T) {
	offlineHome(t)
	root, _, _ := debianTestRoot(t)
	var backup string
	withLinuxRoot(t, root, func(s Store) {
		var err error
		backup, err = BackupWithPath(s)
		if err != nil {
			t.Fatal(err)
		}
	})
	if err := os.Remove(rootPath(root, "usr/share/ca-certificates/mozilla/Example.crt")); err != nil {
		t.Fatal(err)
	}
	// Simulate a store opened while another restore had the source
	// directory swapped aside: it recorded no source directory.
	opened, err := PlatformInRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = CloseOfflineRoot(opened) }()
	ls, ok := opened.(offlineLinuxStore)
	if !ok {
		t.Fatalf("PlatformInRoot returned %T", opened)
	}
	if err := ls.Restore(backup); err != nil {
		t.Fatalf("Restore with recorded source dir: %v", err)
	}
	if err := os.Remove(rootPath(root, "usr/share/ca-certificates/mozilla/Example.crt")); err != nil {
		t.Fatal(err)
	}
	ls.dir = ""
	if err := ls.Restore(backup); err != nil {
		t.Fatalf("Restore after raced open: %v", err)
	}
	if _, err := os.Stat(rootPath(root, "usr/share/ca-certificates/mozilla/Example.crt")); err != nil {
		t.Errorf("Example.crt not restored: %v", err)
	}
	ls.dir = ""
	if err := ls.Add(nil); err != nil {
		t.Errorf("Add after raced open: %v", err)
	}
	ls.dir = ""
	if err := ls.Remove(allowlistOf(fingerprintOf(t, readTestdata(t, "localcert.pem")))); err != nil {
		t.Errorf("Remove after raced open: %v", err)
	}
}

// TestOfflineRootWrite_FailingRestoreHelperProcess runs a restore that fails
// during regeneration, when TRUSTPRUNE_FAILING_RESTORE_HELPER names the root.
func TestOfflineRootWrite_FailingRestoreHelperProcess(t *testing.T) {
	root := os.Getenv("TRUSTPRUNE_FAILING_RESTORE_HELPER")
	if root == "" {
		t.Skip("helper process only")
	}
	s, err := PlatformInRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = CloseOfflineRoot(s) }()
	if err := s.Restore(os.Getenv("TRUSTPRUNE_FAILING_RESTORE_BACKUP")); err == nil {
		fmt.Println("restore unexpectedly succeeded")
		os.Exit(3)
	}
	fmt.Println("restore failed as expected")
}

func TestOfflineRootWrite_WaitsForOtherProcessRollback(t *testing.T) {
	skipOnWindowsSymlinks(t)
	skipIfRoot(t)
	offlineHome(t)
	root, _, b := debianTestRoot(t)
	writeRootFile(t, root, "usr/local/share/ca-certificates/extra.crt", readTestdata(t, "lots.crt"))
	var backup string
	withLinuxRoot(t, root, func(s Store) {
		var err error
		backup, err = BackupWithPath(s)
		if err != nil {
			t.Fatal(err)
		}
	})
	if err := os.Remove(rootPath(root, "usr/share/ca-certificates/mozilla/Example.crt")); err != nil {
		t.Fatal(err)
	}
	writeRootFile(t, root, "usr/local/share/ca-certificates/other.crt", b)
	writeRootFile(t, root, "etc/ca-certificates.conf", []byte("mozilla/Local.crt\n"))
	if err := regenerateInRoot(t, root); err != nil {
		t.Fatal(err)
	}
	rolledBack := snapshotRootTree(t, root)
	certs := rootPath(root, "etc/ssl/certs")
	if err := os.Chmod(certs, 0o555); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(certs, 0o755) }()

	// Hold the root lock here, start the helper's restore of the backup,
	// which fails and rolls back once it gets the lock, and start this
	// process's own restore, which waits too.
	o, err := openOfflineRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	unlock, err := lockOfflineRootWrites(o)
	_ = o.root.Close()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestOfflineRootWrite_FailingRestoreHelperProcess$") //nolint:gosec // re-runs this test binary
	otherHome := t.TempDir()
	cmd.Env = append(os.Environ(), "TRUSTPRUNE_FAILING_RESTORE_HELPER="+root, "TRUSTPRUNE_FAILING_RESTORE_BACKUP="+backup, "HOME="+otherHome, "USERPROFILE="+otherHome)
	if err := cmd.Start(); err != nil {
		unlock()
		t.Fatal(err)
	}
	type result struct {
		err error
	}
	local := make(chan result, 1)
	go func() {
		s, err := PlatformInRoot(root)
		if err == nil {
			defer func() { _ = CloseOfflineRoot(s) }()
			err = s.Restore(backup)
		}
		local <- result{err}
	}()
	time.Sleep(500 * time.Millisecond)
	unlock()
	helperErr := cmd.Wait()
	res := <-local
	_ = os.Chmod(certs, 0o755)
	if helperErr != nil {
		t.Errorf("helper process: %v", helperErr)
	}
	if res.err == nil {
		t.Errorf("restore in this process succeeded with an unwritable /etc/ssl/certs")
	}
	after := snapshotRootTree(t, root)
	for p, v := range rolledBack {
		if after[p] != v {
			t.Errorf("after the failed restores, %s differs from the state before them", p)
		}
	}
	for p := range after {
		if _, ok := rolledBack[p]; !ok {
			t.Errorf("after the failed restores, %s was left behind", p)
		}
	}
}
