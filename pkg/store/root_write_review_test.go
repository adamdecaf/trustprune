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
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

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
		t.Skipf("backup recorded no source: %q %v", recorded, err)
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
