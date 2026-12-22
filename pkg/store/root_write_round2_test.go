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

func modeOf(t *testing.T, p string) os.FileMode {
	t.Helper()
	st, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	return st.Mode().Perm()
}

func TestOfflineRootBackup_RejectsReservedSidecarNames(t *testing.T) {
	skipOnWindowsSymlinks(t)
	offlineHome(t)
	root, _, _ := debianTestRoot(t)
	outside := filepath.Join(t.TempDir(), "victim")
	if err := os.WriteFile(outside, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, rootPath(root, "usr/share/ca-certificates/"+debianBackupConfAbsent)); err != nil {
		t.Fatal(err)
	}
	var berr error
	withLinuxRoot(t, root, func(s Store) {
		berr = s.Backup()
	})
	if berr == nil || !strings.Contains(berr.Error(), "reserved for backup metadata") {
		t.Errorf("Backup with a reserved sidecar name: %v", berr)
	}
	if data, err := os.ReadFile(outside); err != nil || string(data) != "keep" {
		t.Errorf("file outside the backup changed: %q %v", data, err)
	}
}

func TestOfflineRootLock_DoesNotFollowSymlink(t *testing.T) {
	skipOnWindowsSymlinks(t)
	offlineHome(t)
	root, _, _ := debianTestRoot(t)
	outside := filepath.Join(t.TempDir(), "outside.lock")
	if err := os.Symlink(outside, rootPath(root, offlineRootLockName)); err != nil {
		t.Fatal(err)
	}
	o, err := openOfflineRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = o.root.Close() }()
	if unlock, err := lockOfflineRootWrites(o); err == nil {
		unlock()
		t.Errorf("lock followed a symlink at %s", offlineRootLockName)
	}
	if _, err := os.Lstat(outside); !os.IsNotExist(err) {
		t.Errorf("lock created a file outside the root: %v", err)
	}
}

func TestOfflineRootRemove_RejectsDirectoryAliasToUnscannedTrustedCerts(t *testing.T) {
	skipOnWindowsSymlinks(t)
	offlineHome(t)
	root, a, b := debianTestRoot(t)
	writeRootFile(t, root, "opt/cas/Extra.crt", b)
	if err := os.Symlink("/opt/cas", rootPath(root, "usr/share/ca-certificates/alias")); err != nil {
		t.Fatal(err)
	}
	writeRootFile(t, root, "etc/ca-certificates.conf", []byte("mozilla/Local.crt\nalias/Extra.crt\n"))
	var rerr error
	withLinuxRoot(t, root, func(s Store) {
		rerr = s.Remove(allowlistOf(fingerprintOf(t, a)))
	})
	if rerr == nil || !strings.Contains(rerr.Error(), "symlink to the directory") {
		t.Errorf("Remove with a trusted certificate behind a directory alias: %v", rerr)
	}
	if data, err := os.ReadFile(rootPath(root, "opt/cas/Extra.crt")); err != nil || string(data) != string(b) {
		t.Errorf("Extra.crt changed: %v", err)
	}
}

func TestOfflineRootRestore_AbsentLocalSymlinkKeepsTarget(t *testing.T) {
	skipOnWindowsSymlinks(t)
	offlineHome(t)
	root, _, b := debianTestRoot(t)
	var backup string
	withLinuxRoot(t, root, func(s Store) {
		var err error
		backup, err = BackupWithPath(s)
		if err != nil {
			t.Fatal(err)
		}
	})
	writeRootFile(t, root, "opt/data/Keep.crt", b)
	if err := os.MkdirAll(rootPath(root, "usr/local/share"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/opt/data", rootPath(root, "usr/local/share/ca-certificates")); err != nil {
		t.Fatal(err)
	}
	withLinuxRoot(t, root, func(s Store) {
		if err := s.Restore(backup); err != nil {
			t.Fatalf("Restore: %v", err)
		}
	})
	if _, err := os.Stat(rootPath(root, "opt/data/Keep.crt")); err != nil {
		t.Errorf("symlink target of the absent local directory was removed: %v", err)
	}
	if _, err := os.Lstat(rootPath(root, "usr/local/share/ca-certificates")); !os.IsNotExist(err) {
		t.Errorf("local directory symlink still present after restoring absence: %v", err)
	}
	assertNoRestoreLeftovers(t, root)
}

func TestOfflineRootRestore_PreservesConfigMode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows does not preserve Unix permission bits")
	}
	offlineHome(t)
	root, _, _ := debianTestRoot(t)
	conf := rootPath(root, "etc/ca-certificates.conf")
	if err := os.Chmod(conf, 0o600); err != nil {
		t.Fatal(err)
	}
	var backup string
	withLinuxRoot(t, root, func(s Store) {
		var err error
		backup, err = BackupWithPath(s)
		if err != nil {
			t.Fatal(err)
		}
	})
	if err := os.Chmod(conf, 0o644); err != nil {
		t.Fatal(err)
	}
	writeRootFile(t, root, "etc/ca-certificates.conf", []byte("mozilla/Local.crt\n"))
	if err := os.Chmod(conf, 0o644); err != nil {
		t.Fatal(err)
	}
	withLinuxRoot(t, root, func(s Store) {
		if err := s.Restore(backup); err != nil {
			t.Fatalf("Restore: %v", err)
		}
	})
	if m := modeOf(t, conf); m != 0o600 {
		t.Errorf("configuration mode after restore = %o, want 600", m)
	}
}

func TestOfflineRootWrite_CertsSnapshotKeepsExactModes(t *testing.T) {
	skipOnWindowsSymlinks(t)
	offlineHome(t)
	root, _, _ := debianTestRoot(t)
	writeRootFile(t, root, "etc/ssl/certs/sub/nested.pem", []byte("x"))
	bundle := rootPath(root, "etc/ssl/certs/ca-certificates.crt")
	nested := rootPath(root, "etc/ssl/certs/sub")
	if err := os.Chmod(bundle, 0o664); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(nested, 0o750); err != nil {
		t.Fatal(err)
	}
	o, err := openOfflineRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = o.root.Close() }()
	if err := copyRootDir(o, "etc/ssl/certs", "etc/ssl/snap"); err != nil {
		t.Fatal(err)
	}
	if m := modeOf(t, rootPath(root, "etc/ssl/snap/ca-certificates.crt")); m != 0o664 {
		t.Errorf("snapshot bundle mode = %o, want 664", m)
	}
	if m := modeOf(t, rootPath(root, "etc/ssl/snap/sub")); m != 0o750 {
		t.Errorf("snapshot nested directory mode = %o, want 750", m)
	}
}

func TestOfflineRootRestore_RecoversInterruptedSwap(t *testing.T) {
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
	// Simulate a restore interrupted after moving the source directory
	// aside and before installing its replacement.
	if err := os.Rename(rootPath(root, "usr/share/ca-certificates"), rootPath(root, "usr/share/.ca-certificates.restore-old-0123456789abcdef")); err != nil {
		t.Fatal(err)
	}
	withLinuxRoot(t, root, func(s Store) {
		if err := s.Restore(backup); err != nil {
			t.Fatalf("Restore after interrupted restore: %v", err)
		}
	})
	if _, err := os.Stat(rootPath(root, "usr/share/ca-certificates/mozilla/Local.crt")); err != nil {
		t.Errorf("source directory not recovered: %v", err)
	}
	assertNoRestoreLeftovers(t, root)
}

func TestOfflineRootWrite_OpenSSLRestoreChecksAliasedBackup(t *testing.T) {
	skipOnWindowsSymlinks(t)
	offlineHome(t)
	root := t.TempDir()
	a := readTestdata(t, "localcert.pem")
	writeRootFile(t, root, "etc/ssl/certs/ca-certificates.crt", a)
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
	if err := os.WriteFile(filepath.Join(backup, "source"), []byte(recorded+".other\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(t.TempDir(), "alias.pem")
	if err := os.Symlink(filepath.Join(backup, opensslBackupFilename), alias); err != nil {
		t.Fatal(err)
	}
	s, err = ForAppInRoot("openssl", root)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = CloseOfflineRoot(s) }()
	if err := s.Restore(alias); err == nil || !strings.Contains(err.Error(), "was taken from") {
		t.Errorf("Restore of an alias of a backup recorded for another bundle: %v", err)
	}
}
