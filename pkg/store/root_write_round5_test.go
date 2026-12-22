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
	"slices"
	"testing"
)

func TestOfflineSourceDirs_ListsGuestEntryOfLinkedSourceDir(t *testing.T) {
	skipOnWindowsSymlinks(t)
	offlineHome(t)
	root, _, _ := debianTestRoot(t)
	if err := os.MkdirAll(rootPath(root, "opt"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(rootPath(root, "usr/share/ca-certificates"), rootPath(root, "opt/cas")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/opt/cas", rootPath(root, "usr/share/ca-certificates")); err != nil {
		t.Fatal(err)
	}
	got := sourceDirsOf(t, root)
	for _, want := range []string{"opt/cas", "usr/share/ca-certificates"} {
		if !slices.Contains(got, rootPath(root, want)) {
			t.Errorf("OfflineSourceDirs = %v, missing %s", got, want)
		}
	}
}

func TestOfflineSourceDirs_GuestEntryKeepsSymlinkedParent(t *testing.T) {
	skipOnWindowsSymlinks(t)
	offlineHome(t)
	root, _, b := debianTestRoot(t)
	// /usr/local/share links to a directory outside the root.
	outside := t.TempDir()
	if err := os.MkdirAll(filepath.Join(outside, "share", "ca-certificates"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, "share", "ca-certificates", "Host.crt"), b, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(rootPath(root, "usr/local"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "share"), rootPath(root, "usr/local/share")); err != nil {
		t.Fatal(err)
	}
	got := sourceDirsOf(t, root)
	if !slices.Contains(got, rootPath(root, "usr/local/share/ca-certificates")) {
		t.Errorf("OfflineSourceDirs = %v, missing the guest entry", got)
	}
	for _, p := range got {
		if rel, err := filepath.Rel(outside, p); err == nil && rel != ".." && !filepath.IsAbs(rel) && len(rel) > 0 && rel[0] != '.' {
			t.Errorf("OfflineSourceDirs names the host target of a guest parent link: %s", p)
		}
	}
}

func TestOfflineStoreEntries_ListsSymlinkedBundleEntry(t *testing.T) {
	skipOnWindowsSymlinks(t)
	offlineHome(t)
	root, a, b := debianTestRoot(t)
	bundle := append(append([]byte{}, a...), b...)
	writeRootFile(t, root, "opt/bundle.crt", bundle)
	if err := os.Remove(rootPath(root, "etc/ssl/certs/ca-certificates.crt")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/opt/bundle.crt", rootPath(root, "etc/ssl/certs/ca-certificates.crt")); err != nil {
		t.Fatal(err)
	}
	for _, app := range []string{"linux", "openssl"} {
		s, err := ForAppInRoot(app, root)
		if err != nil {
			t.Fatalf("%s: %v", app, err)
		}
		got := OfflineStoreEntries(any(s))
		_ = CloseOfflineRoot(s)
		if !slices.Contains(got, rootPath(root, "etc/ssl/certs/ca-certificates.crt")) {
			t.Errorf("%s: OfflineStoreEntries = %v, missing the guest bundle entry", app, got)
		}
	}
	// A bundle that is not a symlink has no separate guest entry.
	plain, _, _ := debianTestRoot(t)
	withLinuxRoot(t, plain, func(s Store) {
		if got := OfflineStoreEntries(any(s)); len(got) != 0 {
			t.Errorf("OfflineStoreEntries for a regular bundle = %v, want none", got)
		}
	})
	if got := OfflineStoreEntries("not a store"); got != nil {
		t.Errorf("OfflineStoreEntries for a non-store = %v, want nil", got)
	}
}

func TestMirrorHostDirIntoRoot_PreservesModesDespiteUmask(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows does not preserve Unix permission bits")
	}
	src := t.TempDir()
	if err := os.MkdirAll(filepath.Join(src, "mozilla", "ro"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"mozilla/Group.crt", "mozilla/ro/Private.crt"} {
		if err := os.WriteFile(filepath.Join(src, filepath.FromSlash(f)), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for p, m := range map[string]os.FileMode{
		"mozilla/Group.crt":      0o664,
		"mozilla/ro/Private.crt": 0o640,
		"mozilla/ro":             0o555,
		"mozilla":                0o750,
		".":                      0o755,
	} {
		if err := os.Chmod(filepath.Join(src, filepath.FromSlash(p)), m); err != nil {
			t.Fatal(err)
		}
	}
	defer func() { _ = os.Chmod(filepath.Join(src, "mozilla", "ro"), 0o755) }()
	old := setUmask(0o077)
	defer setUmask(old)

	root := t.TempDir()
	o, err := openOfflineRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = o.root.Close() }()
	if err := mirrorHostDirIntoRoot(src, o, "staged"); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(rootPath(root, "staged/mozilla/ro"), 0o755) }()
	for p, want := range map[string]os.FileMode{
		"staged/mozilla/Group.crt":      0o664,
		"staged/mozilla/ro/Private.crt": 0o640,
		"staged/mozilla/ro":             0o555,
		"staged/mozilla":                0o750,
		"staged":                        0o755,
	} {
		if got := modeOf(t, rootPath(root, p)); got != want {
			t.Errorf("%s mode = %o, want %o", p, got, want)
		}
	}
}

func TestOfflineRootRecovery_FinishesInterruptedRollback(t *testing.T) {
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
	// Simulate a restore rollback that stopped after rolling back
	// publication and before undoing the source swap: the replacement
	// source is live, the original is aside, and the marker remains.
	if err := os.Rename(rootPath(root, "usr/share/ca-certificates"), rootPath(root, "usr/share/.ca-certificates.restore-old-0123456789abcdef")); err != nil {
		t.Fatal(err)
	}
	writeRootFile(t, root, "usr/share/ca-certificates/mozilla/Replacement.crt", b)
	writeRootFile(t, root, offlineRestoreRollbackMarker, []byte("0123456789abcdef\n"))

	withLinuxRoot(t, root, func(s Store) {
		if err := s.Restore(backup); err != nil {
			t.Fatalf("Restore after interrupted rollback: %v", err)
		}
	})
	if _, err := os.Stat(rootPath(root, "usr/share/ca-certificates/mozilla/Local.crt")); err != nil {
		t.Errorf("original source directory not restored: %v", err)
	}
	if _, err := os.Lstat(rootPath(root, offlineRestoreRollbackMarker)); !os.IsNotExist(err) {
		t.Errorf("rollback marker left behind: %v", err)
	}
	if _, err := os.Lstat(rootPath(root, "usr/share/.ca-certificates.restore-old-0123456789abcdef")); !os.IsNotExist(err) {
		t.Errorf("aside copy left behind: %v", err)
	}
}

func TestOfflineRootRestore_RollbackMarkerLifecycle(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("making a directory unwritable is not portable to Windows")
	}
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory write permissions")
	}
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
	withLinuxRoot(t, root, func(s Store) {
		if err := s.Restore(backup); err != nil {
			t.Fatalf("Restore: %v", err)
		}
	})
	if _, err := os.Lstat(rootPath(root, offlineRestoreRollbackMarker)); !os.IsNotExist(err) {
		t.Errorf("successful restore left the rollback marker: %v", err)
	}

	// Make regeneration fail so the restore rolls back.
	certs := rootPath(root, "etc/ssl/certs")
	if err := os.Chmod(certs, 0o555); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(certs, 0o755) }()
	withLinuxRoot(t, root, func(s Store) {
		if err := s.Restore(backup); err == nil {
			t.Fatal("Restore succeeded with an unwritable certificate directory, want failure")
		}
	})
	if _, err := os.Lstat(rootPath(root, offlineRestoreRollbackMarker)); !os.IsNotExist(err) {
		t.Errorf("completed rollback left the rollback marker: %v", err)
	}
}
