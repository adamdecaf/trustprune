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
	"slices"
	"testing"
)

func sourceDirsOf(t *testing.T, root string) []string {
	t.Helper()
	var got []string
	withLinuxRoot(t, root, func(s Store) {
		got = OfflineSourceDirs(any(s))
	})
	return got
}

func TestOfflineSourceDirs_ListsGuestSymlinkEntryAndTarget(t *testing.T) {
	skipOnWindowsSymlinks(t)
	offlineHome(t)
	root, _, _ := debianTestRoot(t)
	writeRootFile(t, root, "opt/ca-policy.conf", []byte("mozilla/Local.crt\n"))
	if err := os.Remove(rootPath(root, "etc/ca-certificates.conf")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/opt/ca-policy.conf", rootPath(root, "etc/ca-certificates.conf")); err != nil {
		t.Fatal(err)
	}
	got := sourceDirsOf(t, root)
	for _, want := range []string{"opt/ca-policy.conf", "etc/ca-certificates.conf"} {
		if !slices.Contains(got, rootPath(root, want)) {
			t.Errorf("OfflineSourceDirs = %v, missing %s", got, want)
		}
	}
}

func TestOfflineSourceDirs_DanglingGuestSymlinkListsOnlyGuestEntry(t *testing.T) {
	skipOnWindowsSymlinks(t)
	offlineHome(t)
	root, _, _ := debianTestRoot(t)
	if err := os.MkdirAll(rootPath(root, "opt"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(rootPath(root, "etc/ca-certificates.conf")); err != nil {
		t.Fatal(err)
	}
	// Dangling inside the root; the same absolute path may exist on the host.
	if err := os.Symlink("/opt/ca-policy.conf", rootPath(root, "etc/ca-certificates.conf")); err != nil {
		t.Fatal(err)
	}
	// A relative link that leaves the root.
	if err := os.MkdirAll(rootPath(root, "usr/local/share"), 0o755); err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	rel, err := filepath.Rel(rootPath(root, "usr/local/share"), outside)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(rel, rootPath(root, "usr/local/share/ca-certificates")); err != nil {
		t.Fatal(err)
	}
	got := sourceDirsOf(t, root)
	want := []string{
		rootPath(root, "usr/share/ca-certificates"),
		rootPath(root, "usr/local/share/ca-certificates"),
		rootPath(root, "etc/ca-certificates.conf"),
	}
	if !slices.Equal(got, want) {
		t.Errorf("OfflineSourceDirs = %v, want %v", got, want)
	}
	for _, p := range got {
		if p == "/opt/ca-policy.conf" || p == outside {
			t.Errorf("OfflineSourceDirs names a host path outside the root: %s", p)
		}
	}
}

func TestOfflineRootRecovery_FollowsSymlinkChainToMissingTarget(t *testing.T) {
	skipOnWindowsSymlinks(t)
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
	if err := os.MkdirAll(rootPath(root, "opt"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(rootPath(root, "usr/share/ca-certificates"), rootPath(root, "opt/cas")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("cas", rootPath(root, "opt/alias")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../../opt/alias", rootPath(root, "usr/share/ca-certificates")); err != nil {
		t.Fatal(err)
	}
	// Interrupted after moving the resolved source directory aside.
	if err := os.Rename(rootPath(root, "opt/cas"), rootPath(root, "opt/.cas.restore-old-0123456789abcdef")); err != nil {
		t.Fatal(err)
	}
	withLinuxRoot(t, root, func(s Store) {
		if err := s.Restore(backup); err != nil {
			t.Fatalf("Restore after interrupted restore: %v", err)
		}
	})
	if _, err := os.Stat(rootPath(root, "opt/cas/mozilla/Local.crt")); err != nil {
		t.Errorf("source directory at the end of the symlink chain not recovered: %v", err)
	}
	if _, err := os.Lstat(rootPath(root, "opt/.cas.restore-old-0123456789abcdef")); !os.IsNotExist(err) {
		t.Errorf("aside copy not moved back: %v", err)
	}
}

func TestOfflineRootRecovery_SymlinkLoopAndEscapeAreIgnored(t *testing.T) {
	skipOnWindowsSymlinks(t)
	root := t.TempDir()
	if err := os.MkdirAll(rootPath(root, "opt"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("b", rootPath(root, "opt/a")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("a", rootPath(root, "opt/b")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../../../../outside", rootPath(root, "opt/escape")); err != nil {
		t.Fatal(err)
	}
	writeRootFile(t, root, "opt/file", []byte("x"))
	o, err := openOfflineRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = o.root.Close() }()
	for _, rel := range []string{"opt/a", "opt/escape", "opt/file", "opt/missing"} {
		got, err := o.resolveGuestLink(rel)
		if err != nil || got != "" {
			t.Errorf("resolveGuestLink(%s) = %q, %v; want empty", rel, got, err)
		}
	}
	if err := os.Symlink("missing-target", rootPath(root, "opt/dangling")); err != nil {
		t.Fatal(err)
	}
	if got, err := o.resolveGuestLink("opt/dangling"); err != nil || got != "opt/missing-target" {
		t.Errorf("resolveGuestLink(dangling) = %q, %v; want opt/missing-target", got, err)
	}
}

func TestOfflineRootRecovery_RelativeMultiHopChainWithDotDot(t *testing.T) {
	skipOnWindowsSymlinks(t)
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
	if err := os.MkdirAll(rootPath(root, "opt/links"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(rootPath(root, "usr/share/ca-certificates"), rootPath(root, "opt/cas")); err != nil {
		t.Fatal(err)
	}
	// Relative links that climb with ".." but stay inside the root:
	// usr/share/ca-certificates -> ../../opt/links/alias -> ../cas
	if err := os.Symlink("../cas", rootPath(root, "opt/links/alias")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../../opt/links/alias", rootPath(root, "usr/share/ca-certificates")); err != nil {
		t.Fatal(err)
	}
	o, err := openOfflineRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	got, err := o.resolveGuestLink("usr/share/ca-certificates")
	_ = o.root.Close()
	if err != nil || got != "opt/cas" {
		t.Fatalf("resolveGuestLink = %q, %v; want opt/cas", got, err)
	}
	// Interrupted after moving the resolved source directory aside.
	if err := os.Rename(rootPath(root, "opt/cas"), rootPath(root, "opt/.cas.restore-old-0011223344556677")); err != nil {
		t.Fatal(err)
	}
	withLinuxRoot(t, root, func(s Store) {
		if err := s.Restore(backup); err != nil {
			t.Fatalf("Restore after interrupted restore: %v", err)
		}
	})
	if _, err := os.Stat(rootPath(root, "opt/cas/mozilla/Local.crt")); err != nil {
		t.Errorf("source directory at the end of the relative chain not recovered: %v", err)
	}
	if _, err := os.Lstat(rootPath(root, "opt/.cas.restore-old-0011223344556677")); !os.IsNotExist(err) {
		t.Errorf("aside copy not moved back: %v", err)
	}
}
