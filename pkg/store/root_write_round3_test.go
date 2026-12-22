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

func linuxOfflineStore(t *testing.T, s Store) offlineLinuxStore {
	t.Helper()
	ls, ok := s.(offlineLinuxStore)
	if !ok {
		t.Fatalf("store is %T, want offlineLinuxStore", s)
	}
	return ls
}

func TestOfflineSourceDirs_BundleOnlyRootListsLocalAndConfig(t *testing.T) {
	offlineHome(t)
	root, a, b := debianTestRoot(t)
	if err := os.RemoveAll(rootPath(root, "usr/share/ca-certificates")); err != nil {
		t.Fatal(err)
	}
	writeRootFile(t, root, "usr/local/share/ca-certificates/Extra.crt", b)
	_ = a
	withLinuxRoot(t, root, func(s Store) {
		if ls := linuxOfflineStore(t, s); ls.dir != "" {
			t.Fatalf("bundle-only root recorded source dir %q", ls.dir)
		}
		got := OfflineSourceDirs(any(s))
		want := []string{
			rootPath(root, "usr/local/share/ca-certificates"),
			rootPath(root, "etc/ca-certificates.conf"),
		}
		if len(got) != len(want) {
			t.Fatalf("OfflineSourceDirs = %v, want %v", got, want)
		}
		for i := range want {
			if got[i] != want[i] {
				t.Errorf("OfflineSourceDirs[%d] = %s, want %s", i, got[i], want[i])
			}
		}
	})
}

func TestOfflineSourceDirs_ResolvesGuestSymlinks(t *testing.T) {
	skipOnWindowsSymlinks(t)
	offlineHome(t)
	root, _, b := debianTestRoot(t)
	if err := os.MkdirAll(rootPath(root, "opt/local-cas"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeRootFile(t, root, "opt/local-cas/Extra.crt", b)
	if err := os.MkdirAll(rootPath(root, "usr/local/share"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/opt/local-cas", rootPath(root, "usr/local/share/ca-certificates")); err != nil {
		t.Fatal(err)
	}
	writeRootFile(t, root, "opt/ca-policy.conf", []byte("mozilla/Local.crt\n"))
	if err := os.Remove(rootPath(root, "etc/ca-certificates.conf")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../opt/ca-policy.conf", rootPath(root, "etc/ca-certificates.conf")); err != nil {
		t.Fatal(err)
	}
	withLinuxRoot(t, root, func(s Store) {
		got := OfflineSourceDirs(any(s))
		// Linked sources list both the resolved target and the guest entry.
		want := []string{
			rootPath(root, "usr/share/ca-certificates"),
			rootPath(root, "opt/local-cas"),
			rootPath(root, "usr/local/share/ca-certificates"),
			rootPath(root, "opt/ca-policy.conf"),
			rootPath(root, "etc/ca-certificates.conf"),
		}
		if strings.Join(got, "\n") != strings.Join(want, "\n") {
			t.Fatalf("OfflineSourceDirs = %v, want %v", got, want)
		}
	})
}

func TestOfflineSourceDirs_EscapingOrMissingSourcesKeepGuestPaths(t *testing.T) {
	skipOnWindowsSymlinks(t)
	offlineHome(t)
	root, _, _ := debianTestRoot(t)
	// A link out of the root is not followed; a missing local directory
	// keeps its own path.
	if err := os.Remove(rootPath(root, "etc/ca-certificates.conf")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(t.TempDir(), "outside.conf"), rootPath(root, "etc/ca-certificates.conf")); err != nil {
		t.Fatal(err)
	}
	withLinuxRoot(t, root, func(s Store) {
		got := OfflineSourceDirs(any(s))
		if len(got) != 3 {
			t.Fatalf("OfflineSourceDirs = %v, want 3 paths", got)
		}
		if want := rootPath(root, "usr/local/share/ca-certificates"); got[1] != want {
			t.Errorf("missing local dir = %s, want %s", got[1], want)
		}
		if want := rootPath(root, "etc/ca-certificates.conf"); got[2] != want {
			t.Errorf("escaping config link = %s, want unresolved %s", got[2], want)
		}
	})
}

func TestRemoveRootTree_RemovesUnwritableNestedDirectories(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows does not preserve Unix permission bits")
	}
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory write permissions")
	}
	root := t.TempDir()
	for _, guest := range []string{"snap/sub/deep/file", "snap/top"} {
		writeRootFile(t, root, guest, []byte("x"))
	}
	for _, guest := range []string{"snap/sub/deep", "snap/sub", "snap"} {
		if err := os.Chmod(rootPath(root, guest), 0o555); err != nil {
			t.Fatal(err)
		}
	}
	o, err := openOfflineRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = o.root.Close() }()
	if err := removeRootTree(o, "snap"); err != nil {
		t.Fatalf("removeRootTree: %v", err)
	}
	if _, err := os.Lstat(rootPath(root, "snap")); !os.IsNotExist(err) {
		t.Errorf("snapshot with unwritable nested directories left behind: %v", err)
	}
}

func TestRemoveRootTree_RemovesFile(t *testing.T) {
	root := t.TempDir()
	writeRootFile(t, root, "snap-file", []byte("x"))
	o, err := openOfflineRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = o.root.Close() }()
	if err := removeRootTree(o, "snap-file"); err != nil {
		t.Fatalf("removeRootTree file: %v", err)
	}
	if _, err := os.Lstat(rootPath(root, "snap-file")); !os.IsNotExist(err) {
		t.Errorf("file left behind: %v", err)
	}
}

func TestOfflineRootRestore_DiscardsSnapshotWithUnwritableNestedDir(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows does not preserve Unix permission bits")
	}
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory write permissions")
	}
	offlineHome(t)
	root, a, _ := debianTestRoot(t)
	var backup string
	withLinuxRoot(t, root, func(s Store) {
		var err error
		backup, err = BackupWithPath(s)
		if err != nil {
			t.Fatal(err)
		}
	})
	writeRootFile(t, root, "etc/ssl/certs/sub/nested.pem", a)
	if err := os.Chmod(rootPath(root, "etc/ssl/certs/sub"), 0o555); err != nil {
		t.Fatal(err)
	}
	withLinuxRoot(t, root, func(s Store) {
		if err := s.Restore(backup); err != nil {
			t.Fatalf("Restore: %v", err)
		}
	})
	_ = os.Chmod(rootPath(root, "etc/ssl/certs/sub"), 0o755)
	assertNoRestoreLeftovers(t, root)
}

func TestOfflineRootRecovery_FindsAsideBesideSymlinkTarget(t *testing.T) {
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
	if err := os.Symlink("/opt/cas", rootPath(root, "usr/share/ca-certificates")); err != nil {
		t.Fatal(err)
	}
	// A restore interrupted after moving the resolved source directory aside.
	if err := os.Rename(rootPath(root, "opt/cas"), rootPath(root, "opt/.cas.restore-old-0123456789abcdef")); err != nil {
		t.Fatal(err)
	}
	withLinuxRoot(t, root, func(s Store) {
		if err := s.Restore(backup); err != nil {
			t.Fatalf("Restore after interrupted restore: %v", err)
		}
	})
	if _, err := os.Stat(rootPath(root, "opt/cas/mozilla/Local.crt")); err != nil {
		t.Errorf("source directory beside the symlink target not recovered: %v", err)
	}
	if _, err := os.Lstat(rootPath(root, "opt/.cas.restore-old-0123456789abcdef")); !os.IsNotExist(err) {
		t.Errorf("aside copy still beside the symlink target: %v", err)
	}
}

func TestOfflineRootRecovery_KeepsAsideWhenLiveEntryExists(t *testing.T) {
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
	// A failed rollback can leave the replacement live and the original
	// moved aside.
	aside := rootPath(root, "usr/share/.ca-certificates.restore-old-fedcba9876543210")
	writeRootFile(t, root, "usr/share/.ca-certificates.restore-old-fedcba9876543210/mozilla/Original.crt", []byte("original"))
	for _, op := range []string{"restore", "remove"} {
		withLinuxRoot(t, root, func(s Store) {
			var err error
			if op == "restore" {
				err = s.Restore(backup)
			} else {
				err = s.Remove(allowlistOf(fingerprintOf(t, readTestdata(t, "localcert.pem"))))
			}
			if err != nil {
				t.Fatalf("%s: %v", op, err)
			}
		})
		if data, err := os.ReadFile(filepath.Join(aside, "mozilla", "Original.crt")); err != nil || string(data) != "original" {
			t.Fatalf("%s removed or changed the aside copy: %v", op, err)
		}
	}
}

func TestOfflineRootRecovery_RefusesMultipleAsidesWhenLiveMissing(t *testing.T) {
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
	if err := os.Rename(rootPath(root, "usr/share/ca-certificates"), rootPath(root, "usr/share/.ca-certificates.restore-old-aaaaaaaaaaaaaaaa")); err != nil {
		t.Fatal(err)
	}
	writeRootFile(t, root, "usr/share/.ca-certificates.restore-old-bbbbbbbbbbbbbbbb/mozilla/Other.crt", []byte("other"))
	withLinuxRoot(t, root, func(s Store) {
		if err := s.Restore(backup); err == nil {
			t.Fatal("Restore with two aside copies and no live source directory succeeded, want refusal")
		}
	})
	for _, g := range []string{"usr/share/.ca-certificates.restore-old-aaaaaaaaaaaaaaaa/mozilla/Local.crt", "usr/share/.ca-certificates.restore-old-bbbbbbbbbbbbbbbb/mozilla/Other.crt"} {
		if _, err := os.Stat(rootPath(root, g)); err != nil {
			t.Errorf("%s lost: %v", g, err)
		}
	}
}
