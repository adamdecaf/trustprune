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
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func skipWithoutSymlinks(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need extra privileges on Windows")
	}
}

func offlineHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	SetDryRun(false)
	return home
}

func hostBackupParent(home string) string {
	return primaryBackupParent(home)
}

func backupDirsIn(t *testing.T, dir string) []string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		t.Fatal(err)
	}
	var out []string
	for _, e := range ents {
		if e.IsDir() && strings.HasPrefix(e.Name(), "trustprune-backup-") {
			out = append(out, filepath.Join(dir, e.Name()))
		}
	}
	return out
}

func debianRoot(t *testing.T, pem []byte) string {
	t.Helper()
	root := t.TempDir()
	writeFileInRoot(t, root, "/etc/ssl/certs/ca-certificates.crt", pem)
	writeFileInRoot(t, root, "/usr/share/ca-certificates/mozilla/example.crt", pem)
	return root
}

func offlineContentHash(t *testing.T, s Store, app string) string {
	t.Helper()
	id := NewBackupIdentity(app, s.(Informer).GetInfo().Path)
	h, _, err := StoreContentHash(s, id)
	if err != nil {
		t.Fatalf("StoreContentHash: %v", err)
	}
	return h
}

// Finding: hash the copied directory before --if-changed.
func TestOfflineLinux_IfChangedHashesCopiedDirectory(t *testing.T) {
	pem := loadTestBundlePEM(t)
	other, err := os.ReadFile(filepath.Join("..", "..", "testdata", "localcert.pem"))
	if err != nil {
		t.Fatal(err)
	}
	offlineHome(t)
	root := debianRoot(t, pem)

	s, err := PlatformInRoot(root)
	closeOfflineAfter(t, s)
	if err != nil {
		t.Fatal(err)
	}
	id := NewBackupIdentity("linux", s.(Informer).GetInfo().Path)
	before := offlineContentHash(t, s, "linux")
	created, err := BackupWithPath(s)
	if err != nil {
		t.Fatal(err)
	}
	saved, _, err := BackupContentHash(s, id, created)
	if err != nil {
		t.Fatalf("BackupContentHash: %v", err)
	}
	if saved != before {
		t.Fatalf("saved copy hash %s differs from live tree hash %s", saved, before)
	}
	// The CLI compares this saved-copy hash with the live hash for
	// --if-changed; equal hashes mean the backup is skipped.

	// Add a source certificate without regenerating the bundle.
	writeFileInRoot(t, root, "/usr/share/ca-certificates/mozilla/added.pem", other)
	s, err = PlatformInRoot(root)
	closeOfflineAfter(t, s)
	if err != nil {
		t.Fatal(err)
	}
	after := offlineContentHash(t, s, "linux")
	if after == before {
		t.Fatalf("a certificate added to the copied source directory did not change the hash")
	}
	if after == saved {
		t.Fatalf("changed tree still matches the saved copy, so --if-changed would skip it")
	}
}

// Finding: separate offline backups from the host backup namespaces.
func TestOfflineBackup_SeparateNamespaceFromHost(t *testing.T) {
	pem := loadTestBundlePEM(t)
	home := offlineHome(t)
	rootA := debianRoot(t, pem)
	rootB := debianRoot(t, pem)
	parent := hostBackupParent(home)

	var created []string
	for _, root := range []string{rootA, rootB} {
		s, err := PlatformInRoot(root)
		closeOfflineAfter(t, s)
		if err != nil {
			t.Fatal(err)
		}
		c, err := BackupWithPath(s)
		if err != nil || c == "" {
			t.Fatalf("offline backup: created=%q err=%v", c, err)
		}
		created = append(created, c)
		latest, err := s.GetLatestBackup()
		if err != nil || latest != c {
			t.Fatalf("offline latest=%q err=%v, want %q", latest, err, c)
		}
	}
	for _, c := range created {
		rel, err := filepath.Rel(parent, c)
		if err != nil || !strings.HasPrefix(rel, "roots"+string(filepath.Separator)) {
			t.Fatalf("offline backup %s is not under %s/roots", c, parent)
		}
	}
	if filepath.Dir(filepath.Dir(created[0])) == filepath.Dir(filepath.Dir(created[1])) {
		t.Fatalf("two different roots share an offline namespace: %v", created)
	}
	if got := backupDirsIn(t, filepath.Join(parent, linuxBackupDir)); len(got) != 0 {
		t.Fatalf("host linux backup directory holds offline backups: %v", got)
	}
	host, err := getLatestStoreBackup(linuxBackupDir)
	if err == nil && host != "" {
		t.Fatalf("host linux latest backup = %q, want none", host)
	}

	// OpenSSL and certifi offline backups stay out of the host app namespaces.
	writeFileInRoot(t, rootA, "/usr/lib/python3/dist-packages/certifi/cacert.pem", pem)
	for _, app := range []string{"openssl", "certifi"} {
		s, err := ForAppInRoot(app, rootA)
		closeOfflineAfter(t, s)
		if err != nil {
			t.Fatal(err)
		}
		c, err := BackupWithPath(s)
		if err != nil || c == "" {
			t.Fatalf("%s offline backup: created=%q err=%v", app, c, err)
		}
		rel, _ := filepath.Rel(parent, c)
		if !strings.HasPrefix(rel, "roots"+string(filepath.Separator)) || filepath.Base(filepath.Dir(c)) != app {
			t.Fatalf("%s offline backup %s is not in its offline namespace", app, c)
		}
		if got := backupDirsIn(t, filepath.Join(parent, app)); len(got) != 0 {
			t.Fatalf("host %s backup directory holds offline backups: %v", app, got)
		}
	}
}

// Finding: resolve OpenSSL directory entries inside the offline root.
func TestOfflineOpenSSLDir_ChildSymlinksUseGuestSemantics(t *testing.T) {
	skipWithoutSymlinks(t)
	pem := loadTestBundlePEM(t)
	offlineHome(t)

	hostCert := filepath.Join(t.TempDir(), "host.crt")
	if err := os.WriteFile(hostCert, pem, 0o600); err != nil {
		t.Fatal(err)
	}

	t.Run("absolute guest link reads inside root", func(t *testing.T) {
		root := t.TempDir()
		writeFileInRoot(t, root, "/usr/share/ca-certificates/mozilla/example.crt", pem)
		dir := filepath.Join(root, "etc", "ssl", "certs")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("/usr/share/ca-certificates/mozilla/example.crt", filepath.Join(dir, "example.pem")); err != nil {
			t.Fatal(err)
		}
		s, err := ForAppInRoot("openssl", root)
		closeOfflineAfter(t, s)
		if err != nil {
			t.Fatal(err)
		}
		certs, err := s.List(nil)
		if err != nil || len(certs) != 1 {
			t.Fatalf("List: len=%d err=%v, want 1", len(certs), err)
		}
	})

	t.Run("link to host path outside root is not read", func(t *testing.T) {
		root := t.TempDir()
		dir := filepath.Join(root, "etc", "ssl", "certs")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		// Absolute host path: inside the guest it names <root><hostCert>,
		// which does not exist. Host semantics would read hostCert.
		if err := os.Symlink(hostCert, filepath.Join(dir, "guest.crt")); err != nil {
			t.Fatal(err)
		}
		s, err := ForAppInRoot("openssl", root)
		closeOfflineAfter(t, s)
		if err != nil {
			t.Fatal(err)
		}
		certs, err := s.List(nil)
		if err == nil && len(certs) > 0 {
			t.Fatalf("List returned %d certificates through a link to a host path", len(certs))
		}
		if _, err := BackupWithPath(s); err == nil {
			if h := offlineContentHash(t, s, "openssl"); h == "" {
				t.Fatal("empty hash")
			}
		}
	})

	t.Run("relative link escaping root is refused", func(t *testing.T) {
		root := t.TempDir()
		dir := filepath.Join(root, "etc", "ssl", "certs")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		rel, err := filepath.Rel(dir, hostCert)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(rel, filepath.Join(dir, "guest.crt")); err != nil {
			t.Fatal(err)
		}
		s, err := ForAppInRoot("openssl", root)
		closeOfflineAfter(t, s)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.List(nil); !errors.Is(err, ErrRootEscape) {
			t.Fatalf("List: err=%v, want ErrRootEscape", err)
		}
	})
}

// Finding: preserve root confinement through file access.
func TestRootConfinedAccess_RefusesSymlinkSwappedAfterResolution(t *testing.T) {
	skipWithoutSymlinks(t)
	pem := loadTestBundlePEM(t)
	offlineHome(t)
	hostCert := filepath.Join(t.TempDir(), "host.crt")
	if err := os.WriteFile(hostCert, pem, 0o600); err != nil {
		t.Fatal(err)
	}

	root := debianRoot(t, pem)
	o, err := openOfflineRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = o.Close() })
	bundle, err := ResolveInRoot(root, "/etc/ssl/certs/ca-certificates.crt")
	if err != nil {
		t.Fatal(err)
	}
	bundleRel, err := o.resolve("/etc/ssl/certs/ca-certificates.crt")
	if err != nil {
		t.Fatal(err)
	}
	// Swap the validated bundle for a link to a host file, as a concurrent
	// writer could between resolution and the read.
	if err := os.Remove(bundle); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(hostCert, bundle); err != nil {
		t.Fatal(err)
	}
	if _, err := o.readFile(bundleRel); err == nil {
		t.Fatalf("readRootFile followed a symlink swapped in after resolution")
	}
	dst := filepath.Join(t.TempDir(), "copy.crt")
	if err := o.copyFile(bundleRel, dst); err == nil {
		t.Fatalf("copyRootFile followed a symlink swapped in after resolution")
	}
	if _, err := os.Stat(dst); err == nil {
		t.Fatalf("copyRootFile wrote %s from outside the root", dst)
	}

	// An ancestor directory swapped for a link to a host directory.
	root2 := debianRoot(t, pem)
	o2, err := openOfflineRoot(root2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = o2.Close() })
	srcRel, err := o2.resolve("/usr/share/ca-certificates")
	if err != nil {
		t.Fatal(err)
	}
	srcDir, err := ResolveInRoot(root2, "/usr/share/ca-certificates")
	if err != nil {
		t.Fatal(err)
	}
	hostDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(hostDir, "mozilla"), 0o755)
	if err := os.WriteFile(filepath.Join(hostDir, "mozilla", "host.crt"), pem, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(srcDir); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(hostDir, srcDir); err != nil {
		t.Fatal(err)
	}
	if _, err := o2.readDir(srcRel); err == nil {
		t.Fatalf("readRootDir listed a host directory through a swapped ancestor symlink")
	}
	backup := t.TempDir()
	if err := o2.mirrorDir(srcRel, filepath.Join(backup, "m")); err == nil {
		t.Fatalf("mirrorRootDir copied a host directory through a swapped ancestor symlink")
	}
	if _, err := os.Stat(filepath.Join(backup, "m", "mozilla", "host.crt")); err == nil {
		t.Fatalf("mirrorRootDir copied a host file")
	}
}

// A staging directory left by an interrupted offline copy is never selected
// as the latest backup.
func TestOfflineBackup_InterruptedStagingNotSelected(t *testing.T) {
	pem := loadTestBundlePEM(t)
	home := offlineHome(t)
	root := debianRoot(t, pem)
	s, err := PlatformInRoot(root)
	closeOfflineAfter(t, s)
	if err != nil {
		t.Fatal(err)
	}
	created, err := BackupWithPath(s)
	if err != nil {
		t.Fatal(err)
	}
	stale := filepath.Join(filepath.Dir(created), offlinePartialPrefix+"stale")
	if err := os.MkdirAll(filepath.Join(stale, "mozilla"), 0o700); err != nil {
		t.Fatal(err)
	}
	latest, err := s.GetLatestBackup()
	if err != nil || latest != created {
		t.Fatalf("latest=%q err=%v, want %q", latest, err, created)
	}
	for _, e := range backupDirsIn(t, filepath.Dir(created)) {
		if strings.Contains(e, offlinePartialPrefix) {
			t.Fatalf("staging directory published: %s", e)
		}
	}
	_ = home
}

// Offline OpenSSL directory backups hash the mirrored tree on both sides.
func TestOfflineOpenSSLDir_SavedCopyHashMatchesLive(t *testing.T) {
	pem := loadTestBundlePEM(t)
	offlineHome(t)
	root := t.TempDir()
	writeFileInRoot(t, root, "/etc/ssl/certs/example.crt", pem)
	s, err := ForAppInRoot("openssl", root)
	closeOfflineAfter(t, s)
	if err != nil {
		t.Fatal(err)
	}
	live := offlineContentHash(t, s, "openssl")
	created, err := BackupWithPath(s)
	if err != nil {
		t.Fatal(err)
	}
	id := NewBackupIdentity("openssl", s.(Informer).GetInfo().Path)
	saved, _, err := BackupContentHash(s, id, created)
	if err != nil {
		t.Fatal(err)
	}
	if saved != live {
		t.Fatalf("saved %s != live %s", saved, live)
	}
}

// Replacing the offline root directory itself after the store is opened must
// not redirect reads: the store keeps using the directory it opened.
func TestOfflineRoot_ReplacedRootDirectoryStaysConfined(t *testing.T) {
	skipWithoutSymlinks(t)
	pem := loadTestBundlePEM(t)
	offlineHome(t)
	other, err := os.ReadFile(filepath.Join("..", "..", "testdata", "lots.crt"))
	if err != nil {
		t.Fatal(err)
	}

	parent := t.TempDir()
	root := filepath.Join(parent, "root")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	writeFileInRoot(t, root, "/etc/ssl/certs/ca-certificates.crt", pem)
	writeFileInRoot(t, root, "/usr/share/ca-certificates/mozilla/example.crt", pem)

	// The replacement holds a different bundle with more certificates.
	replacement := filepath.Join(t.TempDir(), "replacement")
	writeFileInRoot(t, replacement, "/etc/ssl/certs/ca-certificates.crt", other)
	writeFileInRoot(t, replacement, "/usr/share/ca-certificates/mozilla/example.crt", other)

	s, err := PlatformInRoot(root)
	closeOfflineAfter(t, s)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = CloseOfflineRoot(s) })
	before, err := s.List(nil)
	if err != nil || len(before) != 1 {
		t.Fatalf("List before replacement: len=%d err=%v, want 1", len(before), err)
	}

	// Move the opened root aside and put a symlink to the replacement in
	// its place, and also try replacing its ancestor.
	moved := filepath.Join(parent, "moved")
	if err := os.Rename(root, moved); err != nil {
		t.Skipf("cannot rename an open root directory: %v", err)
	}
	if err := os.Symlink(replacement, root); err != nil {
		t.Fatal(err)
	}

	after, err := s.List(nil)
	if err != nil {
		t.Fatalf("List after root replacement: %v", err)
	}
	if len(after) != 1 {
		t.Fatalf("List after root replacement returned %d certificates, want the 1 from the originally opened root", len(after))
	}
	created, err := BackupWithPath(s)
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(created, "mozilla", "example.crt"))
	if err != nil {
		t.Fatalf("backup missing mirrored certificate: %v", err)
	}
	if !bytes.Equal(got, pem) {
		t.Fatalf("backup after root replacement copied from the replacement directory")
	}

	// Replace the ancestor directory too.
	parent2 := filepath.Join(t.TempDir(), "p")
	if err := os.Rename(parent, parent2); err != nil {
		t.Skipf("cannot rename an open root ancestor: %v", err)
	}
	if err := os.Symlink(filepath.Dir(replacement), parent); err != nil {
		t.Fatal(err)
	}
	again, err := s.List(nil)
	if err != nil || len(again) != 1 {
		t.Fatalf("List after ancestor replacement: len=%d err=%v, want 1", len(again), err)
	}
}

// The offline root is opened once and validated through that handle, so a
// directory that replaced the original before opening is simply the root
// that was selected, and replacing the path after opening never redirects
// the store. On Windows an open directory handle prevents renaming the
// opened directory, which enforces the same guarantee.
func TestOfflineRoot_OpenedOnceAndRetained(t *testing.T) {
	pem := loadTestBundlePEM(t)
	offlineHome(t)
	other, err := os.ReadFile(filepath.Join("..", "..", "testdata", "lots.crt"))
	if err != nil {
		t.Fatal(err)
	}

	t.Run("replaced before opening", func(t *testing.T) {
		parent := t.TempDir()
		root := filepath.Join(parent, "root")
		writeFileInRoot(t, root, "/etc/ssl/certs/ca-certificates.crt", pem)
		replacement := filepath.Join(parent, "replacement")
		writeFileInRoot(t, replacement, "/etc/ssl/certs/ca-certificates.crt", other)
		if err := os.Rename(root, root+"-moved"); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(replacement, root); err != nil {
			t.Fatal(err)
		}
		s, err := PlatformInRoot(root)
		closeOfflineAfter(t, s)
		if err != nil {
			t.Fatal(err)
		}
		certs, err := s.List(nil)
		if err != nil || len(certs) != 5 {
			t.Fatalf("List: len=%d err=%v, want the 5 certificates of the directory present when opened", len(certs), err)
		}
	})

	for _, tc := range []struct {
		name    string
		symlink bool
	}{
		{"another directory in its place after opening", false},
		{"symlink to another root after opening", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.symlink {
				skipWithoutSymlinks(t)
			}
			parent := t.TempDir()
			root := filepath.Join(parent, "root")
			writeFileInRoot(t, root, "/etc/ssl/certs/ca-certificates.crt", pem)
			replacement := filepath.Join(parent, "replacement")
			writeFileInRoot(t, replacement, "/etc/ssl/certs/ca-certificates.crt", other)

			s, err := PlatformInRoot(root)
			closeOfflineAfter(t, s)
			if err != nil {
				t.Fatal(err)
			}
			moved := root + "-moved"
			if err := os.Rename(root, moved); err != nil {
				if runtime.GOOS == "windows" {
					// The open handle prevents replacing the directory.
					return
				}
				t.Fatal(err)
			}
			if tc.symlink {
				if err := os.Symlink(replacement, root); err != nil {
					t.Fatal(err)
				}
			} else if err := os.Rename(replacement, root); err != nil {
				t.Fatal(err)
			}
			certs, err := s.List(nil)
			if err != nil {
				t.Fatalf("List after replacement: %v", err)
			}
			if len(certs) != 1 {
				t.Fatalf("List after replacement returned %d certificates, want the 1 from the originally opened root", len(certs))
			}
		})
	}
}

// A DER certificate in a copied directory is counted on both the live and
// the saved side, so identical trees hash the same.
func TestOfflineDirectory_DERCertificateHashesMatch(t *testing.T) {
	pem := loadTestBundlePEM(t)
	der, err := os.ReadFile(filepath.Join("..", "..", "testdata", "example.der"))
	if err != nil {
		t.Fatal(err)
	}
	offlineHome(t)

	check := func(t *testing.T, s Store, app string) {
		t.Helper()
		id := NewBackupIdentity(app, s.(Informer).GetInfo().Path)
		live, n, err := StoreContentHash(s, id)
		if err != nil {
			t.Fatal(err)
		}
		if n < 2 {
			t.Fatalf("live hash covers %d certificates, want the PEM and the DER certificate", n)
		}
		created, err := BackupWithPath(s)
		if err != nil {
			t.Fatal(err)
		}
		saved, sn, err := BackupContentHash(s, id, created)
		if err != nil {
			t.Fatal(err)
		}
		if saved != live || sn != n {
			t.Fatalf("saved copy hash %s (%d) differs from live tree hash %s (%d)", saved, sn, live, n)
		}
	}

	t.Run("linux source directory", func(t *testing.T) {
		root := debianRoot(t, pem)
		writeFileInRoot(t, root, "/usr/share/ca-certificates/mozilla/der.crt", der)
		s, err := PlatformInRoot(root)
		closeOfflineAfter(t, s)
		if err != nil {
			t.Fatal(err)
		}
		check(t, s, "linux")
	})
	t.Run("openssl cert directory", func(t *testing.T) {
		root := t.TempDir()
		writeFileInRoot(t, root, "/etc/ssl/certs/example.pem", pem)
		writeFileInRoot(t, root, "/etc/ssl/certs/der.crt", der)
		s, err := ForAppInRoot("openssl", root)
		closeOfflineAfter(t, s)
		if err != nil {
			t.Fatal(err)
		}
		check(t, s, "openssl")
	})
}

// A guest "source" entry in an offline OpenSSL cert directory, including a
// symlink, is copied store data. The ownership check must not read it as a
// provenance record.
func TestOfflineOpenSSLDir_GuestSourceEntryIsNotProvenance(t *testing.T) {
	pem := loadTestBundlePEM(t)
	offlineHome(t)
	outside := filepath.Join(t.TempDir(), "outside-source")
	if err := os.WriteFile(outside, []byte("/somewhere/else\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	root := t.TempDir()
	writeFileInRoot(t, root, "/etc/ssl/certs/example.crt", pem)
	src := filepath.Join(root, "etc", "ssl", "certs", "source")
	if runtime.GOOS == "windows" {
		if err := os.WriteFile(src, []byte("/somewhere/else\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	} else if err := os.Symlink(outside, src); err != nil {
		t.Fatal(err)
	}
	s, err := ForAppInRoot("openssl", root)
	closeOfflineAfter(t, s)
	if err != nil {
		t.Fatal(err)
	}
	created, err := BackupWithPath(s)
	if err != nil {
		t.Fatal(err)
	}
	id := NewBackupIdentity("openssl", s.(Informer).GetInfo().Path)
	live, n, err := StoreContentHash(s, id)
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteBackupManifest(created, NewBackupManifest(id, live, n)); err != nil {
		t.Fatal(err)
	}
	entries, err := scanBackupDir(filepath.Dir(created))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("scanned %d backups, want 1", len(entries))
	}
	if rec := sourceRecordFor(created, id); rec != recordNone {
		t.Fatalf("guest source entry read as provenance record %v, want recordNone", rec)
	}
	if !entries[0].owned(id) {
		t.Fatalf("offline OpenSSL directory backup with a guest source entry is not owned")
	}

	// An offline PEM bundle backup keeps its own source record.
	root2 := t.TempDir()
	writeFileInRoot(t, root2, "/etc/ssl/certs/ca-certificates.crt", pem)
	s2, err := ForAppInRoot("openssl", root2)
	closeOfflineAfter(t, s2)
	if err != nil {
		t.Fatal(err)
	}
	c2, err := BackupWithPath(s2)
	if err != nil {
		t.Fatal(err)
	}
	id2 := NewBackupIdentity("openssl", s2.(Informer).GetInfo().Path)
	if rec := sourceRecordFor(c2, id2); rec != recordAgrees {
		t.Fatalf("offline PEM backup source record %v, want recordAgrees", rec)
	}
}

// Guest files named ca-bundle.pem and source in an offline OpenSSL cert
// directory do not make the mirror a bundle backup: only the marker written
// beside a bundle backup does.
func TestOfflineOpenSSLDir_GuestBundleNamesAreNotProvenance(t *testing.T) {
	pem := loadTestBundlePEM(t)
	offlineHome(t)
	root := t.TempDir()
	writeFileInRoot(t, root, "/etc/ssl/certs/example.crt", pem)
	writeFileInRoot(t, root, "/etc/ssl/certs/ca-bundle.pem", pem)
	writeFileInRoot(t, root, "/etc/ssl/certs/source", []byte("/somewhere/else\n"))
	s, err := ForAppInRoot("openssl", root)
	closeOfflineAfter(t, s)
	if err != nil {
		t.Fatal(err)
	}
	created, err := BackupWithPath(s)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(offlineBundleMarkerPath(created)); !os.IsNotExist(err) {
		t.Fatalf("directory mirror has a bundle marker: %v", err)
	}
	id := NewBackupIdentity("openssl", s.(Informer).GetInfo().Path)
	if rec := sourceRecordFor(created, id); rec != recordNone {
		t.Fatalf("guest source file read as provenance record %v, want recordNone", rec)
	}
}

// A host whose home directory is named roots is not an offline namespace.
func TestOfflineBackupPath_HomeNamedRootsIsNotOffline(t *testing.T) {
	home := filepath.Join(t.TempDir(), "roots")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	parent := primaryBackupParent(home)
	host := filepath.Join(parent, "openssl", "trustprune-backup-20261220T000000Z")
	if isOfflineBackupPath(host) {
		t.Fatalf("host backup %s treated as offline because HOME is named roots", host)
	}
	offline := filepath.Join(parent, "roots", "0123456789abcdef", "openssl", "trustprune-backup-20261220T000000Z")
	if !isOfflineBackupPath(offline) {
		t.Fatalf("offline backup %s not recognized", offline)
	}
	// The host ownership check still reads the source record.
	if err := os.MkdirAll(host, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(host, "source"), []byte("/somewhere/else\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	id := NewBackupIdentity("openssl", filepath.Join(home, "bundle.pem"))
	if rec := sourceRecordFor(host, id); rec != recordDisagrees {
		t.Fatalf("host backup source record %v, want recordDisagrees", rec)
	}
}

// The offline manifest identity does not resolve the store path through host
// symlinks.
func TestOfflineBackupIdentity_DoesNotResolveHostSymlinks(t *testing.T) {
	skipWithoutSymlinks(t)
	real := t.TempDir()
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(link, "etc", "ssl", "certs", "ca-certificates.crt")
	got := NewOfflineBackupIdentity("linux", p)
	if got.Path != filepath.Clean(p) {
		t.Fatalf("offline identity path %q, want %q", got.Path, filepath.Clean(p))
	}
	if host := NewBackupIdentity("linux", p); host.Path == got.Path {
		t.Skip("host canonicalization did not resolve the symlink here")
	}
}

// A cert directory link to a certificate elsewhere in the root is saved as
// the target's bytes, and a change to that target changes the hash.
func TestOfflineOpenSSLDir_LinkOutsideDirectoryIsSaved(t *testing.T) {
	skipWithoutSymlinks(t)
	pem := loadTestBundlePEM(t)
	other, err := os.ReadFile(filepath.Join("..", "..", "testdata", "localcert.pem"))
	if err != nil {
		t.Fatal(err)
	}
	offlineHome(t)
	root := t.TempDir()
	writeFileInRoot(t, root, "/etc/ssl/certs/example.crt", pem)
	target := writeFileInRoot(t, root, "/usr/local/share/ca/linked.crt", pem)
	if err := os.Symlink("/usr/local/share/ca/linked.crt", filepath.Join(root, "etc", "ssl", "certs", "linked.pem")); err != nil {
		t.Fatal(err)
	}
	s, err := ForAppInRoot("openssl", root)
	closeOfflineAfter(t, s)
	if err != nil {
		t.Fatal(err)
	}
	listed, err := s.List(nil)
	if err != nil || len(listed) != 2 {
		t.Fatalf("List: len=%d err=%v, want 2", len(listed), err)
	}
	id := NewBackupIdentity("openssl", s.(Informer).GetInfo().Path)
	before := offlineContentHash(t, s, "openssl")
	created, err := BackupWithPath(s)
	if err != nil {
		t.Fatal(err)
	}
	saved := filepath.Join(created, "linked.pem")
	st, err := os.Lstat(saved)
	if err != nil {
		t.Fatal(err)
	}
	if !st.Mode().IsRegular() {
		t.Fatalf("linked.pem saved as %v, want the target's bytes as a regular file", st.Mode())
	}
	got, err := os.ReadFile(saved) //nolint:gosec // a temp test backup
	if err != nil || !bytes.Equal(got, pem) {
		t.Fatalf("saved linked.pem differs from the target: %v", err)
	}
	savedHash, _, err := BackupContentHash(s, id, created)
	if err != nil || savedHash != before {
		t.Fatalf("saved hash %s err=%v, live %s", savedHash, err, before)
	}

	if err := os.WriteFile(target, other, 0o600); err != nil {
		t.Fatal(err)
	}
	if after := offlineContentHash(t, s, "openssl"); after == before {
		t.Fatalf("changing the linked certificate outside the directory did not change the hash")
	}
}

// Removing an offline bundle backup removes its marker, and a new backup
// never takes a name whose marker or manifest is still left.
func TestOfflineBackup_MarkerCleanedAndNameNotReused(t *testing.T) {
	pem := loadTestBundlePEM(t)
	offlineHome(t)
	orig := backupNow
	fixed := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	backupNow = func() time.Time { return fixed }
	t.Cleanup(func() { backupNow = orig })

	root := t.TempDir()
	writeFileInRoot(t, root, "/etc/ssl/certs/ca-certificates.crt", pem)
	s, err := ForAppInRoot("openssl", root)
	closeOfflineAfter(t, s)
	if err != nil {
		t.Fatal(err)
	}
	created, err := BackupWithPath(s)
	if err != nil {
		t.Fatal(err)
	}
	if !offlineBundleBackup(created) {
		t.Fatalf("bundle backup %s has no marker", created)
	}
	id := NewBackupIdentity("openssl", s.(Informer).GetInfo().Path)
	if err := WriteBackupManifest(created, NewBackupManifest(id, mustHash(t, s, id), 1)); err != nil {
		t.Fatal(err)
	}
	entries, err := scanBackupDir(filepath.Dir(created))
	if err != nil || len(entries) != 1 {
		t.Fatalf("scan: %d entries err=%v", len(entries), err)
	}
	removed, err := removeBackup(entries[0], id)
	if err != nil || !removed {
		t.Fatalf("removeBackup: removed=%v err=%v", removed, err)
	}
	if _, err := os.Lstat(offlineBundleMarkerPath(created)); !os.IsNotExist(err) {
		t.Fatalf("bundle marker left after removal: %v", err)
	}
	// With the clock unchanged, the freed name is available again.
	again, err := BackupWithPath(s)
	if err != nil {
		t.Fatal(err)
	}
	if again != created {
		t.Fatalf("after cleanup the freed name was not reused: %s vs %s", again, created)
	}

	// A stray marker or manifest left under a pruned name keeps that name
	// occupied, so a new directory backup cannot inherit it.
	dirRoot := t.TempDir()
	writeFileInRoot(t, dirRoot, "/etc/ssl/certs/example.crt", pem)
	ds, err := ForAppInRoot("openssl", dirRoot)
	closeOfflineAfter(t, ds)
	if err != nil {
		t.Fatal(err)
	}
	for _, suffix := range []string{offlineBundleMarkerSuffix, backupManifestSidecarSuffix} {
		dcreated, err := BackupWithPath(ds)
		if err != nil {
			t.Fatal(err)
		}
		dparent := filepath.Dir(dcreated)
		if err := os.RemoveAll(dcreated); err != nil {
			t.Fatal(err)
		}
		_ = os.Remove(dirManifestPath(dcreated))
		leftover := filepath.Join(dparent, "."+filepath.Base(dcreated)+suffix)
		if err := os.WriteFile(leftover, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		next, err := BackupWithPath(ds)
		if err != nil {
			t.Fatal(err)
		}
		if next == dcreated {
			t.Fatalf("new backup reused name %s with a leftover %s", dcreated, suffix)
		}
		if offlineBundleBackup(next) {
			t.Fatalf("new directory backup %s is marked as a bundle backup", next)
		}
		did := NewBackupIdentity("openssl", ds.(Informer).GetInfo().Path)
		if rec := sourceRecordFor(next, did); rec != recordNone {
			t.Fatalf("new directory backup source record %v, want recordNone", rec)
		}
		_ = os.Remove(leftover)
		_ = os.RemoveAll(next)
		_ = os.Remove(dirManifestPath(next))
	}
}

func mustHash(t *testing.T, s Store, id BackupIdentity) string {
	t.Helper()
	h, _, err := StoreContentHash(s, id)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// The bundle marker is removed while the backup directory still holds the
// name, and a marker belonging to a newer backup that took the name is never
// removed by a removal of the earlier backup.
func TestOfflineBackup_MarkerRemovedBeforeDirectory(t *testing.T) {
	pem := loadTestBundlePEM(t)
	offlineHome(t)
	orig := backupNow
	fixed := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	backupNow = func() time.Time { return fixed }
	t.Cleanup(func() { backupNow = orig })

	root := t.TempDir()
	writeFileInRoot(t, root, "/etc/ssl/certs/ca-certificates.crt", pem)
	s, err := ForAppInRoot("openssl", root)
	closeOfflineAfter(t, s)
	if err != nil {
		t.Fatal(err)
	}
	id := NewBackupIdentity("openssl", s.(Informer).GetInfo().Path)
	backup := func() (string, backupEntry) {
		t.Helper()
		created, err := BackupWithPath(s)
		if err != nil {
			t.Fatal(err)
		}
		if !offlineBundleBackup(created) {
			t.Fatalf("bundle backup %s has no marker", created)
		}
		if err := WriteBackupManifest(created, NewBackupManifest(id, mustHash(t, s, id), 1)); err != nil {
			t.Fatal(err)
		}
		entries, err := scanBackupDir(filepath.Dir(created))
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			if e.path == created {
				return created, e
			}
		}
		t.Fatalf("backup %s not scanned", created)
		return "", backupEntry{}
	}

	_, entry := backup()
	called := false
	beforeRemoveBackupDir = func(p string) {
		called = true
		if _, err := os.Lstat(p); err != nil {
			t.Errorf("backup directory %s already removed before its marker was: %v", p, err)
		}
		if _, err := os.Lstat(offlineBundleMarkerPath(p)); !os.IsNotExist(err) {
			t.Errorf("marker of %s still present before the directory is removed: %v", p, err)
		}
	}
	t.Cleanup(func() { beforeRemoveBackupDir = nil })
	removed, err := removeBackup(entry, id)
	beforeRemoveBackupDir = nil
	if err != nil || !removed || !called {
		t.Fatalf("removeBackup: removed=%v err=%v hook called=%v", removed, err, called)
	}

	// An entry scanned earlier whose directory another run already removed,
	// after which a newer bundle backup took the same name.
	stalePath, stale := backup()
	if removed, err := removeBackup(stale, id); err != nil || !removed {
		t.Fatalf("removeBackup: removed=%v err=%v", removed, err)
	}
	newer, _ := backup()
	if newer != stalePath {
		t.Fatalf("newer backup %s did not reuse %s", newer, stalePath)
	}
	// The stale removal runs again (another cleanup that scanned the old
	// entry). Its directory is gone and the name now belongs to newer.
	_, _ = removeBackup(stale, id)
	if !offlineBundleBackup(newer) {
		t.Fatalf("removal of the earlier backup deleted the newer backup's marker")
	}
	if _, err := os.Lstat(newer); err != nil {
		t.Fatalf("newer backup removed: %v", err)
	}
}

// Two publishers that pick the same name at the same time never both take
// it, and a publisher never replaces an existing empty directory backup.
func TestOfflineBackup_ConcurrentPublishersReserveNames(t *testing.T) {
	offlineHome(t)
	orig := backupNow
	fixed := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	backupNow = func() time.Time { return fixed }
	t.Cleanup(func() { backupNow = orig })

	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "etc/ssl/certs"), 0o755); err != nil {
		t.Fatal(err)
	}
	s, err := ForAppInRoot("openssl", root)
	closeOfflineAfter(t, s)
	if err != nil {
		t.Fatal(err)
	}
	first, err := BackupWithPath(s)
	if err != nil {
		t.Fatal(err)
	}
	parent := filepath.Dir(first)

	// An existing empty directory backup at the next name, without sidecars.
	empty := filepath.Join(parent, backupDirName(fixed, 2))
	if err := os.Mkdir(empty, 0o755); err != nil {
		t.Fatal(err)
	}

	const n = 8
	// Hold every publisher after it reserved a name until all have tried,
	// so they race for the same names.
	var mu sync.Mutex
	arrived := 0
	release := make(chan struct{})
	beforeOfflineBackupRename = func(string) {
		mu.Lock()
		arrived++
		if arrived == n {
			close(release)
		}
		mu.Unlock()
		select {
		case <-release:
		case <-time.After(5 * time.Second):
		}
	}
	t.Cleanup(func() { beforeOfflineBackupRename = nil })

	paths := make([]string, n)
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			// Call publication directly: BackupWithPath serializes calls
			// within one process, and the race is between processes.
			// An empty certificate-directory backup: on Linux, renaming an
			// empty staging directory over another empty directory replaces
			// it, so a lost race would go unnoticed by the rename itself.
			paths[i], errs[i] = publishOfflineBackupPath(parent, func(string) error { return nil })
		}(i)
	}
	wg.Wait()
	beforeOfflineBackupRename = nil

	seen := map[string]int{}
	for i := 0; i < n; i++ {
		if errs[i] != nil {
			t.Fatalf("publisher %d: %v", i, errs[i])
		}
		if paths[i] == empty || paths[i] == first {
			t.Fatalf("publisher %d took an existing backup name %s", i, paths[i])
		}
		seen[paths[i]]++
		if id, _ := readOfflineBackupID(paths[i]); id == "" {
			t.Errorf("backup %s has no id sidecar", paths[i])
		}
	}
	for p, c := range seen {
		if c != 1 {
			t.Errorf("backup name %s published %d times", p, c)
		}
	}
	if ents, err := os.ReadDir(empty); err != nil || len(ents) != 0 {
		t.Errorf("existing empty directory %s was replaced: %v %v", empty, ents, err)
	}
}

// A nested alias to a regular file outside its own subdirectory is saved
// the way it is hashed, so the saved backup hash matches the live hash.
func TestOfflineOpenSSLDir_NestedAliasSavedAsHashed(t *testing.T) {
	skipWithoutSymlinks(t)
	pem := loadTestBundlePEM(t)
	offlineHome(t)
	root := t.TempDir()
	writeFileInRoot(t, root, "/etc/ssl/certs/example.crt", pem)
	if err := os.MkdirAll(filepath.Join(root, "etc", "ssl", "certs", "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../example.crt", filepath.Join(root, "etc", "ssl", "certs", "sub", "alias.pem")); err != nil {
		t.Fatal(err)
	}
	s, err := ForAppInRoot("openssl", root)
	closeOfflineAfter(t, s)
	if err != nil {
		t.Fatal(err)
	}
	id := NewBackupIdentity("openssl", s.(Informer).GetInfo().Path)
	live := offlineContentHash(t, s, "openssl")
	created, err := BackupWithPath(s)
	if err != nil {
		t.Fatal(err)
	}
	st, err := os.Lstat(filepath.Join(created, "sub", "alias.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if !st.Mode().IsRegular() {
		t.Errorf("sub/alias.pem saved as %v, want the target's bytes as a regular file", st.Mode())
	}
	saved, _, err := BackupContentHash(s, id, created)
	if err != nil || saved != live {
		t.Fatalf("saved hash %s err=%v, live hash %s", saved, err, live)
	}
}

// A listed entry that links outside the cert directory and then back to a
// certificate inside it is saved as that certificate's bytes, so changing
// the outside hop to another certificate changes the backup hash.
func TestOfflineOpenSSLDir_LinkOutAndBackIsSaved(t *testing.T) {
	skipWithoutSymlinks(t)
	pem := loadTestBundlePEM(t)
	other, err := os.ReadFile(filepath.Join("..", "..", "testdata", "localcert.pem"))
	if err != nil {
		t.Fatal(err)
	}
	offlineHome(t)
	root := t.TempDir()
	writeFileInRoot(t, root, "/etc/ssl/certs/one.crt", pem)
	writeFileInRoot(t, root, "/etc/ssl/certs/two.crt", other)
	if err := os.MkdirAll(filepath.Join(root, "outside"), 0o755); err != nil {
		t.Fatal(err)
	}
	hop := filepath.Join(root, "outside", "hop.crt")
	if err := os.Symlink("../etc/ssl/certs/one.crt", hop); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/outside/hop.crt", filepath.Join(root, "etc", "ssl", "certs", "alias.crt")); err != nil {
		t.Fatal(err)
	}
	s, err := ForAppInRoot("openssl", root)
	closeOfflineAfter(t, s)
	if err != nil {
		t.Fatal(err)
	}
	id := NewBackupIdentity("openssl", s.(Informer).GetInfo().Path)
	before := offlineContentHash(t, s, "openssl")
	created, err := BackupWithPath(s)
	if err != nil {
		t.Fatal(err)
	}
	st, err := os.Lstat(filepath.Join(created, "alias.crt"))
	if err != nil {
		t.Fatal(err)
	}
	if !st.Mode().IsRegular() {
		t.Errorf("alias.crt saved as %v, want the resolved certificate's bytes", st.Mode())
	}
	saved, _, err := BackupContentHash(s, id, created)
	if err != nil || saved != before {
		t.Fatalf("saved hash %s err=%v, live hash %s", saved, err, before)
	}
	if err := os.Remove(hop); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../etc/ssl/certs/two.crt", hop); err != nil {
		t.Fatal(err)
	}
	if after := offlineContentHash(t, s, "openssl"); after == before {
		t.Fatalf("changing the outside hop to another certificate did not change the hash")
	}
}

// Host PEM restore refuses an offline certificate directory backup, even
// when the guest directory holds ca-bundle.pem and a source entry naming
// the host bundle. An offline PEM bundle backup can still be restored.
func TestHostOpenSSLRestore_RefusesOfflineDirMirror(t *testing.T) {
	pem := loadTestBundlePEM(t)
	offlineHome(t)
	root := t.TempDir()
	writeFileInRoot(t, root, "/etc/ssl/certs/ca-bundle.pem", pem)
	hostBundle := filepath.Join(t.TempDir(), "ca-bundle.pem")
	if err := os.WriteFile(hostBundle, pem, 0o600); err != nil {
		t.Fatal(err)
	}
	writeFileInRoot(t, root, "/etc/ssl/certs/source", []byte(hostBundle+"\n"))
	s, err := ForAppInRoot("openssl", root)
	closeOfflineAfter(t, s)
	if err != nil {
		t.Fatal(err)
	}
	mirror, err := BackupWithPath(s)
	if err != nil {
		t.Fatal(err)
	}
	host, err := OpenSSLBundleAt(hostBundle)
	if err != nil {
		t.Fatal(err)
	}
	if err := host.Restore(mirror); err == nil || !strings.Contains(err.Error(), "offline certificate directory backup") {
		t.Fatalf("Restore from offline directory mirror: err=%v, want refusal", err)
	}
	if err := host.Restore(filepath.Join(mirror, opensslBackupFilename)); err == nil || !strings.Contains(err.Error(), "offline certificate directory backup") {
		t.Fatalf("Restore from file inside offline directory mirror: err=%v, want refusal", err)
	}

	bundleRoot := t.TempDir()
	writeFileInRoot(t, bundleRoot, "/etc/ssl/certs/ca-certificates.crt", pem)
	bs, err := ForAppInRoot("openssl", bundleRoot)
	closeOfflineAfter(t, bs)
	if err != nil {
		t.Fatal(err)
	}
	bundleBackup, err := BackupWithPath(bs)
	if err != nil {
		t.Fatal(err)
	}
	if !offlineBundleBackup(bundleBackup) {
		t.Fatalf("offline bundle backup %s has no marker", bundleBackup)
	}
	if err := checkNotOfflineDirMirror(bundleBackup); err != nil {
		t.Fatalf("offline bundle backup refused: %v", err)
	}
}

// An alias inside the cert directory stays a symlink in the backup, while
// an alias that leaves the directory and comes back is saved as bytes.
func TestOfflineOpenSSLDir_InDirectoryAliasStaysSymlink(t *testing.T) {
	skipWithoutSymlinks(t)
	pem := loadTestBundlePEM(t)
	offlineHome(t)
	root := t.TempDir()
	writeFileInRoot(t, root, "/etc/ssl/certs/example.crt", pem)
	certs := filepath.Join(root, "etc", "ssl", "certs")
	if err := os.Symlink("example.crt", filepath.Join(certs, "alias.pem")); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "outside"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../etc/ssl/certs/example.crt", filepath.Join(root, "outside", "hop.crt")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../../../outside/hop.crt", filepath.Join(certs, "back.crt")); err != nil {
		t.Fatal(err)
	}
	s, err := ForAppInRoot("openssl", root)
	closeOfflineAfter(t, s)
	if err != nil {
		t.Fatal(err)
	}
	id := NewBackupIdentity("openssl", s.(Informer).GetInfo().Path)
	live := offlineContentHash(t, s, "openssl")
	created, err := BackupWithPath(s)
	if err != nil {
		t.Fatal(err)
	}
	st, err := os.Lstat(filepath.Join(created, "alias.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode()&os.ModeSymlink == 0 {
		t.Errorf("alias.pem saved as %v, want a symlink", st.Mode())
	}
	st, err = os.Lstat(filepath.Join(created, "back.crt"))
	if err != nil {
		t.Fatal(err)
	}
	if !st.Mode().IsRegular() {
		t.Errorf("back.crt saved as %v, want the resolved certificate's bytes", st.Mode())
	}
	saved, _, err := BackupContentHash(s, id, created)
	if err != nil || saved != live {
		t.Fatalf("saved hash %s err=%v, live hash %s", saved, err, live)
	}
}

// A symlink loop is not a dangling link, so backing up fails instead of
// saving the link where the resolved bytes might belong.
func TestOfflineOpenSSLDir_SymlinkLoopFailsBackup(t *testing.T) {
	skipWithoutSymlinks(t)
	pem := loadTestBundlePEM(t)
	offlineHome(t)
	root := t.TempDir()
	writeFileInRoot(t, root, "/etc/ssl/certs/example.crt", pem)
	certs := filepath.Join(root, "etc", "ssl", "certs")
	if err := os.Symlink("loop-b.crt", filepath.Join(certs, "loop-a.crt")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("loop-a.crt", filepath.Join(certs, "loop-b.crt")); err != nil {
		t.Fatal(err)
	}
	s, err := ForAppInRoot("openssl", root)
	closeOfflineAfter(t, s)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := BackupWithPath(s); err == nil || !strings.Contains(err.Error(), "too many symlink hops") {
		t.Fatalf("Backup with a symlink loop: err=%v, want too many symlink hops", err)
	}
}

// Host OpenSSL restore refuses paths inside an offline certificate
// directory backup: a file in a subdirectory, and a symlink alias outside
// the offline namespace. Host directory restore refuses the mirror too.
func TestHostOpenSSLRestore_RefusesNestedAndAliasedOfflineMirror(t *testing.T) {
	pem := loadTestBundlePEM(t)
	offlineHome(t)
	root := t.TempDir()
	writeFileInRoot(t, root, "/etc/ssl/certs/example.crt", pem)
	s, err := ForAppInRoot("openssl", root)
	closeOfflineAfter(t, s)
	if err != nil {
		t.Fatal(err)
	}
	mirror, err := BackupWithPath(s)
	if err != nil {
		t.Fatal(err)
	}
	sub := filepath.Join(mirror, "sub")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	leaf := filepath.Join(sub, "leaf.pem")
	if err := os.WriteFile(leaf, pem, 0o600); err != nil {
		t.Fatal(err)
	}
	hostBundle := filepath.Join(t.TempDir(), "ca-bundle.pem")
	if err := os.WriteFile(hostBundle, pem, 0o600); err != nil {
		t.Fatal(err)
	}
	host, err := OpenSSLBundleAt(hostBundle)
	if err != nil {
		t.Fatal(err)
	}
	const refused = "offline certificate directory backup"
	if err := host.Restore(leaf); err == nil || !strings.Contains(err.Error(), refused) {
		t.Errorf("Restore from nested file: err=%v, want refusal", err)
	}
	if runtime.GOOS != "windows" {
		alias := filepath.Join(t.TempDir(), "alias-backup")
		if err := os.Symlink(mirror, alias); err != nil {
			t.Fatal(err)
		}
		if err := host.Restore(alias); err == nil || !strings.Contains(err.Error(), refused) {
			t.Errorf("Restore from symlink alias: err=%v, want refusal", err)
		}
		fileAlias := filepath.Join(t.TempDir(), "alias.pem")
		if err := os.Symlink(leaf, fileAlias); err != nil {
			t.Fatal(err)
		}
		if err := host.Restore(fileAlias); err == nil || !strings.Contains(err.Error(), refused) {
			t.Errorf("Restore from symlink alias to nested file: err=%v, want refusal", err)
		}
	}

	// A normal host PEM backup file still restores.
	if err := host.Restore(hostBundle); err != nil {
		t.Errorf("Restore from a plain PEM file: %v", err)
	}

	hostDir := filepath.Join(t.TempDir(), "certs")
	if err := os.Mkdir(hostDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(hostDir, "keep.crt"), pem, 0o600); err != nil {
		t.Fatal(err)
	}
	dirStore := opensslStore{path: hostDir}
	if err := dirStore.Restore(mirror); err == nil || !strings.Contains(err.Error(), refused) {
		t.Errorf("directory Restore from offline directory mirror: err=%v, want refusal", err)
	}
	if _, err := os.Lstat(filepath.Join(hostDir, "keep.crt")); err != nil {
		t.Errorf("host cert directory changed: %v", err)
	}
}

// With HOME reached through a symlink, as /var -> /private/var on macOS,
// host OpenSSL restore still recognizes symlink aliases of an offline
// certificate directory backup and of a file inside it.
func TestHostOpenSSLRestore_SymlinkedHomeRefusesAliasedOfflineMirror(t *testing.T) {
	skipWithoutSymlinks(t)
	pem := loadTestBundlePEM(t)
	realHome := t.TempDir()
	home := filepath.Join(t.TempDir(), "home")
	if err := os.Symlink(realHome, home); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	SetDryRun(false)

	root := t.TempDir()
	writeFileInRoot(t, root, "/etc/ssl/certs/example.crt", pem)
	s, err := ForAppInRoot("openssl", root)
	closeOfflineAfter(t, s)
	if err != nil {
		t.Fatal(err)
	}
	mirror, err := BackupWithPath(s)
	if err != nil {
		t.Fatal(err)
	}
	sub := filepath.Join(mirror, "sub")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	leaf := filepath.Join(sub, "leaf.pem")
	if err := os.WriteFile(leaf, pem, 0o600); err != nil {
		t.Fatal(err)
	}
	hostBundle := filepath.Join(t.TempDir(), "ca-bundle.pem")
	if err := os.WriteFile(hostBundle, pem, 0o600); err != nil {
		t.Fatal(err)
	}
	host, err := OpenSSLBundleAt(hostBundle)
	if err != nil {
		t.Fatal(err)
	}
	const refused = "offline certificate directory backup"
	alias := filepath.Join(t.TempDir(), "alias-backup")
	if err := os.Symlink(mirror, alias); err != nil {
		t.Fatal(err)
	}
	if err := host.Restore(alias); err == nil || !strings.Contains(err.Error(), refused) {
		t.Errorf("Restore from symlink alias: err=%v, want refusal", err)
	}
	fileAlias := filepath.Join(t.TempDir(), "alias.pem")
	if err := os.Symlink(leaf, fileAlias); err != nil {
		t.Fatal(err)
	}
	if err := host.Restore(fileAlias); err == nil || !strings.Contains(err.Error(), refused) {
		t.Errorf("Restore from symlink alias to nested file: err=%v, want refusal", err)
	}
	if err := host.Restore(leaf); err == nil || !strings.Contains(err.Error(), refused) {
		t.Errorf("Restore from nested file: err=%v, want refusal", err)
	}
	if err := host.Restore(mirror); err == nil || !strings.Contains(err.Error(), refused) {
		t.Errorf("Restore from offline directory mirror: err=%v, want refusal", err)
	}

	// A marked offline PEM bundle backup is still not refused by this check.
	bundleRoot := t.TempDir()
	writeFileInRoot(t, bundleRoot, "/etc/ssl/certs/ca-certificates.crt", pem)
	bs, err := ForAppInRoot("openssl", bundleRoot)
	closeOfflineAfter(t, bs)
	if err != nil {
		t.Fatal(err)
	}
	bundleBackup, err := BackupWithPath(bs)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkNotOfflineDirMirror(bundleBackup); err != nil {
		t.Errorf("offline bundle backup refused: %v", err)
	}
	bundleAlias := filepath.Join(t.TempDir(), "bundle-alias")
	if err := os.Symlink(bundleBackup, bundleAlias); err != nil {
		t.Fatal(err)
	}
	if err := checkNotOfflineDirMirror(bundleAlias); err != nil {
		t.Errorf("symlink alias of offline bundle backup refused: %v", err)
	}
}
