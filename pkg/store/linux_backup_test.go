// Copyright 2018 Adam Shannon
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

//go:build linux
// +build linux

package store

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/adamdecaf/trustprune/pkg/allowlist"
	"github.com/adamdecaf/trustprune/pkg/certutil"
)

// linuxTestStore builds a linuxStore whose CA paths and backup destination
// all live under t.TempDir(). HOME is pointed at a separate temp dir so
// backups land in $HOME/.trustprune/linux/... rather than the real home.
//
// Restore always runs rebundleCerts, which escalates via sudo (or su) unless
// the process is already root. Tests install a PATH-shadowing passthrough
// sudo so `sudo /bin/true` succeeds without touching the host (this
// environment's real sudo requires a password).
func linuxTestStore(t *testing.T) linuxStore {
	t.Helper()

	caRoot := t.TempDir()
	caDir := filepath.Join(caRoot, "ca")
	caAdd := filepath.Join(caRoot, "add")
	caAll := filepath.Join(caRoot, "all.pem")
	if err := os.MkdirAll(caDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(caAdd, 0755); err != nil {
		t.Fatal(err)
	}

	home := t.TempDir()
	t.Setenv("HOME", home)
	installPassthroughSudo(t)

	example, err := os.ReadFile(filepath.Join("..", "..", "testdata", "example.crt"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(caDir, "example.crt"), example, 0644); err != nil {
		t.Fatal(err)
	}
	extra := []byte("extra-ca-file-for-backup-tests\n")
	if err := os.WriteFile(filepath.Join(caDir, "extra.crt"), extra, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(caAll, example, 0644); err != nil {
		t.Fatal(err)
	}

	s := linuxStore{
		ca: cadir{
			add:     caAdd,
			dir:     caDir,
			all:     caAll,
			refresh: "/bin/true",
		},
	}
	refuseSystemCAPaths(t, s)
	return s
}

func installPassthroughSudo(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	script := filepath.Join(dir, "sudo")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nexec \"$@\"\n"), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func refuseSystemCAPaths(t *testing.T, s linuxStore) {
	t.Helper()
	for _, p := range []string{s.ca.dir, s.ca.add, s.ca.all, s.ca.blocklist} {
		if p == "" {
			continue
		}
		cleaned := filepath.Clean(p)
		if strings.HasPrefix(cleaned, "/etc/") || strings.HasPrefix(cleaned, "/usr/") {
			t.Fatalf("refusing to run against system CA path %s", p)
		}
	}
}

func snapshotDir(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	out := make(map[string][]byte)
	err := filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		out[rel] = b
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func assertDirSnapshotEqual(t *testing.T, gotDir string, want map[string][]byte) {
	t.Helper()
	got := snapshotDir(t, gotDir)
	if len(got) != len(want) {
		t.Errorf("file count: got %d want %d", len(got), len(want))
	}
	for name, wantb := range want {
		gotb, ok := got[name]
		if !ok {
			t.Errorf("missing file %s", name)
			continue
		}
		if !bytes.Equal(gotb, wantb) {
			t.Errorf("file %s: content mismatch", name)
		}
	}
	for name := range got {
		if _, ok := want[name]; !ok {
			t.Errorf("unexpected file %s", name)
		}
	}
}

func TestBackupProducesCompleteCopy(t *testing.T) {
	s := linuxTestStore(t)
	want := snapshotDir(t, s.ca.dir)
	if len(want) < 2 {
		t.Fatalf("expected multiple files in ca.dir, got %d", len(want))
	}

	if err := s.Backup(); err != nil {
		t.Fatalf("Backup: %v", err)
	}
	latest, err := s.GetLatestBackup()
	if err != nil {
		t.Fatalf("GetLatestBackup: %v", err)
	}
	if latest == "" {
		t.Fatal("GetLatestBackup returned empty path")
	}
	st, err := os.Stat(latest)
	if err != nil {
		t.Fatalf("stat backup dir: %v", err)
	}
	if !st.IsDir() {
		t.Fatalf("latest backup %s is not a directory", latest)
	}

	assertDirSnapshotEqual(t, latest, want)
}

func TestBackupRestoreRoundTrip(t *testing.T) {
	s := linuxTestStore(t)
	want := snapshotDir(t, s.ca.dir)

	if err := s.Backup(); err != nil {
		t.Fatalf("Backup: %v", err)
	}

	if err := os.Remove(filepath.Join(s.ca.dir, "extra.crt")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.ca.dir, "example.crt"), []byte("mutated-live-ca\n"), 0644); err != nil {
		t.Fatal(err)
	}

	if err := s.Restore(""); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	assertDirSnapshotEqual(t, s.ca.dir, want)
}

func TestLinuxRestore_HonorsWherePath(t *testing.T) {
	// Restore(where) must use the provided path (CLI --backup), not only GetLatestBackup().
	s := linuxTestStore(t)

	if err := s.Backup(); err != nil {
		t.Fatalf("Backup: %v", err)
	}
	latest, err := s.GetLatestBackup()
	if err != nil || latest == "" {
		t.Fatalf("GetLatestBackup: path=%q err=%v", latest, err)
	}

	if err := os.Remove(filepath.Join(s.ca.dir, "extra.crt")); err != nil {
		t.Fatal(err)
	}

	alternate := t.TempDir()
	if err := os.WriteFile(filepath.Join(alternate, "only-in-alternate.crt"), []byte("ALTERNATE-BACKUP-MARKER\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if alternate == latest {
		t.Fatal("alternate path unexpectedly equals latest backup")
	}

	if err := s.Restore(alternate); err != nil {
		t.Fatalf("Restore(alternate): %v", err)
	}

	got := snapshotDir(t, s.ca.dir)
	if _, ok := got["only-in-alternate.crt"]; !ok {
		t.Fatal("Restore did not use the `where` path; expected only-in-alternate.crt in ca.dir")
	}
	if _, ok := got["extra.crt"]; ok {
		t.Error("ca.dir still has extra.crt; Restore(where) should have replaced live with the alternate tree")
	}
	if bytes.Equal(mustRead(t, filepath.Join(s.ca.dir, "only-in-alternate.crt")), mustRead(t, filepath.Join(latest, "example.crt"))) {
		t.Error("unexpected content match against latest backup")
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestLinuxRestore_FailedRestoreLeavesLiveDirIntact(t *testing.T) {
	s := linuxTestStore(t)
	want := snapshotDir(t, s.ca.dir)

	if err := s.Backup(); err != nil {
		t.Fatalf("Backup: %v", err)
	}
	latest, err := s.GetLatestBackup()
	if err != nil || latest == "" {
		t.Fatalf("GetLatestBackup: path=%q err=%v", latest, err)
	}

	if err := os.RemoveAll(latest); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(latest, []byte("not-a-directory\n"), 0644); err != nil {
		t.Fatal(err)
	}
	gotLatest, err := s.GetLatestBackup()
	if err != nil {
		t.Fatalf("GetLatestBackup after corrupting backup: %v", err)
	}
	if gotLatest != latest {
		t.Fatalf("GetLatestBackup=%s want %s", gotLatest, latest)
	}

	err = s.Restore("")
	if err == nil {
		t.Fatal("expected Restore to fail after backup was replaced with a file")
	}
	assertDirSnapshotEqual(t, s.ca.dir, want)
	if fileExists(t, s.ca.dir+".restore-tmp") {
		t.Errorf("restore-tmp left behind after failed MirrorDir: %s", s.ca.dir+".restore-tmp")
	}
}

func fileExists(t *testing.T, path string) bool {
	t.Helper()
	_, err := os.Stat(path)
	if err == nil {
		return true
	}
	if os.IsNotExist(err) {
		return false
	}
	t.Fatalf("stat %s: %v", path, err)
	return false
}

func TestLinuxRestore_RestoreTmpCleanedOnMirrorFailure(t *testing.T) {
	// *.restore-tmp must be removed when MirrorDir fails after the backup
	// has already passed the non-empty directory check.
	s := linuxTestStore(t)
	if err := s.Backup(); err != nil {
		t.Fatalf("Backup: %v", err)
	}
	orig := linuxMirrorDir
	linuxMirrorDir = func(src, dst string) error {
		return fmt.Errorf("forced MirrorDir failure")
	}
	defer func() { linuxMirrorDir = orig }()
	tmp := s.ca.dir + ".restore-tmp"
	_ = os.MkdirAll(tmp, 0755) // leftover from a previous crash
	if err := s.Restore(""); err == nil {
		t.Fatal("expected Restore to fail")
	}
	if fileExists(t, tmp) {
		t.Fatalf("expected %s to be cleaned up after MirrorDir failure", tmp)
	}
}

func TestLinuxRestore_RebundleFailureRollsBackAside(t *testing.T) {
	// Aside is kept until refresh succeeds; a failed rebundle swaps live back.
	s := linuxTestStore(t)
	if err := s.Backup(); err != nil {
		t.Fatalf("Backup: %v", err)
	}

	// Mutate live after backup. Restore will swap in the backup, then fail
	// rebundle and roll back to this pre-swap live snapshot.
	if err := os.WriteFile(filepath.Join(s.ca.dir, "extra.crt"), []byte("pre-restore-mutation\n"), 0644); err != nil {
		t.Fatal(err)
	}
	liveBeforeRestore := snapshotDir(t, s.ca.dir)
	s.ca.refresh = "/bin/false"

	err := s.Restore("")
	if err == nil {
		t.Fatal("expected Restore to fail when refresh returns non-zero")
	}
	assertDirSnapshotEqual(t, s.ca.dir, liveBeforeRestore)
	if fileExists(t, s.ca.dir+".restore-old") {
		t.Errorf("restore-old should be consumed by rollback, still at %s", s.ca.dir+".restore-old")
	}
	if fileExists(t, s.ca.dir+".restore-tmp") {
		t.Errorf("restore-tmp left behind: %s", s.ca.dir+".restore-tmp")
	}
	if fileExists(t, s.ca.dir+".restore-failed") {
		t.Errorf("restore-failed left behind: %s", s.ca.dir+".restore-failed")
	}
}

func TestLinuxRestore_LogsAsidePath(t *testing.T) {
	// Successful restore deletes *.restore-old, so do not print the path.
	s := linuxTestStore(t)
	if err := s.Backup(); err != nil {
		t.Fatalf("Backup: %v", err)
	}
	aside := s.ca.dir + ".restore-old"

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = w
	err = s.Restore("")
	_ = w.Close()
	os.Stdout = old
	if err != nil {
		t.Fatalf("Restore: %v", err)
	}
	out, err := io.ReadAll(r)
	_ = r.Close()
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(out, []byte("moved aside")) {
		t.Fatalf("successful restore must not log moved-aside path, got %q", out)
	}
	if fileExists(t, aside) {
		t.Errorf("aside should be removed after successful rebundle: %s", aside)
	}
}

func TestLinuxRestore_LogsAsidePathWhenKept(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses directory mode 0555; rollback cannot be blocked by permissions")
	}
	// When refresh fails and rollback cannot move live aside, *.restore-old
	// is kept and must be printed for the operator.
	s := linuxTestStore(t)
	if err := s.Backup(); err != nil {
		t.Fatalf("Backup: %v", err)
	}
	aside := s.ca.dir + ".restore-old"
	parent := filepath.Dir(s.ca.dir)

	script := filepath.Join(t.TempDir(), "refresh-fail.sh")
	body := "#!/bin/sh\nchmod 555 \"$PARENT\"\nexit 1\n"
	if err := os.WriteFile(script, []byte(body), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PARENT", parent)
	s.ca.refresh = script
	t.Cleanup(func() { _ = os.Chmod(parent, 0755) })

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = w
	err = s.Restore("")
	_ = w.Close()
	os.Stdout = old
	if err == nil {
		t.Fatal("expected Restore to fail when refresh returns non-zero")
	}
	out, readErr := io.ReadAll(r)
	_ = r.Close()
	if readErr != nil {
		t.Fatal(readErr)
	}
	if !bytes.Contains(out, []byte(aside)) || !bytes.Contains(out, []byte("moved aside")) {
		t.Fatalf("expected stdout to mention kept aside path %s, got %q", aside, out)
	}
	if !fileExists(t, aside) {
		t.Errorf("aside should be kept when rollback cannot move live: %s", aside)
	}
}

func TestLinuxRestore_AsideCleanupFailureWarns(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses directory mode 0555; aside cleanup cannot be blocked by permissions")
	}
	// After a successful restore, a leftover *.restore-old is a warning, not an error.
	s := linuxTestStore(t)
	if err := s.Backup(); err != nil {
		t.Fatalf("Backup: %v", err)
	}
	aside := s.ca.dir + ".restore-old"
	parent := filepath.Dir(s.ca.dir)

	script := filepath.Join(t.TempDir(), "refresh-ok-lock.sh")
	body := "#!/bin/sh\nchmod 555 \"$PARENT\"\nexit 0\n"
	if err := os.WriteFile(script, []byte(body), 0755); err != nil {
		t.Fatal(err)
	}
	s.ca.refresh = script
	t.Setenv("PARENT", parent)
	t.Cleanup(func() { _ = os.Chmod(parent, 0755) })

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = w
	err = s.Restore("")
	_ = w.Close()
	os.Stdout = old
	if err != nil {
		t.Fatalf("Restore should succeed despite aside cleanup failure: %v", err)
	}
	out, readErr := io.ReadAll(r)
	_ = r.Close()
	if readErr != nil {
		t.Fatal(readErr)
	}
	if !bytes.Contains(out, []byte("warning")) || !bytes.Contains(out, []byte(aside)) {
		t.Fatalf("expected warning naming kept aside %s, got %q", aside, out)
	}
	if !fileExists(t, aside) {
		t.Errorf("aside should remain when cleanup fails: %s", aside)
	}
}

// snapshotTreeMeta records every path under root (with size and mode) so tests can
// assert a call made no filesystem writes.
func snapshotTreeMeta(t *testing.T, root string) map[string]string {
	t.Helper()
	out := map[string]string{}
	_ = filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		out[p] = fmt.Sprintf("%v:%v:%d", info.Mode(), info.ModTime().UnixNano(), info.Size())
		return nil
	})
	return out
}

func TestLinuxRestore_NoBackupRefusesBeforeWrite(t *testing.T) {
	for _, dry := range []bool{false, true} {
		t.Run(map[bool]string{false: "real", true: "dry-run"}[dry], func(t *testing.T) {
			s := linuxTestStore(t) // HOME is an empty temp dir
			home := os.Getenv("HOME")
			caParent := filepath.Dir(s.ca.dir)
			if dry {
				SetDryRun(true)
				defer SetDryRun(false)
			}
			beforeCA := snapshotTreeMeta(t, caParent)
			beforeHome := snapshotTreeMeta(t, home)

			err := s.Restore("")
			if err == nil {
				t.Fatal("expected error with no backup")
			}
			want := "no backup for linux in ~/.trustprune/linux; run: trustprune backup"
			if err.Error() != want {
				t.Fatalf("got %q, want %q", err.Error(), want)
			}
			if got := snapshotTreeMeta(t, caParent); len(got) != len(beforeCA) {
				t.Fatalf("CA tree changed: before=%v after=%v", beforeCA, got)
			} else {
				for k, v := range beforeCA {
					if got[k] != v {
						t.Fatalf("CA path %s changed", k)
					}
				}
			}
			if got := snapshotTreeMeta(t, home); len(got) != len(beforeHome) {
				t.Fatalf("HOME changed: before=%v after=%v", beforeHome, got)
			} else {
				for k, v := range beforeHome {
					if got[k] != v {
						t.Fatalf("HOME path %s changed", k)
					}
				}
			}
			if _, err := os.Stat(s.ca.dir + ".restore-tmp"); !os.IsNotExist(err) {
				t.Fatalf("restore-tmp created: %v", err)
			}
		})
	}
}

// linuxBlocklistTestStore is a p11-kit-style cadir: distrust files go in
// blocklist/, the live bundle is `all`, and refresh is a no-op. All paths
// are under t.TempDir().
func linuxBlocklistTestStore(t *testing.T) linuxStore {
	t.Helper()

	caRoot := t.TempDir()
	caDir := filepath.Join(caRoot, "source")
	caAdd := filepath.Join(caDir, "anchors")
	caBlock := filepath.Join(caDir, "blocklist")
	caAll := filepath.Join(caRoot, "tls-ca-bundle.pem")
	for _, dir := range []string{caDir, caAdd, caBlock} {
		if err := os.MkdirAll(dir, 0755); err != nil {
			t.Fatal(err)
		}
	}

	home := t.TempDir()
	t.Setenv("HOME", home)
	installPassthroughSudo(t)

	example, err := os.ReadFile(filepath.Join("..", "..", "testdata", "example.crt"))
	if err != nil {
		t.Fatal(err)
	}
	local, err := os.ReadFile(filepath.Join("..", "..", "testdata", "localcert.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(caAll, append(append([]byte{}, example...), local...), 0644); err != nil {
		t.Fatal(err)
	}

	s := linuxStore{
		ca: cadir{
			add:       caAdd,
			dir:       caDir,
			all:       caAll,
			refresh:   "/bin/true",
			blocklist: caBlock,
		},
	}
	refuseSystemCAPaths(t, s)
	return s
}

func TestLinuxRemove_BlocklistWritesDistrustFiles(t *testing.T) {
	s := linuxBlocklistTestStore(t)
	certs, err := certutil.FromFile(s.ca.all)
	if err != nil || len(certs) != 2 {
		t.Fatalf("bundle certs: n=%d err=%v", len(certs), err)
	}
	keep := certutil.GetHexSHA256Fingerprint(*certs[0])
	drop := certutil.GetHexSHA256Fingerprint(*certs[1])

	if err := s.Remove(allowlist.Allowlist{Fingerprints: []string{keep}}); err != nil {
		t.Fatalf("Remove: %v", err)
	}

	entries, err := os.ReadDir(s.ca.blocklist)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("blocklist entries=%d, want 1", len(entries))
	}
	wantName := drop + ".crt"
	if entries[0].Name() != wantName {
		t.Fatalf("blocklist file %s, want %s", entries[0].Name(), wantName)
	}
	got, err := certutil.FromFile(filepath.Join(s.ca.blocklist, wantName))
	if err != nil || len(got) != 1 {
		t.Fatalf("read blocklist cert: n=%d err=%v", len(got), err)
	}
	if certutil.GetHexSHA256Fingerprint(*got[0]) != drop {
		t.Fatal("blocklist cert fingerprint mismatch")
	}

	dirInfo, err := os.Stat(s.ca.blocklist)
	if err != nil {
		t.Fatal(err)
	}
	if dirInfo.Mode().Perm() != linuxPublicDirPerms {
		t.Fatalf("blocklist dir mode=%o, want %o", dirInfo.Mode().Perm(), linuxPublicDirPerms)
	}
	fileInfo, err := os.Stat(filepath.Join(s.ca.blocklist, wantName))
	if err != nil {
		t.Fatal(err)
	}
	if fileInfo.Mode().Perm() != linuxPublicFilePerms {
		t.Fatalf("blocklist file mode=%o, want %o", fileInfo.Mode().Perm(), linuxPublicFilePerms)
	}
	if fileExists(t, s.ca.blocklist+".allowlist-old") {
		t.Errorf("snapshot left behind after successful allowlist: %s", s.ca.blocklist+".allowlist-old")
	}

	// Bundle file is not rewritten; p11-kit refresh regenerates it.
	still, err := certutil.FromFile(s.ca.all)
	if err != nil || len(still) != 2 {
		t.Fatalf("bundle should be unchanged without a real refresh, n=%d err=%v", len(still), err)
	}
}

func TestLinuxRemove_BlocklistDryRunMakesNoWrites(t *testing.T) {
	s := linuxBlocklistTestStore(t)
	beforeBlock := snapshotDir(t, s.ca.blocklist)
	beforeDir := snapshotDir(t, s.ca.dir)
	beforeAll, err := os.ReadFile(s.ca.all)
	if err != nil {
		t.Fatal(err)
	}

	buf := enableDryRunCapture(t)
	if err := s.Remove(allowlist.Allowlist{}); err != nil {
		t.Fatalf("Remove dry-run: %v", err)
	}
	if !strings.Contains(buf.String(), "blocklist directory") {
		t.Fatalf("dry-run plan missing blocklist directory: %q", buf.String())
	}
	assertDirSnapshotEqual(t, s.ca.blocklist, beforeBlock)
	assertDirSnapshotEqual(t, s.ca.dir, beforeDir)
	afterAll, err := os.ReadFile(s.ca.all)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(beforeAll, afterAll) {
		t.Fatal("dry-run Remove mutated bundle")
	}
}

func TestLinuxRemove_BlocklistRefusesLeftoverSnapshot(t *testing.T) {
	s := linuxBlocklistTestStore(t)
	aside := s.ca.blocklist + ".allowlist-old"
	if err := os.MkdirAll(aside, 0755); err != nil {
		t.Fatal(err)
	}
	leftover := []byte("previous-snapshot-contents\n")
	if err := os.WriteFile(filepath.Join(aside, "kept.crt"), leftover, 0644); err != nil {
		t.Fatal(err)
	}
	beforeBlock := snapshotDir(t, s.ca.blocklist)
	beforeAside := snapshotDir(t, aside)
	beforeAll, err := os.ReadFile(s.ca.all)
	if err != nil {
		t.Fatal(err)
	}

	err = s.Remove(allowlist.Allowlist{})
	if err == nil {
		t.Fatal("expected refusal when .allowlist-old already exists")
	}
	if !strings.Contains(err.Error(), aside) || !strings.Contains(err.Error(), "inspect it and remove it") {
		t.Fatalf("error should name leftover snapshot path, got %v", err)
	}
	assertDirSnapshotEqual(t, s.ca.blocklist, beforeBlock)
	assertDirSnapshotEqual(t, aside, beforeAside)
	afterAll, err := os.ReadFile(s.ca.all)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(beforeAll, afterAll) {
		t.Fatal("refused Remove mutated bundle")
	}
}

func TestLinuxRemove_BlocklistRefreshFailureRollsBack(t *testing.T) {
	s := linuxBlocklistTestStore(t)
	marker := filepath.Join(s.ca.blocklist, "pre-existing.crt")
	if err := os.WriteFile(marker, []byte("KEEP-BLOCKLIST-MARKER\n"), 0644); err != nil {
		t.Fatal(err)
	}
	before := snapshotDir(t, s.ca.blocklist)
	s.ca.refresh = "/bin/false"

	err := s.Remove(allowlist.Allowlist{})
	if err == nil {
		t.Fatal("expected Remove to fail when refresh returns non-zero")
	}
	assertDirSnapshotEqual(t, s.ca.blocklist, before)
	got, err := os.ReadFile(marker)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "KEEP-BLOCKLIST-MARKER\n" {
		t.Fatalf("pre-existing blocklist file mutated: %q", got)
	}
	if fileExists(t, s.ca.blocklist+".allowlist-old") {
		t.Errorf("snapshot left behind after rollback: %s", s.ca.blocklist+".allowlist-old")
	}
}

func TestLinuxAdd_CreatesMissingAddDir(t *testing.T) {
	s := linuxTestStore(t)
	// Gentoo often omits /usr/local/share/ca-certificates until first use.
	if err := os.RemoveAll(s.ca.add); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(s.ca.add); !os.IsNotExist(err) {
		t.Fatalf("setup: add dir still present: %v", err)
	}

	raw, err := os.ReadFile(filepath.Join("..", "..", "testdata", "localcert.pem"))
	if err != nil {
		t.Fatal(err)
	}
	certs, err := certutil.ParsePEM(raw)
	if err != nil || len(certs) == 0 {
		t.Fatalf("parse localcert: %v len=%d", err, len(certs))
	}
	if err := s.Add(certs[:1]); err != nil {
		t.Fatalf("Add: %v", err)
	}
	st, err := os.Stat(s.ca.add)
	if err != nil || !st.IsDir() {
		t.Fatalf("add dir after Add: err=%v st=%v", err, st)
	}
	entries, err := os.ReadDir(s.ca.add)
	if err != nil || len(entries) != 1 {
		t.Fatalf("expected one cert in add dir, got %v err=%v", entries, err)
	}
}

func linuxBackupParent(t *testing.T) string {
	t.Helper()
	return filepath.Join(os.Getenv("HOME"), ".trustprune", "linux")
}

func linuxBackupDirs(t *testing.T) []string {
	t.Helper()
	parent := linuxBackupParent(t)
	ents, err := os.ReadDir(parent)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		t.Fatal(err)
	}
	var names []string
	for _, ent := range ents {
		if ent.IsDir() {
			names = append(names, filepath.Join(parent, ent.Name()))
		}
	}
	return names
}

// TestBackupSameSecondGetsOwnDirectory covers the case where a backup
// directory for the current unix second already exists. Backup must not
// MirrorDir into that snapshot (which would leave files from the earlier
// copy in "latest").
func TestBackupSameSecondGetsOwnDirectory(t *testing.T) {
	s := linuxTestStore(t)
	parent := linuxBackupParent(t)
	if err := os.MkdirAll(parent, 0755); err != nil {
		t.Fatal(err)
	}
	existing := filepath.Join(parent, strconv.FormatInt(time.Now().Unix(), 10))
	if err := os.MkdirAll(existing, 0755); err != nil {
		t.Fatal(err)
	}
	stale := []byte("stale-from-earlier-backup\n")
	if err := os.WriteFile(filepath.Join(existing, "stale.crt"), stale, 0644); err != nil {
		t.Fatal(err)
	}

	if err := s.Backup(); err != nil {
		t.Fatalf("Backup: %v", err)
	}
	latest, err := s.GetLatestBackup()
	if err != nil {
		t.Fatalf("GetLatestBackup: %v", err)
	}
	if latest == existing {
		t.Fatalf("Backup reused existing same-second directory %s", existing)
	}

	if _, err := os.Stat(filepath.Join(latest, "stale.crt")); !os.IsNotExist(err) {
		t.Fatalf("stale.crt leaked into new backup %s: %v", latest, err)
	}
	if _, err := os.Stat(filepath.Join(latest, "example.crt")); err != nil {
		t.Fatalf("new backup missing example.crt: %v", err)
	}
	gotStale, err := os.ReadFile(filepath.Join(existing, "stale.crt"))
	if err != nil {
		t.Fatalf("existing snapshot: %v", err)
	}
	if string(gotStale) != string(stale) {
		t.Fatalf("existing snapshot was modified")
	}
	if _, err := os.Stat(filepath.Join(existing, "example.crt")); !os.IsNotExist(err) {
		t.Fatalf("live CA files were merged into the earlier same-second snapshot")
	}
}

func TestBackupFailedCopyDoesNotBecomeLatest(t *testing.T) {
	s := linuxTestStore(t)
	if err := s.Backup(); err != nil {
		t.Fatalf("Backup: %v", err)
	}
	first, err := s.GetLatestBackup()
	if err != nil {
		t.Fatalf("GetLatestBackup: %v", err)
	}

	// Make MirrorDir fail immediately (source is no longer a directory).
	if err := os.RemoveAll(s.ca.dir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s.ca.dir, []byte("not a directory\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := s.Backup(); err == nil {
		t.Fatal("Backup: expected error when CA path is not a directory")
	}

	latest, err := s.GetLatestBackup()
	if err != nil {
		t.Fatalf("GetLatestBackup after failed Backup: %v", err)
	}
	if latest != first {
		t.Fatalf("GetLatestBackup=%s, want earlier snapshot %s", latest, first)
	}
	for _, dir := range linuxBackupDirs(t) {
		if dir != first {
			t.Errorf("leftover backup dir after failed copy: %s", dir)
		}
	}
}

func assertLinuxRestoreRefused(t *testing.T, s linuxStore, where string, live map[string][]byte, wantSubstr string) {
	t.Helper()
	err := s.Restore(where)
	if err == nil || !strings.Contains(err.Error(), wantSubstr) {
		t.Fatalf("Restore(%s): want error containing %q, got %v", where, wantSubstr, err)
	}
	assertDirSnapshotEqual(t, s.ca.dir, live)
}

func TestLinuxRestore_RefusesEmptyBackup(t *testing.T) {
	s := linuxTestStore(t)
	live := snapshotDir(t, s.ca.dir)
	empty := t.TempDir()
	assertLinuxRestoreRefused(t, s, empty, live, "contains no certificate files")
}

func TestLinuxRestore_RefusesEmptyNestedDir(t *testing.T) {
	s := linuxTestStore(t)
	live := snapshotDir(t, s.ca.dir)
	src := t.TempDir()
	if err := os.Mkdir(filepath.Join(src, "mozilla"), 0755); err != nil {
		t.Fatal(err)
	}
	assertLinuxRestoreRefused(t, s, src, live, "contains no certificate files")
}

func TestLinuxRestore_RefusesSourceSidecarOnly(t *testing.T) {
	s := linuxTestStore(t)
	live := snapshotDir(t, s.ca.dir)
	src := t.TempDir()
	if err := os.WriteFile(filepath.Join(src, "source"), []byte("/some/ca/dir\n"), 0644); err != nil {
		t.Fatal(err)
	}
	assertLinuxRestoreRefused(t, s, src, live, "contains no certificate files")
}

func TestLinuxRestore_RefusesNonDirectory(t *testing.T) {
	s := linuxTestStore(t)
	live := snapshotDir(t, s.ca.dir)
	src := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(src, []byte("not a directory\n"), 0644); err != nil {
		t.Fatal(err)
	}
	assertLinuxRestoreRefused(t, s, src, live, "is not a directory")
}

func TestLinuxRestore_DryRunAlsoRefusesEmpty(t *testing.T) {
	s := linuxTestStore(t)
	live := snapshotDir(t, s.ca.dir)
	var buf bytes.Buffer
	SetDryRunOutput(&buf)
	SetDryRun(true)
	defer func() {
		SetDryRun(false)
		SetDryRunOutput(nil)
	}()
	empty := t.TempDir()
	assertLinuxRestoreRefused(t, s, empty, live, "contains no certificate files")
	if buf.Len() != 0 {
		t.Fatalf("dry-run plan was printed for a refused restore: %q", buf.String())
	}
}

// The manifest lives beside the backup directory, so it never reaches the
// live CA directory, and a store file that happens to be named
// trustprune-backup.json is restored (and previewed) like any other file.
func TestLinuxRestore_KeepsPayloadFileNamedLikeManifest(t *testing.T) {
	s := linuxTestStore(t)
	payload := filepath.Join(s.ca.dir, BackupManifestName)
	if err := os.WriteFile(payload, []byte("store data\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.Backup(); err != nil {
		t.Fatalf("Backup: %v", err)
	}
	latest, err := s.GetLatestBackup()
	if err != nil || latest == "" {
		t.Fatalf("latest %q err=%v", latest, err)
	}
	id := BackupIdentity{Type: "linux", Path: s.ca.dir}
	if err := WriteBackupManifest(latest, NewBackupManifest(id, contentHash(id, nil), 0)); err != nil {
		t.Fatal(err)
	}
	names, err := listDirBasenames(latest)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(names, BackupManifestName) {
		t.Fatalf("restore preview omits the store file %s: %v", BackupManifestName, names)
	}
	if err := os.Remove(payload); err != nil {
		t.Fatal(err)
	}
	if err := s.Restore(""); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if b, err := os.ReadFile(payload); err != nil || string(b) != "store data\n" {
		t.Fatalf("restore dropped the store file %s: %q %v", BackupManifestName, b, err)
	}
	if fileExists(t, filepath.Join(s.ca.dir, filepath.Base(dirManifestPath(latest)))) {
		t.Fatal("backup manifest copied into the live CA directory")
	}
	if _, err := os.Stat(dirManifestPath(latest)); err != nil {
		t.Fatalf("restore removed the backup manifest: %v", err)
	}
}

// TestLinuxRestore_SkipsBackupManifestUnderLock checks that the manifest is
// still kept out of the live CA directory when restore takes the #641 lock
// and waits for another run to release it.
func TestLinuxRestore_SkipsBackupManifestUnderLock(t *testing.T) {
	s := linuxTestStore(t)
	if err := s.Backup(); err != nil {
		t.Fatalf("Backup: %v", err)
	}
	latest, err := s.GetLatestBackup()
	if err != nil || latest == "" {
		t.Fatalf("latest %q err=%v", latest, err)
	}
	id := BackupIdentity{Type: "linux", Path: s.ca.dir}
	if err := WriteBackupManifest(latest, NewBackupManifest(id, contentHash(id, nil), 0)); err != nil {
		t.Fatal(err)
	}
	old := addLockWait
	t.Cleanup(func() { addLockWait = old })
	addLockWait = 10 * time.Second

	unlock, err := lockStoreDir(filepath.Dir(s.ca.dir))
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- s.Restore("") }()
	select {
	case err := <-done:
		unlock()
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
	if fileExists(t, filepath.Join(s.ca.dir, filepath.Base(dirManifestPath(latest)))) {
		t.Fatal("backup manifest copied into the live CA directory")
	}
	if _, err := os.Stat(dirManifestPath(latest)); err != nil {
		t.Fatalf("restore removed the manifest from the backup: %v", err)
	}
}
