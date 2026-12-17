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
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// A newer backup whose manifest names another store but whose source record
// names this one is of unknown ownership. It decides with no match instead
// of being passed over for an older matching backup.
func TestLatestBackupMatches_ManifestAndRecordConflictIsUnknown(t *testing.T) {
	profA := t.TempDir()
	profB := t.TempDir()
	a := NewBackupIdentity("poppler", profA)
	b := NewBackupIdentity("poppler", profB)
	t0 := time.Date(2026, 12, 16, 5, 0, 0, 0, time.UTC)
	parent := t.TempDir()

	older := writeTestBackup(t, parent, "trustprune-backup-20261216T050000Z", a, t0)
	writeSourceRecord(t, older, profA)
	conflict := writeTestBackup(t, parent, "trustprune-backup-20261216T050100Z", b, t0.Add(time.Minute))
	writeSourceRecord(t, conflict, profA)

	latest, ok, err := LatestBackupMatches(fakeSaver{latest: conflict}, a, contentHash(a, nil))
	if err != nil || ok || latest != conflict {
		t.Fatalf("latest=%q ok=%v err=%v, want the conflicting backup to decide with no match", latest, ok, err)
	}
}

// A source record that exists but cannot be read does not establish
// ownership, so --keep never removes that backup.
func TestPruneBackups_UnreadableSourceRecordIsNotOwned(t *testing.T) {
	id := NewBackupIdentity("certifi", "/x/cacert.pem")
	parent := t.TempDir()
	t0 := time.Date(2026, 12, 16, 5, 0, 0, 0, time.UTC)
	old := writeTestBackup(t, parent, "trustprune-backup-20261216T050000Z", id, t0)
	// A directory where the record should be cannot be read as one.
	if err := os.Mkdir(filepath.Join(old, nssBackupSourceName), 0o700); err != nil {
		t.Fatal(err)
	}
	newest := writeTestBackup(t, parent, "trustprune-backup-20261216T050100Z", id, t0.Add(time.Minute))
	if sourceRecordFor(old, id) != recordUnreadable {
		t.Fatal("expected an unreadable source record")
	}
	removed, err := PruneBackups(fakeSaver{latest: newest}, id, 1, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(removed) != 0 {
		t.Fatalf("removed %v", removed)
	}
	if _, err := os.Stat(old); err != nil {
		t.Fatalf("backup with an unreadable record was removed: %v", err)
	}
}

// When the newest backup is in the read-only legacy tree (for example a
// future-dated one), --keep prunes the primary tree, where new backups are
// written, and leaves the legacy tree alone.
func TestPruneBackupsOpts_LegacyNewestPrunesPrimaryTree(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Setenv("USERPROFILE", t.TempDir())
	} else {
		t.Setenv("HOME", t.TempDir())
	}
	home := os.Getenv("HOME")
	if runtime.GOOS == "windows" {
		home = os.Getenv("USERPROFILE")
	}
	legacy := filepath.Join(legacyBackupParent(home), "certifi")
	primary := filepath.Join(primaryBackupParent(home), "certifi")
	id := NewBackupIdentity("certifi", "/x/cacert.pem")
	t0 := time.Date(2026, 12, 16, 5, 0, 0, 0, time.UTC)
	future := writeTestBackup(t, legacy, "trustprune-backup-20991231T000000Z", id, t0.Add(24*time.Hour))
	p1 := writeTestBackup(t, primary, "trustprune-backup-20261216T050000Z", id, t0)
	p2 := writeTestBackup(t, primary, "trustprune-backup-20261216T050100Z", id, t0.Add(time.Minute))
	p3 := writeTestBackup(t, primary, "trustprune-backup-20261216T050200Z", id, t0.Add(2*time.Minute))

	s := fakeSaver{latest: future}
	preview, err := PruneBackupsOpts(s, id, 1, PruneOptions{DryRun: true})
	if err != nil {
		t.Fatal(err)
	}
	removed, err := PruneBackupsOpts(s, id, 1, PruneOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(preview, ",") != strings.Join(removed, ",") {
		t.Fatalf("preview %v, removed %v", preview, removed)
	}
	if len(removed) != 2 {
		t.Fatalf("removed %v, want the two older primary backups", removed)
	}
	for _, p := range []string{p1, p2} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("%s not pruned: %v", p, err)
		}
	}
	for _, p := range []string{p3, future} {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("%s removed: %v", p, err)
		}
	}
}

// Store paths may end in spaces or, on POSIX, "\r". Source records and path
// keys keep them, so "/x/path " and "/x/path" are different stores.
func TestSourceRecordPath_KeepsTrailingSpaces(t *testing.T) {
	if got := sourceRecordPath([]byte("/x/path \n")); got != "/x/path " {
		t.Fatalf("record %q", got)
	}
	// Writers add only "\n", so a "\r" before it is part of the path.
	if got := sourceRecordPath([]byte("/x/path\r\n")); got != "/x/path\r" {
		t.Fatalf("record %q lost a literal trailing \\r", got)
	}
	if got := sourceRecordPath([]byte("/x/path\r")); got != "/x/path\r" {
		t.Fatalf("record without a newline: %q", got)
	}
	if got := sourceRecordPath([]byte(" \n")); got != "" {
		t.Fatalf("blank record %q", got)
	}
	if runtime.GOOS == "windows" {
		return // Windows drops trailing spaces from names itself.
	}
	if got := CanonicalStorePath("/x/path "); !strings.HasSuffix(got, "path ") {
		t.Fatalf("canonical %q lost its trailing space", got)
	}
	if samePath("/x/path ", "/x/path") {
		t.Fatal("paths differing by a trailing space compared equal")
	}
	backup := t.TempDir()
	writeSourceRecord(t, backup, "/x/path ")
	if got := sourceRecordFor(backup, NewBackupIdentity("certifi", "/x/path")); got != recordDisagrees {
		t.Fatalf("record for another path: %v", got)
	}
	if got := sourceRecordFor(backup, NewBackupIdentity("certifi", "/x/path ")); got != recordAgrees {
		t.Fatalf("record for the same path: %v", got)
	}
}

// When links are followed (as on FreeBSD), a symlink to a directory is
// refused with a clear error rather than failing to read it as a file.
func TestTreeTrustEntries_RefusesDirectorySymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need extra privileges on Windows")
	}
	dir := t.TempDir()
	target := t.TempDir()
	if err := os.Symlink(target, filepath.Join(dir, "certs")); err != nil {
		t.Fatal(err)
	}
	_, err := treeTrustEntries(dir, "store", true, false, nil)
	if err == nil || !strings.Contains(err.Error(), "refusing to follow directory symlink") {
		t.Fatalf("err %v", err)
	}
	// Without following links it is hashed as a link.
	if _, err := treeTrustEntries(dir, "store", false, false, nil); err != nil {
		t.Fatal(err)
	}
}

// A cleanup that stopped after renaming its marker to "recovering" is
// finished by the next run: the leftover record, manifest, and marker of a
// .bck that is already gone are removed.
func TestRemoveOrphanSidecars_FinishesRecoveringMarker(t *testing.T) {
	id := NewBackupIdentity("java", "/jdk/lib/security/cacerts")
	dir := t.TempDir()
	bck := filepath.Join(dir, "cacerts-1700000000.bck")
	leftovers := []string{bck + javaRecoveringSuffix, bck + nssBackupSourceSuffix, bck + backupManifestSidecarSuffix}
	for _, p := range leftovers {
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := removeOrphanSidecars(dir, id); err != nil {
		t.Fatal(err)
	}
	for _, p := range leftovers {
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			t.Fatalf("%s left behind: %v", p, err)
		}
	}
	if javaBackupNameTaken(bck) {
		t.Fatal("name still taken after recovery finished")
	}
}

// Two callers in one process are kept apart: the second waits for the first
// to release the lock instead of being treated as nested.
func TestJavaCleanupLock_ExcludesGoroutines(t *testing.T) {
	dir := t.TempDir()
	unlockA, err := lockJavaCleanup(dir)
	if err != nil {
		t.Fatal(err)
	}
	got := make(chan func(), 1)
	go func() {
		unlockB, err := lockJavaCleanup(dir)
		if err != nil {
			t.Error(err)
			got <- func() {}
			return
		}
		got <- unlockB
	}()
	select {
	case unlockB := <-got:
		unlockB()
		unlockA()
		t.Fatal("second caller took the lock while the first held it")
	case <-time.After(200 * time.Millisecond):
	}
	unlockA()
	select {
	case unlockB := <-got:
		unlockB()
	case <-time.After(5 * time.Second):
		t.Fatal("second caller did not get the lock after release")
	}
}

// Releasing the lock frees the OS file lock, whatever order callers release
// in, and a repeated release is harmless.
func TestJavaCleanupLock_ReleaseFreesFileLock(t *testing.T) {
	old := javaCleanupLockWait
	javaCleanupLockWait = 500 * time.Millisecond
	t.Cleanup(func() { javaCleanupLockWait = old })

	dir := t.TempDir()
	unlockA, err := lockJavaCleanup(dir)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan func(), 1)
	go func() {
		u, err := lockJavaCleanup(dir)
		if err != nil {
			t.Error(err)
			u = func() {}
		}
		done <- u
	}()
	unlockA()
	unlockA()
	unlockB := <-done
	unlockB()
	unlockB()

	// Another open file description (as another process would have) can
	// take the OS lock right away.
	f, err := os.OpenFile(filepath.Join(dir, javaCleanupLockName), os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if err := tryLockFile(f); err != nil {
		t.Fatalf("file lock still held after every caller released: %v", err)
	}
	unlockFile(f)

	// And the lock can be taken again in this process.
	u, err := lockJavaCleanup(dir)
	if err != nil {
		t.Fatal(err)
	}
	u()
}

// A POSIX filename can end in "\r". A record written for it ends in
// "\r\n", and reading it back must return the path with its "\r", or a
// restore could accept the file without it as the same store.
func TestSourceRecordPath_KeepsTrailingCarriageReturn(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows does not allow \\r in file names")
	}
	dir := t.TempDir()
	plain := filepath.Join(dir, "cacert.pem")
	cr := plain + "\r"
	for _, p := range []string{plain, cr} {
		if err := os.WriteFile(p, []byte("pem"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	backup := t.TempDir()
	// What the source writers do: the path followed by one newline.
	if err := os.WriteFile(filepath.Join(backup, nssBackupSourceName), []byte(cr+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := readNSSBackupSource(backup)
	if err != nil || got != cr {
		t.Fatalf("recorded source %q err=%v, want %q", got, err, cr)
	}
	if sourceRecordFor(backup, NewBackupIdentity("certifi", plain)) != recordDisagrees {
		t.Fatal("a record for cacert.pem\\r was taken as a record for cacert.pem")
	}
	if sourceRecordFor(backup, NewBackupIdentity("certifi", cr)) != recordAgrees {
		t.Fatal("a record for cacert.pem\\r did not match that path")
	}
}

// A .bck lookup that fails for a reason other than "not found" does not
// prove the backup is gone, so cleanup must return that error and leave the
// sidecars and markers alone.
func TestJavaSidecarCleanup_LookupErrorIsNotAbsence(t *testing.T) {
	id := NewBackupIdentity("java", "/jdk/lib/security/cacerts")
	dir := t.TempDir()
	// A regular file where the backup folder should be makes every lookup
	// inside it fail with ENOTDIR (a path error, not ErrNotExist).
	notDir := filepath.Join(dir, "notdir")
	if err := os.WriteFile(notDir, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	bck := filepath.Join(notDir, "cacerts-1700000000.bck")
	if _, err := os.Lstat(bck); err == nil || errors.Is(err, os.ErrNotExist) {
		t.Skipf("lookup under a file gave %v", err)
	}
	if absent, err := javaBackupAbsent(bck); err == nil || absent {
		t.Fatalf("javaBackupAbsent = %v, %v; want a lookup error", absent, err)
	}
	if err := recoverStaleRemovalLocked(bck); err == nil {
		t.Fatal("recoverStaleRemovalLocked treated a lookup error as an absent .bck")
	}
	if err := removeFileSidecarsLocked(bck, id); err == nil {
		t.Fatal("removeFileSidecarsLocked treated a lookup error as an absent .bck")
	}
	if _, err := javaBackupAbsent(filepath.Join(dir, "missing.bck")); err != nil {
		t.Fatalf("a missing .bck is absent: %v", err)
	}
	if absent, err := javaBackupAbsent(notDir); err != nil || absent {
		t.Fatalf("an existing .bck: absent=%v err=%v", absent, err)
	}
}

// A Linux backup mirrors the CA directory, so a file named "source" in it is
// store data. It must not be read as a record naming another store, or the
// backup would never be reused or pruned.
func TestSourceRecordFor_LinuxPayloadNamedSourceIsNotARecord(t *testing.T) {
	caDir := t.TempDir()
	id := NewBackupIdentity("linux", caDir)
	backup := filepath.Join(t.TempDir(), "trustprune-backup-20261216T050000Z")
	if err := os.Mkdir(backup, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(backup, nssBackupSourceName), []byte("-----BEGIN CERTIFICATE-----\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := sourceRecordFor(backup, id); got != recordNone {
		t.Fatalf("Linux payload file named source read as a record: %v", got)
	}
	m := NewBackupManifest(id, contentHash(id, nil), 0)
	e := backupEntry{path: backup, manifest: &m}
	if !e.owned(id) || e.foreign(id) {
		t.Fatal("Linux backup with a payload file named source is not owned")
	}
	// NSS directory backups do write a source record, which still counts.
	nss := NewBackupIdentity("firefox", "/home/u/.mozilla/firefox/a.default")
	writeSourceRecord(t, backup, "/home/u/.mozilla/firefox/b.default")
	if got := sourceRecordFor(backup, nss); got != recordDisagrees {
		t.Fatalf("NSS record for another profile: %v", got)
	}
}

// For NSS, the newest backup recorded for the profile can be in the primary
// tree while a newer backup without a source record is in the legacy tree.
// The newer unknown backup must decide matching.
func TestLatestBackupMatches_NewerLegacySourcelessBackupDecides(t *testing.T) {
	home := t.TempDir()
	if runtime.GOOS == "windows" {
		t.Setenv("USERPROFILE", home)
	} else {
		t.Setenv("HOME", home)
	}
	profile := t.TempDir()
	id := NewBackupIdentity("firefox", profile)
	primary := filepath.Join(primaryBackupParent(home), "firefox")
	legacy := filepath.Join(legacyBackupParent(home), "firefox")
	t0 := time.Date(2026, 12, 16, 5, 0, 0, 0, time.UTC)
	older := writeTestBackup(t, primary, "trustprune-backup-20261216T050000Z", id, t0)
	writeSourceRecord(t, older, profile)
	newest := filepath.Join(legacy, "trustprune-backup-20261216T050100Z")
	if err := os.MkdirAll(newest, 0o700); err != nil {
		t.Fatal(err)
	}

	// GetLatestBackup for the profile returns its newest recorded backup.
	latest, ok, err := LatestBackupMatches(fakeSaver{latest: older}, id, contentHash(id, nil))
	if err != nil {
		t.Fatal(err)
	}
	if ok || latest != newest {
		t.Fatalf("latest=%q ok=%v, want the newer source-less legacy backup %q to decide with no match", latest, ok, newest)
	}
}

// A Java keystore named .cacerts has backups .cacerts-<ts>.bck, whose
// manifest starts with a dot. The orphan sweep must not mistake it for a
// directory manifest and remove it while the .bck exists.
func TestRemoveOrphanSidecars_KeepsDotPrefixedJavaManifest(t *testing.T) {
	id := NewBackupIdentity("java", "/jdk/lib/security/.cacerts")
	dir := t.TempDir()
	bck := filepath.Join(dir, ".cacerts-1700000000.bck")
	if err := os.WriteFile(bck, []byte("ks"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := WriteBackupManifest(bck, NewBackupManifest(id, contentHash(id, nil), 0)); err != nil {
		t.Fatal(err)
	}
	manifest := bck + backupManifestSidecarSuffix
	if err := removeOrphanSidecars(dir, id); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(manifest); err != nil {
		t.Fatalf("manifest of a live .cacerts backup was removed: %v", err)
	}

	// Once the .bck is gone, the locked Java cleanup removes its sidecars.
	if err := os.Remove(bck); err != nil {
		t.Fatal(err)
	}
	if err := removeOrphanSidecars(dir, id); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(manifest); !os.IsNotExist(err) {
		t.Fatalf("orphan manifest of a removed .cacerts backup left: %v", err)
	}
}
