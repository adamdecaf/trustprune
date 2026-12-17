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
	"reflect"
	"runtime"
	"sort"
	"testing"
	"time"
)

func writeSourceRecord(t *testing.T, backup, recorded string) {
	t.Helper()
	path := filepath.Join(backup, nssBackupSourceName)
	if st, err := os.Stat(backup); err == nil && !st.IsDir() {
		path = backup + nssBackupSourceSuffix
	}
	if err := os.WriteFile(path, []byte(recorded+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestLatestBackupMatches_PassesOverAnotherProfile(t *testing.T) {
	profA := t.TempDir()
	profB := t.TempDir()
	a := NewBackupIdentity("poppler", profA)
	b := NewBackupIdentity("poppler", profB)
	t0 := time.Date(2026, 12, 16, 5, 0, 0, 0, time.UTC)
	parent := t.TempDir()
	hashA := contentHash(a, nil)

	older := writeTestBackup(t, parent, "trustprune-backup-20261216T050000Z", a, t0)
	writeSourceRecord(t, older, profA)
	newer := writeTestBackup(t, parent, "trustprune-backup-20261216T050100Z", b, t0.Add(time.Minute))
	writeSourceRecord(t, newer, profB)

	// GetLatestBackup is per app, so it returns B's backup; A still matches
	// its own older backup instead of taking another one on every run.
	latest, ok, err := LatestBackupMatches(fakeSaver{latest: newer}, a, hashA)
	if err != nil || !ok || latest != older {
		t.Fatalf("latest=%q ok=%v err=%v, want A's own backup %q", latest, ok, err, older)
	}

	// A newer backup without a manifest but with B's source record is B's.
	legacyB := filepath.Join(parent, "trustprune-backup-20261216T050200Z")
	if err := os.MkdirAll(legacyB, 0o700); err != nil {
		t.Fatal(err)
	}
	writeSourceRecord(t, legacyB, profB)
	if latest, ok, _ := LatestBackupMatches(fakeSaver{latest: legacyB}, a, hashA); !ok || latest != older {
		t.Fatalf("B's source-recorded backup was not passed over: latest=%q ok=%v", latest, ok)
	}

	// A newer backup of unknown origin decides, so no stale match is reused.
	unknown := filepath.Join(parent, "trustprune-backup-20261216T050300Z")
	if err := os.MkdirAll(unknown, 0o700); err != nil {
		t.Fatal(err)
	}
	if latest, ok, _ := LatestBackupMatches(fakeSaver{latest: unknown}, a, hashA); ok || latest != unknown {
		t.Fatalf("unknown newer backup: latest=%q ok=%v", latest, ok)
	}
}

func TestPruneBackups_ManifestOnAnotherProfilesDirIsNotOwned(t *testing.T) {
	profA := t.TempDir()
	profB := t.TempDir()
	a := NewBackupIdentity("poppler", profA)
	t0 := time.Date(2026, 12, 16, 5, 0, 0, 0, time.UTC)
	parent := t.TempDir()

	// B's snapshot carrying a manifest that names A, as a misplaced stamp
	// would leave it. Its source record still names B.
	misplaced := writeTestBackup(t, parent, "trustprune-backup-20261216T050000Z", a, t0)
	writeSourceRecord(t, misplaced, profB)
	var ours []string
	for i, name := range []string{"trustprune-backup-20261216T050100Z", "trustprune-backup-20261216T050200Z"} {
		d := writeTestBackup(t, parent, name, a, t0.Add(time.Duration(i+1)*time.Minute))
		writeSourceRecord(t, d, profA)
		ours = append(ours, d)
	}

	removed, err := PruneBackups(fakeSaver{latest: ours[1]}, a, 1, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(removed) != 1 || removed[0] != ours[0] {
		t.Fatalf("removed %v, want only A's older backup %s", removed, ours[0])
	}
	if _, err := os.Stat(misplaced); err != nil {
		t.Fatalf("B's backup was removed: %v", err)
	}
}

func TestPruneBackups_SymlinkedParent(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need extra privileges on Windows")
	}
	real := t.TempDir()
	link := filepath.Join(t.TempDir(), "backups")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 12, 16, 5, 0, 0, 0, time.UTC)
	names := []string{
		"trustprune-backup-20261216T050000Z",
		"trustprune-backup-20261216T050100Z",
		"trustprune-backup-20261216T050200Z",
	}
	// The live store sits inside the oldest backup directory (resolved
	// path), which --keep must never remove.
	storePath := filepath.Join(real, names[0], "store")
	if err := os.MkdirAll(storePath, 0o700); err != nil {
		t.Fatal(err)
	}
	id := NewBackupIdentity("openssl", storePath)
	for i, n := range names {
		writeTestBackup(t, real, n, id, t0.Add(time.Duration(i)*time.Minute))
	}
	// GetLatestBackup reports the newest through the symlink.
	s := fakeSaver{latest: filepath.Join(link, names[2])}
	removed, err := PruneBackups(s, id, 1, false)
	if err != nil {
		t.Fatal(err)
	}
	// The reported path keeps the spelling GetLatestBackup used (the link).
	want := filepath.Join(link, names[1])
	if len(removed) != 1 || removed[0] != want {
		t.Fatalf("removed %v, want only %s", removed, want)
	}
	for _, n := range []string{names[0], names[2]} {
		if _, err := os.Stat(filepath.Join(real, n)); err != nil {
			t.Fatalf("%s removed: %v", n, err)
		}
	}
}

func TestPruneBackups_JavaRemovesBckBeforeItsRecord(t *testing.T) {
	parent := t.TempDir()
	id := NewBackupIdentity("java", "/jdk/lib/security/cacerts")
	mk := func(ts string, i int) string {
		f := filepath.Join(parent, "cacerts-"+ts+".bck")
		if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		m := NewBackupManifest(id, contentHash(id, nil), 0)
		m.Created = time.Unix(1765000000+int64(i)*100, 0).UTC()
		if err := WriteBackupManifest(f, m); err != nil {
			t.Fatal(err)
		}
		return f
	}
	old := mk("1765000000", 0)
	newest := mk("1765000100", 1)
	// The old backup's .source cannot be removed (an injected I/O failure).
	// The .bck must already be gone, so no restorable file is left without
	// its record.
	if err := os.WriteFile(old+nssBackupSourceSuffix, []byte(id.Path+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	stuck := true
	orig := javaSidecarRemove
	javaSidecarRemove = func(p string) error {
		if stuck && p == old+nssBackupSourceSuffix {
			return errors.New("injected removal failure")
		}
		return orig(p)
	}
	t.Cleanup(func() { javaSidecarRemove = orig })
	if _, err := PruneBackups(fakeSaver{latest: newest}, id, 1, false); err == nil {
		t.Fatal("expected the stuck .source to fail removal")
	}
	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Fatalf("%s still present after a failed removal: %v", old, err)
	}

	// The failed cleanup leaves its removal marker, so the name stays taken.
	marker := old + javaRemovingSuffix
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("removal marker missing after a failed removal: %v", err)
	}
	if !javaBackupNameTaken(old) {
		t.Fatal("name of a half-removed backup must stay taken")
	}

	stuck = false
	// While the marker is fresh another run leaves the sidecars alone: the
	// cleanup that holds it may still be working.
	if _, err := PruneBackups(fakeSaver{latest: newest}, id, 1, false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(old + nssBackupSourceSuffix); err != nil {
		t.Fatalf("a fresh marker's .source was removed: %v", err)
	}

	// Once the marker is stale, a later run finishes the job.
	past := time.Now().Add(-2 * javaRemovalStaleAfter)
	if err := os.Chtimes(marker, past, past); err != nil {
		t.Fatal(err)
	}
	if _, err := PruneBackups(fakeSaver{latest: newest}, id, 1, false); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{old + backupManifestSidecarSuffix, old + nssBackupSourceSuffix, marker, old + javaRecoveringSuffix} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("orphan %s not cleaned: %v", p, err)
		}
	}
	if _, err := os.Stat(newest); err != nil {
		t.Fatal(err)
	}
}

func TestPruneBackupsOpts_NewBackupPending(t *testing.T) {
	id := NewBackupIdentity("certifi", "/x/cacert.pem")
	parent := t.TempDir()
	t0 := time.Date(2026, 12, 16, 5, 0, 0, 0, time.UTC)
	a := writeTestBackup(t, parent, "trustprune-backup-20261216T050000Z", id, t0)
	b := writeTestBackup(t, parent, "trustprune-backup-20261216T050100Z", id, t0.Add(time.Minute))
	s := fakeSaver{latest: b}

	if got, _ := PruneBackupsOpts(s, id, 1, PruneOptions{DryRun: true}); len(got) != 1 || got[0] != a {
		t.Fatalf("no pending backup: %v", got)
	}
	got, _ := PruneBackupsOpts(s, id, 1, PruneOptions{DryRun: true, NewBackupPending: true})
	if len(got) != 2 {
		t.Fatalf("pending backup with --keep 1 should list both existing backups, got %v", got)
	}
	if got, _ := PruneBackupsOpts(s, id, 2, PruneOptions{DryRun: true, NewBackupPending: true}); len(got) != 1 || got[0] != a {
		t.Fatalf("pending backup with --keep 2: %v", got)
	}
	for _, p := range []string{a, b} {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("dry run removed %s", p)
		}
	}
}

// A manifest that names A on a copy whose source record names B must not let
// A skip its backup, the same rule --keep applies.
func TestLatestBackupMatches_SourceRecordConflictIsNotAMatch(t *testing.T) {
	profA := t.TempDir()
	profB := t.TempDir()
	a := NewBackupIdentity("poppler", profA)
	t0 := time.Date(2026, 12, 16, 5, 0, 0, 0, time.UTC)
	parent := t.TempDir()
	hashA := contentHash(a, nil)

	older := writeTestBackup(t, parent, "trustprune-backup-20261216T050000Z", a, t0)
	writeSourceRecord(t, older, profA)
	conflict := writeTestBackup(t, parent, "trustprune-backup-20261216T050100Z", a, t0.Add(time.Minute))
	writeSourceRecord(t, conflict, profB)

	latest, ok, err := LatestBackupMatches(fakeSaver{latest: conflict}, a, hashA)
	if err != nil || ok || latest != conflict {
		t.Fatalf("latest=%q ok=%v err=%v, want the conflicting backup to decide with no match", latest, ok, err)
	}
}

// After the clock went backward, the backup this run created has an older
// name and manifest time than an existing one. It still counts as the newest:
// the real run keeps it, and the dry-run preview removes the same backup the
// real run does.
func TestPruneBackupsOpts_ClockWentBackward(t *testing.T) {
	id := NewBackupIdentity("certifi", "/x/cacert.pem")
	parent := t.TempDir()
	noon := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	older := writeTestBackup(t, parent, "trustprune-backup-20261216T100000Z", id, noon.Add(-2*time.Hour))
	future := writeTestBackup(t, parent, "trustprune-backup-20261216T120000Z", id, noon)
	s := fakeSaver{latest: future} // newest by name

	// Dry run: the backup it would create is the newest, so --keep 1
	// lists both existing backups.
	preview, err := PruneBackupsOpts(s, id, 1, PruneOptions{DryRun: true, NewBackupPending: true})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(preview)
	want := []string{older, future}
	sort.Strings(want)
	if !reflect.DeepEqual(preview, want) {
		t.Fatalf("preview %v, want %v", preview, want)
	}

	// Real run: the clock is now 11:00, so the created backup sorts before
	// the 12:00 one by name and by manifest time. It is still kept and the
	// same two are removed.
	created := writeTestBackup(t, parent, "trustprune-backup-20261216T110000Z", id, noon.Add(-time.Hour))
	removed, err := PruneBackupsOpts(s, id, 1, PruneOptions{Created: created})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(removed)
	if !reflect.DeepEqual(removed, want) {
		t.Fatalf("removed %v, want the preview %v", removed, want)
	}
	if _, err := os.Stat(created); err != nil {
		t.Fatalf("the backup this run created was removed: %v", err)
	}
}
