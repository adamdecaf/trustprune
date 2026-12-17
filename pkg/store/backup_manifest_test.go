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
	"crypto/x509"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestContentHash(t *testing.T) {
	id := BackupIdentity{Type: "certifi", Path: "/tmp/cacert.pem"}
	a := backupTrustEntry{fingerprint: strings.Repeat("aa", 32), state: "trusted"}
	b := backupTrustEntry{fingerprint: strings.Repeat("bb", 32), state: "trusted"}
	base := contentHash(id, []backupTrustEntry{a, b})

	if !strings.HasPrefix(base, "v1:") || len(base) != len("v1:")+64 {
		t.Fatalf("hash %q", base)
	}
	t.Run("order independent", func(t *testing.T) {
		if got := contentHash(id, []backupTrustEntry{b, a}); got != base {
			t.Fatalf("reordered hash %s != %s", got, base)
		}
	})
	t.Run("fingerprint case", func(t *testing.T) {
		up := backupTrustEntry{fingerprint: strings.ToUpper(a.fingerprint), state: a.state}
		if got := contentHash(id, []backupTrustEntry{up, b}); got != base {
			t.Fatal("upper-case fingerprint changed the hash")
		}
	})
	t.Run("duplicates counted", func(t *testing.T) {
		if got := contentHash(id, []backupTrustEntry{a, b, a}); got == base {
			t.Fatal("a duplicate certificate did not change the hash")
		}
	})
	t.Run("same count different certs", func(t *testing.T) {
		c := backupTrustEntry{fingerprint: strings.Repeat("cc", 32), state: "trusted"}
		if got := contentHash(id, []backupTrustEntry{a, c}); got == base {
			t.Fatal("a different certificate did not change the hash")
		}
	})
	t.Run("trust flag change", func(t *testing.T) {
		n1 := backupTrustEntry{fingerprint: a.fingerprint, state: "nss:CT,C,C"}
		n2 := backupTrustEntry{fingerprint: a.fingerprint, state: "nss:p,p,p"}
		if contentHash(id, []backupTrustEntry{n1, b}) == contentHash(id, []backupTrustEntry{n2, b}) {
			t.Fatal("a trust flag change did not change the hash")
		}
	})
	t.Run("path and type bound", func(t *testing.T) {
		other := BackupIdentity{Type: id.Type, Path: "/other/cacert.pem"}
		if contentHash(other, []backupTrustEntry{a, b}) == base {
			t.Fatal("store path is not part of the hash")
		}
		other = BackupIdentity{Type: "openssl", Path: id.Path}
		if contentHash(other, []backupTrustEntry{a, b}) == base {
			t.Fatal("store type is not part of the hash")
		}
	})
	t.Run("empty store", func(t *testing.T) {
		if contentHash(id, nil) == base {
			t.Fatal("empty store hashed like a full one")
		}
	})
}

type fakeLister struct{ certs []*x509.Certificate }

func (f fakeLister) List(*ListOptions) ([]*x509.Certificate, error) { return f.certs, nil }

type fakeTrustLister struct {
	fakeLister
	entries []backupTrustEntry
}

func (f fakeTrustLister) backupTrustEntries() ([]backupTrustEntry, error) { return f.entries, nil }

func TestStoreContentHash(t *testing.T) {
	c1 := newTestCA(t, "hash one")
	c2 := newTestCA(t, "hash two")
	id := NewBackupIdentity("Certifi", "")
	if id.Type != "certifi" {
		t.Fatalf("type %q", id.Type)
	}
	h1, n1, err := StoreContentHash(fakeLister{certs: []*x509.Certificate{c1, c2}}, id)
	if err != nil || n1 != 2 {
		t.Fatalf("n=%d err=%v", n1, err)
	}
	h2, _, _ := StoreContentHash(fakeLister{certs: []*x509.Certificate{c2, c1}}, id)
	if h1 != h2 {
		t.Fatal("List order changed the hash")
	}
	// A store with trust state is hashed from it, not from List.
	tl := fakeTrustLister{fakeLister: fakeLister{certs: []*x509.Certificate{c1}}, entries: []backupTrustEntry{
		{fingerprint: strings.Repeat("aa", 32), state: "nss:CT,C,C"},
	}}
	h3, n3, err := StoreContentHash(tl, id)
	if err != nil || n3 != 1 {
		t.Fatalf("n=%d err=%v", n3, err)
	}
	if h3 != contentHash(id, tl.entries) {
		t.Fatal("trust entries were not used")
	}
}

func TestCanonicalStorePath(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real.pem")
	if err := os.WriteFile(real, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.pem")
	if err := os.Symlink(real, link); err != nil {
		t.Skip(err)
	}
	want := CanonicalStorePath(real)
	if got := CanonicalStorePath(link); got != want {
		t.Fatalf("symlink %q != %q", got, want)
	}
	if got := CanonicalStorePath(filepath.Join(dir, ".", "real.pem")); got != want {
		t.Fatalf("unclean %q != %q", got, want)
	}
	if got := CanonicalStorePath(`Cert:\LocalMachine\Root`); got != `Cert:\LocalMachine\Root` {
		t.Fatalf("windows store %q", got)
	}
	if got := CanonicalStorePath(""); got != "" {
		t.Fatalf("empty %q", got)
	}
}

func TestBackupDirNaming(t *testing.T) {
	ts := time.Date(2026, 12, 15, 23, 30, 5, 0, time.FixedZone("CST", -6*3600))
	if got := backupDirName(ts, 1); got != "trustprune-backup-20261216T053005Z" {
		t.Fatalf("name %q", got)
	}
	if got := backupDirName(ts, 3); got != "trustprune-backup-20261216T053005Z-3" {
		t.Fatalf("name %q", got)
	}
	for _, tc := range []struct {
		name string
		seq  int
		ok   bool
	}{
		{"trustprune-backup-20261216T053005Z", 1, true},
		{"trustprune-backup-20261216T053005Z-2", 2, true},
		{"trustprune-backup-20261216T053005Z-10", 10, true},
		{"trustprune-backup-20261216T053005Z-1", 0, false},
		{"trustprune-backup-20261216T053005Z-02", 0, false},
		{"trustprune-backup-20261216T053005Z-", 0, false},
		{"trustprune-backup-20261216T05:30:05Z", 0, false},
		{"trustprune-backup-notes", 0, false},
		{"1765863005", 0, false},
	} {
		got, seq, ok := parseBackupDirName(tc.name)
		if ok != tc.ok || seq != tc.seq {
			t.Errorf("%s: seq=%d ok=%v", tc.name, seq, ok)
			continue
		}
		if ok && !got.Equal(ts) {
			t.Errorf("%s: time %v", tc.name, got)
		}
		if tc.ok {
			if unix, ok := backupBasenameUnix(tc.name); !ok || unix != ts.Unix() {
				t.Errorf("%s: backupBasenameUnix=%d ok=%v", tc.name, unix, ok)
			}
		}
	}
}

func TestBackupNameKeyOrder(t *testing.T) {
	k := func(name string) int64 {
		t.Helper()
		v, ok := backupNameKey(name)
		if !ok {
			t.Fatalf("%s did not parse", name)
		}
		return v
	}
	base := "trustprune-backup-20261216T053005Z"
	if k(base+"-10") <= k(base+"-9") || k(base+"-2") <= k(base) {
		t.Fatal("collision suffixes are not ordered numerically")
	}
	// The legacy unix name for the same second sorts before the new name.
	legacy := strconv.FormatInt(time.Date(2026, 12, 16, 5, 30, 5, 0, time.UTC).Unix(), 10)
	if legacy != "1797399005" {
		t.Fatalf("legacy fixture %s is not the same second as %s", legacy, base)
	}
	if k(base) <= k(legacy) {
		t.Fatal("new name did not sort after the legacy name for the same second")
	}
	if k("trustprune-backup-20261216T053006Z") <= k(base+"-999") {
		t.Fatal("a later second did not sort after every earlier suffix")
	}
	// Suffixes above the allocator's limit are not backup names, so a
	// hand-made name never outranks a backup from a later second.
	for _, bad := range []string{base + "-1000", base + "-1002"} {
		if _, ok := backupNameKey(bad); ok {
			t.Fatalf("%s parsed as a backup name", bad)
		}
	}
	got := pickLatestBackupName([]string{base, base + "-10", base + "-9", legacy})
	if got != base+"-10" {
		t.Fatalf("latest %q", got)
	}
}

func TestMkdirExclusiveTimestampCollisions(t *testing.T) {
	fixed := time.Date(2026, 12, 16, 5, 30, 5, 0, time.UTC)
	orig := backupNow
	backupNow = func() time.Time { return fixed }
	t.Cleanup(func() { backupNow = orig })

	parent := t.TempDir()
	want := []string{
		"trustprune-backup-20261216T053005Z",
		"trustprune-backup-20261216T053005Z-2",
		"trustprune-backup-20261216T053005Z-3",
	}
	for _, w := range want {
		got, err := mkdirExclusiveTimestamp(parent)
		if err != nil {
			t.Fatal(err)
		}
		if filepath.Base(got) != w {
			t.Fatalf("got %s want %s", filepath.Base(got), w)
		}
	}
	latest, err := getLatestBackupAmong(parent, "")
	if err != nil || filepath.Base(latest) != want[2] {
		t.Fatalf("latest %q err=%v", latest, err)
	}
}

func TestMkdirExclusiveTimestampNeverReusesFreedSuffix(t *testing.T) {
	fixed := time.Date(2026, 12, 16, 5, 30, 5, 0, time.UTC)
	orig := backupNow
	backupNow = func() time.Time { return fixed }
	t.Cleanup(func() { backupNow = orig })

	parent := t.TempDir()
	var made []string
	for i := 0; i < 3; i++ {
		got, err := mkdirExclusiveTimestamp(parent)
		if err != nil {
			t.Fatal(err)
		}
		made = append(made, got)
	}
	// --keep 1 removed the two older ones; only -3 is left.
	for _, p := range made[:2] {
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
	}
	got, err := mkdirExclusiveTimestamp(parent)
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(got) != "trustprune-backup-20261216T053005Z-4" {
		t.Fatalf("got %s, want -4 above the retained -3", filepath.Base(got))
	}
	latest, err := getLatestBackupAmong(parent, "")
	if err != nil || latest != got {
		t.Fatalf("latest %q err=%v, want the new backup %q", latest, err, got)
	}

	// Another second starts at no suffix again.
	backupNow = func() time.Time { return fixed.Add(time.Second) }
	got, err = mkdirExclusiveTimestamp(parent)
	if err != nil || filepath.Base(got) != "trustprune-backup-20261216T053006Z" {
		t.Fatalf("next second: %q err=%v", got, err)
	}
}

type fakeSaver struct {
	latest string
}

func (f fakeSaver) Backup() error                    { return nil }
func (f fakeSaver) GetLatestBackup() (string, error) { return f.latest, nil }
func (f fakeSaver) Restore(string) error             { return nil }

func writeTestBackup(t *testing.T, parent, name string, id BackupIdentity, created time.Time) string {
	t.Helper()
	dir := filepath.Join(parent, name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "cacert.pem"), []byte("pem"), 0o600); err != nil {
		t.Fatal(err)
	}
	m := BackupManifest{
		ManifestVersion: BackupManifestVersion,
		ToolVersion:     "test",
		Created:         created,
		StoreType:       id.Type,
		StorePath:       id.Path,
		ContentHash:     contentHash(id, nil),
	}
	if err := WriteBackupManifest(dir, m); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestBackupManifestRoundTrip(t *testing.T) {
	id := BackupIdentity{Type: "certifi", Path: "/x/cacert.pem"}
	dir := writeTestBackup(t, t.TempDir(), "trustprune-backup-20261216T053005Z", id, time.Unix(1765863005, 0).UTC())
	m, err := ReadBackupManifest(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !id.matches(m) || m.ToolVersion != "test" {
		t.Fatalf("manifest %+v", m)
	}
	// A manifest from a future schema is not trusted.
	if err := os.WriteFile(dirManifestPath(dir), []byte(`{"manifest_version":2}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadBackupManifest(dir); err == nil {
		t.Fatal("expected an invalid manifest error")
	}
	// A file backup keeps its manifest next to it.
	f := filepath.Join(t.TempDir(), "cacerts-1765863005.bck")
	if err := os.WriteFile(f, []byte("ks"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := WriteBackupManifest(f, NewBackupManifest(id, contentHash(id, nil), 0)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(f + ".trustprune-backup.json"); err != nil {
		t.Fatal(err)
	}
	if !isBackupSourceSidecar(filepath.Base(f) + ".trustprune-backup.json") {
		t.Fatal("manifests must not be picked as backups")
	}
	// A store file that merely has the manifest name is store data.
	if isBackupSourceSidecar(BackupManifestName) {
		t.Fatal("a copied store file named like a manifest was treated as a sidecar")
	}
}

func TestLatestBackupMatches(t *testing.T) {
	id := BackupIdentity{Type: "certifi", Path: "/x/cacert.pem"}
	parent := t.TempDir()
	dir := writeTestBackup(t, parent, "trustprune-backup-20261216T053005Z", id, time.Now().UTC())
	hash := contentHash(id, nil)

	if _, ok, err := LatestBackupMatches(fakeSaver{latest: dir}, id, hash); err != nil || !ok {
		t.Fatalf("ok=%v err=%v", ok, err)
	}
	if _, ok, _ := LatestBackupMatches(fakeSaver{latest: dir}, id, "v1:"+strings.Repeat("0", 64)); ok {
		t.Fatal("different hash matched")
	}
	other := BackupIdentity{Type: id.Type, Path: "/y/cacert.pem"}
	if _, ok, _ := LatestBackupMatches(fakeSaver{latest: dir}, other, hash); ok {
		t.Fatal("manifest for another path matched")
	}
	// A newer backup with no manifest decides: an older matching manifest is
	// not reused past it.
	legacy := filepath.Join(parent, "1797399006")
	if err := os.MkdirAll(legacy, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := LatestBackupMatches(fakeSaver{latest: legacy}, id, hash); err != nil || ok {
		t.Fatalf("legacy backup without a manifest: ok=%v err=%v", ok, err)
	}
	if latest, ok, err := LatestBackupMatches(fakeSaver{}, id, hash); err != nil || ok || latest != "" {
		t.Fatalf("no backup: latest=%q ok=%v err=%v", latest, ok, err)
	}
}

func TestPruneBackupsKeepAndDryRun(t *testing.T) {
	id := BackupIdentity{Type: "certifi", Path: "/x/cacert.pem"}
	other := BackupIdentity{Type: "certifi", Path: "/y/cacert.pem"}
	parent := t.TempDir()
	t0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	var ours []string
	for i := 0; i < 4; i++ {
		created := t0.Add(time.Duration(i) * time.Hour)
		ours = append(ours, writeTestBackup(t, parent, backupDirName(created, 1), id, created))
	}
	newest := ours[3]

	// Things --keep must never touch.
	foreign := filepath.Join(parent, "notes")
	noManifest := filepath.Join(parent, "trustprune-backup-20261101T000000Z")
	legacy := filepath.Join(parent, "1700000000")
	for _, d := range []string{foreign, noManifest, legacy} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	otherStore := writeTestBackup(t, parent, "trustprune-backup-20261101T000001Z", other, t0.Add(-time.Hour))
	badManifest := filepath.Join(parent, "trustprune-backup-20261101T000002Z")
	if err := os.MkdirAll(badManifest, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dirManifestPath(badManifest), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	strayFile := filepath.Join(parent, "trustprune-backup-20261101T000003Z")
	if err := os.WriteFile(strayFile, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	untouched := []string{foreign, noManifest, legacy, otherStore, badManifest, strayFile}

	s := fakeSaver{latest: newest}
	if _, err := PruneBackups(s, id, 0, true); err == nil {
		t.Fatal("keep 0 must be rejected")
	}

	removed, err := PruneBackups(s, id, 2, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(removed) != 2 || removed[0] != ours[1] || removed[1] != ours[0] {
		t.Fatalf("dry-run removed %v", removed)
	}
	for _, p := range append(append([]string{}, ours...), untouched...) {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("dry-run deleted %s", p)
		}
	}

	removed, err = PruneBackups(s, id, 2, false)
	if err != nil || len(removed) != 2 {
		t.Fatalf("removed %v err=%v", removed, err)
	}
	for _, p := range ours[:2] {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("%s not removed", p)
		}
	}
	for _, p := range append([]string{ours[2], ours[3]}, untouched...) {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("%s was removed", p)
		}
	}

	removed, err = PruneBackups(s, id, 1, false)
	if err != nil || len(removed) != 1 || removed[0] != ours[2] {
		t.Fatalf("keep 1 removed %v err=%v", removed, err)
	}
	if _, err := os.Stat(newest); err != nil {
		t.Fatal("newest backup removed")
	}
}

func TestPruneBackupsNeverRemovesLatestOrStore(t *testing.T) {
	parent := t.TempDir()
	// The live store sits inside a prefixed directory that has a manifest for
	// itself; it must not be removed.
	storeDir := filepath.Join(parent, "trustprune-backup-20261101T000000Z")
	id := BackupIdentity{Type: "openssl", Path: filepath.Join(storeDir, "certs")}
	writeTestBackup(t, parent, filepath.Base(storeDir), id, time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC))

	// GetLatestBackup's pick has an older manifest time than another backup;
	// it is still kept.
	latest := writeTestBackup(t, parent, "trustprune-backup-20261201T000000Z", id, time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC))
	newer := writeTestBackup(t, parent, "trustprune-backup-20261130T000000Z", id, time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC))

	removed, err := PruneBackups(fakeSaver{latest: latest}, id, 1, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(removed) != 0 {
		t.Fatalf("removed %v", removed)
	}
	for _, p := range []string{storeDir, latest, newer} {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("%s removed", p)
		}
	}
	if !overlapsStore(storeDir, id.Path) || overlapsStore(newer, id.Path) {
		t.Fatal("overlapsStore")
	}
}

func TestPruneBackupsJavaFiles(t *testing.T) {
	parent := t.TempDir()
	id := BackupIdentity{Type: "java", Path: "/jdk/lib/security/cacerts"}
	var files []string
	for i, ts := range []string{"1765000000", "1765000100", "1765000200"} {
		f := filepath.Join(parent, "cacerts-"+ts+".bck")
		if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f+".source", []byte(id.Path+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		m := NewBackupManifest(id, contentHash(id, nil), 0)
		m.Created = time.Unix(1765000000+int64(i)*100, 0).UTC()
		if err := WriteBackupManifest(f, m); err != nil {
			t.Fatal(err)
		}
		files = append(files, f)
	}
	unmanaged := filepath.Join(parent, "cacerts-1764000000.bck")
	if err := os.WriteFile(unmanaged, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	removed, err := PruneBackups(fakeSaver{latest: files[2]}, id, 2, false)
	if err != nil || len(removed) != 1 || removed[0] != files[0] {
		t.Fatalf("removed %v err=%v", removed, err)
	}
	for _, p := range []string{files[0], files[0] + ".source", files[0] + backupManifestSidecarSuffix} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("%s not removed", p)
		}
	}
	for _, p := range []string{files[1], files[2], unmanaged} {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("%s removed", p)
		}
	}
}

// The manifest lives beside the backup, so restore copies every payload
// file back, including a store file that happens to have the manifest name.
func TestOpenSSLDirRestoreKeepsPayloadManifestName(t *testing.T) {
	s, dir, _ := opensslDirEnv(t)
	SetDryRun(false)
	payload := filepath.Join(dir, BackupManifestName)
	if err := os.WriteFile(payload, []byte("store data\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.Backup(); err != nil {
		t.Fatal(err)
	}
	latest, err := s.GetLatestBackup()
	if err != nil || latest == "" {
		t.Fatalf("latest %q err=%v", latest, err)
	}
	id := BackupIdentity{Type: "openssl", Path: dir}
	if err := WriteBackupManifest(latest, NewBackupManifest(id, contentHash(id, nil), 3)); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(latest, BackupManifestName)); err != nil || string(b) != "store data\n" {
		t.Fatalf("manifest write touched the copied store file: %q %v", b, err)
	}
	if err := os.Remove(payload); err != nil {
		t.Fatal(err)
	}
	if err := s.Restore(""); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(payload); err != nil || string(b) != "store data\n" {
		t.Fatalf("restore dropped the store file named %s: %q %v", BackupManifestName, b, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "."+filepath.Base(latest)+".trustprune-backup.json")); !os.IsNotExist(err) {
		t.Fatalf("manifest copied into the live store: %v", err)
	}
}
