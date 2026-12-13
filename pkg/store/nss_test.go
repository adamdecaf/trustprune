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

package store

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestStoreNSS_certdbDiscovery(t *testing.T) {
	// create a dir, add a 'cert.db' file and verify we can discover it
	tmp, err := os.MkdirTemp("", "nss-discovery")
	if err != nil {
		t.Error(err)
	}
	defer os.Remove(tmp)

	// Verify we don't find anything in an empty dir
	if containsCertdb(tmp) {
		t.Errorf("%s shouldn't contain a cert.db", tmp)
	}

	// Create a blank cert.db file
	where := filepath.Join(tmp, "cert9.db")
	err = os.WriteFile(where, []byte("data"), 0644)
	if err != nil {
		t.Error(err)
	}

	// Now we should find the cert.db path
	if !containsCertdb(tmp) {
		t.Errorf("should have found cert.db in %s", tmp)
	}
}

func TestNSSAppendScheme_Cert9Directory(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "cert9.db"), []byte("x"), 0644); err != nil {
		t.Fatal(err)
	}
	got := cutil.appendScheme(dir)
	want := "sql:" + dir
	if got != want {
		t.Fatalf("appendScheme(cert9 dir)=%q want %q", got, want)
	}
}

func TestNSSAppendScheme_Cert8Directory(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "cert8.db"), []byte("x"), 0644); err != nil {
		t.Fatal(err)
	}
	got := cutil.appendScheme(dir)
	want := "dbm:" + dir
	if got != want {
		t.Fatalf("appendScheme(cert8 dir)=%q want %q", got, want)
	}
}

func TestNSSAppendScheme_PrefersCert9WhenBothPresent(t *testing.T) {
	// Firefox leaves cert8.db after migrating to the shared DB.
	dir := t.TempDir()
	for _, name := range []string{"cert9.db", "cert8.db"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	got := cutil.appendScheme(dir)
	want := "sql:" + dir
	if got != want {
		t.Fatalf("appendScheme(both)=%q want %q", got, want)
	}
}

func TestNSSAppendScheme_FilePathUsesParent(t *testing.T) {
	dir := t.TempDir()
	cert9 := filepath.Join(dir, "cert9.db")
	if err := os.WriteFile(cert9, []byte("x"), 0644); err != nil {
		t.Fatal(err)
	}
	got := cutil.appendScheme(cert9)
	want := "sql:" + dir
	if got != want {
		t.Fatalf("appendScheme(cert9 file)=%q want %q", got, want)
	}

	cert8 := filepath.Join(dir, "cert8.db")
	if err := os.WriteFile(cert8, []byte("x"), 0644); err != nil {
		t.Fatal(err)
	}
	// Explicit cert8.db path still selects dbm: even if cert9 exists alongside.
	got = cutil.appendScheme(cert8)
	want = "dbm:" + dir
	if got != want {
		t.Fatalf("appendScheme(cert8 file)=%q want %q", got, want)
	}
}

func TestNSSNotifyToRestart_OnlyCert8(t *testing.T) {
	capture := func(fn func()) []byte {
		t.Helper()
		old := os.Stdout
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		os.Stdout = w
		defer func() { os.Stdout = old }()
		fn()
		_ = w.Close()
		out, err := io.ReadAll(r)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}

	cert8Dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(cert8Dir, "cert8.db"), []byte("x"), 0644); err != nil {
		t.Fatal(err)
	}
	s := nssStore{nssType: "firefox-test", foundCertdbLocation: cert8Dir, notify: &sync.Once{}}
	out := capture(func() {
		s.notifyToRestart()
		s.notifyToRestart() // Once: second call must not print again
	})
	if !bytes.Contains(out, []byte("Restart Firefox-test")) {
		t.Fatalf("expected restart hint on stdout, got %q", out)
	}
	if bytes.Count(out, []byte("Restart Firefox-test")) != 1 {
		t.Fatalf("expected single restart hint, got %q", out)
	}

	cert9Dir := t.TempDir()
	for _, name := range []string{"cert9.db", "cert8.db"} {
		if err := os.WriteFile(filepath.Join(cert9Dir, name), []byte("x"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	s = nssStore{nssType: "firefox-test", foundCertdbLocation: cert9Dir, notify: &sync.Once{}}
	out = capture(func() { s.notifyToRestart() })
	if len(out) != 0 {
		t.Fatalf("cert9 profile should not print restart hint, got %q", out)
	}
}

func TestNSSNotifyRestart_CountOnlyOmitsNotice(t *testing.T) {
	t.Cleanup(func() { SetAllowlistCountOnly(false) })

	capture := func(fn func()) []byte {
		t.Helper()
		old := os.Stdout
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		os.Stdout = w
		defer func() { os.Stdout = old }()
		fn()
		_ = w.Close()
		out, err := io.ReadAll(r)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}

	cert8Dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(cert8Dir, "cert8.db"), []byte("x"), 0644); err != nil {
		t.Fatal(err)
	}
	s := nssStore{nssType: "firefox-test", foundCertdbLocation: cert8Dir, notify: &sync.Once{}}

	SetAllowlistCountOnly(true)
	out := capture(func() {
		s.notifyToRestart()
		s.notifyRestart()
	})
	if len(out) != 0 {
		t.Fatalf("count-only should omit the restart notice, got %q", out)
	}

	SetAllowlistCountOnly(false)
	out = capture(func() { s.notifyToRestart() })
	if !bytes.Contains(out, []byte("Restart Firefox-test")) {
		t.Fatalf("expected restart hint after count-only, got %q", out)
	}
}

func TestNssStore_NormalizesCertDBFilePath(t *testing.T) {
	dir := t.TempDir()
	cert9 := filepath.Join(dir, "cert9.db")
	if err := os.WriteFile(cert9, []byte("x"), 0644); err != nil {
		t.Fatal(err)
	}
	s := NssStore("firefox-test", "0", cert9).(nssStore)
	if s.foundCertdbLocation != dir {
		t.Fatalf("foundCertdbLocation=%q want %q", s.foundCertdbLocation, dir)
	}
}

func TestNSSRestore_RejectsCert8BackupIntoCert9Profile(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	nssdbDir := filepath.Join(home, "profile")
	if err := os.MkdirAll(nssdbDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nssdbDir, "cert9.db"), []byte("live-cert9\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nssdbDir, "key4.db"), []byte("live-key4\n"), 0644); err != nil {
		t.Fatal(err)
	}

	backup := filepath.Join(home, "backup")
	if err := os.MkdirAll(backup, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(backup, "cert8.db"), []byte("old-cert8\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(backup, "key3.db"), []byte("old-key3\n"), 0644); err != nil {
		t.Fatal(err)
	}

	s := NssStore("firefox-test", "0", nssdbDir)
	nssStampSource(t, backup, nssdbDir)
	err := s.Restore(backup)
	if err == nil || !bytes.Contains([]byte(err.Error()), []byte("cannot restore legacy cert8.db")) {
		t.Fatalf("expected incompatible restore error, got %v", err)
	}
	got, err := os.ReadFile(filepath.Join(nssdbDir, "cert9.db"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, []byte("live-cert9\n")) {
		t.Fatalf("live cert9.db mutated: %q", got)
	}
}

func TestNSSRestore_Cert9PrintsRestartHint(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	nssdbDir := filepath.Join(home, "profile")
	if err := os.MkdirAll(nssdbDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nssdbDir, "cert9.db"), []byte("live\n"), 0644); err != nil {
		t.Fatal(err)
	}

	backup := filepath.Join(home, "backup")
	if err := os.MkdirAll(backup, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(backup, "cert9.db"), []byte("bak\n"), 0644); err != nil {
		t.Fatal(err)
	}

	s := NssStore("firefox-test", "0", nssdbDir).(nssStore)
	nssStampSource(t, backup, nssdbDir)
	oldOut, oldErr := os.Stdout, os.Stderr
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	er, ew, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout, os.Stderr = w, ew
	err = s.Restore(backup)
	_ = w.Close()
	_ = ew.Close()
	os.Stdout, os.Stderr = oldOut, oldErr
	if err != nil {
		t.Fatalf("Restore: %v", err)
	}
	out, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	errOut, err := io.ReadAll(er)
	if err != nil {
		t.Fatal(err)
	}
	// Restore is silent on stdout by default; the restart hint goes to stderr.
	if len(out) != 0 {
		t.Fatalf("restore should print nothing on stdout, got %q", out)
	}
	if !bytes.Contains(errOut, []byte("Restart Firefox-test")) {
		t.Fatalf("expected restart hint on stderr after cert9 restore, got %q", errOut)
	}
}

func TestStoreNSS_trustedForSSL(t *testing.T) {
	trusted := map[string]bool{
		// trusted attrs
		"c,c,c": true,
		",,":    true,
		"CT,,":  true,
		"u,,":   true,
		"wC,,":  true,
		// not trusted
		"p,p,p": false,
		"p,,":   false,
	}
	for attrs, answer := range trusted {
		item := certdbItem{trustAttrs: attrs}
		if res := item.trustedForSSL(); res != answer {
			t.Errorf("attrs (%s), trustedForSSL()=%v should be %v", attrs, res, answer)
		}
	}
}

func TestStoreNSS_BackupCert9ProfileSet(t *testing.T) {
	// cert9 layout: cert9.db + key4.db + pkcs11.txt (copy whichever exist).
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)

	nssdbDir := filepath.Join(t.TempDir(), "nssdb")
	if err := os.MkdirAll(nssdbDir, 0755); err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{
		"cert9.db":      []byte("cert9-payload\n"),
		"key4.db":       []byte("key4-payload\n"),
		"pkcs11.txt":    []byte("pkcs11-payload\n"),
		"unrelated.txt": []byte("should-not-be-backed-up\n"),
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(nssdbDir, name), body, 0644); err != nil {
			t.Fatal(err)
		}
	}

	s := NssStore("firefox-test", "0", nssdbDir)
	if err := s.Backup(); err != nil {
		t.Fatalf("Backup: %v", err)
	}
	latest, err := s.GetLatestBackup()
	if err != nil || latest == "" {
		t.Fatalf("GetLatestBackup: path=%q err=%v", latest, err)
	}
	st, err := os.Stat(latest)
	if err != nil || !st.IsDir() {
		t.Fatalf("latest backup should be a directory, got %s err=%v", latest, err)
	}
	for _, name := range []string{"cert9.db", "key4.db", "pkcs11.txt"} {
		got, err := os.ReadFile(filepath.Join(latest, name))
		if err != nil {
			t.Fatalf("missing %s in backup: %v", name, err)
		}
		if !bytes.Equal(got, files[name]) {
			t.Fatalf("%s content mismatch", name)
		}
	}
	if _, err := os.Stat(filepath.Join(latest, "unrelated.txt")); !os.IsNotExist(err) {
		t.Fatal("unrelated.txt should not be in the backup set")
	}
}

func TestStoreNSS_BackupCert8ProfileSet(t *testing.T) {
	// Legacy cert8 layout: cert8.db + key3.db + secmod.db.
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)

	nssdbDir := filepath.Join(t.TempDir(), "nssdb")
	if err := os.MkdirAll(nssdbDir, 0755); err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{
		"cert8.db":  []byte("cert8-payload\n"),
		"key3.db":   []byte("key3-payload\n"),
		"secmod.db": []byte("secmod-payload\n"),
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(nssdbDir, name), body, 0644); err != nil {
			t.Fatal(err)
		}
	}

	s := NssStore("firefox-test", "0", nssdbDir)
	if err := s.Backup(); err != nil {
		t.Fatalf("Backup: %v", err)
	}
	latest, err := s.GetLatestBackup()
	if err != nil || latest == "" {
		t.Fatalf("GetLatestBackup: path=%q err=%v", latest, err)
	}
	for _, name := range []string{"cert8.db", "key3.db", "secmod.db"} {
		got, err := os.ReadFile(filepath.Join(latest, name))
		if err != nil {
			t.Fatalf("missing %s in backup: %v", name, err)
		}
		if !bytes.Equal(got, files[name]) {
			t.Fatalf("%s content mismatch", name)
		}
	}
}

func TestStoreNSS_BackupCert9PartialSet(t *testing.T) {
	// Copy whichever members of the set exist (cert9.db required to select the set).
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)

	nssdbDir := filepath.Join(t.TempDir(), "nssdb")
	if err := os.MkdirAll(nssdbDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nssdbDir, "cert9.db"), []byte("cert9-only\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nssdbDir, "key4.db"), []byte("key4-only\n"), 0644); err != nil {
		t.Fatal(err)
	}
	// pkcs11.txt intentionally absent

	s := NssStore("firefox-test", "0", nssdbDir)
	if err := s.Backup(); err != nil {
		t.Fatalf("Backup: %v", err)
	}
	latest, err := s.GetLatestBackup()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(latest, "cert9.db")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(latest, "key4.db")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(latest, "pkcs11.txt")); !os.IsNotExist(err) {
		t.Fatal("pkcs11.txt should be absent from backup when missing in profile")
	}
}

func TestStoreNSS_BackupRestoreCert9ProfileRoundTrip(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)

	nssdbDir := filepath.Join(t.TempDir(), "nssdb")
	if err := os.MkdirAll(nssdbDir, 0755); err != nil {
		t.Fatal(err)
	}
	original := map[string][]byte{
		"cert9.db":   []byte("cert9-rt\n"),
		"key4.db":    []byte("key4-rt\n"),
		"pkcs11.txt": []byte("pkcs11-rt\n"),
	}
	for name, body := range original {
		if err := os.WriteFile(filepath.Join(nssdbDir, name), body, 0644); err != nil {
			t.Fatal(err)
		}
	}

	s := NssStore("firefox-test", "0", nssdbDir)
	if err := s.Backup(); err != nil {
		t.Fatalf("Backup: %v", err)
	}
	for name := range original {
		if err := os.WriteFile(filepath.Join(nssdbDir, name), []byte("mutated-"+name+"\n"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Restore(""); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	for name, want := range original {
		got, err := os.ReadFile(filepath.Join(nssdbDir, name))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("%s after restore: got %q want %q", name, got, want)
		}
	}
}

func TestStoreNSS_BackupRestoreCert8ProfileRoundTrip(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)

	nssdbDir := filepath.Join(t.TempDir(), "nssdb")
	if err := os.MkdirAll(nssdbDir, 0755); err != nil {
		t.Fatal(err)
	}
	original := map[string][]byte{
		"cert8.db":  []byte("cert8-rt\n"),
		"key3.db":   []byte("key3-rt\n"),
		"secmod.db": []byte("secmod-rt\n"),
	}
	for name, body := range original {
		if err := os.WriteFile(filepath.Join(nssdbDir, name), body, 0644); err != nil {
			t.Fatal(err)
		}
	}

	s := NssStore("firefox-test", "0", nssdbDir)
	if err := s.Backup(); err != nil {
		t.Fatalf("Backup: %v", err)
	}
	for name := range original {
		if err := os.WriteFile(filepath.Join(nssdbDir, name), []byte("mutated-"+name+"\n"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Restore(""); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	for name, want := range original {
		got, err := os.ReadFile(filepath.Join(nssdbDir, name))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("%s after restore: got %q want %q", name, got, want)
		}
	}
}

func TestStoreNSS_RestoreHonorsWhereFolder(t *testing.T) {
	// Restore(where) with a directory must copy the full profile set from that folder.
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)

	nssdbDir := filepath.Join(t.TempDir(), "nssdb")
	if err := os.MkdirAll(nssdbDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nssdbDir, "cert9.db"), []byte("live-cert9\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nssdbDir, "key4.db"), []byte("live-key4\n"), 0644); err != nil {
		t.Fatal(err)
	}

	alternate := t.TempDir()
	want := map[string][]byte{
		"cert9.db":   []byte("alt-cert9\n"),
		"key4.db":    []byte("alt-key4\n"),
		"pkcs11.txt": []byte("alt-pkcs11\n"),
	}
	for name, body := range want {
		if err := os.WriteFile(filepath.Join(alternate, name), body, 0644); err != nil {
			t.Fatal(err)
		}
	}

	s := NssStore("firefox-test", "0", nssdbDir)
	nssStampSource(t, alternate, nssdbDir)
	if err := s.Restore(alternate); err != nil {
		t.Fatalf("Restore(where folder): %v", err)
	}
	for name, body := range want {
		got, err := os.ReadFile(filepath.Join(nssdbDir, name))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !bytes.Equal(got, body) {
			t.Fatalf("%s: got %q want %q", name, got, body)
		}
	}
}

func TestStoreNSS_RestoreHonorsWhereSingleFile(t *testing.T) {
	// Legacy single-file -file path still restores to cert9.db.
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)

	nssdbDir := filepath.Join(t.TempDir(), "nssdb")
	if err := os.MkdirAll(nssdbDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nssdbDir, "cert9.db"), []byte("live-cert9\n"), 0644); err != nil {
		t.Fatal(err)
	}

	alternate := filepath.Join(t.TempDir(), "alternate-cert.db")
	alt := []byte("ALTERNATE-NSS-BACKUP\n")
	if err := os.WriteFile(alternate, alt, 0644); err != nil {
		t.Fatal(err)
	}

	s := NssStore("firefox-test", "0", nssdbDir)
	// A legacy single file has no source sidecar. --force is what allows it.
	SetForceRestore(true)
	t.Cleanup(func() { SetForceRestore(false) })
	if err := s.Restore(alternate); err != nil {
		t.Fatalf("Restore(where file): %v", err)
	}
	got, err := os.ReadFile(filepath.Join(nssdbDir, "cert9.db"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, alt) {
		t.Fatalf("Restore did not honor where file; got %q want %q", got, alt)
	}
}

func TestStoreNSS_FailedStageLeavesLiveIntact(t *testing.T) {
	// A mid-stage copy failure must not mutate live profile files.
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)

	nssdbDir := filepath.Join(t.TempDir(), "nssdb")
	if err := os.MkdirAll(nssdbDir, 0755); err != nil {
		t.Fatal(err)
	}
	live := map[string][]byte{
		"cert9.db":   []byte("live-cert9\n"),
		"key4.db":    []byte("live-key4\n"),
		"pkcs11.txt": []byte("live-pkcs11\n"),
	}
	for name, body := range live {
		if err := os.WriteFile(filepath.Join(nssdbDir, name), body, 0644); err != nil {
			t.Fatal(err)
		}
	}

	backup := t.TempDir()
	if err := os.WriteFile(filepath.Join(backup, "cert9.db"), []byte("backup-cert9\n"), 0644); err != nil {
		t.Fatal(err)
	}
	// Directory where a file is expected makes CopyFile fail (EISDIR on read).
	if err := os.Mkdir(filepath.Join(backup, "key4.db"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(backup, "pkcs11.txt"), []byte("backup-pkcs11\n"), 0644); err != nil {
		t.Fatal(err)
	}

	s := NssStore("firefox-test", "0", nssdbDir)
	nssStampSource(t, backup, nssdbDir)
	if err := s.Restore(backup); err == nil {
		t.Fatal("expected Restore to fail when staging key4.db")
	}
	for name, want := range live {
		got, err := os.ReadFile(filepath.Join(nssdbDir, name))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("%s mutated after failed stage: got %q want %q", name, got, want)
		}
	}
	if nssPathExists(t, nssdbDir+".restore-tmp") {
		t.Errorf("restore-tmp left behind: %s", nssdbDir+".restore-tmp")
	}
	if nssPathExists(t, nssdbDir+".restore-old") {
		t.Errorf("restore-old left behind: %s", nssdbDir+".restore-old")
	}
}

func TestStoreNSS_RestoreTmpCleanedOnStageFailure(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)

	nssdbDir := filepath.Join(t.TempDir(), "nssdb")
	if err := os.MkdirAll(nssdbDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nssdbDir, "cert9.db"), []byte("live\n"), 0644); err != nil {
		t.Fatal(err)
	}

	backup := t.TempDir()
	if err := os.WriteFile(filepath.Join(backup, "cert9.db"), []byte("backup\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(backup, "key4.db"), 0755); err != nil {
		t.Fatal(err)
	}

	tmp := nssdbDir + ".restore-tmp"
	if err := os.MkdirAll(tmp, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "stale"), []byte("x"), 0644); err != nil {
		t.Fatal(err)
	}

	s := NssStore("firefox-test", "0", nssdbDir)
	nssStampSource(t, backup, nssdbDir)
	if err := s.Restore(backup); err == nil {
		t.Fatal("expected Restore to fail")
	}
	if nssPathExists(t, tmp) {
		t.Fatalf("expected %s cleaned up after stage failure", tmp)
	}
}

func TestStoreNSS_SwapRollbackRestoresLive(t *testing.T) {
	// Mid-swap failure after the first file is installed must put live back.
	dst := t.TempDir()
	tmp := dst + ".restore-tmp"
	aside := dst + ".restore-old"
	if err := os.MkdirAll(tmp, 0755); err != nil {
		t.Fatal(err)
	}
	live := map[string][]byte{
		"cert9.db": []byte("live-cert9\n"),
		"key4.db":  []byte("live-key4\n"),
	}
	for name, body := range live {
		if err := os.WriteFile(filepath.Join(dst, name), body, 0644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(tmp, "cert9.db"), []byte("staged-cert9\n"), 0644); err != nil {
		t.Fatal(err)
	}
	// Missing staged key4.db makes the second rename fail after cert9 swapped.

	err := nssSwapStagedFiles(dst, tmp, aside, []string{"cert9.db", "key4.db"})
	if err == nil {
		t.Fatal("expected swap to fail on missing staged key4.db")
	}
	for name, want := range live {
		got, err := os.ReadFile(filepath.Join(dst, name))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("%s after rollback: got %q want %q", name, got, want)
		}
	}
	if nssPathExists(t, tmp) {
		t.Errorf("tmp left behind: %s", tmp)
	}
	if nssPathExists(t, aside) {
		t.Errorf("aside left behind: %s", aside)
	}
}

func TestStoreNSS_SwapRollbackRemovesNewFile(t *testing.T) {
	// A file with no live copy must be removed when a later swap step fails.
	dst := t.TempDir()
	tmp := dst + ".restore-tmp"
	aside := dst + ".restore-old"
	if err := os.MkdirAll(tmp, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dst, "cert9.db"), []byte("live-cert9\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "key4.db"), []byte("staged-key4\n"), 0644); err != nil {
		t.Fatal(err)
	}
	// No live key4.db and no staged cert9.db: key4 installs, then cert9 fails.

	err := nssSwapStagedFiles(dst, tmp, aside, []string{"key4.db", "cert9.db"})
	if err == nil {
		t.Fatal("expected swap to fail on missing staged cert9.db")
	}
	if nssPathExists(t, filepath.Join(dst, "key4.db")) {
		t.Errorf("newly installed key4.db left after rollback")
	}
	got, err := os.ReadFile(filepath.Join(dst, "cert9.db"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, []byte("live-cert9\n")) {
		t.Fatalf("cert9.db after rollback: got %q", got)
	}
	if nssPathExists(t, tmp) {
		t.Errorf("tmp left behind: %s", tmp)
	}
	if nssPathExists(t, aside) {
		t.Errorf("aside left behind: %s", aside)
	}
}

func TestStoreNSS_RejectsNonEmptyAside(t *testing.T) {
	dst := t.TempDir()
	tmp := dst + ".restore-tmp"
	aside := dst + ".restore-old"
	if err := os.MkdirAll(tmp, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(aside, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(aside, "cert9.db"), []byte("crash-survivor\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "cert9.db"), []byte("staged\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dst, "cert9.db"), []byte("live\n"), 0644); err != nil {
		t.Fatal(err)
	}

	err := nssSwapStagedFiles(dst, tmp, aside, []string{"cert9.db"})
	if err == nil {
		t.Fatal("expected swap to reject non-empty aside")
	}
	got, err := os.ReadFile(filepath.Join(aside, "cert9.db"))
	if err != nil {
		t.Fatalf("aside should be preserved: %v", err)
	}
	if string(got) != "crash-survivor\n" {
		t.Fatalf("aside cert9.db=%q", got)
	}
	live, err := os.ReadFile(filepath.Join(dst, "cert9.db"))
	if err != nil {
		t.Fatal(err)
	}
	if string(live) != "live\n" {
		t.Fatalf("live should be untouched: %q", live)
	}
}

func TestStoreNSS_RestoreCleansTmpAndAside(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)

	nssdbDir := filepath.Join(t.TempDir(), "nssdb")
	if err := os.MkdirAll(nssdbDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nssdbDir, "cert9.db"), []byte("live\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nssdbDir, "key4.db"), []byte("live-key\n"), 0644); err != nil {
		t.Fatal(err)
	}

	backup := t.TempDir()
	if err := os.WriteFile(filepath.Join(backup, "cert9.db"), []byte("bak\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(backup, "key4.db"), []byte("bak-key\n"), 0644); err != nil {
		t.Fatal(err)
	}

	s := NssStore("firefox-test", "0", nssdbDir)
	nssStampSource(t, backup, nssdbDir)
	if err := s.Restore(backup); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if nssPathExists(t, nssdbDir+".restore-tmp") {
		t.Errorf("restore-tmp left after success")
	}
	if nssPathExists(t, nssdbDir+".restore-old") {
		t.Errorf("restore-old left after success")
	}
	got, err := os.ReadFile(filepath.Join(nssdbDir, "cert9.db"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "bak\n" {
		t.Fatalf("cert9.db=%q", got)
	}
}

func TestStoreNSS_LogsAsidePath(t *testing.T) {
	// Successful restore deletes *.restore-old, so do not print the path.
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)

	nssdbDir := filepath.Join(t.TempDir(), "nssdb")
	if err := os.MkdirAll(nssdbDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nssdbDir, "cert9.db"), []byte("live\n"), 0644); err != nil {
		t.Fatal(err)
	}

	backup := t.TempDir()
	if err := os.WriteFile(filepath.Join(backup, "cert9.db"), []byte("bak\n"), 0644); err != nil {
		t.Fatal(err)
	}

	aside := nssdbDir + ".restore-old"
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = w
	s := NssStore("firefox-test", "0", nssdbDir)
	nssStampSource(t, backup, nssdbDir)
	err = s.Restore(backup)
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
	if nssPathExists(t, aside) {
		t.Errorf("aside left behind: %s", aside)
	}
}

func nssPathExists(t *testing.T, path string) bool {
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

func TestStoreNSS_AsideCleanupFailureWarns(t *testing.T) {
	// After a successful restore, a leftover *.restore-old is a warning, not an error.
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)

	nssdbDir := filepath.Join(t.TempDir(), "nssdb")
	if err := os.MkdirAll(nssdbDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nssdbDir, "cert9.db"), []byte("live\n"), 0644); err != nil {
		t.Fatal(err)
	}

	backup := t.TempDir()
	if err := os.WriteFile(filepath.Join(backup, "cert9.db"), []byte("bak\n"), 0644); err != nil {
		t.Fatal(err)
	}

	aside := nssdbDir + ".restore-old"
	orig := nssRemoveAll
	nssRemoveAll = func(path string) error {
		if path == aside {
			return errors.New("aside locked")
		}
		return orig(path)
	}
	t.Cleanup(func() { nssRemoveAll = orig })

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	oldOut := os.Stdout
	os.Stdout = w
	s := NssStore("firefox-test", "0", nssdbDir)
	nssStampSource(t, backup, nssdbDir)
	err = s.Restore(backup)
	_ = w.Close()
	os.Stdout = oldOut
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
	if !nssPathExists(t, aside) {
		t.Errorf("aside should remain when cleanup fails: %s", aside)
	}
}

// nssStampSource records profile as the source of a directory backup so
// restore tests that are not about the source guard still pass the check.
func nssStampSource(t *testing.T, backup, profile string) {
	t.Helper()
	if err := writeNSSBackupSource(backup, profile); err != nil {
		t.Fatal(err)
	}
}

func nssResetForce(t *testing.T) {
	t.Helper()
	SetDryRun(false)
	SetForceRestore(false)
	t.Cleanup(func() {
		SetDryRun(false)
		SetForceRestore(false)
	})
}

func TestNSSRestore_MatchingSource(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	nssResetForce(t)

	profile := filepath.Join(t.TempDir(), "profile")
	if err := os.MkdirAll(profile, 0755); err != nil {
		t.Fatal(err)
	}
	orig := []byte("cert9-orig\n")
	if err := os.WriteFile(filepath.Join(profile, "cert9.db"), orig, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(profile, "key4.db"), []byte("key4-orig\n"), 0644); err != nil {
		t.Fatal(err)
	}

	s := NssStore("firefox", "0", profile)
	if err := s.Backup(); err != nil {
		t.Fatal(err)
	}
	latest, err := s.GetLatestBackup()
	if err != nil || latest == "" {
		t.Fatalf("GetLatestBackup: %q err=%v", latest, err)
	}
	if filepath.Base(latest) == nssBackupSourceName || strings.HasSuffix(filepath.Base(latest), nssBackupSourceSuffix) {
		t.Fatalf("sidecar picked as backup: %s", latest)
	}
	got, err := readNSSBackupSource(latest)
	if err != nil || got != nssCanonicalPath(profile) {
		t.Fatalf("recorded source %q err=%v, want %q", got, err, nssCanonicalPath(profile))
	}
	if err := writeNSSBackupSource(latest, profile); err == nil {
		t.Fatal("expected O_EXCL failure on existing source sidecar")
	}
	again, err := readNSSBackupSource(latest)
	if err != nil || again != nssCanonicalPath(profile) {
		t.Fatalf("source overwritten: %q err=%v", again, err)
	}

	if err := os.WriteFile(filepath.Join(profile, "cert9.db"), []byte("mutated\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := s.Restore(""); err != nil {
		t.Fatalf("matching restore: %v", err)
	}
	body, err := os.ReadFile(filepath.Join(profile, "cert9.db"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(body, orig) {
		t.Fatalf("cert9.db after restore: %q", body)
	}
	if _, err := os.Stat(filepath.Join(profile, nssBackupSourceName)); !os.IsNotExist(err) {
		t.Fatalf("source sidecar copied into profile: %v", err)
	}
}

func TestNSSRestore_SymlinkRetargetRequiresForce(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	nssResetForce(t)

	root := t.TempDir()
	a := filepath.Join(root, "a")
	b := filepath.Join(root, "b")
	link := filepath.Join(root, "current")
	for _, dir := range []string{a, b} {
		if err := os.MkdirAll(dir, 0755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(a, "cert9.db"), []byte("from-a\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(b, "cert9.db"), []byte("live-b\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(a, link); err != nil {
		t.Skipf("symlink: %v", err)
	}

	s := NssStore("firefox", "0", link)
	if err := s.Backup(); err != nil {
		t.Fatal(err)
	}
	latest, err := s.GetLatestBackup()
	if err != nil || latest == "" {
		t.Fatalf("GetLatestBackup: %q err=%v", latest, err)
	}
	got, err := readNSSBackupSource(latest)
	if err != nil {
		t.Fatal(err)
	}
	want, err := filepath.EvalSymlinks(a)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("recorded source %q want resolved path %q", got, want)
	}

	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(b, link); err != nil {
		t.Fatal(err)
	}

	err = s.Restore("")
	if err == nil || !strings.Contains(err.Error(), "--force") {
		t.Fatalf("expected refuse after symlink retarget, got %v", err)
	}
	body, err := os.ReadFile(filepath.Join(b, "cert9.db"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(body, []byte("live-b\n")) {
		t.Fatalf("B mutated without --force: %q", body)
	}
}

func TestWriteNSSBackupSource_UnresolvablePath(t *testing.T) {
	dir := t.TempDir()
	dangling := filepath.Join(dir, "missing")
	if err := writeNSSBackupSource(dir, dangling); err == nil {
		t.Fatal("expected error for unresolvable profile path")
	}
}

func TestNSSRestore_RefusesMismatchedProfile(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	nssResetForce(t)

	a := filepath.Join(t.TempDir(), "a")
	b := filepath.Join(t.TempDir(), "b")
	for _, dir := range []string{a, b} {
		if err := os.MkdirAll(dir, 0755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(a, "cert9.db"), []byte("from-a\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(b, "cert9.db"), []byte("live-b\n"), 0644); err != nil {
		t.Fatal(err)
	}

	sA := NssStore("firefox", "0", a)
	sB := NssStore("firefox", "0", b)
	if err := sA.Backup(); err != nil {
		t.Fatal(err)
	}
	backupA, err := sA.GetLatestBackup()
	if err != nil || backupA == "" {
		t.Fatalf("latest A: %q err=%v", backupA, err)
	}

	for _, call := range []struct {
		name string
		src  string
		dry  bool
	}{
		{name: "explicit", src: backupA},
		{name: "implicit", src: ""},
		{name: "dry-run", src: backupA, dry: true},
	} {
		t.Run(call.name, func(t *testing.T) {
			SetDryRun(call.dry)
			SetForceRestore(false)
			err := sB.Restore(call.src)
			if err == nil || !strings.Contains(err.Error(), "--force") || !strings.Contains(err.Error(), "refusing restore") {
				t.Fatalf("expected mismatch refusal mentioning --force, got %v", err)
			}
			got, err := os.ReadFile(filepath.Join(b, "cert9.db"))
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != "live-b\n" {
				t.Fatalf("profile b mutated: %q", got)
			}
			if nssPathExists(t, b+".restore-tmp") {
				t.Errorf("restore-tmp created on refused restore")
			}
		})
	}
}

func TestNSSRestore_ForcedMismatch(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	nssResetForce(t)

	a := filepath.Join(t.TempDir(), "a")
	b := filepath.Join(t.TempDir(), "b")
	for _, dir := range []string{a, b} {
		if err := os.MkdirAll(dir, 0755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(a, "cert9.db"), []byte("from-a\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(b, "cert9.db"), []byte("live-b\n"), 0644); err != nil {
		t.Fatal(err)
	}
	sA := NssStore("firefox", "0", a)
	if err := sA.Backup(); err != nil {
		t.Fatal(err)
	}
	backupA, err := sA.GetLatestBackup()
	if err != nil || backupA == "" {
		t.Fatalf("latest A: %q err=%v", backupA, err)
	}

	SetForceRestore(true)
	sB := NssStore("firefox", "0", b)
	if err := sB.Restore(backupA); err != nil {
		t.Fatalf("forced mismatch restore: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(b, "cert9.db"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "from-a\n" {
		t.Fatalf("forced restore got %q", got)
	}
}

func TestNSSRestore_RefusesLegacyBackup(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	nssResetForce(t)

	profile := filepath.Join(t.TempDir(), "profile")
	if err := os.MkdirAll(profile, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(profile, "cert9.db"), []byte("live\n"), 0644); err != nil {
		t.Fatal(err)
	}
	backup := t.TempDir()
	if err := os.WriteFile(filepath.Join(backup, "cert9.db"), []byte("old\n"), 0644); err != nil {
		t.Fatal(err)
	}

	s := NssStore("firefox", "0", profile)
	err := s.Restore(backup)
	if err == nil || !strings.Contains(err.Error(), "--force") || !strings.Contains(err.Error(), "no recorded source") {
		t.Fatalf("expected legacy refusal mentioning --force, got %v", err)
	}
	got, err := os.ReadFile(filepath.Join(profile, "cert9.db"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "live\n" {
		t.Fatalf("legacy restore mutated profile: %q", got)
	}
	if nssPathExists(t, profile+".restore-tmp") {
		t.Errorf("restore-tmp created on refused legacy restore")
	}
}

func TestNSSRestore_ForcedLegacy(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	nssResetForce(t)

	profile := filepath.Join(t.TempDir(), "profile")
	if err := os.MkdirAll(profile, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(profile, "cert9.db"), []byte("live\n"), 0644); err != nil {
		t.Fatal(err)
	}
	backup := t.TempDir()
	if err := os.WriteFile(filepath.Join(backup, "cert9.db"), []byte("old\n"), 0644); err != nil {
		t.Fatal(err)
	}

	SetForceRestore(true)
	s := NssStore("firefox", "0", profile)
	if err := s.Restore(backup); err != nil {
		t.Fatalf("forced legacy restore: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(profile, "cert9.db"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "old\n" {
		t.Fatalf("forced legacy restore got %q", got)
	}
}

func TestNSSLatestBackup_SkipsSourceSidecar(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	parent := primaryBackupParent(home)
	if parent == "" {
		t.Skip("unsupported GOOS for backup parents")
	}

	dir := filepath.Join(parent, "firefox")
	bak := filepath.Join(dir, "profile-bak")
	if err := os.MkdirAll(bak, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bak, "cert9.db"), []byte("cert\n"), 0644); err != nil {
		t.Fatal(err)
	}
	// These sort after profile-bak and would win the lexicographic fallback.
	for _, name := range []string{"profile-bak.source", "source", "zzz.source"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("sidecar\n"), 0644); err != nil {
			t.Fatal(err)
		}
	}

	s := NssStore("firefox", "0", t.TempDir())
	got, err := s.GetLatestBackup()
	if err != nil {
		t.Fatal(err)
	}
	if got != bak {
		t.Fatalf("GetLatestBackup=%q want %q", got, bak)
	}

	chromeDir := filepath.Join(parent, "chrome")
	if err := os.MkdirAll(chromeDir, 0755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"source", "zzz.source"} {
		if err := os.WriteFile(filepath.Join(chromeDir, name), []byte("sidecar\n"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	got, err = NssStore("chrome", "0", t.TempDir()).GetLatestBackup()
	if err != nil {
		t.Fatal(err)
	}
	if got != "" {
		t.Fatalf("sidecar picked as chrome backup: %q", got)
	}
}

func TestLatestNSSBackupFor_UnreadableSourceSkipped(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	nssResetForce(t)

	a := filepath.Join(t.TempDir(), "a")
	b := filepath.Join(t.TempDir(), "b")
	for _, dir := range []string{a, b} {
		if err := os.MkdirAll(dir, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "cert9.db"), []byte(dir+"\n"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	if err := NssStore("poppler", "0", b).Backup(); err != nil {
		t.Fatal(err)
	}
	backupB, err := latestNSSBackupFor("poppler", b)
	if err != nil || backupB == "" {
		t.Fatalf("backup B: %q err=%v", backupB, err)
	}
	if err := NssStore("poppler", "0", a).Backup(); err != nil {
		t.Fatal(err)
	}
	backupA, err := getLatestStoreBackup("poppler")
	if err != nil || backupA == "" || backupA == backupB {
		t.Fatalf("backup A: %q B: %q err=%v", backupA, backupB, err)
	}
	srcA := filepath.Join(backupA, nssBackupSourceName)
	if err := os.Chmod(srcA, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(srcA, 0600) })
	if _, err := os.ReadFile(srcA); err == nil {
		t.Skip("process can read a mode-000 source sidecar")
	}

	got, err := latestNSSBackupFor("poppler", b)
	if err != nil {
		t.Fatalf("unreadable A source should not block B: %v", err)
	}
	if got != backupB {
		t.Fatalf("latestNSSBackupFor(%q)=%q want B %q", b, got, backupB)
	}
}

func TestNSSAllowlistBackupError_FirefoxOmitsStore(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	nssResetForce(t)

	a := filepath.Join(t.TempDir(), "a")
	b := filepath.Join(t.TempDir(), "b")
	for _, dir := range []string{a, b} {
		if err := os.MkdirAll(dir, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "cert9.db"), []byte(dir+"\n"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	if err := NssStore("firefox", "0", a).Backup(); err != nil {
		t.Fatal(err)
	}
	err := NSSAllowlistBackupError(NssStore("firefox", "0", b), "firefox")
	if err == nil {
		t.Fatal("expected mismatch error")
	}
	msg := err.Error()
	if !strings.Contains(msg, "trustprune backup --app firefox") || strings.Contains(msg, "--store") {
		t.Fatalf("firefox recovery command should omit --store: %v", err)
	}
}

func nssLiveProfile(t *testing.T) (s Store, profile string) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	profile = filepath.Join(home, "profile")
	if err := os.MkdirAll(profile, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(profile, "cert9.db"), []byte("live-cert9\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(profile, "key4.db"), []byte("live-key4\n"), 0644); err != nil {
		t.Fatal(err)
	}
	return NssStore("firefox-test", "0", profile), profile
}

func assertNSSLiveUnchanged(t *testing.T, profile string) {
	t.Helper()
	got9, err := os.ReadFile(filepath.Join(profile, "cert9.db"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got9, []byte("live-cert9\n")) {
		t.Fatalf("live cert9.db mutated: %q", got9)
	}
	got4, err := os.ReadFile(filepath.Join(profile, "key4.db"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got4, []byte("live-key4\n")) {
		t.Fatalf("live key4.db mutated: %q", got4)
	}
}

func TestNSSRestore_RefusesEmptyCert9(t *testing.T) {
	s, profile := nssLiveProfile(t)
	backup := filepath.Join(t.TempDir(), "backup")
	if err := os.MkdirAll(backup, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(backup, "cert9.db"), nil, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(backup, "key4.db"), []byte("bak-key4\n"), 0644); err != nil {
		t.Fatal(err)
	}
	nssStampSource(t, backup, profile)
	err := s.Restore(backup)
	if err == nil || !strings.Contains(err.Error(), "empty cert9.db") {
		t.Fatalf("Restore: want empty cert9.db error, got %v", err)
	}
	assertNSSLiveUnchanged(t, profile)
}

func TestNSSRestore_RefusesEmptyKey4(t *testing.T) {
	s, profile := nssLiveProfile(t)
	backup := filepath.Join(t.TempDir(), "backup")
	if err := os.MkdirAll(backup, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(backup, "cert9.db"), []byte("bak-cert9\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(backup, "key4.db"), nil, 0644); err != nil {
		t.Fatal(err)
	}
	nssStampSource(t, backup, profile)
	err := s.Restore(backup)
	if err == nil || !strings.Contains(err.Error(), "empty key4.db") {
		t.Fatalf("Restore: want empty key4.db error, got %v", err)
	}
	assertNSSLiveUnchanged(t, profile)
}

func TestNSSRestore_RefusesEmptyLegacyFile(t *testing.T) {
	s, profile := nssLiveProfile(t)
	nssResetForce(t)
	SetForceRestore(true) // legacy single file has no source sidecar
	backup := filepath.Join(t.TempDir(), "cert9.db")
	if err := os.WriteFile(backup, nil, 0644); err != nil {
		t.Fatal(err)
	}
	err := s.Restore(backup)
	if err == nil || !strings.Contains(err.Error(), "is empty") {
		t.Fatalf("Restore: want empty backup error, got %v", err)
	}
	assertNSSLiveUnchanged(t, profile)
}

func TestNSSRestore_DryRunAlsoRefusesEmpty(t *testing.T) {
	s, profile := nssLiveProfile(t)
	backup := filepath.Join(t.TempDir(), "backup")
	if err := os.MkdirAll(backup, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(backup, "cert9.db"), nil, 0644); err != nil {
		t.Fatal(err)
	}
	nssStampSource(t, backup, profile)
	var buf bytes.Buffer
	SetDryRunOutput(&buf)
	SetDryRun(true)
	defer func() {
		SetDryRun(false)
		SetDryRunOutput(nil)
	}()
	err := s.Restore(backup)
	if err == nil || !strings.Contains(err.Error(), "empty cert9.db") {
		t.Fatalf("Restore dry-run: want empty cert9.db error, got %v", err)
	}
	assertNSSLiveUnchanged(t, profile)
	if buf.Len() != 0 {
		t.Fatalf("dry-run plan was printed for a refused restore: %q", buf.String())
	}
}
