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

//go:build linux
// +build linux

package store

import (
	"os"
	"path/filepath"
	"testing"
)

// The hash covers what Backup copies (all of ca.dir), not what List reads
// (the generated bundle), so a change the bundle does not show yet still
// makes --if-changed take a new backup.
func TestLinuxBackupHashCoversCADir(t *testing.T) {
	s := linuxTestStore(t)
	s.ca.blocklist = filepath.Join(s.ca.dir, "blocklist")
	id := NewBackupIdentity("linux", s.ca.dir)

	hash := func() string {
		t.Helper()
		h, _, err := StoreContentHash(s, id)
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	listed := func() int {
		t.Helper()
		certs, err := s.List(nil)
		if err != nil {
			t.Fatal(err)
		}
		return len(certs)
	}
	before, n := hash(), listed()
	seen := map[string]string{before: "initial"}
	step := func(name string) {
		t.Helper()
		if got := listed(); got != n {
			t.Fatalf("%s: List changed (%d -> %d); the test needs List to stay the same", name, n, got)
		}
		h := hash()
		if prev, ok := seen[h]; ok {
			t.Fatalf("%s: hash unchanged from %s", name, prev)
		}
		seen[h] = name
	}

	c := distinctStoreCerts(t, 2)[1]
	anchors := filepath.Join(s.ca.dir, "anchors")
	if err := os.MkdirAll(anchors, 0o755); err != nil { //nolint:gosec // test fixture
		t.Fatal(err)
	}
	anchor := filepath.Join(anchors, "local.pem")
	if err := os.WriteFile(anchor, []byte(certPEM(t, c)), 0o644); err != nil { //nolint:gosec // test fixture
		t.Fatal(err)
	}
	step("anchor added to ca.dir")

	if err := os.MkdirAll(s.ca.blocklist, 0o755); err != nil { //nolint:gosec // test fixture
		t.Fatal(err)
	}
	if err := os.Rename(anchor, filepath.Join(s.ca.blocklist, "local.pem")); err != nil {
		t.Fatal(err)
	}
	step("anchor moved to the blocklist")

	if err := os.WriteFile(filepath.Join(s.ca.dir, "extra.crt"), []byte("changed\n"), 0o644); err != nil { //nolint:gosec // test fixture
		t.Fatal(err)
	}
	step("non-certificate file changed")

	if err := os.Symlink("example.crt", filepath.Join(s.ca.dir, "link.crt")); err != nil {
		t.Fatal(err)
	}
	step("symlink added")
}

// Each file's relative path and bytes are part of the hash: a rename, a byte
// change outside the certificate, and swapping certificates between two paths
// (Debian enables shipped certificates by path) all change it.
func TestLinuxBackupHashCoversPathsAndBytes(t *testing.T) {
	s := linuxTestStore(t)
	id := NewBackupIdentity("linux", s.ca.dir)
	hash := func() string {
		t.Helper()
		h, _, err := StoreContentHash(s, id)
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	certs := distinctStoreCerts(t, 2)
	enabled := filepath.Join(s.ca.dir, "mozilla", "enabled.crt")
	disabled := filepath.Join(s.ca.dir, "mozilla", "disabled.crt")
	if err := os.MkdirAll(filepath.Dir(enabled), 0o755); err != nil { //nolint:gosec // test fixture
		t.Fatal(err)
	}
	write := func(p string, body string) {
		t.Helper()
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil { //nolint:gosec // test fixture
			t.Fatal(err)
		}
	}
	write(enabled, certPEM(t, certs[0]))
	write(disabled, certPEM(t, certs[1]))
	seen := map[string]string{hash(): "initial"}
	step := func(name string) {
		t.Helper()
		h := hash()
		if prev, ok := seen[h]; ok {
			t.Fatalf("%s: hash unchanged from %s", name, prev)
		}
		seen[h] = name
	}

	write(enabled, certPEM(t, certs[1]))
	write(disabled, certPEM(t, certs[0]))
	step("certificates swapped between paths")

	if err := os.Rename(disabled, filepath.Join(s.ca.dir, "mozilla", "renamed.crt")); err != nil {
		t.Fatal(err)
	}
	step("file renamed")

	write(enabled, "# local note\n"+certPEM(t, certs[1]))
	step("bytes outside the certificate changed")

	_, n, err := StoreContentHash(s, id)
	if err != nil {
		t.Fatal(err)
	}
	// example.crt plus the two certificates; non-certificate files and the
	// per-file entries are not counted.
	if n != 3 {
		t.Fatalf("count %d, want 3", n)
	}
}

// A fresh backup of the Linux store (with a blocklist) hashes the same as
// the live store, and a change to the copy is seen.
func TestLinuxBackupContentHash_EqualsLiveHash(t *testing.T) {
	s := linuxTestStore(t)
	s.ca.blocklist = filepath.Join(s.ca.dir, "blocklist")
	c := distinctStoreCerts(t, 2)[1]
	if err := os.MkdirAll(s.ca.blocklist, 0o755); err != nil { //nolint:gosec // test fixture
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.ca.blocklist, "x.pem"), []byte(certPEM(t, c)), 0o644); err != nil { //nolint:gosec // test fixture
		t.Fatal(err)
	}
	SetDryRun(false)
	id := NewBackupIdentity("linux", s.ca.dir)
	live, _, err := StoreContentHash(s, id)
	if err != nil {
		t.Fatal(err)
	}
	created, err := BackupWithPath(s)
	if err != nil || created == "" {
		t.Fatalf("created %q err=%v", created, err)
	}
	saved, _, err := BackupContentHash(s, id, created)
	if err != nil || saved != live {
		t.Fatalf("saved %s live %s err=%v", saved, live, err)
	}
	if err := os.Remove(filepath.Join(created, "blocklist", "x.pem")); err != nil {
		t.Fatal(err)
	}
	changed, _, err := BackupContentHash(s, id, created)
	if err != nil {
		t.Fatalf("hashing the modified backup: %v", err)
	}
	if changed == live {
		t.Fatal("a change to the copy did not change its hash")
	}
}
