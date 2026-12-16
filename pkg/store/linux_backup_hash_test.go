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
