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
	"time"
)

func TestPathKey_SymlinkedParentAndMissingTail(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need extra privileges on Windows")
	}
	real := t.TempDir()
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(real, "store"), 0o700); err != nil {
		t.Fatal(err)
	}
	if !samePath(filepath.Join(link, "store"), filepath.Join(real, "store")) {
		t.Fatal("symlinked parent not treated as the same path")
	}
	// Neither tail exists; the existing ancestor is still resolved.
	if !samePath(filepath.Join(link, "gone", "store"), filepath.Join(real, "gone", "store")) {
		t.Fatal("missing tail under a symlinked parent not treated as the same path")
	}
	if samePath(filepath.Join(link, "a"), filepath.Join(real, "b")) {
		t.Fatal("different paths compare equal")
	}
	if !keyWithin(pathKey(filepath.Join(link, "store", "x")), pathKey(real)) || keyWithin(pathKey(real+"-other"), pathKey(real)) {
		t.Fatal("keyWithin")
	}
}

// A manifest or source record written with another spelling of the store
// path still names the same store, and --keep never removes a backup that
// holds the store spelled differently.
func TestPruneBackups_StoreSpelledThroughSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need extra privileges on Windows")
	}
	real := t.TempDir()
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	parent := filepath.Join(real, "trustprune-backup-20261101T000000Z")
	// The store is inside the oldest backup, spelled through the link.
	id := NewBackupIdentity("openssl", filepath.Join(link, "trustprune-backup-20261101T000000Z", "certs"))
	t0 := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	writeTestBackup(t, real, filepath.Base(parent), id, t0)
	mid := writeTestBackup(t, real, "trustprune-backup-20261115T000000Z", id, t0.Add(time.Hour))
	newest := writeTestBackup(t, real, "trustprune-backup-20261201T000000Z", id, t0.Add(2*time.Hour))

	removed, err := PruneBackups(fakeSaver{latest: newest}, id, 1, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(removed) != 1 || removed[0] != mid {
		t.Fatalf("removed %v, want only %s", removed, mid)
	}
	if _, err := os.Stat(parent); err != nil {
		t.Fatalf("backup holding the store was removed: %v", err)
	}
}

func TestBackupIdentityMatchesOtherSpelling(t *testing.T) {
	dir := t.TempDir()
	id := NewBackupIdentity("certifi", dir)
	m := NewBackupManifest(id, "v1:x", 1)
	m.StorePath = dir + string(filepath.Separator) + "."
	if !id.matches(m) {
		t.Fatal("cleaned spelling of the same path did not match")
	}
	if runtime.GOOS == "windows" {
		m.StorePath = strings.ToUpper(dir)
		if !id.matches(m) {
			t.Fatal("upper-case spelling did not match on Windows")
		}
	}
}
