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
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// The manifest is written beside the backup, never inside the copied store
// data. A symlink planted at the manifest name must not redirect the write,
// and a copied store file with the manifest name is never read as ours.
func TestWriteBackupManifest_DoesNotFollowSymlinks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need extra privileges on Windows")
	}
	victims := t.TempDir()
	victimManifest := filepath.Join(victims, "manifest-victim")
	if err := os.WriteFile(victimManifest, []byte("keep me\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	backup := filepath.Join(t.TempDir(), "trustprune-backup-20261216T053005Z")
	if err := os.Mkdir(backup, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victimManifest, dirManifestPath(backup)); err != nil {
		t.Fatal(err)
	}

	// A symlinked manifest is not a manifest.
	if _, err := ReadBackupManifest(backup); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("read through a symlinked manifest: %v", err)
	}

	id := NewBackupIdentity("openssl", t.TempDir())
	if err := WriteBackupManifest(backup, NewBackupManifest(id, contentHash(id, nil), 0)); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(victimManifest); err != nil || string(b) != "keep me\n" {
		t.Fatalf("%s changed: %q %v", victimManifest, b, err)
	}
	st, err := os.Lstat(dirManifestPath(backup))
	if err != nil || !st.Mode().IsRegular() {
		t.Fatalf("manifest is not a regular file: %v", err)
	}
	if _, err := ReadBackupManifest(backup); err != nil {
		t.Fatal(err)
	}
	ents, err := os.ReadDir(filepath.Dir(backup))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), ".trustprune-manifest-") {
			t.Fatalf("temp file left behind: %s", e.Name())
		}
	}
	if ents, _ := os.ReadDir(backup); len(ents) != 0 {
		t.Fatalf("manifest write added files to the backup payload: %v", ents)
	}
}

// A store can hold a file named trustprune-backup.json. Copied into a
// backup, it is store data: it is neither read as the manifest nor removed
// or replaced when the real manifest is written.
func TestReadBackupManifest_IgnoresCopiedPayloadFile(t *testing.T) {
	backup := filepath.Join(t.TempDir(), "trustprune-backup-20261216T053005Z")
	if err := os.Mkdir(backup, 0o700); err != nil {
		t.Fatal(err)
	}
	id := NewBackupIdentity("openssl", t.TempDir())
	forged, err := json.Marshal(NewBackupManifest(id, contentHash(id, nil), 0))
	if err != nil {
		t.Fatal(err)
	}
	copied := filepath.Join(backup, BackupManifestName)
	if err := os.WriteFile(copied, forged, 0o600); err != nil {
		t.Fatal(err)
	}
	if m, err := ReadBackupManifest(backup); !os.IsNotExist(err) {
		t.Fatalf("copied store file read as a manifest: %+v %v", m, err)
	}
	other := NewBackupIdentity("openssl", t.TempDir())
	if err := WriteBackupManifest(backup, NewBackupManifest(other, contentHash(other, nil), 0)); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(copied); err != nil || string(b) != string(forged) {
		t.Fatalf("copied store file changed: %v", err)
	}
	m, err := ReadBackupManifest(backup)
	if err != nil || !other.matches(m) {
		t.Fatalf("manifest %+v %v", m, err)
	}
	if err := RemoveBackupManifest(backup); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(copied); err != nil {
		t.Fatalf("removing the manifest removed store data: %v", err)
	}
}

func TestRemoveBackupManifest(t *testing.T) {
	backup := filepath.Join(t.TempDir(), "trustprune-backup-20261216T053005Z")
	if err := os.Mkdir(backup, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := RemoveBackupManifest(backup); err != nil {
		t.Fatalf("no manifest: %v", err)
	}
	if err := os.WriteFile(dirManifestPath(backup), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RemoveBackupManifest(backup); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(dirManifestPath(backup)); !os.IsNotExist(err) {
		t.Fatalf("manifest left: %v", err)
	}
}
