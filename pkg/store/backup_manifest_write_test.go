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
)

// A backup is a copy of a store the operator may not control. Symlinks at
// the old fixed temp name or at the manifest name must not redirect the
// manifest write, and a copied manifest name must not be read as ours.
func TestWriteBackupManifest_DoesNotFollowCopiedSymlinks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need extra privileges on Windows")
	}
	victims := t.TempDir()
	victimTmp := filepath.Join(victims, "tmp-victim")
	victimManifest := filepath.Join(victims, "manifest-victim")
	for _, v := range []string{victimTmp, victimManifest} {
		if err := os.WriteFile(v, []byte("keep me\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	backup := t.TempDir()
	if err := os.Symlink(victimTmp, filepath.Join(backup, BackupManifestName+".tmp")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victimManifest, filepath.Join(backup, BackupManifestName)); err != nil {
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
	for _, v := range []string{victimTmp, victimManifest} {
		if b, err := os.ReadFile(v); err != nil || string(b) != "keep me\n" {
			t.Fatalf("%s changed: %q %v", v, b, err)
		}
	}
	st, err := os.Lstat(filepath.Join(backup, BackupManifestName))
	if err != nil || !st.Mode().IsRegular() {
		t.Fatalf("manifest is not a regular file: %v", err)
	}
	if _, err := ReadBackupManifest(backup); err != nil {
		t.Fatal(err)
	}
	ents, err := os.ReadDir(backup)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), ".trustprune-manifest-") {
			t.Fatalf("temp file left behind: %s", e.Name())
		}
	}
}

func TestRemoveBackupManifest(t *testing.T) {
	backup := t.TempDir()
	if err := RemoveBackupManifest(backup); err != nil {
		t.Fatalf("no manifest: %v", err)
	}
	if err := os.WriteFile(filepath.Join(backup, BackupManifestName), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RemoveBackupManifest(backup); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(backup, BackupManifestName)); !os.IsNotExist(err) {
		t.Fatalf("copied manifest name left: %v", err)
	}
}
