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
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestOpenSSLRestoreRollback_NeverHonorsForce(t *testing.T) {
	_, pathA, pathB, _, origB := opensslPEMPair(t)
	sA := opensslStoreAt(pathA)
	if err := sA.Backup(); err != nil {
		t.Fatal(err)
	}
	latestA, err := sA.GetLatestBackup()
	if err != nil || latestA == "" {
		t.Fatalf("backup A: %q err=%v", latestA, err)
	}
	SetForceRestore(true)
	t.Cleanup(func() { SetForceRestore(false) })

	// A PEM backup recorded for another bundle is refused with --force.
	sB := opensslStoreAt(pathB)
	if err := sB.RestoreRollback(latestA); err == nil || !strings.Contains(err.Error(), "refusing restore") {
		t.Fatalf("cross-path RestoreRollback with --force: %v, want refusal", err)
	}
	if got, _ := os.ReadFile(pathB); !bytes.Equal(got, origB) {
		t.Fatal("refused rollback mutated B")
	}
	// The same backup with no explicit path goes through the latest lookup.
	if err := sA.RestoreRollback(""); err != nil {
		t.Fatalf("RestoreRollback of A's own backup: %v", err)
	}

	// The live store is a cert directory: a PEM backup is refused, and the
	// directory is left alone.
	certsDir := t.TempDir()
	marker := filepath.Join(certsDir, "keep.pem")
	if err := os.WriteFile(marker, origB, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := opensslStoreAt(certsDir).RestoreRollback(latestA); err == nil {
		t.Fatal("PEM backup rolled back onto a cert directory")
	}
	if got, _ := os.ReadFile(marker); !bytes.Equal(got, origB) {
		t.Fatal("refused rollback changed the cert directory")
	}
}

func TestOpenSSLRestoreRollback_DirectoryBackupOntoPEMRefused(t *testing.T) {
	_, _, pathB, origA, origB := opensslPEMPair(t)
	// A cert directory backup: a mirrored directory with no PEM sidecar.
	dirBackup := filepath.Join(t.TempDir(), "trustprune-backup-20200101T000000Z")
	if err := os.MkdirAll(dirBackup, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dirBackup, "c.pem"), origA, 0o644); err != nil {
		t.Fatal(err)
	}
	SetForceRestore(true)
	t.Cleanup(func() { SetForceRestore(false) })
	err := opensslStoreAt(pathB).RestoreRollback(dirBackup)
	if err == nil || !strings.Contains(err.Error(), "not a PEM backup with a source record") {
		t.Fatalf("directory backup onto PEM with --force: %v, want refusal", err)
	}
	if got, _ := os.ReadFile(pathB); !bytes.Equal(got, origB) {
		t.Fatal("refused rollback mutated B")
	}
}

func TestOpenSSLRestoreRollback_RetargetedToOtherBundleBeforeCallRefused(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating symlinks needs extra privileges on Windows")
	}
	_, pathA, pathB, _, origB := opensslPEMPair(t)
	sA := opensslStoreAt(pathA)
	if err := sA.Backup(); err != nil {
		t.Fatal(err)
	}
	latestA, err := sA.GetLatestBackup()
	if err != nil || latestA == "" {
		t.Fatalf("backup A: %q err=%v", latestA, err)
	}
	// The configured path is a symlink. It pointed at a cert directory
	// earlier, and points at another bundle, B, before rollback starts.
	// The rollback classifies the path as it is when called.
	certsDir := t.TempDir()
	link := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.Symlink(certsDir, link); err != nil {
		t.Skipf("symlink: %v", err)
	}
	SetForceRestore(true)
	t.Cleanup(func() { SetForceRestore(false) })
	// Check that the link resolved to a directory before it was retargeted,
	// then retarget it to B before calling RestoreRollback.
	live := opensslStoreAt(link)
	path, err := live.certPath()
	if err != nil {
		t.Fatal(err)
	}
	if isDir, err := opensslPathIsDir(path); err != nil || !isDir {
		t.Fatalf("link isDir=%v err=%v", isDir, err)
	}
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(pathB, link); err != nil {
		t.Fatal(err)
	}
	if err := live.restoreDir(latestA, path); err == nil {
		t.Fatal("directory restore of a PEM backup succeeded")
	}
	if err := live.RestoreRollback(latestA); err != nil {
		// Now classified as the PEM bundle B, which is another bundle.
		if !strings.Contains(err.Error(), "refusing restore") {
			t.Fatalf("RestoreRollback err=%v, want refusal", err)
		}
	} else {
		t.Fatal("RestoreRollback wrote A's backup into B with --force")
	}
	if got, _ := os.ReadFile(pathB); !bytes.Equal(got, origB) {
		t.Fatal("rollback mutated B")
	}
}

func TestOpenSSLRestoreRollback_SourceLessDirWithBundleNameRefused(t *testing.T) {
	_, _, pathB, origA, origB := opensslPEMPair(t)
	SetForceRestore(true)
	t.Cleanup(func() { SetForceRestore(false) })
	for _, tc := range []struct {
		name  string
		files map[string][]byte
	}{
		// A cert directory backup whose mirrored files include ca-bundle.pem.
		{"cert directory backup", map[string][]byte{"ca-bundle.pem": origA, "other.pem": origA}},
		// A legacy PEM backup without a source record.
		{"legacy PEM backup", map[string][]byte{"ca-bundle.pem": origA}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dirBackup := filepath.Join(t.TempDir(), "trustprune-backup-20200101T000000Z")
			if err := os.MkdirAll(dirBackup, 0o700); err != nil {
				t.Fatal(err)
			}
			for name, data := range tc.files {
				if err := os.WriteFile(filepath.Join(dirBackup, name), data, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			err := opensslStoreAt(pathB).RestoreRollback(dirBackup)
			if err == nil || !strings.Contains(err.Error(), "not a PEM backup with a source record") {
				t.Fatalf("RestoreRollback err=%v, want refusal of a backup without a source record", err)
			}
			if got, _ := os.ReadFile(pathB); !bytes.Equal(got, origB) {
				t.Fatal("refused rollback mutated B")
			}
		})
	}
}
