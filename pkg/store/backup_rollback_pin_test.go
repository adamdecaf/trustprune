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
	"strings"
	"testing"
)

func TestBackupRollbackPin(t *testing.T) {
	backup := filepath.Join(t.TempDir(), "trustprune-backup-20261220T000000Z")
	if err := os.Mkdir(backup, 0o700); err != nil {
		t.Fatal(err)
	}
	if backupPinnedForRollback(backup) {
		t.Fatal("unpinned backup reported as pinned")
	}
	release, err := PinBackupForRollback(backup)
	if err != nil {
		t.Fatal(err)
	}
	if !backupPinnedForRollback(backup) {
		t.Fatal("pinned backup reported as not pinned")
	}
	release()
	release()
	// The lock file stays, but a released pin does not protect the backup.
	if backupPinnedForRollback(backup) {
		t.Fatal("released backup still reported as pinned")
	}
	if release, err := PinBackupForRollback(""); err != nil || release == nil {
		t.Fatalf("empty pin: %v", err)
	}
}

func TestBackupRollbackPin_RefusesDeletedBackup(t *testing.T) {
	backup := filepath.Join(t.TempDir(), "trustprune-backup-20261220T000000Z")
	if _, err := PinBackupForRollback(backup); err == nil {
		t.Fatal("pinned a backup that does not exist")
	}
	// The failed pin released its lock, so retention is not blocked.
	if backupPinnedForRollback(backup) {
		t.Fatal("failed pin left the lock held")
	}
}

func TestRemoveBackupUnlessPinned(t *testing.T) {
	dir := t.TempDir()
	backup := filepath.Join(dir, "trustprune-backup-20261220T000000Z")
	if err := os.Mkdir(backup, 0o700); err != nil {
		t.Fatal(err)
	}
	release, err := PinBackupForRollback(backup)
	if err != nil {
		t.Fatal(err)
	}
	removedByCall := false
	remove := func() (bool, error) {
		removedByCall = true
		return true, os.RemoveAll(backup)
	}
	ran, _, err := removeBackupUnlessPinned(backup, false, remove)
	if err != nil || ran || removedByCall {
		t.Fatalf("pinned backup: ran=%v removed=%v err=%v", ran, removedByCall, err)
	}
	if _, err := os.Lstat(backup); err != nil {
		t.Fatal("pinned backup was deleted")
	}
	// Dry run on an unpinned backup reports it but keeps it.
	release()
	ran, _, err = removeBackupUnlessPinned(backup, true, remove)
	if err != nil || !ran || removedByCall {
		t.Fatalf("dry run: ran=%v removed=%v err=%v", ran, removedByCall, err)
	}
	// While retention deletes, the lock is held, so a new pin fails.
	ran, removed, err := removeBackupUnlessPinned(backup, false, func() (bool, error) {
		if _, pinErr := PinBackupForRollback(backup); pinErr == nil {
			t.Error("pin succeeded while retention held the lock")
		}
		return remove()
	})
	if err != nil || !ran || !removed {
		t.Fatalf("unpinned backup: ran=%v removed=%v err=%v", ran, removed, err)
	}
	// A pin after the deletion fails instead of protecting nothing.
	if _, err := PinBackupForRollback(backup); err == nil {
		t.Fatal("pinned a deleted backup")
	}
}

func TestRemoveBackupUnlessPinned_DryRunCreatesNoLockFile(t *testing.T) {
	dir := t.TempDir()
	backup := filepath.Join(dir, "trustprune-backup-20261220T000000Z")
	if err := os.Mkdir(backup, 0o700); err != nil {
		t.Fatal(err)
	}
	ran, _, err := removeBackupUnlessPinned(backup, true, func() (bool, error) {
		t.Error("dry run removed a backup")
		return false, nil
	})
	if err != nil || !ran {
		t.Fatalf("dry run unpinned: ran=%v err=%v", ran, err)
	}
	if _, err := os.Lstat(backupRollbackPinPath(backup)); !os.IsNotExist(err) {
		t.Fatalf("dry run created the lock sidecar: %v", err)
	}
	release, err := PinBackupForRollback(backup)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	ran, _, err = removeBackupUnlessPinned(backup, true, nil)
	if err != nil || ran {
		t.Fatalf("dry run pinned: ran=%v err=%v", ran, err)
	}
}

func TestPinBackupSnapshot_RefusesReusedName(t *testing.T) {
	for _, tc := range []struct {
		name      string
		successor string
	}{
		{"different content", "successor"},
		{"same size, different content", "snapshoT"},
		{"same content, new file", "snapshot"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			backup := filepath.Join(dir, "cacerts-1700000000.bck")
			if err := os.WriteFile(backup, []byte("snapshot"), 0o600); err != nil {
				t.Fatal(err)
			}
			id, err := BackupSnapshotID(backup)
			if err != nil {
				t.Fatal(err)
			}
			if id == nil {
				t.Fatal("no snapshot id")
			}
			// The same backup still pins.
			release, err := PinBackupSnapshotForRollback(backup, id)
			if err != nil {
				t.Fatalf("pin of the unchanged backup: %v", err)
			}
			release()

			// Retention deletes the snapshot, and another backup takes the
			// name. Write the successor elsewhere and rename it into place,
			// so it cannot reuse the deleted file's inode.
			successor := filepath.Join(dir, "successor")
			if err := os.WriteFile(successor, []byte(tc.successor), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(backup); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(successor, backup); err != nil {
				t.Fatal(err)
			}
			release, err = PinBackupSnapshotForRollback(backup, id)
			if err == nil {
				release()
				t.Fatalf("pinned the successor %q, want refusal", tc.successor)
			}
			if !strings.Contains(err.Error(), "replaced") {
				t.Fatalf("err=%v, want refusal of the successor", err)
			}
			if backupPinnedForRollback(backup) {
				t.Fatal("refused pin left the lock held")
			}
			current, err := BackupSnapshotID(backup)
			if err != nil {
				t.Fatal(err)
			}
			release, err = PinBackupSnapshotForRollback(backup, current)
			if err != nil {
				t.Fatalf("pin of the current backup: %v", err)
			}
			release()
		})
	}
}

func TestPinBackupSnapshot_DirectoryBackup(t *testing.T) {
	dir := t.TempDir()
	backup := filepath.Join(dir, "trustprune-backup-20261220T000000Z")
	if err := os.MkdirAll(filepath.Join(backup, "certs"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(backup, "certs", "a.pem"), []byte("A"), 0o600); err != nil {
		t.Fatal(err)
	}
	id, err := BackupSnapshotID(backup)
	if err != nil {
		t.Fatal(err)
	}
	release, err := PinBackupSnapshotForRollback(backup, id)
	if err != nil {
		t.Fatalf("pin of the unchanged directory backup: %v", err)
	}
	release()
	// A successor directory with different contents under the same name.
	if err := os.WriteFile(filepath.Join(backup, "certs", "a.pem"), []byte("B"), 0o600); err != nil {
		t.Fatal(err)
	}
	release, err = PinBackupSnapshotForRollback(backup, id)
	if err == nil {
		release()
		t.Fatal("pinned a directory backup whose contents changed")
	}
}

func TestBackupSnapshotID_DigestFailureIsError(t *testing.T) {
	dir := t.TempDir()
	if id, err := BackupSnapshotID(""); err != nil || id != nil {
		t.Fatalf("empty path: id=%v err=%v, want nil, nil", id, err)
	}
	if _, err := BackupSnapshotID(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("missing backup: want an error")
	}
	// A directory backup whose entry cannot be read has no complete digest.
	backup := filepath.Join(dir, "trustprune-backup-20261220T000000Z")
	if err := os.MkdirAll(backup, 0o700); err != nil {
		t.Fatal(err)
	}
	unreadable := filepath.Join(backup, "a.pem")
	if err := os.WriteFile(unreadable, []byte("A"), 0o000); err != nil {
		t.Fatal(err)
	}
	if f, err := os.Open(unreadable); err == nil {
		_ = f.Close()
		t.Skip("this user can read a mode 000 file")
	}
	id, err := BackupSnapshotID(backup)
	if err == nil || id != nil {
		t.Fatalf("unreadable entry: id=%v err=%v, want an error and no snapshot", id, err)
	}
}

func TestBackupRollbackPinPath_FixedLength(t *testing.T) {
	dir := t.TempDir()
	short := backupRollbackPinPath(filepath.Join(dir, "cacerts-1700000000.bck"))
	long := backupRollbackPinPath(filepath.Join(dir, strings.Repeat("k", 240)+"-1700000000.bck"))
	if a, b := len(filepath.Base(short)), len(filepath.Base(long)); a != b || a > 255 {
		t.Fatalf("lock names have lengths %d and %d, want equal and at most 255", a, b)
	}
	if short == long {
		t.Fatal("different backups share a lock name")
	}
}

func TestBackupRollbackPin_LongBackupName(t *testing.T) {
	dir := t.TempDir()
	backup := filepath.Join(dir, strings.Repeat("k", 240)+".bck")
	if err := os.WriteFile(backup, []byte("snapshot"), 0o600); err != nil {
		t.Fatal(err)
	}
	release, err := PinBackupForRollback(backup)
	if err != nil {
		t.Fatalf("pin of a backup with a long name: %v", err)
	}
	if !backupPinnedForRollback(backup) {
		release()
		t.Fatal("pinned backup with a long name reported as not pinned")
	}
	name := filepath.Base(backupRollbackPinPath(backup))
	if len(name) > 255 {
		t.Fatalf("lock name %q is %d bytes", name, len(name))
	}
	if _, err := os.Lstat(filepath.Join(dir, name)); err != nil {
		t.Fatalf("lock sidecar: %v", err)
	}
	// While pinned, retention keeps the backup.
	removed := false
	ran, _, err := removeBackupUnlessPinned(backup, false, func() (bool, error) {
		removed = true
		return true, os.Remove(backup)
	})
	if err != nil || ran || removed {
		t.Fatalf("pinned backup with a long name: ran=%v removed=%v err=%v", ran, removed, err)
	}
	release()
	if backupPinnedForRollback(backup) {
		t.Fatal("released backup still reported as pinned")
	}
}
