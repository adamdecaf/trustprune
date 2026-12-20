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
