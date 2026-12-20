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
	"fmt"
	"os"
	"path/filepath"
)

// backupRollbackPinSuffix names the lock file beside a backup that an
// allowlist run with --verify-hosts or --verify-file may roll back to:
// ".<backup>.trustprune-rollback.lock". The run holds an exclusive lock on
// it from before it changes the store until verification and any rollback
// finish. The OS releases the lock when the process ends, so a crashed run
// never protects a backup forever. The file itself is left in place.
const backupRollbackPinSuffix = ".trustprune-rollback.lock"

func backupRollbackPinPath(backup string) string {
	backup = filepath.Clean(backup)
	return filepath.Join(filepath.Dir(backup), "."+filepath.Base(backup)+backupRollbackPinSuffix)
}

// PinBackupForRollback protects backup from backup --keep until the returned
// release runs. release is safe to call more than once. An empty backup pins
// nothing. It fails when another process holds the lock, including a
// retention run that is deleting the backup, and when the backup no longer
// exists once the lock is held.
func PinBackupForRollback(backup string) (release func(), err error) {
	return PinBackupSnapshotForRollback(backup, nil)
}

// PinBackupSnapshotForRollback is PinBackupForRollback and also checks, while
// holding the lock, that backup is still the snapshot identified by id, as
// returned by BackupSnapshotID. A Java backup name can be reused after
// retention deletes the snapshot and before it is pinned; the successor is a
// different file, so the check refuses it. A nil id skips the identity check.
func PinBackupSnapshotForRollback(backup string, id os.FileInfo) (release func(), err error) {
	noop := func() {}
	if backup == "" {
		return noop, nil
	}
	release, locked, err := lockBackupRollbackPin(backup)
	if err != nil {
		return noop, fmt.Errorf("protect backup %s from retention: %w", backup, err)
	}
	if !locked {
		return noop, fmt.Errorf("protect backup %s from retention: another trustprune run holds its lock", backup)
	}
	now, err := os.Lstat(backup)
	if err != nil {
		release()
		return noop, fmt.Errorf("protect backup %s from retention: %w", backup, err)
	}
	if id != nil && !os.SameFile(id, now) {
		release()
		return noop, fmt.Errorf("protect backup %s from retention: it was replaced by another backup", backup)
	}
	return release, nil
}

// BackupSnapshotID identifies the backup at path, so a later pin can tell it
// from another backup that took the same name. It is nil when path is empty
// or cannot be inspected.
func BackupSnapshotID(path string) os.FileInfo {
	if path == "" {
		return nil
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil
	}
	return info
}

// lockBackupRollbackPin tries to take the pin lock of backup without
// waiting. locked is false when another holder has it.
func lockBackupRollbackPin(backup string) (release func(), locked bool, err error) {
	return openBackupRollbackPin(backup, os.O_RDWR|os.O_CREATE)
}

// openBackupRollbackPin opens the pin sidecar with flag and tries to lock it
// without waiting. locked is false when another holder has it.
func openBackupRollbackPin(backup string, flag int) (release func(), locked bool, err error) {
	noop := func() {}
	path := backupRollbackPinPath(backup)
	f, err := os.OpenFile(path, flag, 0o600) //nolint:gosec // a sidecar beside a trustprune backup
	if err != nil {
		return noop, false, err
	}
	if err := tryLockFile(f); err != nil {
		_ = f.Close()
		return noop, false, nil
	}
	done := false
	return func() {
		if done {
			return
		}
		done = true
		unlockFile(f)
		_ = f.Close()
	}, true, nil
}

// removeBackupUnlessPinned runs remove while holding backup's pin lock, so a
// verification run cannot pin the backup between retention's check and the
// deletion, and a pin taken first makes retention skip the backup. It
// reports whether remove ran. With dryRun it only reports whether remove
// would run, and deletes nothing.
func removeBackupUnlessPinned(backup string, dryRun bool, remove func() (bool, error)) (ran bool, removed bool, err error) {
	if dryRun {
		// A preview creates nothing, not even a lock sidecar.
		return dryRunBackupUnpinned(backup), false, nil
	}
	release, locked, err := lockBackupRollbackPin(backup)
	if err != nil {
		// Cannot tell whether the backup is pinned: keep it.
		return false, false, nil //nolint:nilerr // retention leaves a backup it cannot check
	}
	if !locked {
		return false, false, nil
	}
	defer release()
	removed, err = remove()
	return true, removed, err
}

// dryRunBackupUnpinned reports whether retention would be free to remove
// backup, without creating its lock sidecar. A missing sidecar means no pin.
// The lock is taken only to see whether a holder has it, and released at
// once.
func dryRunBackupUnpinned(backup string) bool {
	if _, err := os.Lstat(backupRollbackPinPath(backup)); err != nil {
		return os.IsNotExist(err)
	}
	release, locked, err := openBackupRollbackPin(backup, os.O_RDWR)
	if err != nil {
		return false
	}
	if locked {
		release()
	}
	return locked
}

// backupPinnedForRollback reports whether a running allowlist verification
// holds backup as its rollback point. A pin file that no process has locked
// is left by a finished or crashed run and does not protect the backup.
func backupPinnedForRollback(backup string) bool {
	path := backupRollbackPinPath(backup)
	if _, err := os.Lstat(path); err != nil {
		return false
	}
	f, err := os.OpenFile(path, os.O_RDWR, 0o600) //nolint:gosec // a sidecar beside a trustprune backup
	if err != nil {
		// Unreadable: keep the backup rather than risk deleting a recovery point.
		return true
	}
	defer func() { _ = f.Close() }()
	if err := tryLockFile(f); err != nil {
		return true
	}
	unlockFile(f)
	return false
}
