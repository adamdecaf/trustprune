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
	if _, err := os.Lstat(backup); err != nil {
		release()
		return noop, fmt.Errorf("protect backup %s from retention: %w", backup, err)
	}
	return release, nil
}

// lockBackupRollbackPin tries to take the pin lock of backup without
// waiting. locked is false when another holder has it.
func lockBackupRollbackPin(backup string) (release func(), locked bool, err error) {
	noop := func() {}
	path := backupRollbackPinPath(backup)
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600) //nolint:gosec // a sidecar beside a trustprune backup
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
	release, locked, err := lockBackupRollbackPin(backup)
	if err != nil {
		// Cannot tell whether the backup is pinned: keep it.
		return false, false, nil //nolint:nilerr // retention leaves a backup it cannot check
	}
	if !locked {
		return false, false, nil
	}
	defer release()
	if dryRun {
		return true, false, nil
	}
	removed, err = remove()
	return true, removed, err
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
