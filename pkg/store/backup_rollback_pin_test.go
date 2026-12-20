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
	"path/filepath"
	"testing"
)

func TestBackupRollbackPin(t *testing.T) {
	backup := filepath.Join(t.TempDir(), "trustprune-backup-20261220T000000Z")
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
