// Copyright 2026 Adam Shannon
//
// SPDX-License-Identifier: GPL-3.0-only
//
// Licensed under the GNU General Public License v3.0 only (GPL-3.0-only).
// You may obtain a copy of the License at
//
//     https://www.gnu.org/licenses/gpl-3.0.html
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
	"time"
)

// TestPruneBackupsRetiresDarwinBackupBeforeDeleting checks that --keep moves
// an old darwin backup out of its backup name before deleting its contents,
// so an interrupted removal cannot leave the backup without its admin trust
// settings record under the name restore reads.
func TestPruneBackupsRetiresDarwinBackupBeforeDeleting(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	root, err := getBackupDir("darwin")
	if err != nil {
		t.Fatal(err)
	}
	id := BackupIdentity{Type: "darwin", Path: "/Library/Keychains/System.keychain"}
	t0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	older := writeTestBackup(t, root, backupDirName(t0, 1), id, t0)
	newer := writeTestBackup(t, root, backupDirName(t0.Add(time.Hour), 1), id, t0.Add(time.Hour))
	if err := os.Mkdir(filepath.Join(older, "login.keychain"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(older, darwinAdminTrustAbsentName), nil, 0o600); err != nil {
		t.Fatal(err)
	}

	called := false
	orig := afterRetireBackupDir
	t.Cleanup(func() { afterRetireBackupDir = orig })
	afterRetireBackupDir = func(path, retired string) {
		called = true
		if path != older {
			t.Errorf("retired %s, want %s", path, older)
		}
		if _, err := os.Lstat(older); !os.IsNotExist(err) {
			t.Errorf("backup name %s still exists while its contents are deleted: %v", older, err)
		}
		// The admin trust settings record is still with the backup when
		// the backup name disappears, so it cannot be dropped first.
		if _, err := os.Lstat(filepath.Join(retired, darwinAdminTrustAbsentName)); err != nil {
			t.Errorf("admin trust settings record missing from retired backup: %v", err)
		}
		if _, err := os.Lstat(filepath.Join(retired, "login.keychain")); err != nil {
			t.Errorf("login.keychain missing from retired backup: %v", err)
		}
		latest, err := getLatestStoreBackup("darwin")
		if err != nil {
			t.Error(err)
		} else if latest != newer {
			t.Errorf("latest backup during removal %q, want %q", latest, newer)
		}
		// Simulate the recursive delete stopping after it removed the
		// admin trust settings record but before it removed login.keychain/.
		if err := os.Remove(filepath.Join(retired, darwinAdminTrustAbsentName)); err != nil {
			t.Error(err)
		}
	}
	removed, err := PruneBackups(darwinBackupLister{}, id, 1, false)
	if err != nil {
		t.Fatal(err)
	}
	if !called {
		t.Fatal("--keep did not retire the old backup before deleting it")
	}
	if len(removed) != 1 || removed[0] != older {
		t.Fatalf("removed %v, want [%s]", removed, older)
	}
	if _, err := os.Lstat(older); !os.IsNotExist(err) {
		t.Fatalf("removed backup %s still exists: %v", older, err)
	}
}

// darwinBackupLister reports the newest darwin backup the way darwinStore does.
type darwinBackupLister struct{}

func (darwinBackupLister) Backup() error { return nil }

func (darwinBackupLister) Restore(string) error { return nil }

func (darwinBackupLister) GetLatestBackup() (string, error) {
	return getLatestStoreBackup("darwin")
}

// TestPruneBackupsRemovesRetiredDarwinBackup checks that --keep still
// removes an old darwin backup completely.
func TestPruneBackupsRemovesRetiredDarwinBackup(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	root, err := getBackupDir("darwin")
	if err != nil {
		t.Fatal(err)
	}
	id := BackupIdentity{Type: "darwin", Path: "/Library/Keychains/System.keychain"}
	t0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	older := writeTestBackup(t, root, backupDirName(t0, 1), id, t0)
	writeTestBackup(t, root, backupDirName(t0.Add(time.Hour), 1), id, t0.Add(time.Hour))
	if err := os.Mkdir(filepath.Join(older, "login.keychain"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(older, darwinAdminTrustBackupName), []byte(darwinAdminTrustFixture), 0o600); err != nil {
		t.Fatal(err)
	}
	removed, err := PruneBackups(darwinBackupLister{}, id, 1, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(removed) != 1 || removed[0] != older {
		t.Fatalf("removed %v, want [%s]", removed, older)
	}
	ents, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if isBackupRemovalName(e.Name()) || e.Name() == filepath.Base(older) {
			t.Errorf("leftover %s after --keep", e.Name())
		}
	}
}
