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

//go:build darwin
// +build darwin

package store

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestLatestBackupMatches_DarwinRequiresAdminTrustRecord checks that a
// matching darwin backup is reused only when it recorded the admin trust
// settings, as an export or as the absent marker. A pre-upgrade backup
// without either file is not reused. Only temp directories are used.
func TestLatestBackupMatches_DarwinRequiresAdminTrustRecord(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, dir string)
		want  bool
	}{
		{"recorded export", func(t *testing.T, dir string) {
			if err := os.WriteFile(filepath.Join(dir, darwinAdminTrustBackupName), []byte(darwinAdminTrustFixture), 0o600); err != nil {
				t.Fatal(err)
			}
		}, true},
		{"absent marker", func(t *testing.T, dir string) {
			if err := os.WriteFile(filepath.Join(dir, darwinAdminTrustAbsentName), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}, true},
		{"pre-upgrade backup", func(*testing.T, string) {}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("HOME", home)
			parent := filepath.Join(home, "Library", "trustprune", darwinBackupDir)
			if err := os.MkdirAll(parent, 0o700); err != nil {
				t.Fatal(err)
			}
			id := NewBackupIdentity("darwin", systemKeychain)
			dir := writeTestBackup(t, parent, "trustprune-backup-20261226T000000Z", id, time.Now().UTC())
			tc.setup(t, dir)

			latest, match, err := LatestBackupMatches(darwinStore{}, id, contentHash(id, nil))
			if err != nil {
				t.Fatal(err)
			}
			if match != tc.want {
				t.Fatalf("match=%v, want %v (latest %s)", match, tc.want, latest)
			}
		})
	}
}

// TestDarwinBackupRemovesEmptyDirOnAdminExportFailure checks that a failed
// admin trust export does not leave an empty timestamp directory behind,
// which would otherwise become the newest backup. The export is stubbed, and
// the failure returns before the login keychain is read.
func TestDarwinBackupRemovesEmptyDirOnAdminExportFailure(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	prev := darwinAdminTrustExport
	darwinAdminTrustExport = func(string) ([]byte, error) {
		return []byte("security: authorization failed\n"), errors.New("exit status 1")
	}
	t.Cleanup(func() { darwinAdminTrustExport = prev })

	if err := (darwinStore{}).Backup(); err == nil {
		t.Fatal("expected backup to fail")
	}
	parent := filepath.Join(home, "Library", "trustprune", darwinBackupDir)
	ents, err := os.ReadDir(parent)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if len(ents) != 0 {
		t.Fatalf("failed backup left %d entries in %s", len(ents), parent)
	}
}
