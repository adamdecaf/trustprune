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

// When two certificate directories share one backup home, the newest mirror
// may belong to the other directory. Lookup for a directory passes over
// mirrors whose manifest names another directory.
func TestOpenSSLDirLatest_PassesOverOtherDirectory(t *testing.T) {
	s, dir, _ := opensslDirEnv(t)
	SetDryRun(false)
	if err := s.Backup(); err != nil {
		t.Fatal(err)
	}
	mine, err := s.GetLatestBackup()
	if err != nil || mine == "" {
		t.Fatalf("latest %q err=%v", mine, err)
	}
	if err := WriteBackupManifest(mine, NewBackupManifest(NewBackupIdentity("openssl", dir), contentHash(NewBackupIdentity("openssl", dir), nil), 3)); err != nil {
		t.Fatal(err)
	}

	// A newer mirror of another directory.
	other := filepath.Join(filepath.Dir(mine), "trustprune-backup-20990101T000000Z")
	if err := os.MkdirAll(other, 0o700); err != nil {
		t.Fatal(err)
	}
	otherDir := t.TempDir()
	oid := NewBackupIdentity("openssl", otherDir)
	m := NewBackupManifest(oid, contentHash(oid, nil), 1)
	m.Created = time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC)
	if err := WriteBackupManifest(other, m); err != nil {
		t.Fatal(err)
	}

	got, err := s.GetLatestBackup()
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Clean(got) != filepath.Clean(mine) {
		t.Fatalf("latest %s, want this directory's mirror %s", got, mine)
	}
}
