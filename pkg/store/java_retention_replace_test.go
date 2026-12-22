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

// Retention decides what to remove when it scans, but removes later. If the
// scanned Java backup was removed meanwhile and the name was reused by
// another keystore's backup, the late removal must leave the successor.
func TestRemoveBackup_JavaLeavesSuccessorThatReusedName(t *testing.T) {
	parent := t.TempDir()
	id := NewBackupIdentity("java", "/jdk/a/lib/security/cacerts")
	other := NewBackupIdentity("java", "/jdk/b/lib/security/cacerts")
	f := filepath.Join(parent, "cacerts-1765000000.bck")
	write := func(owner BackupIdentity, body string) {
		if err := os.WriteFile(f, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f+nssBackupSourceSuffix, []byte(owner.Path+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		m := NewBackupManifest(owner, contentHash(owner, nil), 0)
		m.Created = time.Unix(1765000000, 0).UTC()
		if err := WriteBackupManifest(f, m); err != nil {
			t.Fatal(err)
		}
	}
	write(id, "first")
	fi, err := os.Lstat(f)
	if err != nil {
		t.Fatal(err)
	}
	m, err := ReadBackupManifest(f)
	if err != nil {
		t.Fatal(err)
	}
	scanned := backupEntry{path: f, file: true, manifest: &m, info: fi}

	// Another run removes the backup, and a backup of another keystore
	// takes the same name.
	for _, p := range []string{f, f + nssBackupSourceSuffix, f + backupManifestSidecarSuffix} {
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
	}
	write(other, "successor keystore")

	if gone, err := removeBackup(scanned, id); err != nil || gone {
		t.Fatalf("removeBackup of a replaced backup: removed=%v err=%v", gone, err)
	}
	for _, p := range []string{f, f + nssBackupSourceSuffix, f + backupManifestSidecarSuffix} {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("successor's %s was removed: %v", p, err)
		}
	}
	got, _ := os.ReadFile(f)
	if string(got) != "successor keystore" {
		t.Fatalf("successor changed: %q", got)
	}

	// The unchanged backup is still removed.
	fi, _ = os.Lstat(f)
	m, _ = ReadBackupManifest(f)
	if gone, err := removeBackup(backupEntry{path: f, file: true, manifest: &m, info: fi}, other); err != nil || !gone {
		t.Fatalf("removeBackup: removed=%v err=%v", gone, err)
	}
	if _, err := os.Stat(f); !os.IsNotExist(err) {
		t.Fatalf("unchanged backup not removed: %v", err)
	}
}
