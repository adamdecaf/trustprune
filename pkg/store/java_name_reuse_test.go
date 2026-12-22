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

// A Java backup name is not reused while any file of an earlier backup by
// that name is left (its .source, manifest sidecar, or a removal marker), so
// a --keep cleanup of the earlier backup can never remove the new backup's
// .source record.
func TestCreateJavaBackupFile_SkipsNamesWithLeftovers(t *testing.T) {
	for _, suffix := range []string{nssBackupSourceSuffix, backupManifestSidecarSuffix, javaRemovingSuffix, javaRecoveringSuffix} {
		t.Run(suffix, func(t *testing.T) {
			dir := t.TempDir()
			src := filepath.Join(t.TempDir(), "cacerts")
			if err := os.WriteFile(src, []byte("keystore"), 0o600); err != nil {
				t.Fatal(err)
			}
			first := filepath.Join(dir, "cacerts-1700000000.bck")
			if err := os.WriteFile(first+suffix, []byte("{}"), 0o600); err != nil {
				t.Fatal(err)
			}
			got, err := createJavaBackupFile(dir, "cacerts", 1700000000, src)
			if err != nil {
				t.Fatal(err)
			}
			if got == first {
				t.Fatalf("reused %s while %s exists", first, first+suffix)
			}
		})
	}
}

// A removal that lost the race to a successor's files leaves them alone: a
// cleanup for the old backup that runs after the name was reused (the .bck
// is back) does nothing, and a cleanup that finds another run's fresh marker
// does nothing.
func TestRemoveFileSidecars_LeavesSuccessorRecord(t *testing.T) {
	id := NewBackupIdentity("java", "/jdk/lib/security/cacerts")
	dir := t.TempDir()
	bck := filepath.Join(dir, "cacerts-1700000000.bck")
	m := NewBackupManifest(id, contentHash(id, nil), 0)
	if err := os.WriteFile(bck, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := WriteBackupManifest(bck, m); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bck+nssBackupSourceSuffix, []byte(id.Path+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// .bck present: not an orphan.
	if err := removeFileSidecars(bck, id); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(bck + nssBackupSourceSuffix); err != nil {
		t.Fatalf("removed the record of a present backup: %v", err)
	}

	// .bck gone but another run holds a fresh marker: leave everything.
	if err := os.Remove(bck); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bck+javaRemovingSuffix, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := removeFileSidecars(bck, id); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{bck + nssBackupSourceSuffix, bck + backupManifestSidecarSuffix, bck + javaRemovingSuffix} {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("%s removed while another cleanup holds the name: %v", p, err)
		}
	}

	// Another store's cleanup never touches this backup's sidecars.
	if err := os.Remove(bck + javaRemovingSuffix); err != nil {
		t.Fatal(err)
	}
	other := NewBackupIdentity("java", "/other/cacerts")
	if err := removeFileSidecars(bck, other); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(bck + nssBackupSourceSuffix); err != nil {
		t.Fatalf("another identity's cleanup removed the record: %v", err)
	}

	// The owner's cleanup removes all of it, marker included.
	if err := removeFileSidecars(bck, id); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{bck + nssBackupSourceSuffix, bck + backupManifestSidecarSuffix, bck + javaRemovingSuffix} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("%s left after cleanup: %v", p, err)
		}
	}
}

// A stale marker without a manifest (the crashed run got past removing it)
// is finished by the orphan sweep, freeing the name.
func TestRemoveOrphanSidecars_StaleMarker(t *testing.T) {
	id := NewBackupIdentity("java", "/jdk/lib/security/cacerts")
	dir := t.TempDir()
	bck := filepath.Join(dir, "cacerts-1700000000.bck")
	marker := bck + javaRemovingSuffix
	if err := os.WriteFile(marker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := removeOrphanSidecars(dir, id); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("fresh marker removed: %v", err)
	}
	past := time.Now().Add(-2 * javaRemovalStaleAfter)
	if err := os.Chtimes(marker, past, past); err != nil {
		t.Fatal(err)
	}
	if err := removeOrphanSidecars(dir, id); err != nil {
		t.Fatal(err)
	}
	if javaBackupNameTaken(bck) {
		t.Fatal("stale marker not cleared")
	}
}
