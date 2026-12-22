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

package cmd

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/adamdecaf/trustprune/pkg/store"
)

// A store directory can hold a file named trustprune-backup.json, which the
// backup copies. Stamping the backup must keep that copy, because it may
// hold certificates. The manifest is written beside the backup, so the
// backup is still stamped and can satisfy --if-changed and --keep.
func TestBackup_KeepsCopiedManifestName(t *testing.T) {
	_, backups := certifiBackupEnv(t)
	pem, err := os.ReadFile(filepath.Join("..", "..", "testdata", "example.crt"))
	if err != nil {
		t.Fatal(err)
	}
	var copied string
	store.SetAfterBackupHook(func(created string) {
		copied = filepath.Join(created, store.BackupManifestName)
		if err := os.WriteFile(copied, pem, 0o644); err != nil {
			t.Error(err)
		}
	})
	t.Cleanup(func() { store.SetAfterBackupHook(nil) })

	bundle := writeLotsBundle(t, filepath.Join(t.TempDir(), "cacert.pem"))
	var stderr string
	captureStdout(t, func() error {
		stderr = captureStderr(t, func() {
			if err := BackupForAppWithFileOpts("certifi", bundle, BackupOptions{}); err != nil {
				t.Errorf("backup: %v", err)
			}
		})
		return nil
	})
	if copied == "" {
		t.Fatal("backup path was not reported")
	}
	got, err := os.ReadFile(copied)
	if err != nil {
		t.Fatalf("copied %s: %v", store.BackupManifestName, err)
	}
	if !bytes.Equal(got, pem) {
		t.Fatalf("copied %s was replaced or removed:\n%s", store.BackupManifestName, got)
	}
	if strings.Contains(stderr, "warning") {
		t.Fatalf("stderr %q", stderr)
	}
	all := trustpruneBackups(t, backups)
	if len(all) != 1 {
		t.Fatalf("backups: %v", all)
	}
	if _, err := store.ReadBackupManifest(all[0]); err != nil {
		t.Fatalf("backup holding a copied %s has no manifest: %v", store.BackupManifestName, err)
	}
	// The stamped backup matches the store, so --if-changed adds nothing.
	store.SetAfterBackupHook(nil)
	captureStdout(t, func() error {
		return BackupForAppWithFileOpts("certifi", bundle, BackupOptions{IfChanged: true})
	})
	if got := trustpruneBackups(t, backups); len(got) != 1 {
		t.Fatalf("--if-changed made another backup: %v", got)
	}
}
