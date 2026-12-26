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

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLI_BackupIfChangedAndKeep(t *testing.T) {
	bin := cliBinary(t)
	home := t.TempDir()
	src, err := os.ReadFile(filepath.Join("testdata", "lots.crt"))
	if err != nil {
		t.Fatal(err)
	}
	bundle := filepath.Join(t.TempDir(), "cacert.pem")
	if err := os.WriteFile(bundle, src, 0o600); err != nil {
		t.Fatal(err)
	}

	for _, n := range []string{"0", "-1"} {
		res := runCLI(t, bin, home, "backup", "--app", "certifi", "--store", bundle, "--keep", n)
		assertUsageError(t, res, "--keep must be 1 or more")
	}

	var first string
	for i := 0; i < 10; i++ {
		res := runCLI(t, bin, home, "backup", "--app", "certifi", "--store", bundle, "--if-changed")
		if res.code != 0 {
			t.Fatalf("run %d: code=%d stderr=%q", i+1, res.code, res.stderr)
		}
		if i == 0 {
			first = res.stdout
		}
		// A skip prints the newest backup path, the same path the first
		// run printed when it wrote that backup.
		if i > 0 && res.stdout != first {
			t.Fatalf("run %d stdout %q, want %q", i+1, res.stdout, first)
		}
	}
	res := runCLI(t, bin, home, "-v", "backup", "--app", "certifi", "--store", bundle, "--if-changed")
	if res.code != 0 || !strings.HasPrefix(res.stdout, "Backup skipped, certifi store unchanged since ") {
		t.Fatalf("-v skip: code=%d stdout %q", res.code, res.stdout)
	}
	dir := filepath.Join(trustpruneBackupRoot(home), "certifi")
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var backups []string
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), "trustprune-backup-") {
			backups = append(backups, e.Name())
		}
	}
	if len(backups) != 1 {
		t.Fatalf("backups after 10 runs: %v", backups)
	}
	// The manifest sits beside the backup directory, not inside it.
	if _, err := os.Stat(filepath.Join(dir, "."+backups[0]+".trustprune-backup.json")); err != nil {
		t.Fatal(err)
	}

	res = runCLI(t, bin, home, "backup", "--app", "certifi", "--store", bundle, "--keep", "1", "--dry-run")
	if res.code != 0 {
		t.Fatalf("keep dry-run: code=%d stderr=%q", res.code, res.stderr)
	}
}
