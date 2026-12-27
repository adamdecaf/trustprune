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
	"os"
	"path/filepath"
	"testing"
)

// TestResolveDarwinLoginBackupDir_AdminTrustFilesIgnored checks that the
// admin trust settings files beside login.keychain/ do not change how
// restore finds the login keychain exports.
func TestResolveDarwinLoginBackupDir_AdminTrustFilesIgnored(t *testing.T) {
	for _, name := range []string{darwinAdminTrustBackupName, darwinAdminTrustAbsentName} {
		ts := filepath.Join(t.TempDir(), "darwin", "trustprune-backup-20261226T000000Z")
		login := filepath.Join(ts, "login.keychain")
		if err := os.MkdirAll(login, 0o700); err != nil {
			t.Fatal(err)
		}
		writeDarwinBackupCert(t, login)
		if err := os.WriteFile(filepath.Join(ts, name), []byte(darwinAdminTrustFixture), 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := resolveDarwinLoginBackupDir(ts)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if want := resolvedDarwinTestPath(t, login); got != want {
			t.Fatalf("%s: got %s want %s", name, got, want)
		}
	}
}
