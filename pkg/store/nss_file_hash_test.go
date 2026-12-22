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
)

// The NSS content hash covers the key database and module configuration a
// backup copies, not only the certificates and trust flags.
func TestNSSProfileFileEntries_KeyAndModuleChanges(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{"cert9.db": "certs", "key4.db": "keys", "pkcs11.txt": "modules"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	sum := func() string {
		entries, err := nssProfileFileEntries(dir)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 3 {
			t.Fatalf("entries: %d", len(entries))
		}
		id := NewBackupIdentity("firefox", dir)
		h, n := hashEntries(id, entries)
		if n != 0 {
			t.Fatalf("file entries counted as certificates: %d", n)
		}
		return h
	}
	base := sum()
	for _, name := range []string{"key4.db", "pkcs11.txt"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("changed"), 0o600); err != nil {
			t.Fatal(err)
		}
		if sum() == base {
			t.Fatalf("change to %s did not change the hash", name)
		}
		body := map[string]string{"key4.db": "keys", "pkcs11.txt": "modules"}[name]
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if sum() != base {
		t.Fatal("hash not restored after reverting the files")
	}
}
