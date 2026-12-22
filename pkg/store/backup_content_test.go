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
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// For every store that can hash its backups, a fresh backup of an unchanged
// store hashes the same as the live store.
func TestBackupContentHash_EqualsLiveHash(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	SetDryRun(false)

	lots, err := os.ReadFile(filepath.Join("..", "..", "testdata", "lots.crt"))
	if err != nil {
		t.Fatal(err)
	}
	bundle := filepath.Join(t.TempDir(), "cacert.pem")
	if err := os.WriteFile(bundle, lots, 0o600); err != nil {
		t.Fatal(err)
	}
	opensslBundle := filepath.Join(t.TempDir(), "ca-bundle.pem")
	if err := os.WriteFile(opensslBundle, lots, 0o600); err != nil {
		t.Fatal(err)
	}
	e := newFreebsdEnv(t)
	certs := freebsdTestCerts(t, 3)
	writeFreebsdPEM(t, filepath.Join(e.base, "trusted"), "a.pem", certs[0])
	writeFreebsdPEM(t, e.store.layout.addDir, "b.pem", certs[1])
	writeFreebsdPEM(t, e.store.layout.distrustDir, "c.pem", certs[2])

	cases := map[string]struct {
		s  Store
		id BackupIdentity
	}{
		"certifi": {certifiStore{path: bundle}, NewBackupIdentity("certifi", bundle)},
		"openssl": {opensslStoreAt(opensslBundle), NewBackupIdentity("openssl", opensslBundle)},
		"freebsd": {e.store, NewBackupIdentity("freebsd", e.store.layout.certDest)},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			live, n, err := StoreContentHash(tc.s, tc.id)
			if err != nil {
				t.Fatal(err)
			}
			created, err := BackupWithPath(tc.s)
			if err != nil || created == "" {
				t.Fatalf("created %q err=%v", created, err)
			}
			saved, sn, err := BackupContentHash(tc.s, tc.id, created)
			if err != nil {
				t.Fatal(err)
			}
			if saved != live || sn != n {
				t.Fatalf("saved %s (%d) != live %s (%d)", saved, sn, live, n)
			}
		})
	}
}

func TestBackupContentHash_NotHashable(t *testing.T) {
	if _, _, err := BackupContentHash(fakeTrustLister{}, BackupIdentity{}, t.TempDir()); !errors.Is(err, ErrBackupNotHashable) {
		t.Fatalf("err %v", err)
	}
}
