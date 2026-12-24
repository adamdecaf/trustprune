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
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/adamdecaf/trustprune/pkg/allowlist"
	"github.com/adamdecaf/trustprune/pkg/certutil"
)

// missingConfCases are configurations that enable no certificate under
// /usr/share/ca-certificates. write is nil when the file is missing.
var missingConfCases = []struct {
	name  string
	write []byte
}{
	{"missing", nil},
	{"empty", []byte{}},
	{"comments-only", []byte("# mozilla/Local.crt\n\n# mozilla/Example.crt\n")},
}

func setMissingConf(t *testing.T, root string, conf []byte) {
	t.Helper()
	p := filepath.Join(root, "etc", "ca-certificates.conf")
	if conf == nil {
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		return
	}
	writeRootFile(t, root, "etc/ca-certificates.conf", conf)
}

func keepLocalAllowlist(t *testing.T, local []byte) allowlist.Allowlist {
	t.Helper()
	certs, err := certutil.ParsePEM(local)
	if err != nil || len(certs) == 0 {
		t.Fatalf("parse local: %v", err)
	}
	return allowlist.Allowlist{Fingerprints: []string{certutil.GetHexSHA256Fingerprint(*certs[0])}}
}

func withLinuxRootErr(t *testing.T, root string, fn func(s Store) error) error {
	t.Helper()
	var err error
	withLinuxRoot(t, root, func(s Store) { err = fn(s) })
	return err
}

func TestOfflineRootWrite_MissingConfRefusesWrites(t *testing.T) {
	for _, tc := range missingConfCases {
		t.Run(tc.name, func(t *testing.T) {
			offlineHome(t)
			root, a, b := debianTestRoot(t)
			setMissingConf(t, root, tc.write)
			before := snapshotRootTree(t, root)
			al := keepLocalAllowlist(t, a)
			added, err := certutil.Decode(readTestdata(t, "lots.crt"))
			if err != nil || len(added) == 0 {
				t.Fatalf("lots.crt: %v", err)
			}

			ops := []struct {
				name string
				dry  bool
				run  func(s Store) error
			}{
				{"allowlist dry-run", true, func(s Store) error { return s.Remove(al) }},
				{"allowlist", false, func(s Store) error { return s.Remove(al) }},
				{"add dry-run", true, func(s Store) error { return s.Add(added[:1]) }},
				{"add", false, func(s Store) error { return s.Add(added[:1]) }},
			}
			for _, op := range ops {
				SetDryRun(op.dry)
				err := withLinuxRootErr(t, root, op.run)
				SetDryRun(false)
				if err == nil || !strings.Contains(err.Error(), "/etc/ca-certificates.conf") {
					t.Errorf("%s: err=%v, want refusal naming /etc/ca-certificates.conf", op.name, err)
				}
				if got := len(bundleCerts(t, root)); got != 2 {
					t.Errorf("%s: bundle has %d certs, want 2", op.name, got)
				}
			}
			after := snapshotRootTree(t, root)
			if len(after) != len(before) {
				t.Errorf("root entries changed: before %d after %d", len(before), len(after))
			}
			for p, v := range before {
				if after[p] != v {
					t.Errorf("%s changed after refused writes", p)
				}
			}
			_ = b
		})
	}
}

func TestOfflineRootWrite_MissingConfRestoreRefuses(t *testing.T) {
	for _, tc := range missingConfCases {
		t.Run(tc.name, func(t *testing.T) {
			offlineHome(t)
			root, a, _ := debianTestRoot(t)
			setMissingConf(t, root, tc.write)
			var backup string
			withLinuxRoot(t, root, func(s Store) {
				var err error
				backup, err = BackupWithPath(s)
				if err != nil {
					t.Fatal(err)
				}
			})
			// Wipe the bundle the way the old rebuild did, so restore is
			// asked to bring back a root whose bundle is already empty.
			writeRootFile(t, root, "etc/ssl/certs/ca-certificates.crt", nil)
			before := snapshotRootTree(t, root)
			for _, dry := range []bool{true, false} {
				SetDryRun(dry)
				err := withLinuxRootErr(t, root, func(s Store) error { return s.Restore(backup) })
				SetDryRun(false)
				if err == nil || !strings.Contains(err.Error(), "/etc/ca-certificates.conf") {
					t.Errorf("restore dry=%v: err=%v, want refusal naming /etc/ca-certificates.conf", dry, err)
				}
			}
			after := snapshotRootTree(t, root)
			for p, v := range before {
				if after[p] != v {
					t.Errorf("%s changed after refused restore", p)
				}
			}
			_ = a
		})
	}
}

func TestOfflineRootWrite_MissingConfLocalOnlyBundleAllowed(t *testing.T) {
	offlineHome(t)
	root, a, _ := debianTestRoot(t)
	setMissingConf(t, root, nil)
	writeRootFile(t, root, "usr/local/share/ca-certificates/Local.crt", a)
	writeRootFile(t, root, "etc/ssl/certs/ca-certificates.crt", a)
	if err := withLinuxRootErr(t, root, func(s Store) error { return s.Remove(allowlist.Allowlist{}) }); err != nil {
		t.Fatalf("allowlist of a bundle holding only local certificates: %v", err)
	}
}

func TestOfflineRootWrite_MissingConfEmptyBundleAllowed(t *testing.T) {
	offlineHome(t)
	root, _, _ := debianTestRoot(t)
	setMissingConf(t, root, []byte{})
	writeRootFile(t, root, "etc/ssl/certs/ca-certificates.crt", nil)
	added, err := certutil.Decode(readTestdata(t, "lots.crt"))
	if err != nil || len(added) == 0 {
		t.Fatalf("lots.crt: %v", err)
	}
	if err := withLinuxRootErr(t, root, func(s Store) error { return s.Add(added[:1]) }); err != nil {
		t.Fatalf("add to an empty bundle with an empty conf: %v", err)
	}
	if got := len(bundleCerts(t, root)); got != 1 {
		t.Fatalf("bundle has %d certs after add, want 1", got)
	}
}

func TestOfflineRootWrite_ValidConfStillWorks(t *testing.T) {
	offlineHome(t)
	root, a, _ := debianTestRoot(t)
	al := keepLocalAllowlist(t, a)
	if err := withLinuxRootErr(t, root, func(s Store) error { return s.Remove(al) }); err != nil {
		t.Fatalf("allowlist with a valid conf: %v", err)
	}
	want, err := certutil.ParsePEM(a)
	if err != nil || len(want) == 0 {
		t.Fatalf("parse Local: %v", err)
	}
	got := bundleCerts(t, root)
	if len(got) != 1 || !bytes.Equal(got[0].Raw, want[0].Raw) {
		t.Fatalf("bundle after allowlist has %d certs, want only Local", len(got))
	}
}
