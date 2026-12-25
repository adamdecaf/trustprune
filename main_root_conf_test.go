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

// TestCLI_RootFlag_MissingCaCertificatesConf covers a Debian-style offline
// root whose /etc/ca-certificates.conf is missing or enables nothing while
// the bundle still holds certificates. Writes and restore must refuse
// instead of rebuilding the bundle without those certificates.
func TestCLI_RootFlag_MissingCaCertificatesConf(t *testing.T) {
	al := filepath.Join("docs", "downloads", "allowlists", "mozilla-included.yaml")
	for _, tc := range []struct {
		name string
		conf []byte
	}{
		{"missing", nil},
		{"empty", []byte{}},
		{"comments-only", []byte("# mozilla/Local.crt\n")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("HOME", home)
			t.Setenv("USERPROFILE", home)
			root, _, _ := offlineWriteRoot(t)
			confPath := filepath.Join(root, "etc", "ca-certificates.conf")
			if tc.conf == nil {
				if err := os.Remove(confPath); err != nil {
					t.Fatal(err)
				}
			} else if err := os.WriteFile(confPath, tc.conf, 0o644); err != nil {
				t.Fatal(err)
			}
			bundlePath := filepath.Join(root, "etc", "ssl", "certs", "ca-certificates.crt")
			bundleCount := func() int { return countCerts(t, readOfflineTestFile(t, bundlePath)) }

			if code, out, errOut := runOfflineCLI(t, "backup", "--root", root); code != 0 {
				t.Fatalf("backup --root: code=%d stdout=%q stderr=%q", code, out, errOut)
			}
			for _, args := range [][]string{
				{"allowlist", "--root", root, "--file", al, "--dry-run"},
				{"allowlist", "--root", root, "--file", al, "--check"},
				{"allowlist", "--root", root, "--file", al},
				{"add", "--root", root, "--file", "testdata/lots.crt", "--dry-run"},
				{"add", "--root", root, "--file", "testdata/lots.crt"},
			} {
				code, out, errOut := runOfflineCLI(t, args...)
				if code == 0 || !strings.Contains(out+errOut, "/etc/ca-certificates.conf") {
					t.Errorf("%v: code=%d stdout=%q stderr=%q, want failure naming /etc/ca-certificates.conf", args, code, out, errOut)
				}
				if got := bundleCount(); got != 2 {
					t.Errorf("%v: bundle has %d certs, want 2", args, got)
				}
			}

			// Wipe the bundle, as the old rebuild did, and restore.
			if err := os.WriteFile(bundlePath, nil, 0o644); err != nil {
				t.Fatal(err)
			}
			for _, args := range [][]string{
				{"restore", "--root", root, "--dry-run"},
				{"restore", "--root", root},
			} {
				code, out, errOut := runOfflineCLI(t, args...)
				if code == 0 || !strings.Contains(out+errOut, "/etc/ca-certificates.conf") {
					t.Errorf("%v: code=%d stdout=%q stderr=%q, want failure naming /etc/ca-certificates.conf", args, code, out, errOut)
				}
			}
			if _, err := os.Stat(filepath.Join(root, "usr", "share", "ca-certificates", "mozilla", "Example.crt")); err != nil {
				t.Errorf("refused restore changed the source directory: %v", err)
			}
		})
	}
}

// TestCLI_RootFlag_MissingConfBackupWithConfRestores checks that a backup
// taken while /etc/ca-certificates.conf existed restores that file and the
// bundle, even if the file is missing from the root now.
func TestCLI_RootFlag_MissingConfBackupWithConfRestores(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	root, _, _ := offlineWriteRoot(t)
	bundlePath := filepath.Join(root, "etc", "ssl", "certs", "ca-certificates.crt")
	if code, out, errOut := runOfflineCLI(t, "backup", "--root", root); code != 0 {
		t.Fatalf("backup --root: code=%d stdout=%q stderr=%q", code, out, errOut)
	}
	if err := os.Remove(filepath.Join(root, "etc", "ca-certificates.conf")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bundlePath, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if code, out, errOut := runOfflineCLI(t, "restore", "--root", root); code != 0 {
		t.Fatalf("restore --root: code=%d stdout=%q stderr=%q", code, out, errOut)
	}
	if got := countCerts(t, readOfflineTestFile(t, bundlePath)); got != 2 {
		t.Fatalf("bundle after restore has %d certs, want 2", got)
	}
	if _, err := os.Stat(filepath.Join(root, "etc", "ca-certificates.conf")); err != nil {
		t.Errorf("restore did not bring back /etc/ca-certificates.conf: %v", err)
	}
}
