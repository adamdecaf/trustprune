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
	"slices"
	"testing"
)

// aliasRoot creates a symlink alias to root and returns it.
func aliasRoot(t *testing.T, root string) string {
	t.Helper()
	alias := filepath.Join(t.TempDir(), "alias")
	if err := os.Symlink(root, alias); err != nil {
		t.Fatal(err)
	}
	return alias
}

func realRoot(t *testing.T, root string) string {
	t.Helper()
	real, err := filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatal(err)
	}
	return real
}

func TestOfflineRootPaths_ReportsGivenAndResolvedRoot(t *testing.T) {
	skipOnWindowsSymlinks(t)
	offlineHome(t)
	root, _, _ := debianTestRoot(t)
	real := realRoot(t, root)
	alias := aliasRoot(t, root)
	for _, tc := range []struct{ open, given string }{{alias, alias}, {real, real}} {
		withLinuxRoot(t, tc.open, func(s Store) {
			given, resolved, ok := OfflineRootPaths(any(s))
			if !ok || given != tc.given || resolved != real {
				t.Errorf("OfflineRootPaths(%s) = %q, %q, %v; want %q, %q, true", tc.open, given, resolved, ok, tc.given, real)
			}
		})
	}
	if _, _, ok := OfflineRootPaths("not a store"); ok {
		t.Error("OfflineRootPaths for a non-store: ok = true, want false")
	}
}

// The protected paths keep the root spelling as given, so alias-spelled
// outputs still match and OS aliases such as macOS /var or Windows short
// names are not rewritten.
func TestOfflineSourceDirs_HostRootAliasKeepsGivenSpelling(t *testing.T) {
	skipOnWindowsSymlinks(t)
	offlineHome(t)
	root, _, _ := debianTestRoot(t)
	alias := aliasRoot(t, root)
	got := sourceDirsOf(t, alias)
	for _, want := range []string{"usr/share/ca-certificates", "etc/ca-certificates.conf"} {
		if !slices.Contains(got, rootPath(alias, want)) {
			t.Errorf("OfflineSourceDirs = %v, missing %s", got, rootPath(alias, want))
		}
	}
}

func TestOfflineStoreEntries_HostRootAliasKeepsGivenSpelling(t *testing.T) {
	skipOnWindowsSymlinks(t)
	offlineHome(t)
	root, a, b := debianTestRoot(t)
	bundle := append(append([]byte{}, a...), b...)
	writeRootFile(t, root, "opt/bundle.crt", bundle)
	if err := os.Remove(rootPath(root, "etc/ssl/certs/ca-certificates.crt")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/opt/bundle.crt", rootPath(root, "etc/ssl/certs/ca-certificates.crt")); err != nil {
		t.Fatal(err)
	}
	alias := aliasRoot(t, root)
	for _, app := range []string{"linux", "openssl"} {
		s, err := ForAppInRoot(app, alias)
		if err != nil {
			t.Fatalf("%s: %v", app, err)
		}
		got := OfflineStoreEntries(any(s))
		_ = CloseOfflineRoot(s)
		if !slices.Contains(got, rootPath(alias, "etc/ssl/certs/ca-certificates.crt")) {
			t.Errorf("%s: OfflineStoreEntries = %v, missing the guest bundle entry under the given root", app, got)
		}
	}
}

func TestOfflineStoreEntries_JavaHostRootAliasKeepsGivenSpelling(t *testing.T) {
	skipOnWindowsSymlinks(t)
	t.Setenv("HOME", t.TempDir())
	t.Setenv(javaStorePassEnv, "")
	root := t.TempDir()
	ks, err := os.ReadFile(filepath.Join("..", "..", "testdata", "java-root", "local-jks.cacerts"))
	if err != nil {
		t.Fatal(err)
	}
	writeRootFile(t, root, "opt/java/cacerts", ks)
	if err := os.MkdirAll(rootPath(root, "etc/ssl/certs/java"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/opt/java/cacerts", rootPath(root, "etc/ssl/certs/java/cacerts")); err != nil {
		t.Fatal(err)
	}
	alias := aliasRoot(t, root)
	s, err := ForAppInRoot("java", alias)
	if err != nil {
		t.Fatal(err)
	}
	got := OfflineStoreEntries(any(s))
	_ = CloseOfflineRoot(s)
	if !slices.Contains(got, rootPath(alias, "etc/ssl/certs/java/cacerts")) {
		t.Errorf("OfflineStoreEntries = %v, missing the guest keystore entry under the given root", got)
	}
}
