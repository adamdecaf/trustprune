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
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/adamdecaf/trustprune/pkg/certutil"
)

// aliasSpellings returns the root and output spellings to cross: the real
// root and a symlink alias to it.
func aliasSpellings(t *testing.T, root string) (roots, outs func(string) string) {
	t.Helper()
	real, err := filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(t.TempDir(), "alias")
	if err := os.Symlink(root, alias); err != nil {
		t.Fatal(err)
	}
	return func(guest string) string { return filepath.Join(alias, filepath.FromSlash(guest)) },
		func(guest string) string { return filepath.Join(real, filepath.FromSlash(guest)) }
}

func TestCreateInRoot_RefusesJavaEntryThroughHostRootAlias(t *testing.T) {
	skipGuardSymlinks(t)
	ks, err := os.ReadFile(filepath.Join("..", "..", "testdata", "java-root", "local-jks.cacerts"))
	if err != nil {
		t.Fatal(err)
	}
	alPath := filepath.Join(t.TempDir(), "allow.yaml")
	fp := certutil.GetHexSHA256Fingerprint(*javaGuardCert(t))
	if err := os.WriteFile(alPath, []byte("fingerprints:\n  - \""+fp+"\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name      string
		rootAlias bool
		outAlias  bool
	}{
		{"alias root, real out", true, false},
		{"real root, alias out", false, true},
		{"alias root, alias out", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("HOME", t.TempDir())
			t.Setenv("TRUSTPRUNE_JAVA_STOREPASS", "")
			root := t.TempDir()
			for _, d := range []string{"etc/ssl/certs/java", "opt/java"} {
				if err := os.MkdirAll(filepath.Join(root, filepath.FromSlash(d)), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(filepath.Join(root, "opt", "java", "cacerts"), ks, 0o644); err != nil {
				t.Fatal(err)
			}
			entry := filepath.Join(root, "etc", "ssl", "certs", "java", "cacerts")
			if err := os.Symlink("/opt/java/cacerts", entry); err != nil {
				t.Fatal(err)
			}
			aliasOf, realOf := aliasSpellings(t, root)
			rootArg, out := realOf(""), realOf("etc/ssl/certs/java/cacerts")
			if tc.rootAlias {
				rootArg = aliasOf("")
			}
			if tc.outAlias {
				out = aliasOf("etc/ssl/certs/java/cacerts")
			}
			if err := CreateInRoot("java", rootArg, CreateOptions{AllowlistPath: alPath, Out: out}); err == nil || !strings.Contains(err.Error(), "certificate store") {
				t.Errorf("create --root %s --out %s: err = %v, want refusal", rootArg, out, err)
			}
			if fi, lerr := os.Lstat(entry); lerr != nil || fi.Mode()&os.ModeSymlink == 0 {
				t.Errorf("keystore symlink was replaced: %v", lerr)
			}
		})
	}
}

func TestCreateInRoot_RefusesSourceDirThroughHostRootAlias(t *testing.T) {
	skipGuardSymlinks(t)
	for _, tc := range []struct {
		name      string
		rootAlias bool
		outAlias  bool
	}{
		{"alias root, real out", true, false},
		{"real root, alias out", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, alPath := debianGuardRoot(t, true)
			aliasOf, realOf := aliasSpellings(t, root)
			rootArg, out := realOf(""), realOf("usr/share/ca-certificates/mozilla/export.pem")
			if tc.rootAlias {
				rootArg = aliasOf("")
			}
			if tc.outAlias {
				out = aliasOf("usr/share/ca-certificates/mozilla/export.pem")
			}
			if err := CreateInRoot("", rootArg, CreateOptions{AllowlistPath: alPath, Out: out}); err == nil || !strings.Contains(err.Error(), "CA source") {
				t.Errorf("create --root %s --out %s: err = %v, want refusal", rootArg, out, err)
			}
			if _, err := os.Lstat(filepath.Join(root, "usr", "share", "ca-certificates", "mozilla", "export.pem")); !os.IsNotExist(err) {
				t.Errorf("output was written into the CA source directory: %v", err)
			}
		})
	}
}

// aliasSpellings4 crosses the alias and real spellings of --root and --out.
var aliasSpellings4 = []struct {
	name      string
	rootAlias bool
	outAlias  bool
}{
	{"alias root, real out", true, false},
	{"real root, alias out", false, true},
	{"alias root, alias out", true, true},
	{"real root, real out", false, false},
}

func symlinkGuest(t *testing.T, root, target, guest string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(guest))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, p); err != nil {
		t.Fatal(err)
	}
}

// CodeRabbit's case: alias -> real, real/etc/ssl -> ../custom, and
// real/custom/certs/ca-certificates.crt -> /opt/bundle.crt. The protected
// entry keeps a guest parent symlink, so resolving the output's parent
// lands on custom/certs and only the entry spelling itself matches.
func TestCreateInRoot_RefusesBundleEntryBehindLinkedParentThroughHostRootAlias(t *testing.T) {
	skipGuardSymlinks(t)
	for _, tc := range aliasSpellings4 {
		t.Run(tc.name, func(t *testing.T) {
			root, alPath := debianGuardRoot(t, true)
			bundle := filepath.Join(root, "etc", "ssl", "certs", "ca-certificates.crt")
			data, err := os.ReadFile(bundle)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(filepath.Join(root, "opt"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(root, "opt", "bundle.crt"), data, 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.RemoveAll(filepath.Join(root, "etc", "ssl")); err != nil {
				t.Fatal(err)
			}
			symlinkGuest(t, root, "/opt/bundle.crt", "custom/certs/ca-certificates.crt")
			symlinkGuest(t, root, "../custom", "etc/ssl")
			aliasOf, realOf := aliasSpellings(t, root)
			rootArg, out := realOf(""), realOf("etc/ssl/certs/ca-certificates.crt")
			if tc.rootAlias {
				rootArg = aliasOf("")
			}
			if tc.outAlias {
				out = aliasOf("etc/ssl/certs/ca-certificates.crt")
			}
			if err := CreateInRoot("", rootArg, CreateOptions{AllowlistPath: alPath, Out: out}); err == nil || !strings.Contains(err.Error(), "certificate store") {
				t.Errorf("create --root %s --out %s: err = %v, want refusal", rootArg, out, err)
			}
			if got, err := os.Readlink(filepath.Join(root, "custom", "certs", "ca-certificates.crt")); err != nil || got != "/opt/bundle.crt" {
				t.Errorf("bundle symlink was replaced: %q, %v", got, err)
			}
		})
	}
}

func TestCreateInRoot_RefusesJavaEntryBehindLinkedParentThroughHostRootAlias(t *testing.T) {
	skipGuardSymlinks(t)
	ks, err := os.ReadFile(filepath.Join("..", "..", "testdata", "java-root", "local-jks.cacerts"))
	if err != nil {
		t.Fatal(err)
	}
	alPath := filepath.Join(t.TempDir(), "allow.yaml")
	fp := certutil.GetHexSHA256Fingerprint(*javaGuardCert(t))
	if err := os.WriteFile(alPath, []byte("fingerprints:\n  - \""+fp+"\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, tc := range aliasSpellings4 {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("HOME", t.TempDir())
			t.Setenv("TRUSTPRUNE_JAVA_STOREPASS", "")
			root := t.TempDir()
			if err := os.MkdirAll(filepath.Join(root, "opt", "java"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(root, "opt", "java", "cacerts"), ks, 0o644); err != nil {
				t.Fatal(err)
			}
			symlinkGuest(t, root, "/opt/java/cacerts", "custom/certs/java/cacerts")
			symlinkGuest(t, root, "../custom", "etc/ssl")
			aliasOf, realOf := aliasSpellings(t, root)
			rootArg, out := realOf(""), realOf("etc/ssl/certs/java/cacerts")
			if tc.rootAlias {
				rootArg = aliasOf("")
			}
			if tc.outAlias {
				out = aliasOf("etc/ssl/certs/java/cacerts")
			}
			if err := CreateInRoot("java", rootArg, CreateOptions{AllowlistPath: alPath, Out: out}); err == nil || !strings.Contains(err.Error(), "certificate store") {
				t.Errorf("create --root %s --out %s: err = %v, want refusal", rootArg, out, err)
			}
			if got, err := os.Readlink(filepath.Join(root, "custom", "certs", "java", "cacerts")); err != nil || got != "/opt/java/cacerts" {
				t.Errorf("keystore symlink was replaced: %q, %v", got, err)
			}
		})
	}
}

// A relative etc symlink followed by an absolute ca-certificates.conf
// symlink: the protected configuration entry keeps its guest spelling.
func TestCreateInRoot_RefusesLinkedConfigEntryThroughHostRootAlias(t *testing.T) {
	skipGuardSymlinks(t)
	for _, tc := range aliasSpellings4 {
		t.Run(tc.name, func(t *testing.T) {
			root, alPath := debianGuardRoot(t, true)
			if err := os.MkdirAll(filepath.Join(root, "custom"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(filepath.Join(root, "etc"), filepath.Join(root, "custom", "etc")); err != nil {
				t.Fatal(err)
			}
			conf := filepath.Join(root, "custom", "etc", "ca-certificates.conf")
			data, err := os.ReadFile(conf)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(root, "custom", "conf"), data, 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(conf); err != nil {
				t.Fatal(err)
			}
			symlinkGuest(t, root, "/custom/conf", "custom/etc/ca-certificates.conf")
			symlinkGuest(t, root, "custom/etc", "etc")
			aliasOf, realOf := aliasSpellings(t, root)
			rootArg, out := realOf(""), realOf("etc/ca-certificates.conf")
			if tc.rootAlias {
				rootArg = aliasOf("")
			}
			if tc.outAlias {
				out = aliasOf("etc/ca-certificates.conf")
			}
			if err := CreateInRoot("", rootArg, CreateOptions{AllowlistPath: alPath, Out: out}); err == nil || !strings.Contains(err.Error(), "CA source") {
				t.Errorf("create --root %s --out %s: err = %v, want refusal", rootArg, out, err)
			}
			if got, err := os.Readlink(conf); err != nil || got != "/custom/conf" {
				t.Errorf("configuration symlink was replaced: %q, %v", got, err)
			}
		})
	}
}
