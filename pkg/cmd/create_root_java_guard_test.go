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
	"crypto/x509"
	"github.com/adamdecaf/trustprune/pkg/certutil"
	"github.com/adamdecaf/trustprune/pkg/store"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCreateInRoot_RefusesSymlinkedJavaKeystoreEntry(t *testing.T) {
	skipGuardSymlinks(t)
	t.Setenv("HOME", t.TempDir())
	t.Setenv("TRUSTPRUNE_JAVA_STOREPASS", "")
	ks, err := os.ReadFile(filepath.Join("..", "..", "testdata", "java-root", "local-jks.cacerts"))
	if err != nil {
		t.Fatal(err)
	}
	alPath := filepath.Join(t.TempDir(), "allow.yaml")
	fp := certutil.GetHexSHA256Fingerprint(*javaGuardCert(t))
	if err := os.WriteFile(alPath, []byte("fingerprints:\n  - \""+fp+"\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	setup := func(t *testing.T) (root, entry, target string) {
		root = t.TempDir()
		entry = filepath.Join(root, "etc", "ssl", "certs", "java", "cacerts")
		target = filepath.Join(root, "opt", "java", "cacerts")
		for _, d := range []string{filepath.Dir(entry), filepath.Dir(target)} {
			if err := os.MkdirAll(d, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(target, ks, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("/opt/java/cacerts", entry); err != nil {
			t.Fatal(err)
		}
		return root, entry, target
	}
	check := func(t *testing.T, entry string, err error) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), "certificate store") {
			t.Errorf("create --out on the Java keystore: err = %v, want refusal", err)
		}
		if fi, lerr := os.Lstat(entry); lerr != nil || fi.Mode()&os.ModeSymlink == 0 {
			t.Errorf("keystore symlink was replaced: %v", lerr)
		}
	}

	root, entry, target := setup(t)
	check(t, entry, CreateInRoot("java", root, CreateOptions{AllowlistPath: alPath, Out: entry}))
	check(t, entry, CreateInRoot("java", root, CreateOptions{AllowlistPath: alPath, Out: target}))

	// An explicit --store entry that is a symlink is protected too.
	root, _, target = setup(t)
	link := filepath.Join(root, "srv", "cacerts")
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/opt/java/cacerts", link); err != nil {
		t.Fatal(err)
	}
	check(t, link, CreateInRootStore("java", root, "/srv/cacerts", CreateOptions{AllowlistPath: alPath, Out: link}))
	check(t, link, CreateInRootStore("java", root, "/srv/cacerts", CreateOptions{AllowlistPath: alPath, Out: target}))
}

func javaGuardCert(t *testing.T) *x509.Certificate {
	t.Helper()
	certs, err := certutil.FromFile(filepath.Join("..", "..", "testdata", "localcert.pem"))
	if err != nil || len(certs) == 0 {
		t.Fatalf("read localcert.pem: %v", err)
	}
	return certs[0]
}

func TestCreateInRoot_RefusesIntermediateJavaKeystoreLink(t *testing.T) {
	skipGuardSymlinks(t)
	t.Setenv("HOME", t.TempDir())
	t.Setenv("TRUSTPRUNE_JAVA_STOREPASS", "")
	ks, err := os.ReadFile(filepath.Join("..", "..", "testdata", "java-root", "local-jks.cacerts"))
	if err != nil {
		t.Fatal(err)
	}
	alPath := filepath.Join(t.TempDir(), "allow.yaml")
	fp := certutil.GetHexSHA256Fingerprint(*javaGuardCert(t))
	if err := os.WriteFile(alPath, []byte("fingerprints:\n  - \""+fp+"\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	// candidate -> /opt/A -> /opt/B -> real keystore, all absolute guest links
	links := map[string]string{
		"usr/lib/jvm/java-21/lib/security/cacerts": "/opt/A",
		"opt/A": "/opt/B",
		"opt/B": "/opt/real/cacerts",
	}
	for name, target := range links {
		full := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, full); err != nil {
			t.Fatal(err)
		}
	}
	real := filepath.Join(root, "opt", "real", "cacerts")
	if err := os.MkdirAll(filepath.Dir(real), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(real, ks, 0o644); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"usr/lib/jvm/java-21/lib/security/cacerts", "opt/A", "opt/B", "opt/real/cacerts"} {
		out := filepath.Join(root, filepath.FromSlash(name))
		if err := CreateInRoot("java", root, CreateOptions{AllowlistPath: alPath, Out: out}); err == nil || !strings.Contains(err.Error(), "certificate store") {
			t.Errorf("create --out %s: err = %v, want refusal", name, err)
		}
	}
	for name, target := range links {
		if got, err := os.Readlink(filepath.Join(root, filepath.FromSlash(name))); err != nil || got != target {
			t.Errorf("link %s was replaced: %q, %v", name, got, err)
		}
	}
	if got, _ := os.ReadFile(real); !bytes.Equal(got, ks) {
		t.Error("keystore changed")
	}
	other := filepath.Join(t.TempDir(), "out.pem")
	if err := CreateInRoot("java", root, CreateOptions{AllowlistPath: alPath, Out: other}); err != nil {
		t.Errorf("create --out elsewhere: %v", err)
	}
}

func TestCreateInRoot_RefusesLinkTraversedByJavaStoreOverride(t *testing.T) {
	skipGuardSymlinks(t)
	t.Setenv("HOME", t.TempDir())
	t.Setenv("TRUSTPRUNE_JAVA_STOREPASS", "")
	ks, err := os.ReadFile(filepath.Join("..", "..", "testdata", "java-root", "local-jks.cacerts"))
	if err != nil {
		t.Fatal(err)
	}
	alPath := filepath.Join(t.TempDir(), "allow.yaml")
	fp := certutil.GetHexSHA256Fingerprint(*javaGuardCert(t))
	if err := os.WriteFile(alPath, []byte("fingerprints:\n  - \""+fp+"\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	// link -> /data/sub, so link/../cacerts reaches /data/cacerts through link.
	if err := os.MkdirAll(filepath.Join(root, "data", "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "data", "cacerts"), ks, 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink("/data/sub", link); err != nil {
		t.Fatal(err)
	}
	if err := CreateInRootStore("java", root, "link/../cacerts", CreateOptions{AllowlistPath: alPath, Out: link}); err == nil || !strings.Contains(err.Error(), "certificate store") {
		t.Errorf("create --out on the link traversed by --store: err = %v, want refusal", err)
	}
	if got, err := os.Readlink(link); err != nil || got != "/data/sub" {
		t.Errorf("link was replaced: %q, %v", got, err)
	}
	other := filepath.Join(t.TempDir(), "out.pem")
	if err := CreateInRootStore("java", root, "link/../cacerts", CreateOptions{AllowlistPath: alPath, Out: other}); err != nil {
		t.Errorf("create --out elsewhere: %v", err)
	}
}

func TestCreateInRoot_AbsoluteJavaStoreOverrideKeepsTraversal(t *testing.T) {
	skipGuardSymlinks(t)
	t.Setenv("HOME", t.TempDir())
	t.Setenv("TRUSTPRUNE_JAVA_STOREPASS", "")
	ks, err := os.ReadFile(filepath.Join("..", "..", "testdata", "java-root", "local-jks.cacerts"))
	if err != nil {
		t.Fatal(err)
	}
	alPath := filepath.Join(t.TempDir(), "allow.yaml")
	fp := certutil.GetHexSHA256Fingerprint(*javaGuardCert(t))
	if err := os.WriteFile(alPath, []byte("fingerprints:\n  - \""+fp+"\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "data", "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Both keystores exist. Followed in order, <root>/link/../cacerts goes
	// through link -> /data/sub and reaches /data/cacerts; cleaned first,
	// it would name <root>/cacerts instead.
	if err := os.WriteFile(filepath.Join(root, "data", "cacerts"), ks, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "cacerts"), []byte("not a keystore"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink("/data/sub", link); err != nil {
		t.Fatal(err)
	}
	sep := string(filepath.Separator)
	parent, base := filepath.Dir(root), filepath.Base(root)
	// The root may be spelled with a redundant separator or a "."
	// component; the suffix after it is still kept as written.
	for _, spelled := range []string{root, parent + sep + sep + base, parent + sep + "." + sep + base, root + sep} {
		override := spelled + sep + "link" + sep + ".." + sep + "cacerts"
		st, err := store.ForAppInRootStore("java", root, override)
		if err != nil {
			t.Fatalf("open %s: %v", override, err)
		}
		got := st.(store.Informer).GetInfo().Path
		_ = store.CloseOfflineRoot(st)
		if want := filepath.Join(root, "data", "cacerts"); got != want {
			t.Errorf("--store %s: selected keystore %s, want %s", override, got, want)
		}
		if err := CreateInRootStore("java", root, override, CreateOptions{AllowlistPath: alPath, Out: link}); err == nil || !strings.Contains(err.Error(), "certificate store") {
			t.Errorf("--store %s: create --out on the link traversed by --store: err = %v, want refusal", override, err)
		}
		if got, err := os.Readlink(link); err != nil || got != "/data/sub" {
			t.Errorf("--store %s: link was replaced: %q, %v", override, got, err)
		}
	}
}
