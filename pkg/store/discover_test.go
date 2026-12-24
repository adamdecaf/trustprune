// Copyright 2026 Adam Shannon
//
// SPDX-License-Identifier: GPL-3.0-only
//
// Licensed under the GNU General Public License v3.0 only (GPL-3.0-only).
// You may obtain a copy of the License at
//
//	https://www.gnu.org/licenses/gpl-3.0.html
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
	"runtime"
	"strings"
	"testing"
)

func discoverWrite(t *testing.T, root, rel string, data []byte) string {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, data, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func discoverRead(t *testing.T, rel string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "testdata", filepath.FromSlash(rel)))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func discoverSymlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
}

func discoverCount(s DiscoveredStore) int {
	if s.Certificates == nil {
		return -1
	}
	return *s.Certificates
}

// discoverAppImage builds a Python/Node/Java app image fixture and returns
// its directory.
func discoverAppImage(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	bundle := discoverRead(t, "lots.crt")
	discoverWrite(t, root, "app/.venv/lib/python3.12/site-packages/certifi/cacert.pem", bundle)
	discoverWrite(t, root, "app/.venv/lib/python3.12/site-packages/pip/_vendor/certifi/cacert.pem", bundle)
	discoverWrite(t, root, "app/.venv/lib/python3.12/site-packages/botocore/vendored/cacert.pem", bundle)
	discoverWrite(t, root, "usr/local/aws-cli/v2/awscli/botocore/cacert.pem", bundle)
	discoverWrite(t, root, "usr/lib/google-cloud-sdk/platform/bundledpythonunix/cacert.pem", bundle)
	discoverWrite(t, root, "app/node_modules/example/cacert.pem", bundle)
	discoverWrite(t, root, "etc/ssl/certs/ca-certificates.crt", bundle)
	discoverWrite(t, root, "etc/pki/tls/certs/ca-bundle.crt", bundle)
	discoverWrite(t, root, "usr/lib/jvm/java-21/lib/security/cacerts", discoverRead(t, "java-root/local-jks.cacerts"))
	discoverWrite(t, root, "opt/jdk-p12/lib/security/cacerts", discoverRead(t, "java-root/local-p12.cacerts"))
	discoverWrite(t, root, "app/server.p12", []byte("not a keystore"))
	discoverWrite(t, root, "app/broken.jks", []byte{0xfe, 0xed, 0xfe, 0xed, 0x00})
	discoverWrite(t, root, "app/node_modules/example/empty/cacert.pem", []byte("no certificates here"))
	// A symlink alias, a directory loop, and a link to the root itself.
	discoverSymlink(t, "/etc/ssl/certs/ca-certificates.crt", filepath.Join(root, "etc", "ssl", "cert.pem"))
	discoverSymlink(t, "/app", filepath.Join(root, "app", "loop"))
	discoverSymlink(t, "/", filepath.Join(root, "top"))
	return root
}

func TestDiscoverAppImageRoot(t *testing.T) {
	root := discoverAppImage(t)
	got, err := DiscoverStores(DiscoverOptions{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]struct {
		owner, kind string
		count       int
	}{
		"/app/.venv/lib/python3.12/site-packages/botocore/vendored/cacert.pem":   {"botocore", "pem", 5},
		"/app/.venv/lib/python3.12/site-packages/certifi/cacert.pem":             {"certifi", "pem", 5},
		"/app/.venv/lib/python3.12/site-packages/pip/_vendor/certifi/cacert.pem": {"pip", "pem", 5},
		"/app/node_modules/example/cacert.pem":                                   {"node", "pem", 5},
		"/etc/pki/tls/certs/ca-bundle.crt":                                       {"system", "pem", 5},
		"/etc/ssl/certs/ca-certificates.crt":                                     {"system", "pem", 5},
		"/opt/jdk-p12/lib/security/cacerts":                                      {"java", "pkcs12", 1},
		"/usr/lib/google-cloud-sdk/platform/bundledpythonunix/cacert.pem":        {"gcloud", "pem", 5},
		"/usr/lib/jvm/java-21/lib/security/cacerts":                              {"java", "jks", 1},
		"/usr/local/aws-cli/v2/awscli/botocore/cacert.pem":                       {"aws-cli", "pem", 5},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d stores, want %d: %+v", len(got), len(want), got)
	}
	for i, s := range got {
		w, ok := want[s.Path]
		if !ok {
			t.Fatalf("unexpected store %+v", s)
		}
		if s.Owner != w.owner || s.Kind != w.kind || discoverCount(s) != w.count {
			t.Errorf("%s: got owner=%s kind=%s count=%d, want %+v", s.Path, s.Owner, s.Kind, discoverCount(s), w)
		}
		if i > 0 && got[i-1].Path >= s.Path {
			t.Errorf("results not sorted at %s", s.Path)
		}
		if s.Aliases == nil {
			t.Errorf("%s: aliases is nil, want empty slice", s.Path)
		}
		if s.Path == "/etc/ssl/certs/ca-certificates.crt" {
			if len(s.Aliases) != 1 || s.Aliases[0] != "/etc/ssl/cert.pem" {
				t.Errorf("aliases = %v, want [/etc/ssl/cert.pem]", s.Aliases)
			}
		} else if len(s.Aliases) != 0 {
			t.Errorf("%s: unexpected aliases %v", s.Path, s.Aliases)
		}
	}
}

func TestDiscoverHostPathsAndSubtree(t *testing.T) {
	root := discoverAppImage(t)
	got, err := DiscoverStores(DiscoverOptions{Path: root})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 10 {
		t.Fatalf("got %d stores, want 10: %+v", len(got), got)
	}
	prefix := filepath.ToSlash(root) + "/"
	for _, s := range got {
		if !strings.HasPrefix(s.Path, prefix) {
			t.Errorf("host path %s lacks prefix %s", s.Path, prefix)
		}
	}
	sub, err := DiscoverStores(DiscoverOptions{Root: root, Path: "/usr/lib/jvm"})
	if err != nil {
		t.Fatal(err)
	}
	if len(sub) != 1 || sub[0].Path != "/usr/lib/jvm/java-21/lib/security/cacerts" {
		t.Fatalf("subtree = %+v", sub)
	}
	one, err := DiscoverStores(DiscoverOptions{Path: filepath.Join(root, "usr", "lib", "jvm", "java-21", "lib", "security", "cacerts")})
	if err != nil {
		t.Fatal(err)
	}
	if len(one) != 1 || one[0].Kind != DiscoverKindJKS {
		t.Fatalf("single file = %+v", one)
	}
}

func TestDiscoverRootGuestSymlinkStaysInRoot(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("absolute guest symlinks")
	}
	outside := t.TempDir()
	discoverWrite(t, outside, "certifi/cacert.pem", discoverRead(t, "lots.crt"))
	root := t.TempDir()
	discoverWrite(t, root, "etc/ssl/certs/ca-certificates.crt", discoverRead(t, "lots.crt"))
	// Host-absolute link to a bundle outside the root must not be followed
	// to the host; with guest semantics it names <root>/outside... which is
	// missing here.
	discoverSymlink(t, filepath.Join(outside, "certifi"), filepath.Join(root, "leak"))
	discoverSymlink(t, filepath.Join(outside, "certifi", "cacert.pem"), filepath.Join(root, "leak.pem"))
	got, err := DiscoverStores(DiscoverOptions{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Path != "/etc/ssl/certs/ca-certificates.crt" {
		t.Fatalf("got %+v, want only the bundle inside the root", got)
	}
}

func TestDiscoverHostDoesNotFollowOutsideLinks(t *testing.T) {
	outside := t.TempDir()
	discoverWrite(t, outside, "certifi/cacert.pem", discoverRead(t, "lots.crt"))
	dir := t.TempDir()
	discoverWrite(t, dir, "own/cacert.pem", discoverRead(t, "lots.crt"))
	discoverSymlink(t, outside, filepath.Join(dir, "linked-dir"))
	discoverSymlink(t, filepath.Join(outside, "certifi", "cacert.pem"), filepath.Join(dir, "linked-cacert.pem"))
	got, err := DiscoverStores(DiscoverOptions{Path: dir})
	if err != nil {
		t.Fatal(err)
	}
	// Links that leave the walked tree are not followed, for files or
	// directories.
	if len(got) != 1 {
		t.Fatalf("got %+v, want own bundle and linked file", got)
	}
}

func TestDiscoverHardLinkDedup(t *testing.T) {
	dir := t.TempDir()
	src := discoverWrite(t, dir, "a/cacert.pem", discoverRead(t, "lots.crt"))
	if err := os.Mkdir(filepath.Join(dir, "b"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(src, filepath.Join(dir, "b", "cacert.pem")); err != nil {
		t.Skipf("hard links unavailable: %v", err)
	}
	got, err := DiscoverStores(DiscoverOptions{Path: dir})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || len(got[0].Aliases) != 1 {
		t.Fatalf("got %+v, want one store with one alias", got)
	}
}

func TestDiscoverUnreadableAndErrors(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("permission bits are not enforced")
	}
	dir := t.TempDir()
	discoverWrite(t, dir, "ok/cacert.pem", discoverRead(t, "lots.crt"))
	locked := filepath.Join(dir, "locked")
	discoverWrite(t, dir, "locked/cacert.pem", discoverRead(t, "lots.crt"))
	if err := os.Chmod(locked, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o755) })
	noread := discoverWrite(t, dir, "noread/cacert.pem", discoverRead(t, "lots.crt"))
	if err := os.Chmod(noread, 0); err != nil {
		t.Fatal(err)
	}
	got, err := DiscoverStores(DiscoverOptions{Path: dir})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("got %+v, want only the readable bundle", got)
	}
	if _, err := DiscoverStores(DiscoverOptions{Path: filepath.Join(dir, "missing")}); err == nil {
		t.Fatal("missing path: want error")
	}
	if _, err := DiscoverStores(DiscoverOptions{Root: filepath.Join(dir, "missing")}); err == nil {
		t.Fatal("missing root: want error")
	}
	if _, err := DiscoverStores(DiscoverOptions{Root: dir, Path: "/../../etc"}); err == nil {
		t.Fatal("guest path escaping the root: want error")
	}
}

func TestDiscoverKeystoreClassification(t *testing.T) {
	jks := discoverRead(t, "java-root/local-jks.cacerts")
	p12 := discoverRead(t, "java-root/local-p12.cacerts")
	cases := []struct {
		name    string
		kind    string
		data    []byte
		cacerts bool
		ok      bool
		want    string
		count   int
	}{
		{"jks cacerts", DiscoverKindJKS, jks, true, true, "jks", 1},
		{"jks renamed", DiscoverKindJKS, jks, false, true, "jks", 1},
		{"p12 cacerts", DiscoverKindJKS, p12, true, true, "pkcs12", 1},
		{"corrupt jks", DiscoverKindJKS, []byte{0xfe, 0xed, 0xfe, 0xed, 1}, true, false, "", 0},
		{"corrupt p12", DiscoverKindPKCS12, []byte{0x30, 0x03, 0x02, 0x01, 0x03}, false, false, "", 0},
		{"pem bundle", DiscoverKindPEM, discoverRead(t, "lots.crt"), false, true, "pem", 5},
		{"pem garbage", DiscoverKindPEM, []byte("hello"), false, false, "", 0},
		{"sqlite garbage", DiscoverKindNSSCert9, []byte("SQLite format 3"), false, false, "", 0},
		{"cert8 garbage", DiscoverKindNSSCert8, []byte("not a db"), false, false, "", 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			kind, n, ok := classifyDiscoverStore(tc.kind, tc.data, tc.cacerts)
			if ok != tc.ok {
				t.Fatalf("ok=%v, want %v", ok, tc.ok)
			}
			if !ok {
				return
			}
			if kind != tc.want || n == nil || *n != tc.count {
				t.Fatalf("kind=%s count=%v, want %s %d", kind, n, tc.want, tc.count)
			}
		})
	}
}

func TestDiscoverOwners(t *testing.T) {
	cases := []struct{ path, kind, want string }{
		{"/usr/lib/python3/dist-packages/pip/_vendor/certifi/cacert.pem", "pem", "pip"},
		{"/x/site-packages/botocore/cacert.pem", "pem", "botocore"},
		{"/usr/local/aws-cli/v2/dist/awscli/botocore/cacert.pem", "pem", "aws-cli"},
		{"/usr/lib/google-cloud-sdk/platform/x/cacerts.pem", "pem", "gcloud"},
		{"/x/site-packages/certifi/cacert.pem", "pem", "certifi"},
		{"/app/node_modules/a/cacert.pem", "pem", "node"},
		{"/home/u/.mozilla/firefox/abc.default/cert9.db", "nss-cert9", "firefox"},
		{"/home/u/.pki/nssdb/cert9.db", "nss-cert9", "chrome"},
		{"/usr/lib/jvm/java-17/lib/security/cacerts", "jks", "java"},
		{"/etc/ssl/certs/ca-certificates.crt", "pem", "system"},
		{"/srv/data/cacert.pem", "pem", "unknown"},
	}
	for _, tc := range cases {
		if got := discoverOwner(tc.path, tc.kind); got != tc.want {
			t.Errorf("discoverOwner(%s) = %s, want %s", tc.path, got, tc.want)
		}
	}
}
