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

func TestDiscoverHardLinkRuns(t *testing.T) {
	dir := t.TempDir()
	src := discoverWrite(t, dir, "a/cacert.pem", discoverRead(t, "lots.crt"))
	if err := os.Mkdir(filepath.Join(dir, "b"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(src, filepath.Join(dir, "b", "cacert.pem")); err != nil {
		t.Skipf("hard links unavailable: %v", err)
	}
	// A hard link under a name that is not a store name is still an alias.
	if err := os.Link(src, filepath.Join(dir, "copy.bin")); err != nil {
		t.Fatal(err)
	}
	got, err := DiscoverStores(DiscoverOptions{Path: dir})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || !strings.HasSuffix(got[0].Path, "/a/cacert.pem") {
		t.Fatalf("got %+v, want a/cacert.pem once", got)
	}
	if len(got[0].Aliases) != 2 || !strings.HasSuffix(got[0].Aliases[0], "/b/cacert.pem") || !strings.HasSuffix(got[0].Aliases[1], "/copy.bin") {
		t.Fatalf("aliases = %v, want b/cacert.pem and copy.bin", got[0].Aliases)
	}
}

func TestDiscoverDirectorySymlinkPrefersDirectPath(t *testing.T) {
	dir := t.TempDir()
	discoverWrite(t, dir, "z/cacert.pem", discoverRead(t, "lots.crt"))
	discoverSymlink(t, "z", filepath.Join(dir, "a"))
	got, err := DiscoverStores(DiscoverOptions{Path: dir})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || !strings.HasSuffix(got[0].Path, "/z/cacert.pem") {
		t.Fatalf("got %+v, want z/cacert.pem", got)
	}
	if len(got[0].Aliases) != 1 || !strings.HasSuffix(got[0].Aliases[0], "/a/cacert.pem") {
		t.Fatalf("aliases = %v, want a/cacert.pem", got[0].Aliases)
	}
}

func TestDiscoverSubtreeFileSymlinkBoundary(t *testing.T) {
	root := t.TempDir()
	bundle := discoverRead(t, "lots.crt")
	discoverWrite(t, root, "app/certifi/cacert.pem", bundle)
	discoverWrite(t, root, "etc/ssl/certs/ca-certificates.crt", bundle)
	discoverSymlink(t, "/etc/ssl/certs/ca-certificates.crt", filepath.Join(root, "app", "linked-cacert.pem"))
	got, err := DiscoverStores(DiscoverOptions{Root: root, Path: "/app"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Path != "/app/certifi/cacert.pem" {
		t.Fatalf("subtree got %+v, want only /app/certifi/cacert.pem", got)
	}
	all, err := DiscoverStores(DiscoverOptions{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 2 {
		t.Fatalf("whole root got %+v, want two stores", all)
	}
}

func TestDiscoverGuestStartPathResolved(t *testing.T) {
	root := t.TempDir()
	bundle := discoverRead(t, "lots.crt")
	discoverWrite(t, root, "x/y/keep", bundle)
	discoverWrite(t, root, "x/cacert.pem", bundle)
	discoverWrite(t, root, "cacert.pem", bundle)
	discoverSymlink(t, "x/y", filepath.Join(root, "link"))
	got, err := DiscoverStores(DiscoverOptions{Root: root, Path: "/link/../cacert.pem"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Path != "/x/cacert.pem" {
		t.Fatalf("got %+v, want /x/cacert.pem", got)
	}
}

func TestDiscoverHostStartFileAbsoluteSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("absolute symlink targets")
	}
	dir := t.TempDir()
	target := discoverWrite(t, dir, "cacert.pem", discoverRead(t, "lots.crt"))
	link := filepath.Join(dir, "cert.pem")
	discoverSymlink(t, target, link)
	got, err := DiscoverStores(DiscoverOptions{Path: link})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Path != filepath.ToSlash(link) {
		t.Fatalf("got %+v, want the requested link path", got)
	}
}

func TestDiscoverUnreadableStart(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("permission bits are not enforced")
	}
	dir := t.TempDir()
	f := discoverWrite(t, dir, "cacert.pem", discoverRead(t, "lots.crt"))
	if err := os.Chmod(f, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(f, 0o644) })
	if _, err := DiscoverStores(DiscoverOptions{Path: f}); err == nil {
		t.Fatal("unreadable requested file: want error")
	}
	d := filepath.Join(dir, "nolist")
	discoverWrite(t, dir, "nolist/cacert.pem", discoverRead(t, "lots.crt"))
	if err := os.Chmod(d, 0o111); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(d, 0o755) })
	if _, err := DiscoverStores(DiscoverOptions{Path: d}); err == nil {
		t.Fatal("unlistable starting directory: want error")
	}
}

func TestDiscoverEmptyCacerts(t *testing.T) {
	for _, f := range []keystoreFormat{keystoreJKS, keystorePKCS12} {
		data, err := (&parsedKeystore{format: f, version: 2}).encode("changeit")
		if err != nil {
			t.Fatal(err)
		}
		kind, n, ok := classifyDiscoverStore(DiscoverKindJKS, data, true)
		if !ok || n == nil || *n != 0 {
			t.Errorf("empty cacerts format %d: kind=%s n=%v ok=%v, want count 0", f, kind, n, ok)
		}
		if _, _, ok := classifyDiscoverStore(DiscoverKindJKS, data, false); ok {
			t.Errorf("empty keystore format %d not named cacerts: want skipped", f)
		}
	}
}

func TestDiscoverCorruptNSSDoesNotPanic(t *testing.T) {
	good, err := os.ReadFile("/workspace/ux078/discover-scratch/nss/cert9.db")
	if err != nil {
		t.Skip("no NSS fixture")
	}
	for cut := 100; cut < len(good); cut += 97 {
		bad := append([]byte(nil), good[:cut]...)
		_, _ = countNSSCert9(bad)
	}
	bad := append([]byte(nil), good...)
	for i := 100; i < len(bad); i += 7 {
		bad[i] ^= 0xff
	}
	_, _ = countNSSCert9(bad)
	n, ok := countNSSCert9(good)
	if !ok || n != 1 {
		t.Fatalf("good db: n=%d ok=%v", n, ok)
	}
}

func TestDiscoverTrustedCertificatePEM(t *testing.T) {
	pemText := strings.ReplaceAll(string(discoverRead(t, "lots.crt")), "BEGIN CERTIFICATE", "BEGIN TRUSTED CERTIFICATE")
	pemText = strings.ReplaceAll(pemText, "END CERTIFICATE", "END TRUSTED CERTIFICATE")
	n, ok := countDiscoverPEM([]byte(pemText))
	if !ok || n != 5 {
		t.Fatalf("trusted certificates: n=%d ok=%v", n, ok)
	}
}
