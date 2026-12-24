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

// TestDiscoverNestedDirectorySymlinkChainPrefersDirectPath covers
// a -> b, b/c -> ../z, z/cacert.pem: the direct /z/cacert.pem is primary.
func TestDiscoverNestedDirectorySymlinkChainPrefersDirectPath(t *testing.T) {
	root := t.TempDir()
	discoverWrite(t, root, "z/cacert.pem", discoverRead(t, "lots.crt"))
	if err := os.Mkdir(filepath.Join(root, "b"), 0o755); err != nil {
		t.Fatal(err)
	}
	discoverSymlink(t, "b", filepath.Join(root, "a"))
	discoverSymlink(t, "../z", filepath.Join(root, "b", "c"))
	got, err := DiscoverStores(DiscoverOptions{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Path != "/z/cacert.pem" {
		t.Fatalf("got %+v, want /z/cacert.pem", got)
	}
	if strings.Join(got[0].Aliases, " ") != "/a/c/cacert.pem /b/c/cacert.pem" {
		t.Fatalf("aliases = %v, want /a/c/cacert.pem and /b/c/cacert.pem", got[0].Aliases)
	}
}

func TestDiscoverRejectedCandidateHardLinkAlias(t *testing.T) {
	dir := t.TempDir()
	src := discoverWrite(t, dir, "cacert.pem", discoverRead(t, "lots.crt"))
	if err := os.Link(src, filepath.Join(dir, "copy.jks")); err != nil {
		t.Skipf("hard links unavailable: %v", err)
	}
	// A candidate name whose content is not a store is not a store itself.
	discoverWrite(t, dir, "other.jks", []byte("not a keystore"))
	got, err := DiscoverStores(DiscoverOptions{Path: dir})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || !strings.HasSuffix(got[0].Path, "/cacert.pem") {
		t.Fatalf("got %+v, want cacert.pem once", got)
	}
	if len(got[0].Aliases) != 1 || !strings.HasSuffix(got[0].Aliases[0], "/copy.jks") {
		t.Fatalf("aliases = %v, want copy.jks", got[0].Aliases)
	}
}

func TestDiscoverExplicitPathKeepsWhitespace(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows strips trailing spaces from path names")
	}
	dir := t.TempDir()
	bundle := discoverRead(t, "lots.crt")
	discoverWrite(t, dir, "sub/cacert.pem", bundle)
	discoverWrite(t, dir, "sub /cacert.pem", bundle)

	got, err := DiscoverStores(DiscoverOptions{Path: filepath.Join(dir, "sub ")})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || !strings.HasSuffix(got[0].Path, "/sub /cacert.pem") {
		t.Fatalf("host got %+v, want only sub /cacert.pem", got)
	}

	guest, err := DiscoverStores(DiscoverOptions{Root: dir, Path: "/sub "})
	if err != nil {
		t.Fatal(err)
	}
	if len(guest) != 1 || guest[0].Path != "/sub /cacert.pem" {
		t.Fatalf("guest got %+v, want only /sub /cacert.pem", guest)
	}

	// An omitted path still means the default.
	all, err := DiscoverStores(DiscoverOptions{Root: dir})
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 2 {
		t.Fatalf("default got %+v, want two stores", all)
	}
}
