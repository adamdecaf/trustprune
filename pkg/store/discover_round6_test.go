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

// TestDiscoverMultiHopDirectoryAliasRoutes covers a -> b, b/c -> ../z,
// z/d -> ../zz, z/e -> ../zz, zz/cacert.pem: every route is an alias of
// /zz/cacert.pem.
func TestDiscoverMultiHopDirectoryAliasRoutes(t *testing.T) {
	root := t.TempDir()
	discoverWrite(t, root, "zz/cacert.pem", discoverRead(t, "lots.crt"))
	if err := os.Mkdir(filepath.Join(root, "b"), 0o755); err != nil {
		t.Fatal(err)
	}
	discoverSymlink(t, "b", filepath.Join(root, "a"))
	discoverSymlink(t, "../z", filepath.Join(root, "b", "c"))
	discoverSymlink(t, "../zz", filepath.Join(root, "z", "d"))
	discoverSymlink(t, "../zz", filepath.Join(root, "z", "e"))
	got, err := DiscoverStores(DiscoverOptions{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Path != "/zz/cacert.pem" {
		t.Fatalf("got %+v, want /zz/cacert.pem", got)
	}
	want := "/a/c/d/cacert.pem /a/c/e/cacert.pem /b/c/d/cacert.pem /b/c/e/cacert.pem /z/d/cacert.pem /z/e/cacert.pem"
	if strings.Join(got[0].Aliases, " ") != want {
		t.Fatalf("aliases = %v, want %s", got[0].Aliases, want)
	}
}

func TestDiscoverWhitespaceOnlyGuestPath(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows strips trailing spaces from path names")
	}
	root := t.TempDir()
	bundle := discoverRead(t, "lots.crt")
	discoverWrite(t, root, " /cacert.pem", bundle)
	discoverWrite(t, root, "top/cacert.pem", bundle)
	got, err := DiscoverStores(DiscoverOptions{Root: root, Path: " "})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Path != "/ /cacert.pem" {
		t.Fatalf("got %+v, want only '/ /cacert.pem'", got)
	}
	// An omitted path still means the whole root.
	all, err := DiscoverStores(DiscoverOptions{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 2 {
		t.Fatalf("default got %+v, want two stores", all)
	}
	o, err := openOfflineRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = o.root.Close() }()
	if _, err := o.resolve(""); err == nil {
		t.Fatal("empty guest path: want error")
	}
}
