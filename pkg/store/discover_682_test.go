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
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// discoverBranchingChain builds the layout from #682: a -> n00,
// n00/c -> ../n01, ..., and the last directory holds d and e links to
// ../zz, with one bundle in zz. It returns the expected alias paths
// relative to the root, without a leading slash.
func discoverBranchingChain(t *testing.T, root string, n int) []string {
	t.Helper()
	discoverWrite(t, root, "zz/cacert.pem", discoverRead(t, "lots.crt"))
	discoverSymlink(t, "n00", filepath.Join(root, "a"))
	var want []string
	for i := 0; i < n; i++ {
		cur := fmt.Sprintf("n%02d", i)
		if err := os.MkdirAll(filepath.Join(root, cur), 0o755); err != nil {
			t.Fatal(err)
		}
		if i < n-1 {
			discoverSymlink(t, fmt.Sprintf("../n%02d", i+1), filepath.Join(root, cur, "c"))
		}
		tail := strings.Repeat("c/", n-1-i)
		want = append(want, cur+"/"+tail+"d/cacert.pem", cur+"/"+tail+"e/cacert.pem")
	}
	last := fmt.Sprintf("n%02d", n-1)
	discoverSymlink(t, "../zz", filepath.Join(root, last, "d"))
	discoverSymlink(t, "../zz", filepath.Join(root, last, "e"))
	tail := strings.Repeat("c/", n-1)
	want = append(want, "a/"+tail+"d/cacert.pem", "a/"+tail+"e/cacert.pem")
	sort.Strings(want)
	return want
}

func discoverWalkRoutes(t *testing.T, opts DiscoverOptions) (*discoverWalker, int) {
	t.Helper()
	w, err := newDiscoverWalker(opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = w.root.root.Close() })
	if err := w.start(); err != nil {
		t.Fatal(err)
	}
	distinct := map[[2]string]bool{}
	for _, a := range w.dirAlias {
		distinct[[2]string{a.from, a.to}] = true
	}
	w.finish()
	return w, len(distinct)
}

// TestDiscoverBranchingSymlinkChainRoutesBounded checks that repeated
// remaps of a deeply nested, branching symlink chain keep each saved
// directory route once, while every alias path is still reported.
func TestDiscoverBranchingSymlinkChainRoutesBounded(t *testing.T) {
	for _, n := range []int{2, 4, 8, 12} {
		t.Run(fmt.Sprintf("n=%d", n), func(t *testing.T) {
			root := t.TempDir()
			want := discoverBranchingChain(t, root, n)
			w, distinct := discoverWalkRoutes(t, DiscoverOptions{Root: root})
			if len(w.dirAlias) != distinct {
				t.Errorf("saved %d routes, want %d distinct routes", len(w.dirAlias), distinct)
			}
			// Each chain level contributes a bounded number of routes.
			if len(w.dirAlias) > 4*(n+1) {
				t.Errorf("saved %d routes for %d levels, want linear growth", len(w.dirAlias), n)
			}
			if len(w.results) != 1 || w.results[0].Path != "/zz/cacert.pem" {
				t.Fatalf("got %+v, want /zz/cacert.pem", w.results)
			}
			got := strings.Join(w.results[0].Aliases, " ")
			if got != "/"+strings.Join(want, " /") {
				t.Fatalf("aliases = %s, want /%s", got, strings.Join(want, " /"))
			}
		})
	}
}

// TestDiscoverBranchingSymlinkChainHostPath covers the same layout on a
// host walk, where reported paths are absolute host paths.
func TestDiscoverBranchingSymlinkChainHostPath(t *testing.T) {
	root := t.TempDir()
	want := discoverBranchingChain(t, root, 8)
	w, distinct := discoverWalkRoutes(t, DiscoverOptions{Path: root})
	if len(w.dirAlias) != distinct {
		t.Errorf("saved %d routes, want %d distinct routes", len(w.dirAlias), distinct)
	}
	if len(w.results) != 1 || w.results[0].Path != filepath.ToSlash(filepath.Join(root, "zz", "cacert.pem")) {
		t.Fatalf("got %+v, want zz/cacert.pem", w.results)
	}
	var host []string
	for _, p := range want {
		host = append(host, filepath.ToSlash(filepath.Join(root, filepath.FromSlash(p))))
	}
	sort.Strings(host)
	if got := strings.Join(w.results[0].Aliases, " "); got != strings.Join(host, " ") {
		t.Fatalf("aliases = %s, want %s", got, strings.Join(host, " "))
	}
}

func TestDedupDirAliases(t *testing.T) {
	in := []discoverDirAlias{
		{from: "zz", to: "n01/c"},
		{from: "n01/c", to: "n00/c/c"},
		{from: "zz", to: "n01/c"},
		{from: "n01/c", to: "zz"},
		{from: "zz", to: "n01/c"},
		{from: ".", to: "a"},
		{from: ".", to: "a"},
	}
	got := dedupDirAliases(in)
	want := [][2]string{{"zz", "n01/c"}, {"n01/c", "n00/c/c"}, {"n01/c", "zz"}, {".", "a"}}
	if len(got) != len(want) {
		t.Fatalf("got %+v, want %d routes", got, len(want))
	}
	for i, a := range got {
		if a.from != want[i][0] || a.to != want[i][1] {
			t.Errorf("route %d = %s -> %s, want %s -> %s", i, a.from, a.to, want[i][0], want[i][1])
		}
	}
	if got := dedupDirAliases(nil); len(got) != 0 {
		t.Errorf("nil routes: got %+v", got)
	}
}
