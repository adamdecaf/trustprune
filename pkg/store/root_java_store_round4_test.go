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
	"path/filepath"
	"testing"
)

func TestSuffixUnderRoot(t *testing.T) {
	sep := string(filepath.Separator)
	root := filepath.Join(sep, "tmp", "image")
	for _, tc := range []struct {
		root, override, want string
		ok                   bool
	}{
		{root, root + sep + "link" + sep + ".." + sep + "cacerts", "link" + sep + ".." + sep + "cacerts", true},
		{root, sep + "tmp" + sep + sep + "image" + sep + "link" + sep + ".." + sep + "cacerts", "link" + sep + ".." + sep + "cacerts", true},
		{root, sep + "tmp" + sep + "." + sep + "image" + sep + sep + "link" + sep + ".." + sep + "cacerts", "link" + sep + ".." + sep + "cacerts", true},
		{root, root + sep + "." + sep + "link" + sep + ".." + sep + "cacerts", "." + sep + "link" + sep + ".." + sep + "cacerts", true},
		// The root itself, a sibling sharing a name prefix, and a path
		// outside the root are not matched.
		{root, root, "", false},
		{root, root + sep, "", false},
		{root, root + "2" + sep + "cacerts", "", false},
		{root, sep + "tmp" + sep + "other" + sep + "cacerts", "", false},
		{root, sep + "tmp" + sep + ".." + sep + "image" + sep + "cacerts", "", false},
		// The filesystem root, which already ends in a separator.
		{filepath.VolumeName(root) + sep, filepath.VolumeName(root) + sep + "link" + sep + ".." + sep + "cacerts", "link" + sep + ".." + sep + "cacerts", true},
	} {
		got, ok := suffixUnderRoot(tc.root, tc.override)
		if ok != tc.ok || got != tc.want {
			t.Errorf("suffixUnderRoot(%q, %q) = %q, %v; want %q, %v", tc.root, tc.override, got, ok, tc.want, tc.ok)
		}
	}
}

func TestHasDotDotComponent(t *testing.T) {
	for _, tc := range []struct {
		guest string
		want  bool
	}{
		{"link/../cacerts", true},
		{`link\..\cacerts`, true},
		{"link/..cacerts", false},
		{"data/cacerts", false},
	} {
		if got := hasDotDotComponent(tc.guest); got != tc.want {
			t.Errorf("hasDotDotComponent(%q) = %v, want %v", tc.guest, got, tc.want)
		}
	}
}
