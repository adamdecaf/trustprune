// Copyright 2018 Adam Shannon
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

//go:build darwin
// +build darwin

package store

import (
	"os"
	"path/filepath"
	"testing"
)

func TestHomebrewJDKHomes(t *testing.T) {
	prefix := t.TempDir()
	home := filepath.Join(prefix, "opt", "openjdk@21", "libexec", "openjdk.jdk", "Contents", "Home")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	got := homebrewJDKHomes([]string{prefix})
	if len(got) != 1 || got[0] != home {
		t.Fatalf("got %v, want [%s]", got, home)
	}
}
