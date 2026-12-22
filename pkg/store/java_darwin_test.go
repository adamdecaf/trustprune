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
	"path/filepath"
	"strings"
	"testing"
)

func TestDarwinJavaInstallPathsIncludesDefaults(t *testing.T) {
	paths := darwinJavaInstallPaths()
	if len(paths) == 0 {
		t.Fatal("expected at least Homebrew fallback paths")
	}
	joined := strings.Join(paths, "\n")
	if !strings.Contains(joined, "/opt/homebrew/opt/openjdk") && !strings.Contains(joined, "/usr/local/opt/openjdk") {
		t.Fatalf("expected Homebrew openjdk prefixes in %v", paths)
	}
	for _, p := range paths {
		if strings.HasSuffix(filepath.Clean(p), "JavaVirtualMachines") {
			t.Fatalf("javaInstallPaths should list JVM Home dirs, not the JVMs root: %s", p)
		}
	}
}
