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
	"strings"
	"testing"
)

func TestWindowsListScript(t *testing.T) {
	path := `C:\Users\O'Brien\AppData\Local\Temp\trustprune-win-store`
	script := windowsListScript(windowsStoreNames, path)
	for _, name := range windowsStoreNames {
		if !strings.Contains(script, "'"+name+"'") {
			t.Errorf("script missing quoted store %q", name)
		}
	}
	escaped := `C:\Users\O''Brien\AppData\Local\Temp\trustprune-win-store`
	if !strings.Contains(script, escaped) {
		t.Errorf("script missing escaped path %q", escaped)
	}
	if got := windowsListScript([]string{"O'Brien"}, path); !strings.Contains(got, "'O''Brien'") {
		t.Errorf("script missing escaped store name")
	}
}
