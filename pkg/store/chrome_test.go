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

package store

import (
	"strings"
	"testing"

	"github.com/adamdecaf/trustprune/pkg/file"
)

func TestStoreChrome__info(t *testing.T) {
	ver := chromeVersion()

	// OSX
	if file.Exists(`/Applications/Google Chrome.app`) {
		if ver == "" {
			t.Error("blank Version")
		}
		if strings.Contains(ver, " ") {
			t.Errorf("has spaces, version=%q", ver)
		}
	}

	// Linux
	if file.Exists("/usr/bin/chromium-browser") {
		if ver == "" {
			t.Error("blank Version")
		}
		if strings.Contains(ver, " ") {
			t.Errorf("has spaces, version=%q", ver)
		}
	}
}
