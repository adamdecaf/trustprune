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

package gen

import (
	"testing"

	"github.com/go-sqlite/sqlite3"
)

func TestAllowlistGen__getChromeUrls(t *testing.T) {
	cases := []struct {
		count int
		path  string
	}{
		{
			count: 3,
			path:  "../../../testdata/chrome-history.sqlite",
		},
		{
			count: 8,
			path:  "../../../testdata/chrome-history-win.sqlite",
		},
	}
	for i := range cases {
		db, err := sqlite3.Open(cases[i].path)
		if err != nil {
			t.Fatalf("%s - err=%v", cases[i].path, err)
		}
		urls, _, err := getChromeUrls(db)
		if err != nil {
			t.Fatalf("store %s, err=%v", cases[i].path, err)
		}
		if len(urls) != cases[i].count {
			t.Fatalf("store: %s, got %d urls", cases[i].path, len(urls))
		}
	}
}
