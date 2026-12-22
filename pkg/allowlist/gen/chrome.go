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
	"net/url"
	"time"

	"github.com/go-sqlite/sqlite3"
)

// getChromeUrls reads the urls table of a Chrome-format History database.
// Every Chromium-family browser uses this format.
// getChromeUrls returns the recent URLs and how many records the 90-day
// cutoff dropped.
func getChromeUrls(db *sqlite3.DbFile) ([]*url.URL, int, error) {
	getter := func(rec sqlite3.Record) *record {
		u, _ := rec.Values[1].(string)

		// parse last_visit_time
		// "timestamp in the visit table is formatted as the number of microseconds since midnight UTC of 1 January 1601"
		// https://digital-forensics.sans.org/blog/2010/01/21/google-chrome-forensics/
		w, _ := rec.Values[5].(int64)
		when := time.Date(1601, time.January, 1, 0, 0, int(w/1e6), 0, time.UTC)

		return &record{
			URL:        u,
			VisistedAt: when,
		}
	}
	urls, counts, err := getSqliteHistoryUrlsCounted(db, "Chromium", "urls", getter, oldestBrowserHistoryItemDate)
	return urls, counts.dropped, err
}
