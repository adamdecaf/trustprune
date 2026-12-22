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
	"time"
)

func init() {
	// The "last visit dates" in our test browser history files are static
	// and so limiting urls which only were accessed in the last N days will
	// eventually cut off all urls. We need to set this back to some date
	// which will allow all records in our test history files to be collected.
	oldestBrowserHistoryItemDate = time.Date(2010, time.January, 1, 0, 0, 0, 0, time.UTC)
}
