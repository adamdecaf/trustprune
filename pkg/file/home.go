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

package file

import (
	"os/user"
)

// HomeDir returns the user's home directory
//
// This isn't guaranteed to be non-empty as users can often change this.
func HomeDir() string {
	home := homeDir()
	if home != "" {
		return home
	}

	u, err := user.Current()
	if err == nil {
		return u.HomeDir
	}
	return ""
}
