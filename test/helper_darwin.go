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

package test

import (
	"os"
	"testing"
)

// Check if we're online or not, via:
// - localhost icmp ping
// - CI env vars
func online(t *testing.T) bool {
	t.Helper()

	cmd := Command("ping", "-c1", "localhost").Trim()
	if len(cmd.output) == 0 { // no output, check for error
		defer cmd.SuccessT(t)
	}
	return inCI() || cmd.Success()
}

func inCI() bool {
	if os.Getenv("GITHUB_ACTIONS") == "true" {
		return true
	}
	inTravis := os.Getenv("TRAVIS_OS_NAME") != ""
	inAppVeyorWin := os.Getenv("CI_WINDOWS") == "true"
	inAppVeyorLinux := os.Getenv("CI_LINUX") == "true"
	return inTravis || inAppVeyorWin || inAppVeyorLinux
}
