//go:build linux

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

import "testing"

func TestBackupWithPath_ReportsCreatedPathLinux(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	SetDryRun(false)
	checkBackupWithPathReports(t, linuxStore{ca: cadir{dir: t.TempDir(), refresh: "/bin/true"}})
}
