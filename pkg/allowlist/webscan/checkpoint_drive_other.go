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

//go:build !windows

package webscan

import "fmt"

// driveCurrentDir is only meaningful on Windows, where a path such as
// "D:foo" is relative to drive D's own current directory. Other systems
// have no volume names, so this is never called.
func driveCurrentDir(vol string) (string, error) {
	return "", fmt.Errorf("drive-relative paths are not supported: %s", vol)
}

// cleanDotDotForOS leaves path unchanged on POSIX, where ".." is applied
// after following symlinks, in filesystem order.
func cleanDotDotForOS(path string) string {
	return path
}

// canonicalExistingPath keeps the input spelling on POSIX, where file
// systems are case-sensitive.
func canonicalExistingPath(path string) string {
	return path
}

// sameResolvedPath compares resolved paths exactly on POSIX.
func sameResolvedPath(a, b string) bool {
	return a == b
}
