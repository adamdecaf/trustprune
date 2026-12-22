//go:build !windows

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

// symlinkGuest creates the symlink newname -> oldname inside the root.
// oldname is a guest path with POSIX separators, which non-Windows hosts
// store unchanged.
func (o *offlineRoot) symlinkGuest(oldname, newname string) error {
	return o.root.Symlink(oldname, newname)
}
