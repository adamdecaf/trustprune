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
//go:build unix

package store

import (
	"io/fs"
	"syscall"
)

// discoverFileKey identifies a file by device and inode.
type discoverFileKey struct {
	dev uint64
	ino uint64
}

func discoverKeyOf(info fs.FileInfo) (discoverFileKey, bool) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return discoverFileKey{}, false
	}
	return discoverFileKey{dev: uint64(st.Dev), ino: uint64(st.Ino)}, true //nolint:gosec // identity bits, not sizes
}
