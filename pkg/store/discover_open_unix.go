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
	"os"
	"syscall"
)

// openRegular opens the resolved file rel for reading without blocking if
// it was replaced by a FIFO between inspection and open. The caller checks
// that the opened file is the regular file that was inspected.
func (w *discoverWalker) openRegular(rel string) (*os.File, error) {
	return w.root.root.OpenFile(rel, os.O_RDONLY|syscall.O_NONBLOCK, 0)
}
