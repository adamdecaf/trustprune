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

import "errors"

// BackupUnsupported reports why s can never be backed up, or nil when it
// can. The Windows platform store and the read-only Chrome Root Store return
// ErrWindowsNotImplemented and ErrChromeRootStoreReadOnly from Backup. Callers
// check this before hashing the store, because hashing lists it, which on
// Windows runs PowerShell.
func BackupUnsupported(s Saver) error {
	if _, ok := s.(windowsStore); ok {
		return ErrWindowsNotImplemented
	}
	if _, err := s.GetLatestBackup(); errors.Is(err, ErrChromeRootStoreReadOnly) {
		return err
	}
	return nil
}
