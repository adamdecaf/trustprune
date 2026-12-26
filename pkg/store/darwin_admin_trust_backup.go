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

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/adamdecaf/trustprune/pkg/file"
)

// Files a darwin backup keeps in its timestamp directory, next to the
// login.keychain/ directory of certificate exports, for the admin trust
// settings. Those settings hold the device-wide overrides, such as the
// "Never Trust" settings allowlist writes for System.keychain.
//
//   - darwinAdminTrustBackupName is the export written by
//     security trust-settings-export -d, kept byte for byte.
//   - darwinAdminTrustAbsentName is an empty marker written when the admin
//     domain has no trust settings.
//
// A backup with neither file was written before admin trust settings were
// recorded. Restore ignores both files until it learns to reapply them.
const (
	darwinAdminTrustBackupName = "admin-trust-settings.plist"
	darwinAdminTrustAbsentName = "admin-trust-settings.absent"
)

// darwinAdminTrustState is what a darwin backup recorded about the admin
// trust settings.
type darwinAdminTrustState int

const (
	// darwinAdminTrustNotRecorded means the backup has neither file, as for
	// a backup written before admin trust settings were recorded.
	darwinAdminTrustNotRecorded darwinAdminTrustState = iota
	// darwinAdminTrustRecorded means the backup holds the admin trust
	// settings export.
	darwinAdminTrustRecorded
	// darwinAdminTrustAbsent means the backup records that the admin domain
	// had no trust settings.
	darwinAdminTrustAbsent
)

// darwinNoTrustSettingsMessage is the message security prints when a trust
// settings domain has no settings.
const darwinNoTrustSettingsMessage = "no trust settings were found"

// saveDarwinAdminTrustBackup records the admin trust settings in the backup
// directory backupDir. export runs security trust-settings-export -d on the
// given path and returns its combined output.
//
// When the admin domain has no trust settings, security exits non-zero with
// "No Trust Settings were found". That is recorded as the absent marker, not
// as a failure. Any other failure is returned, so a backup never claims to
// hold settings it could not read.
func saveDarwinAdminTrustBackup(backupDir string, export func(path string) ([]byte, error)) error {
	plist := filepath.Join(backupDir, darwinAdminTrustBackupName)
	absent := filepath.Join(backupDir, darwinAdminTrustAbsentName)
	out, err := export(plist)
	if err != nil {
		// Whatever security left at the export path is not a complete export.
		if rmErr := os.Remove(plist); rmErr != nil && !os.IsNotExist(rmErr) {
			return fmt.Errorf("remove incomplete admin trust settings export %s: %w", plist, rmErr)
		}
		if !strings.Contains(strings.ToLower(string(out)), darwinNoTrustSettingsMessage) {
			msg := strings.TrimSpace(string(out))
			if msg == "" {
				return fmt.Errorf("security trust-settings-export -d: %w", err)
			}
			return fmt.Errorf("security trust-settings-export -d: %w: %s", err, msg)
		}
		if err := os.WriteFile(absent, nil, file.TempFilePermissions); err != nil {
			return fmt.Errorf("record absent admin trust settings in %s: %w", absent, err)
		}
		return nil
	}
	st, err := os.Lstat(plist)
	if err != nil {
		return fmt.Errorf("admin trust settings export %s: %w", plist, err)
	}
	if !st.Mode().IsRegular() || st.Size() == 0 {
		return fmt.Errorf("admin trust settings export %s is empty or not a regular file", plist)
	}
	return nil
}

// readDarwinAdminTrustBackup reports what the darwin backup at backupDir
// recorded about the admin trust settings, and the path of the recorded
// export when there is one. A backup holding both files is an error.
func readDarwinAdminTrustBackup(backupDir string) (darwinAdminTrustState, string, error) {
	plist := filepath.Join(backupDir, darwinAdminTrustBackupName)
	absent := filepath.Join(backupDir, darwinAdminTrustAbsentName)
	hasPlist, err := regularFileExists(plist)
	if err != nil {
		return darwinAdminTrustNotRecorded, "", err
	}
	hasAbsent, err := regularFileExists(absent)
	if err != nil {
		return darwinAdminTrustNotRecorded, "", err
	}
	switch {
	case hasPlist && hasAbsent:
		return darwinAdminTrustNotRecorded, "", fmt.Errorf("backup %s has both %s and %s", backupDir, darwinAdminTrustBackupName, darwinAdminTrustAbsentName)
	case hasPlist:
		return darwinAdminTrustRecorded, plist, nil
	case hasAbsent:
		return darwinAdminTrustAbsent, "", nil
	}
	return darwinAdminTrustNotRecorded, "", nil
}

func regularFileExists(path string) (bool, error) {
	st, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	if !st.Mode().IsRegular() {
		return false, fmt.Errorf("%s is not a regular file", path)
	}
	return true, nil
}
