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
	"bytes"
	"errors"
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
// recorded. Restore leaves the admin trust settings to its older behavior
// for such a backup.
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
		err := fmt.Errorf("admin trust settings export %s is empty or not a regular file", plist)
		if st.Mode().IsRegular() {
			// An empty export is incomplete, so it does not stay behind.
			if rmErr := os.Remove(plist); rmErr != nil && !os.IsNotExist(rmErr) {
				return errors.Join(err, fmt.Errorf("remove empty admin trust settings export %s: %w", plist, rmErr))
			}
		}
		return err
	}
	return nil
}

// darwinAdminTrustBackupReusable reports whether the darwin backup at
// backupDir recorded the admin trust settings, either as an export or as
// the absent marker, and whether that record still matches the live admin
// trust settings. export runs security trust-settings-export -d on the
// given path and returns its combined output.
//
// A backup written before admin trust settings were recorded, or whose
// record is unreadable or holds both files, is not reused by --if-changed
// or allowlist --backup, so a fresh backup records the settings. A recorded
// export that is empty does not count.
//
// The saved record is also compared with the live admin trust settings, so
// a change to admin trust policy constraints alone, while the trusted and
// denied certificate sets stay the same, is not missed. The backup is
// reused only when both are absent, or both are recorded and the plist
// bytes are equal. A live export that fails is not reused.
func darwinAdminTrustBackupReusable(backupDir string, export func(path string) ([]byte, error)) bool {
	state, path, err := readDarwinAdminTrustBackup(backupDir)
	if err != nil {
		return false
	}
	var saved []byte
	switch state {
	case darwinAdminTrustAbsent:
	case darwinAdminTrustRecorded:
		// The export must be readable too, so a backup whose plist cannot
		// be read is not reused.
		saved, err = os.ReadFile(path) //nolint:gosec // a file inside a trustprune backup directory
		if err != nil || len(saved) == 0 {
			return false
		}
	default:
		return false
	}
	liveState, live, err := exportDarwinAdminTrustState(export)
	if err != nil || liveState != state {
		return false
	}
	return bytes.Equal(saved, live)
}

// exportDarwinAdminTrustState reads the live admin trust settings with
// export, which runs security trust-settings-export -d on the given path.
// It returns darwinAdminTrustRecorded and the export bytes, or
// darwinAdminTrustAbsent when the admin domain has no trust settings. Any
// other failure, or an empty or non-regular export, is an error.
func exportDarwinAdminTrustState(export func(path string) ([]byte, error)) (darwinAdminTrustState, []byte, error) {
	dir, err := os.MkdirTemp("", "trustprune-admin-trust-*")
	if err != nil {
		return darwinAdminTrustNotRecorded, nil, fmt.Errorf("create temp dir for admin trust settings export: %w", err)
	}
	defer func() { _ = os.RemoveAll(dir) }()
	plist := filepath.Join(dir, darwinAdminTrustBackupName)
	out, err := export(plist)
	if err != nil {
		if strings.Contains(strings.ToLower(string(out)), darwinNoTrustSettingsMessage) {
			return darwinAdminTrustAbsent, nil, nil
		}
		return darwinAdminTrustNotRecorded, nil, fmt.Errorf("security trust-settings-export -d: %w", err)
	}
	st, err := os.Lstat(plist)
	if err != nil {
		return darwinAdminTrustNotRecorded, nil, fmt.Errorf("admin trust settings export %s: %w", plist, err)
	}
	if !st.Mode().IsRegular() || st.Size() == 0 {
		return darwinAdminTrustNotRecorded, nil, fmt.Errorf("admin trust settings export %s is empty or not a regular file", plist)
	}
	data, err := os.ReadFile(plist) //nolint:gosec // a temp file this function created
	if err != nil {
		return darwinAdminTrustNotRecorded, nil, err
	}
	return darwinAdminTrustRecorded, data, nil
}

// darwinBackupStagingPrefix starts the name of the hidden directory a darwin
// backup is written to before it is published. The name does not parse as a
// backup name, so backup listing and --keep ignore it.
const darwinBackupStagingPrefix = ".backup-"

// publishDarwinBackupDir renames the completed staging directory staging to
// a new timestamp backup name in root, and records that path for
// BackupWithPath. The timestamp directory does not exist until the rename,
// so a backup that fails before publishing never leaves a partial timestamp
// directory. A name that already exists is skipped.
func publishDarwinBackupDir(root, staging string) (string, error) {
	now := backupNow()
	start := highestBackupSeq(root, now) + 1
	for seq := start; seq <= maxBackupNameSeq; seq++ {
		candidate := filepath.Join(root, backupDirName(now, seq))
		if _, err := os.Lstat(candidate); err == nil {
			continue
		} else if !os.IsNotExist(err) {
			return "", fmt.Errorf("check backup dir %s: %w", candidate, err)
		}
		if err := os.Rename(staging, candidate); err != nil {
			if _, statErr := os.Lstat(candidate); statErr == nil {
				continue
			}
			return "", fmt.Errorf("publish backup dir %s: %w", candidate, err)
		}
		recordBackupPath(candidate)
		return candidate, nil
	}
	return "", fmt.Errorf("create backup dir in %s: more than %d backups in one second", root, maxBackupNameSeq)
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

// darwinEmptyAdminTrustSettings is an admin trust settings record with no
// entries. Apple documents resetting a trust settings domain to empty by
// importing such a record with security trust-settings-import: importing
// replaces the domain's settings, and a record with no entries removes them.
const darwinEmptyAdminTrustSettings = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>trustList</key>
	<dict/>
	<key>trustVersion</key>
	<integer>1</integer>
</dict>
</plist>
`
