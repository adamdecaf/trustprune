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
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/adamdecaf/trustprune/pkg/file"
)

// darwinAdminTrustRestore is what restore does with the admin trust settings
// recorded in a darwin backup.
type darwinAdminTrustRestore struct {
	// state is what the backup recorded.
	state darwinAdminTrustState
	// plist is the recorded export when state is darwinAdminTrustRecorded.
	plist string
}

// darwinAdminTrustRecordDir returns the directory that holds the admin trust
// settings record for a restore. where is the restore path and loginBackup is
// the directory of login keychain exports that resolveDarwinLoginBackupDir
// found for it. The record sits in the backup timestamp directory, next to
// login.keychain/. When the restore path is the login.keychain directory
// itself, the record is in its parent.
func darwinAdminTrustRecordDir(where, loginBackup string) string {
	loginBackup = filepath.Clean(loginBackup)
	if filepath.Base(loginBackup) == "login.keychain" {
		return filepath.Dir(loginBackup)
	}
	return filepath.Clean(where)
}

// planDarwinAdminTrustRestore reads and checks the admin trust settings
// record of the darwin backup whose restore path is where, with login keychain
// exports in loginBackup. It only reads files, so restore can call it before
// changing anything, including under --dry-run.
//
// A recorded export must be readable, non-empty, and a property list whose
// root is a dictionary, the form security trust-settings-export writes. A
// backup holding both record files, or a recorded export that fails these
// checks, is an error.
func planDarwinAdminTrustRestore(where, loginBackup string) (darwinAdminTrustRestore, error) {
	dir := darwinAdminTrustRecordDir(where, loginBackup)
	state, plist, err := readDarwinAdminTrustBackup(dir)
	if err != nil {
		return darwinAdminTrustRestore{}, fmt.Errorf("restore: %w", err)
	}
	if state == darwinAdminTrustRecorded {
		if err := checkDarwinAdminTrustExport(plist); err != nil {
			return darwinAdminTrustRestore{}, fmt.Errorf("restore: %w", err)
		}
	}
	return darwinAdminTrustRestore{state: state, plist: plist}, nil
}

// checkDarwinAdminTrustExport checks that the recorded admin trust settings
// export at path can be read and is a property list with a dictionary root.
func checkDarwinAdminTrustExport(path string) error {
	data, err := os.ReadFile(path) //nolint:gosec // a file inside a trustprune backup directory
	if err != nil {
		return fmt.Errorf("read admin trust settings export %s: %w", path, err)
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return fmt.Errorf("admin trust settings export %s is empty", path)
	}
	if err := checkDarwinTrustSettingsPlist(data); err != nil {
		return fmt.Errorf("admin trust settings export %s is not a valid trust settings property list: %w", path, err)
	}
	return nil
}

// checkDarwinTrustSettingsPlist checks that data is an XML or binary property
// list whose root element is a dictionary.
func checkDarwinTrustSettingsPlist(data []byte) error {
	if bytes.HasPrefix(data, []byte("bplist00")) {
		// Binary property lists are not parsed here; security checks them
		// on import.
		return nil
	}
	dec := xml.NewDecoder(bytes.NewReader(data))
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return errors.New("no <plist> element")
		}
		if err != nil {
			return err
		}
		start, ok := tok.(xml.StartElement)
		if !ok || start.Name.Local != "plist" {
			continue
		}
		for {
			tok, err := dec.Token()
			if err != nil {
				if errors.Is(err, io.EOF) {
					return errors.New("empty <plist> element")
				}
				return err
			}
			switch t := tok.(type) {
			case xml.StartElement:
				if t.Name.Local != "dict" {
					return fmt.Errorf("root element is <%s>, not <dict>", t.Name.Local)
				}
				// The rest must be well-formed XML.
				for {
					_, err := dec.Token()
					if errors.Is(err, io.EOF) {
						return nil
					}
					if err != nil {
						return err
					}
				}
			case xml.EndElement:
				return errors.New("empty <plist> element")
			}
		}
	}
}

// dryRunDetail describes the admin trust settings step of a restore dry-run.
func (p darwinAdminTrustRestore) dryRunDetail() string {
	switch p.state {
	case darwinAdminTrustRecorded:
		return fmt.Sprintf("replace admin trust settings with the recorded %s (security trust-settings-import -d)", p.plist)
	case darwinAdminTrustAbsent:
		return fmt.Sprintf("clear admin trust settings, which the backup recorded as empty (%s)", darwinAdminTrustAbsentName)
	}
	return "no admin trust settings recorded in this backup (written before they were recorded); reset trust settings toward Apple system roots"
}

// apply re-applies the recorded admin trust settings with importSettings,
// which runs security trust-settings-import -d on the given file. A recorded
// export is imported as is. A backup that recorded no admin trust settings
// imports an empty record, which clears the admin trust settings. A backup
// with no record changes nothing here; the caller keeps the older restore
// behavior for it.
func (p darwinAdminTrustRestore) apply(importSettings func(path string) ([]byte, error)) error {
	switch p.state {
	case darwinAdminTrustRecorded:
		return importDarwinAdminTrust(p.plist, importSettings)
	case darwinAdminTrustAbsent:
		dir, err := os.MkdirTemp("", "trustprune-admin-trust-empty-*")
		if err != nil {
			return fmt.Errorf("restore: create temp dir for empty admin trust settings: %w", err)
		}
		defer func() { _ = os.RemoveAll(dir) }()
		empty := filepath.Join(dir, darwinAdminTrustBackupName)
		if err := os.WriteFile(empty, []byte(darwinEmptyAdminTrustSettings), file.TempFilePermissions); err != nil {
			return fmt.Errorf("restore: write empty admin trust settings: %w", err)
		}
		if err := importDarwinAdminTrust(empty, importSettings); err != nil {
			return fmt.Errorf("clear admin trust settings: %w", err)
		}
		return nil
	}
	return nil
}

func importDarwinAdminTrust(path string, importSettings func(path string) ([]byte, error)) error {
	out, err := importSettings(path)
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			return fmt.Errorf("restore: security trust-settings-import -d %s: %w", path, err)
		}
		return fmt.Errorf("restore: security trust-settings-import -d %s: %w: %s", path, err, msg)
	}
	return nil
}
