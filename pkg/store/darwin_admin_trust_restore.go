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
	"encoding/binary"
	"errors"
	"fmt"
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
func darwinAdminTrustRecordDir(where, loginBackup string) (string, error) {
	// Resolve symlinks first, so a restore path that is a symlink under
	// another name to a timestamp directory's login.keychain still finds
	// the record in the real timestamp directory.
	real, err := filepath.EvalSymlinks(loginBackup)
	if err != nil {
		return "", fmt.Errorf("restore: resolve login keychain backup %s: %w", loginBackup, err)
	}
	if filepath.Base(real) == "login.keychain" {
		return filepath.Dir(real), nil
	}
	return filepath.Clean(where), nil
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
	dir, err := darwinAdminTrustRecordDir(where, loginBackup)
	if err != nil {
		return darwinAdminTrustRestore{}, err
	}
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

// checkDarwinTrustSettingsPlist checks that data is a binary or XML property
// list whose top-level object is a dictionary, the form security
// trust-settings-export writes. security checks the contents on import.
func checkDarwinTrustSettingsPlist(data []byte) error {
	if bytes.HasPrefix(data, []byte("bplist00")) {
		return checkDarwinBinaryPlistDict(data)
	}
	return checkDarwinXMLPlistDict(data)
}

// Binary property list layout, from Apple's CFBinaryPList.c: an 8-byte
// header "bplist00", the objects, an offset table with one entry per
// object, and a 32-byte trailer.
const (
	darwinBinaryPlistHeaderLen  = 8
	darwinBinaryPlistTrailerLen = 32
)

// checkDarwinBinaryPlistDict checks the trailer of a binary property list,
// the bounds of its offset table, and that its top object is a dictionary.
func checkDarwinBinaryPlistDict(data []byte) error {
	if len(data) < darwinBinaryPlistHeaderLen+darwinBinaryPlistTrailerLen {
		return errors.New("truncated binary property list")
	}
	trailer := data[len(data)-darwinBinaryPlistTrailerLen:]
	offsetIntSize := int(trailer[6])
	objectRefSize := int(trailer[7])
	numObjects := binary.BigEndian.Uint64(trailer[8:16])
	topObject := binary.BigEndian.Uint64(trailer[16:24])
	tableOffset := binary.BigEndian.Uint64(trailer[24:32])
	if offsetIntSize < 1 || offsetIntSize > 8 || objectRefSize < 1 || objectRefSize > 8 {
		return errors.New("invalid binary property list trailer")
	}
	if numObjects == 0 || topObject >= numObjects {
		return errors.New("invalid binary property list object count")
	}
	tableLen := uint64(len(data)) - darwinBinaryPlistTrailerLen
	if tableOffset < darwinBinaryPlistHeaderLen || tableOffset >= tableLen {
		return errors.New("binary property list offset table is out of bounds")
	}
	if numObjects > (tableLen-tableOffset)/uint64(offsetIntSize) ||
		tableOffset+numObjects*uint64(offsetIntSize) != tableLen {
		return errors.New("binary property list offset table does not match its trailer")
	}
	entry := tableOffset + topObject*uint64(offsetIntSize)
	top := darwinBinaryPlistUint(data[entry : entry+uint64(offsetIntSize)])
	if top < darwinBinaryPlistHeaderLen || top >= tableOffset {
		return errors.New("binary property list top object is out of bounds")
	}
	// The high nibble of an object marker is its type; 0xd is a dictionary.
	if data[top]>>4 != 0x0d {
		return errors.New("binary property list top object is not a dictionary")
	}
	return nil
}

// darwinBinaryPlistUint reads a big-endian unsigned integer of 1 to 8 bytes.
func darwinBinaryPlistUint(b []byte) uint64 {
	var v uint64
	for _, c := range b {
		v = v<<8 | uint64(c)
	}
	return v
}

// checkDarwinXMLPlistDict checks that data is a well-formed XML document
// whose root element is <plist> containing exactly one element, a <dict>.
// It scans tags directly rather than decoding the document.
func checkDarwinXMLPlistDict(data []byte) error {
	text := string(bytes.TrimPrefix(data, []byte("ï»¿")))
	var stack []string
	plistClosed := false
	plistChildren := 0
	i := 0
	for i < len(text) {
		lt := strings.IndexByte(text[i:], '<')
		if lt < 0 {
			if err := checkDarwinXMLText(text[i:], len(stack) == 0); err != nil {
				return err
			}
			break
		}
		if err := checkDarwinXMLText(text[i:i+lt], len(stack) == 0); err != nil {
			return err
		}
		i += lt
		rest := text[i:]
		switch {
		case strings.HasPrefix(rest, "<!--"):
			end := strings.Index(rest[4:], "-->")
			if end < 0 {
				return errors.New("unterminated XML comment")
			}
			i += 4 + end + 3
			continue
		case strings.HasPrefix(rest, "<![CDATA["):
			if len(stack) == 0 {
				return errors.New("CDATA outside the root element")
			}
			end := strings.Index(rest[9:], "]]>")
			if end < 0 {
				return errors.New("unterminated CDATA section")
			}
			i += 9 + end + 3
			continue
		case strings.HasPrefix(rest, "<?"):
			end := strings.Index(rest[2:], "?>")
			if end < 0 {
				return errors.New("unterminated XML processing instruction")
			}
			i += 2 + end + 2
			continue
		case strings.HasPrefix(rest, "<!"):
			end, err := darwinXMLDeclEnd(rest)
			if err != nil {
				return err
			}
			i += end
			continue
		}

		end, err := darwinXMLTagEnd(rest)
		if err != nil {
			return err
		}
		tag := rest[1:end]
		i += end + 1
		if strings.HasPrefix(tag, "/") {
			name := strings.TrimSpace(tag[1:])
			if len(stack) == 0 || stack[len(stack)-1] != name {
				return fmt.Errorf("unexpected closing tag </%s>", name)
			}
			stack = stack[:len(stack)-1]
			if len(stack) == 0 {
				plistClosed = true
			}
			continue
		}
		selfClosing := strings.HasSuffix(strings.TrimSpace(tag), "/")
		name := darwinXMLTagName(tag)
		if name == "" {
			return errors.New("XML tag without a name")
		}
		if len(stack) == 0 {
			if plistClosed || name != "plist" {
				return errors.New("root element is not a single <plist>")
			}
			if selfClosing {
				return errors.New("empty <plist> element")
			}
		} else if len(stack) == 1 {
			plistChildren++
			if plistChildren > 1 {
				return errors.New("<plist> has more than one element")
			}
			if name != "dict" {
				return fmt.Errorf("root element is <%s>, not <dict>", name)
			}
		}
		if !selfClosing {
			stack = append(stack, name)
		}
	}
	if len(stack) != 0 {
		return fmt.Errorf("unclosed <%s> element", stack[len(stack)-1])
	}
	if !plistClosed {
		return errors.New("no <plist> element")
	}
	if plistChildren == 0 {
		return errors.New("empty <plist> element")
	}
	return nil
}

// checkDarwinXMLText rejects text outside the root element, other than
// whitespace.
func checkDarwinXMLText(text string, outside bool) error {
	if outside && strings.TrimSpace(text) != "" {
		return errors.New("text outside the root element")
	}
	return nil
}

// darwinXMLTagEnd returns the index of the > that ends the tag at the start
// of s, skipping > inside quoted attribute values.
func darwinXMLTagEnd(s string) (int, error) {
	var quote byte
	for i := 1; i < len(s); i++ {
		c := s[i]
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
		case c == '<':
			return 0, errors.New("unexpected < in XML tag")
		case c == '>':
			return i, nil
		}
	}
	return 0, errors.New("unterminated XML tag")
}

// darwinXMLDeclEnd returns the length of the <!DOCTYPE ...> declaration at
// the start of s, skipping an internal subset in brackets.
func darwinXMLDeclEnd(s string) (int, error) {
	var quote byte
	depth := 0
	for i := 2; i < len(s); i++ {
		c := s[i]
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
		case c == '[':
			depth++
		case c == ']':
			if depth > 0 {
				depth--
			}
		case c == '>' && depth == 0:
			return i + 1, nil
		}
	}
	return 0, errors.New("unterminated XML declaration")
}

// darwinXMLTagName returns the element name at the start of a tag's
// contents.
func darwinXMLTagName(tag string) string {
	tag = strings.TrimSpace(tag)
	end := strings.IndexFunc(tag, func(r rune) bool {
		return r == ' ' || r == '\t' || r == '\r' || r == '\n' || r == '/'
	})
	if end < 0 {
		return tag
	}
	return tag[:end]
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
