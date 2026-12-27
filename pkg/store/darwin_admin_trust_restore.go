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
	"strconv"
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
	cleaned := filepath.Clean(loginBackup)
	if filepath.Base(cleaned) == "login.keychain" {
		// The supplied path is named login.keychain, so the record is in
		// its parent, even when login.keychain itself is a symlink to a
		// directory with another name or to another backup's
		// login.keychain. Resolve the parent, not the symlink.
		parent := filepath.Dir(cleaned)
		real, err := filepath.EvalSymlinks(parent)
		if err != nil {
			return "", fmt.Errorf("restore: resolve backup directory %s: %w", parent, err)
		}
		return real, nil
	}
	// A restore path with another name may be a symlink to a timestamp
	// directory's login.keychain. Resolve it so the record is read from
	// the real timestamp directory.
	real, err := filepath.EvalSymlinks(cleaned)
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
	offsets := make([]uint64, numObjects)
	for i := range offsets {
		start := tableOffset + uint64(i)*uint64(offsetIntSize)
		offsets[i] = darwinBinaryPlistUint(data[start : start+uint64(offsetIntSize)])
	}
	p := &darwinBinaryPlist{
		data:          data,
		offsets:       offsets,
		objectRefSize: uint64(objectRefSize),
		tableOffset:   tableOffset,
		state:         make([]byte, numObjects),
	}
	return p.checkObjects(topObject, 0)
}

// darwinBinaryPlist is a binary property list being checked.
type darwinBinaryPlist struct {
	data          []byte
	offsets       []uint64
	objectRefSize uint64
	tableOffset   uint64
	// state of each object: 0 not visited, 1 being walked, 2 walked.
	state []byte
}

// maxDarwinBinaryPlistDepth bounds container nesting while walking, so a
// deeply nested or crafted file cannot exhaust the stack.
const maxDarwinBinaryPlistDepth = 128

// checkObjects walks every object reachable from the top object and checks
// that each is well formed and inside the object area.
func (p *darwinBinaryPlist) checkObjects(ref uint64, depth int) error {
	if depth > maxDarwinBinaryPlistDepth {
		return errors.New("binary property list is nested too deeply")
	}
	if ref >= uint64(len(p.offsets)) {
		return errors.New("binary property list object reference is out of range")
	}
	switch p.state[ref] {
	case 1:
		return errors.New("binary property list objects contain a cycle")
	case 2:
		return nil
	}
	p.state[ref] = 1
	if err := p.checkObject(ref, depth); err != nil {
		return err
	}
	p.state[ref] = 2
	return nil
}

// objectArea returns the bytes from off up to the offset table, or an error
// if off is outside the object area.
func (p *darwinBinaryPlist) inObjectArea(off, n uint64) bool {
	return off >= darwinBinaryPlistHeaderLen && off <= p.tableOffset && n <= p.tableOffset-off
}

// readCount reads the element count or length of the object at off, whose
// marker has low nibble info. A low nibble of 0xf means an integer object
// follows the marker. It returns the count and the offset after it.
func (p *darwinBinaryPlist) readCount(off uint64, info byte) (uint64, uint64, error) {
	if info != 0x0f {
		return uint64(info), off + 1, nil
	}
	pos := off + 1
	if !p.inObjectArea(pos, 1) {
		return 0, 0, errors.New("truncated binary property list length")
	}
	marker := p.data[pos]
	if marker>>4 != 0x01 {
		return 0, 0, errors.New("binary property list length is not an integer")
	}
	size, err := darwinBinaryPlistIntSize(marker & 0x0f)
	if err != nil {
		return 0, 0, err
	}
	if !p.inObjectArea(pos+1, size) {
		return 0, 0, errors.New("truncated binary property list length")
	}
	v := p.data[pos+1 : pos+1+size]
	if size == 16 && darwinBinaryPlistUint(v[:8]) != 0 {
		return 0, 0, errors.New("binary property list length is too large")
	}
	if size == 16 {
		v = v[8:]
	}
	return darwinBinaryPlistUint(v), pos + 1 + size, nil
}

// darwinBinaryPlistIntSize returns the byte size of an integer whose marker
// has low nibble info.
func darwinBinaryPlistIntSize(info byte) (uint64, error) {
	if info > 4 {
		return 0, errors.New("invalid binary property list integer size")
	}
	return 1 << info, nil
}

func (p *darwinBinaryPlist) checkRefs(pos, n uint64, depth int) error {
	if n > (p.tableOffset-min(pos, p.tableOffset))/p.objectRefSize || !p.inObjectArea(pos, n*p.objectRefSize) {
		return errors.New("truncated binary property list object references")
	}
	for i := uint64(0); i < n; i++ {
		start := pos + i*p.objectRefSize
		ref := darwinBinaryPlistUint(p.data[start : start+p.objectRefSize])
		if err := p.checkObjects(ref, depth+1); err != nil {
			return err
		}
	}
	return nil
}

func (p *darwinBinaryPlist) checkObject(ref uint64, depth int) error {
	off := p.offsets[ref]
	if !p.inObjectArea(off, 1) {
		return errors.New("binary property list object is out of bounds")
	}
	marker := p.data[off]
	kind, info := marker>>4, marker&0x0f
	switch kind {
	case 0x00:
		switch info {
		case 0x00, 0x08, 0x09:
			return nil
		}
		return errors.New("invalid binary property list singleton")
	case 0x01, 0x02:
		size, err := darwinBinaryPlistIntSize(info)
		if err != nil {
			return err
		}
		if kind == 0x02 && (info < 2 || info > 3) {
			return errors.New("invalid binary property list real size")
		}
		if !p.inObjectArea(off+1, size) {
			return errors.New("truncated binary property list number")
		}
		return nil
	case 0x03:
		if info != 0x03 {
			return errors.New("invalid binary property list date")
		}
		if !p.inObjectArea(off+1, 8) {
			return errors.New("truncated binary property list date")
		}
		return nil
	case 0x04, 0x05, 0x06:
		n, pos, err := p.readCount(off, info)
		if err != nil {
			return err
		}
		if kind == 0x06 {
			if n > (p.tableOffset-min(pos, p.tableOffset))/2 {
				return errors.New("truncated binary property list string")
			}
			n *= 2
		}
		if !p.inObjectArea(pos, n) {
			return errors.New("truncated binary property list data or string")
		}
		return nil
	case 0x08:
		if !p.inObjectArea(off+1, uint64(info)+1) {
			return errors.New("truncated binary property list UID")
		}
		return nil
	case 0x0a, 0x0c:
		n, pos, err := p.readCount(off, info)
		if err != nil {
			return err
		}
		return p.checkRefs(pos, n, depth)
	case 0x0d:
		n, pos, err := p.readCount(off, info)
		if err != nil {
			return err
		}
		if n > (^uint64(0))/2 {
			return errors.New("binary property list dictionary is too large")
		}
		return p.checkRefs(pos, 2*n, depth)
	}
	return fmt.Errorf("unknown binary property list object type 0x%x", kind)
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
	text := string(bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf}))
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
		if !strings.HasPrefix(tag, "/") {
			if err := checkDarwinXMLAttributes(tag); err != nil {
				return err
			}
		}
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
	if outside {
		return nil
	}
	return checkDarwinXMLEntities(text)
}

// checkDarwinXMLEntities checks that every & in s starts &amp;, &lt;,
// &gt;, &quot;, &apos;, or a numeric character reference (&#...; or
// &#x...;).
func checkDarwinXMLEntities(s string) error {
	for {
		i := strings.IndexByte(s, '&')
		if i < 0 {
			return nil
		}
		rest := s[i+1:]
		end := strings.IndexByte(rest, ';')
		if end < 0 {
			return errors.New("unterminated XML entity reference")
		}
		ent := rest[:end]
		if !darwinXMLEntityValid(ent) {
			return fmt.Errorf("invalid XML entity reference &%s;", ent)
		}
		s = rest[end+1:]
	}
}

func darwinXMLEntityValid(ent string) bool {
	switch ent {
	case "amp", "lt", "gt", "quot", "apos":
		return true
	}
	if !strings.HasPrefix(ent, "#") {
		return false
	}
	digits := ent[1:]
	base := 10
	if strings.HasPrefix(digits, "x") {
		digits = digits[1:]
		base = 16
	}
	if digits == "" {
		return false
	}
	v, err := strconv.ParseUint(digits, base, 32)
	if err != nil {
		return false
	}
	// XML characters: #x9, #xA, #xD, #x20-#xD7FF, #xE000-#xFFFD, #x10000-#x10FFFF.
	switch {
	case v == 0x9 || v == 0xA || v == 0xD:
		return true
	case v >= 0x20 && v <= 0xD7FF:
		return true
	case v >= 0xE000 && v <= 0xFFFD:
		return true
	case v >= 0x10000 && v <= 0x10FFFF:
		return true
	}
	return false
}

// checkDarwinXMLAttributes checks the attributes in the contents of a start
// tag, after the element name. Each attribute must be preceded by XML
// whitespace and be a name, optional whitespace, "=", optional whitespace,
// and a single- or double-quoted value. Values must not contain < and must
// use valid entity references. Nothing else may appear before the end of
// the tag, except the / of a self-closing tag.
func checkDarwinXMLAttributes(tag string) error {
	i := 0
	for i < len(tag) && !darwinXMLSpace(tag[i]) {
		i++
	}
	for {
		if i >= len(tag) {
			return nil
		}
		if tag[i] == '/' && i == len(tag)-1 {
			return nil
		}
		if !darwinXMLSpace(tag[i]) {
			return errors.New("XML attribute must be preceded by whitespace")
		}
		for i < len(tag) && darwinXMLSpace(tag[i]) {
			i++
		}
		if i >= len(tag) {
			return nil
		}
		if tag[i] == '/' && i == len(tag)-1 {
			return nil
		}
		start := i
		for i < len(tag) && !darwinXMLSpace(tag[i]) && tag[i] != '=' && tag[i] != '/' {
			i++
		}
		if !darwinXMLNameValid(tag[start:i]) {
			return fmt.Errorf("invalid XML attribute name %q", tag[start:i])
		}
		for i < len(tag) && darwinXMLSpace(tag[i]) {
			i++
		}
		if i >= len(tag) || tag[i] != '=' {
			return fmt.Errorf("XML attribute %q has no value", tag[start:i])
		}
		i++
		for i < len(tag) && darwinXMLSpace(tag[i]) {
			i++
		}
		if i >= len(tag) || (tag[i] != '"' && tag[i] != '\'') {
			return fmt.Errorf("XML attribute %q value is not quoted", tag[start:i])
		}
		q := tag[i]
		end := strings.IndexByte(tag[i+1:], q)
		if end < 0 {
			return errors.New("unterminated XML attribute value")
		}
		value := tag[i+1 : i+1+end]
		if strings.Contains(value, "<") {
			return errors.New("< in XML attribute value")
		}
		if err := checkDarwinXMLEntities(value); err != nil {
			return err
		}
		i += end + 2
	}
}

func darwinXMLSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\r' || c == '\n'
}

// darwinXMLNameValid reports whether name is an XML Name, checked for ASCII
// letters, digits, "_", "-", ".", and ":", which covers the names plists use.
func darwinXMLNameValid(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		letter := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_' || c == ':'
		if letter {
			continue
		}
		if i > 0 && (c >= '0' && c <= '9' || c == '-' || c == '.') {
			continue
		}
		return false
	}
	return true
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
