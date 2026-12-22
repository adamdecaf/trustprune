//go:build windows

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
	"encoding/binary"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"unicode/utf16"

	"golang.org/x/sys/windows"
)

// symlinkGuest creates the symlink newname -> oldname inside the root. The
// root is a Linux filesystem, so oldname is stored with its POSIX "/"
// separators. os.Root.Symlink rewrites "/" to "\" on Windows, which a Linux
// system would read as part of a file name, so the reparse point is written
// directly after os.Root.Symlink creates the link. os.Root keeps the
// creation confined to the root.
func (o *offlineRoot) symlinkGuest(oldname, newname string) error {
	if oldname == "" {
		return errors.New("empty symlink target")
	}
	if err := o.root.Symlink(oldname, newname); err != nil {
		return err
	}
	if !strings.Contains(oldname, "/") {
		return nil
	}
	if err := setSymlinkTargetPOSIX(filepath.Join(o.path, filepath.FromSlash(newname)), oldname); err != nil {
		_ = o.root.Remove(newname)
		return fmt.Errorf("symlink %s -> %s: %w", newname, oldname, err)
	}
	return nil
}

const (
	fsctlSetReparsePoint      = 0x000900A4
	symbolicLinkFlagRelative  = 0x00000001
	reparseHeaderLen          = 8
	symlinkReparseMetadataLen = 12
)

// setSymlinkTargetPOSIX replaces the target of the symlink at path with
// target, keeping "/" separators.
func setSymlinkTargetPOSIX(p, target string) error {
	name, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return err
	}
	h, err := windows.CreateFile(name, windows.GENERIC_WRITE, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return err
	}
	defer func() { _ = windows.CloseHandle(h) }()

	target16 := utf16.Encode([]rune(target))
	nameBytes := len(target16) * 2
	dataLen := symlinkReparseMetadataLen + 2*nameBytes
	buf := make([]byte, reparseHeaderLen+dataLen)
	binary.LittleEndian.PutUint32(buf[0:], windows.IO_REPARSE_TAG_SYMLINK)
	binary.LittleEndian.PutUint16(buf[4:], uint16(dataLen))
	binary.LittleEndian.PutUint16(buf[8:], 0)                  // SubstituteNameOffset
	binary.LittleEndian.PutUint16(buf[10:], uint16(nameBytes)) // SubstituteNameLength
	binary.LittleEndian.PutUint16(buf[12:], uint16(nameBytes)) // PrintNameOffset
	binary.LittleEndian.PutUint16(buf[14:], uint16(nameBytes)) // PrintNameLength
	flags := uint32(0)
	if !strings.HasPrefix(target, "/") {
		flags = symbolicLinkFlagRelative
	}
	binary.LittleEndian.PutUint32(buf[16:], flags)
	off := reparseHeaderLen + symlinkReparseMetadataLen
	for i, c := range target16 {
		binary.LittleEndian.PutUint16(buf[off+2*i:], c)
		binary.LittleEndian.PutUint16(buf[off+nameBytes+2*i:], c)
	}
	var returned uint32
	return windows.DeviceIoControl(h, fsctlSetReparsePoint, &buf[0], uint32(len(buf)), nil, 0, &returned, nil)
}
