//go:build windows
// +build windows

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
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

// platformPathKey expands 8.3 short names (RUNNER~1) in the longest existing
// prefix of p and folds case, so two spellings of one path compare equal even
// when EvalSymlinks could not resolve it. A name inside a directory with
// per-directory case sensitivity turned on (fsutil file setCaseSensitiveInfo)
// keeps its case, so A.pem and a.pem there stay two different paths. When a
// directory's setting cannot be read, its names and those below it are not
// folded and are marked, so they match only the same spelling.
func platformPathKey(p string) string {
	p = filepath.Clean(p)
	rest := ""
	cur := p
	existing := ""
	for {
		if long, ok := longPathName(cur); ok {
			existing = filepath.Clean(long)
			p = filepath.Join(existing, rest)
			break
		}
		dir, base := filepath.Split(cur)
		dir = filepath.Clean(dir)
		if dir == cur || base == "" {
			break
		}
		rest = filepath.Join(base, rest)
		cur = dir
	}
	vol := filepath.VolumeName(p)
	if vol == "" {
		return strings.ToLower(p)
	}
	comps := splitPathComponents(p[len(vol):])
	firstMissing := 0
	if existing != "" {
		firstMissing = len(splitPathComponents(existing[len(filepath.VolumeName(existing)):]))
	}
	return foldPathKey(vol, comps, firstMissing, `\`, dirCaseState)
}

func splitPathComponents(p string) []string {
	var out []string
	for _, c := range strings.Split(p, `\`) {
		if c != "" {
			out = append(out, c)
		}
	}
	return out
}

// dirCaseState reports how the directory dir handles names that differ only
// in case. A known result is cached for the life of the process, because
// path keys are compared many times during one backup scan. An unknown
// result is not cached, so a later call can still read the setting.
func dirCaseState(dir string) dirCase {
	if v, ok := caseSensitiveDirs.Load(dir); ok {
		return v.(dirCase)
	}
	cs := queryDirCaseFn(dir)
	if cs != dirCaseUnknown {
		caseSensitiveDirs.Store(dir, cs)
	}
	return cs
}

// caseSensitiveDirs caches known dirCaseState results.
var caseSensitiveDirs sync.Map

// queryDirCaseFn is queryDirCase; tests replace it to simulate a failure.
var queryDirCaseFn = queryDirCase

// queryDirCase reads dir's per-directory case-sensitivity flag. A missing
// directory cannot be case-sensitive, since the flag is set on a directory
// that exists. A file system or Windows version without the flag reports
// ERROR_INVALID_PARAMETER, ERROR_NOT_SUPPORTED, or ERROR_INVALID_FUNCTION,
// and such a directory is case-insensitive, the Windows default. Any other
// failure, such as a directory ACL that denies reading attributes while
// files below it can still be opened, is unknown.
func queryDirCase(dir string) dirCase {
	name, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return dirCaseUnknown
	}
	h, err := windows.CreateFile(name, windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		if missingPathErr(err) {
			return dirCaseInsensitive
		}
		return dirCaseUnknown
	}
	defer func() { _ = windows.CloseHandle(h) }()
	var info struct{ Flags uint32 }
	if err := windows.GetFileInformationByHandleEx(h, windows.FileCaseSensitiveInfo, (*byte)(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil { //nolint:gosec // the Windows API fills a fixed-size struct
		if unsupportedCaseQuery(err) {
			return dirCaseInsensitive
		}
		return dirCaseUnknown
	}
	if info.Flags&windows.FILE_CS_FLAG_CASE_SENSITIVE_DIR != 0 {
		return dirCaseSensitive
	}
	return dirCaseInsensitive
}

func missingPathErr(err error) bool {
	return errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND)
}

func unsupportedCaseQuery(err error) bool {
	return errors.Is(err, windows.ERROR_INVALID_PARAMETER) || errors.Is(err, windows.ERROR_NOT_SUPPORTED) || errors.Is(err, windows.ERROR_INVALID_FUNCTION)
}

func longPathName(p string) (string, bool) {
	in, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return "", false
	}
	n, err := windows.GetLongPathName(in, nil, 0)
	if err != nil || n == 0 {
		return "", false
	}
	buf := make([]uint16, n)
	n, err = windows.GetLongPathName(in, &buf[0], n)
	if err != nil || n == 0 || int(n) > len(buf) {
		return "", false
	}
	return windows.UTF16ToString(buf[:n]), true
}
