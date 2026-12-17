//go:build windows
// +build windows

package store

import (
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
// keeps its case, so A.pem and a.pem there stay two different paths.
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
	return foldPathKey(vol, comps, firstMissing, `\`, dirCaseSensitive)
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

// dirCaseSensitive reports whether the directory dir has per-directory case
// sensitivity turned on. Any error (no such directory, a file system or
// Windows version without the flag) means case-insensitive, the Windows
// default.
func dirCaseSensitive(dir string) bool {
	if v, ok := caseSensitiveDirs.Load(dir); ok {
		return v.(bool)
	}
	cs := queryDirCaseSensitive(dir)
	caseSensitiveDirs.Store(dir, cs)
	return cs
}

// caseSensitiveDirs caches dirCaseSensitive for the life of the process;
// path keys are compared many times during one backup scan.
var caseSensitiveDirs sync.Map

func queryDirCaseSensitive(dir string) bool {
	name, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return false
	}
	h, err := windows.CreateFile(name, windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return false
	}
	defer func() { _ = windows.CloseHandle(h) }()
	var info struct{ Flags uint32 }
	if err := windows.GetFileInformationByHandleEx(h, windows.FileCaseSensitiveInfo, (*byte)(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil { //nolint:gosec // the Windows API fills a fixed-size struct
		return false
	}
	return info.Flags&windows.FILE_CS_FLAG_CASE_SENSITIVE_DIR != 0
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
