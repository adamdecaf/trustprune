// Copyright 2026 Adam Shannon
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//go:build windows
// +build windows

package store

import (
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

// platformPathKey expands 8.3 short names (RUNNER~1) in the longest existing
// prefix of p and folds case, so two spellings of one path compare equal even
// when EvalSymlinks could not resolve it.
func platformPathKey(p string) string {
	p = filepath.Clean(p)
	rest := ""
	cur := p
	for {
		if long, ok := longPathName(cur); ok {
			p = filepath.Join(long, rest)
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
	return strings.ToLower(p)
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
