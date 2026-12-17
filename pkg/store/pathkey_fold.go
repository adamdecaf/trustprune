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

package store

import "strings"

// dirCase is what is known about case handling in one directory.
type dirCase int

const (
	dirCaseInsensitive dirCase = iota // names that differ only in case are the same file
	dirCaseSensitive                  // names that differ only in case are different files
	dirCaseUnknown                    // the setting could not be read
)

// foldPathKey builds a comparison key from a volume (such as "C:") and the
// path components below it. A component is case folded unless the directory
// that holds it is case-sensitive, as caseOf reports for that directory's
// path (volume plus the earlier components joined by sep). comps[firstMissing:]
// do not exist; each of them takes the case handling of the last existing
// directory, which new subdirectories inherit on Windows.
//
// A directory whose setting is unknown, or that lies below one, is never
// folded. Its names keep their case and are marked with a leading NUL byte,
// which no Windows name can contain. Two keys can then be equal only if the
// names are spelled the same, so names that differ only in case never
// compare equal on a guess.
func foldPathKey(volume string, comps []string, firstMissing int, sep string, caseOf func(dir string) dirCase) string {
	var b strings.Builder
	dir := volume
	b.WriteString(strings.ToLower(volume))
	state := dirCaseInsensitive
	for i, c := range comps {
		if i <= firstMissing && state != dirCaseUnknown {
			state = caseOf(dir + sep)
		}
		b.WriteString(sep)
		switch state {
		case dirCaseInsensitive:
			b.WriteString(strings.ToLower(c))
		case dirCaseSensitive:
			b.WriteString(c)
		default:
			b.WriteByte(0)
			b.WriteString(c)
		}
		dir += sep + c
	}
	return b.String()
}
