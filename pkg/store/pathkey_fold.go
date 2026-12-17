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

// foldPathKey builds a comparison key from a volume (such as "C:") and the
// path components below it. A component is case folded unless the directory
// that holds it is case-sensitive, as caseSensitive reports for that
// directory's path (volume plus the earlier components joined by sep).
// comps[firstMissing:] do not exist; each of them takes the case sensitivity
// of the last existing directory, which new subdirectories inherit on
// Windows.
func foldPathKey(volume string, comps []string, firstMissing int, sep string, caseSensitive func(dir string) bool) string {
	var b strings.Builder
	dir := volume
	b.WriteString(strings.ToLower(volume))
	sensitive := false
	for i, c := range comps {
		if i <= firstMissing {
			sensitive = caseSensitive(dir + sep)
		}
		b.WriteString(sep)
		if sensitive {
			b.WriteString(c)
		} else {
			b.WriteString(strings.ToLower(c))
		}
		dir += sep + c
	}
	return b.String()
}
