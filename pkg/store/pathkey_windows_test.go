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

import (
	"errors"
	"testing"

	"golang.org/x/sys/windows"
)

// A failed case-sensitivity query is unknown unless the directory is
// missing or the flag is not supported, which both mean case-insensitive.
func TestQueryDirCase_ErrorsAreUnknown(t *testing.T) {
	for _, err := range []error{windows.ERROR_FILE_NOT_FOUND, windows.ERROR_PATH_NOT_FOUND} {
		if !missingPathErr(err) {
			t.Errorf("%v should count as a missing directory", err)
		}
	}
	for _, err := range []error{windows.ERROR_ACCESS_DENIED, windows.ERROR_SHARING_VIOLATION} {
		if missingPathErr(err) {
			t.Errorf("%v counted as a missing directory", err)
		}
	}
	for _, err := range []error{windows.ERROR_INVALID_PARAMETER, windows.ERROR_NOT_SUPPORTED, windows.ERROR_INVALID_FUNCTION} {
		if !unsupportedCaseQuery(err) {
			t.Errorf("%v should count as an unsupported query", err)
		}
	}
	if unsupportedCaseQuery(windows.ERROR_ACCESS_DENIED) || unsupportedCaseQuery(errors.New("other")) {
		t.Error("access denied counted as an unsupported query")
	}

	// A directory that does not exist is case-insensitive.
	if got := queryDirCase(t.TempDir() + `\missing\`); got != dirCaseInsensitive {
		t.Errorf("missing directory: %v", got)
	}
	// An ordinary temporary directory is case-insensitive and is cached.
	dir := t.TempDir() + `\`
	if got := dirCaseState(dir); got != dirCaseInsensitive {
		t.Errorf("temp directory: %v", got)
	}
	if _, ok := caseSensitiveDirs.Load(dir); !ok {
		t.Error("known result was not cached")
	}

	// A failed query is unknown and is not cached, so the next call can
	// still read the setting once it succeeds.
	locked := t.TempDir() + `\locked\`
	calls := 0
	orig := queryDirCaseFn
	queryDirCaseFn = func(d string) dirCase {
		if d == locked {
			calls++
			if calls == 1 {
				return dirCaseUnknown
			}
			return dirCaseSensitive
		}
		return orig(d)
	}
	t.Cleanup(func() { queryDirCaseFn = orig })
	if got := dirCaseState(locked); got != dirCaseUnknown {
		t.Errorf("failed query: %v, want unknown", got)
	}
	if _, ok := caseSensitiveDirs.Load(locked); ok {
		t.Error("unknown result was cached")
	}
	if got := dirCaseState(locked); got != dirCaseSensitive {
		t.Errorf("query after a failure: %v, want sensitive", got)
	}
}
