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

package main

// This file keeps stubs and stale TODOs from coming back. Platform work that
// is not done yet belongs in a tracked issue (see docs/platforms.md), not in
// a placeholder that a user can reach.

import (
	"io/fs"
	"os"
	"regexp"
	"strings"
	"testing"
)

var (
	// todoMarker matches an unfinished-work marker.
	todoMarker = regexp.MustCompile(`\b(TODO|FIXME|HACK)\b`)
	// issueRef is a reference to a tracked issue, such as #556.
	issueRef = regexp.MustCompile(`#[0-9]+|/issues/[0-9]+`)
	// stubMessage matches a Go string literal that tells the user a feature
	// is a stub or is not implemented.
	stubMessage = regexp.MustCompile(`(?i)["` + "`" + `][^"` + "`" + `\n]*(not (yet )?implemented|unimplemented|stubbed)[^"` + "`" + `\n]*["` + "`" + `]`)
	// docStub matches documentation that describes a stub.
	docStub = regexp.MustCompile(`(?i)\bstub(s|bed)?\b|\bTODO\b`)
)

// intentionalNotImplemented lists the Go files allowed to report an
// operation as not implemented. Windows add, allowlist, backup, and restore
// return ErrWindowsNotImplemented on purpose; they are tracked in #556 and
// #557.
var intentionalNotImplemented = map[string]bool{
	"pkg/store/windows_unimplemented.go": true,
}

// walkRepo calls fn with the slash-separated path and contents of each file
// that has one of the given suffixes. It skips VCS data, vendored code,
// generated test data, and worktrees.
func walkRepo(t *testing.T, suffixes []string, fn func(path string, lines []string)) {
	t.Helper()
	fsys := os.DirFS(".")
	err := fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "vendor", "testdata", "node_modules", "bin":
				return fs.SkipDir
			}
			return nil
		}
		for _, s := range suffixes {
			if strings.HasSuffix(p, s) {
				bs, err := fs.ReadFile(fsys, p)
				if err != nil {
					return err
				}
				fn(p, strings.Split(string(bs), "\n"))
				return nil
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// A TODO, FIXME, or HACK in Go code must point at an issue.
func TestHygiene__todosReferenceIssues(t *testing.T) {
	walkRepo(t, []string{".go"}, func(path string, lines []string) {
		if path == "hygiene_test.go" {
			return
		}
		for i, line := range lines {
			if todoMarker.MatchString(line) && !issueRef.MatchString(line) {
				t.Errorf("%s:%d: unfinished-work marker without an issue reference: %s", path, i+1, strings.TrimSpace(line))
			}
		}
	})
}

// User-reachable code must not print "not implemented" or "stubbed".
func TestHygiene__noStubMessages(t *testing.T) {
	walkRepo(t, []string{".go"}, func(path string, lines []string) {
		if strings.HasSuffix(path, "_test.go") || intentionalNotImplemented[path] {
			return
		}
		for i, line := range lines {
			if stubMessage.MatchString(line) {
				t.Errorf("%s:%d: stub or not-implemented message in user-reachable code: %s", path, i+1, strings.TrimSpace(line))
			}
		}
	})
}

// The docs must not describe a stub or leave a TODO. The one intentional
// "not implemented" is Windows platform add, allowlist, backup, and restore.
func TestHygiene__docsHaveNoStubs(t *testing.T) {
	walkRepo(t, []string{".md"}, func(path string, lines []string) {
		if path == "CHANGELOG.md" || strings.HasPrefix(path, "docs/blog/") {
			return // history
		}
		for i, line := range lines {
			if docStub.MatchString(line) {
				t.Errorf("%s:%d: doc describes a stub or TODO: %.120s", path, i+1, line)
			}
			if strings.Contains(strings.ToLower(line), "not implemented") && !strings.Contains(line, "Windows") {
				t.Errorf("%s:%d: doc says \"not implemented\" outside the Windows platform store: %.120s", path, i+1, line)
			}
		}
	})
}
