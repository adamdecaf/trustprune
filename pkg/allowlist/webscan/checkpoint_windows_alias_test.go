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

package webscan

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestSameFilePathWindowsLexicalDotDot checks that on Windows a DOS path's
// ".." is applied before a directory symlink is followed: base\link\..\scan
// names base\scan, not base\target\scan. Neither scan file exists.
func TestSameFilePathWindowsLexicalDotDot(t *testing.T) {
	base := t.TempDir()
	target := filepath.Join(base, "target")
	if err := os.MkdirAll(filepath.Join(target, "child"), 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(filepath.Join(target, "child"), link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	alias := link + `\..\scan.yaml`
	lexical := filepath.Join(base, "scan.yaml")
	throughLink := filepath.Join(target, "scan.yaml")

	same, err := SameFilePath(alias, lexical)
	if err != nil {
		t.Fatal(err)
	}
	if !same {
		a, _ := resolvedPath(alias)
		b, _ := resolvedPath(lexical)
		t.Fatalf("SameFilePath(%q, %q)=false; resolved %q and %q", alias, lexical, a, b)
	}
	same, err = SameFilePath(alias, throughLink)
	if err != nil {
		t.Fatal(err)
	}
	if same {
		t.Fatalf("SameFilePath(%q, %q)=true; \"..\" was applied after following the link", alias, throughLink)
	}
}

// TestSameFilePathWindowsCaseInsensitive checks that paths that differ only
// in case name the same file on Windows, including when the last component
// does not exist.
func TestSameFilePathWindowsCaseInsensitive(t *testing.T) {
	dir := t.TempDir()
	existing := filepath.Join(dir, "Temp")
	if err := os.Mkdir(existing, 0o700); err != nil {
		t.Fatal(err)
	}
	upper := filepath.Join(existing, "scan.yaml")
	lower := filepath.Join(strings.ToLower(existing), "scan.yaml")
	if upper == lower {
		t.Skip("temp dir has no letters to change case")
	}
	same, err := SameFilePath(upper, lower)
	if err != nil {
		t.Fatal(err)
	}
	if !same {
		a, _ := resolvedPath(upper)
		b, _ := resolvedPath(lower)
		t.Fatalf("SameFilePath(%q, %q)=false; resolved %q and %q", upper, lower, a, b)
	}

	// The existing parent should come back with its on-disk spelling.
	got, err := resolvedPath(lower)
	if err != nil {
		t.Fatal(err)
	}
	want, err := resolvedPath(upper)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("resolvedPath(%q)=%q, resolvedPath(%q)=%q", lower, got, upper, want)
	}

	// Different names still differ.
	same, err = SameFilePath(upper, filepath.Join(existing, "other.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if same {
		t.Fatal("different file names reported as the same file")
	}
}
