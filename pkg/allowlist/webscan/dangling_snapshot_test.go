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

package webscan

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestSameFilePathDanglingSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "web.yaml") // never created
	link := filepath.Join(dir, "out-link.yaml")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	relLink := filepath.Join(dir, "rel-link.yaml")
	if err := os.Symlink("web.yaml", relLink); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(dir, "other.yaml")

	cases := []struct {
		name string
		a, b string
		want bool
	}{
		{"checkpoint is the dangling target", target, link, true},
		{"relative dangling target", target, relLink, true},
		{"unrelated missing path", other, link, false},
	}
	for _, tc := range cases {
		got, err := SameFilePath(tc.a, tc.b)
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		if got != tc.want {
			t.Errorf("%s: SameFilePath(%q, %q)=%v want %v", tc.name, tc.a, tc.b, got, tc.want)
		}
	}

	// A dangling symlink in a parent directory, with a child that is missing.
	parentLink := filepath.Join(dir, "dirlink")
	if err := os.Symlink(filepath.Join(dir, "realdir"), parentLink); err != nil {
		t.Fatal(err)
	}
	got, err := SameFilePath(filepath.Join(parentLink, "web.yaml"), filepath.Join(dir, "realdir", "web.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !got {
		t.Error("dangling parent symlink was not resolved")
	}
}

func TestSameFilePathSymlinkLoop(t *testing.T) {
	dir := t.TempDir()
	a := filepath.Join(dir, "a")
	b := filepath.Join(dir, "b")
	if err := os.Symlink(b, a); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if err := os.Symlink(a, b); err != nil {
		t.Fatal(err)
	}
	if _, err := SameFilePath(a, filepath.Join(dir, "c")); err == nil {
		t.Fatal("expected an error for a symlink loop")
	}
}

func TestLoadMozillaRootsFileSnapshot(t *testing.T) {
	path := filepath.Join("..", "..", "..", "testdata", "certdata.txt.gz")
	_, known, digest, err := LoadMozillaRootsFileSnapshot(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(known) == 0 {
		t.Fatal("no roots parsed")
	}
	bs, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if want := fmt.Sprintf("%x", sha256.Sum256(bs)); digest != want {
		t.Fatalf("digest=%s want %s", digest, want)
	}
	_, known2, err := LoadMozillaRootsFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(known2) != len(known) {
		t.Fatalf("snapshot parsed %d roots, LoadMozillaRootsFile parsed %d", len(known), len(known2))
	}
}
