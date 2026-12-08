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
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestSameFilePath(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "web.yaml")
	if err := os.WriteFile(out, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.yaml")
	if err := os.Symlink(out, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	hard := filepath.Join(dir, "hard.yaml")
	if err := os.Link(out, hard); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(dir, "web.yaml.checkpoint")

	// A relative alias built inside the temp dir works on every platform;
	// filepath.Rel cannot cross drives on Windows.
	t.Chdir(dir)
	rel := "web.yaml"

	cases := []struct {
		name string
		a, b string
		want bool
	}{
		{"identical", out, out, true},
		{"relative alias", rel, out, true},
		{"dot segments", filepath.Join(dir, ".", "sub", "..", "web.yaml"), out, true},
		{"symlink", link, out, true},
		{"hard link", hard, out, true},
		{"different", other, out, false},
		{"neither exists", filepath.Join(dir, "a"), filepath.Join(dir, "b"), false},
		{"neither exists same", filepath.Join(dir, "new", "a"), filepath.Join(dir, "new", ".", "a"), true},
		{"empty checkpoint disabled", "", out, false},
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
}

func TestCheckpointHeaderKeepsCertdataHash(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	store := filepath.Join(dir, "certdata.txt")
	if err := os.WriteFile(store, []byte("store-one"), 0o600); err != nil {
		t.Fatal(err)
	}
	h1, err := FileSHA256(store)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(store, []byte("store-two"), 0o600); err != nil {
		t.Fatal(err)
	}
	h2, err := FileSHA256(store)
	if err != nil {
		t.Fatal(err)
	}
	if h1 == h2 || len(h1) != 64 {
		t.Fatalf("digests h1=%s h2=%s", h1, h2)
	}

	path := filepath.Join(dir, "scan.checkpoint")
	cf, err := CreateCheckpoint(path, CheckpointHeader{N: 1, HostsHash: "h", CertdataHash: h1})
	if err != nil {
		t.Fatal(err)
	}
	if err := cf.Close(); err != nil {
		t.Fatal(err)
	}
	hdr, _, err := LoadCheckpoint(path)
	if err != nil {
		t.Fatal(err)
	}
	if hdr.CertdataHash != h1 {
		t.Fatalf("certdataHash=%q want %q", hdr.CertdataHash, h1)
	}
}

func TestSameFilePathSymlinkDotDot(t *testing.T) {
	if runtime.GOOS == "windows" {
		// Windows DOS paths apply ".." before following symlinks; see
		// TestSameFilePathWindowsLexicalDotDot.
		t.Skip("POSIX filesystem-order test")
	}
	dir := t.TempDir()
	sep := string(filepath.Separator)
	target := filepath.Join(dir, "target")
	if err := os.MkdirAll(filepath.Join(target, "child"), 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(filepath.Join(target, "child"), link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	// Neither scan.checkpoint exists yet. Built by concatenation because
	// filepath.Join would clean ".." before the guard sees it.
	alias := link + sep + ".." + sep + "scan.checkpoint"
	checkpoint := filepath.Join(target, "scan.checkpoint")
	got, err := SameFilePath(alias, checkpoint)
	if err != nil {
		t.Fatal(err)
	}
	if !got {
		a, _ := resolvedPath(alias)
		b, _ := resolvedPath(checkpoint)
		t.Fatalf("SameFilePath(%q, %q)=false; resolved %q and %q", alias, checkpoint, a, b)
	}
	got, err = SameFilePath(alias, filepath.Join(dir, "scan.checkpoint"))
	if err != nil {
		t.Fatal(err)
	}
	if got {
		t.Fatalf("SameFilePath(%q, lexical parent) should be false", alias)
	}
}

func TestResolvedPathDotDotWithoutSymlinks(t *testing.T) {
	dir := t.TempDir()
	sep := string(filepath.Separator)
	got, err := resolvedPath(dir + sep + "a" + sep + "b" + sep + ".." + sep + "c")
	if err != nil {
		t.Fatal(err)
	}
	// Compare with the resolved form of the expected path, because macOS
	// temp dirs live under /var, a symlink to /private/var.
	want, err := resolvedPath(filepath.Join(dir, "a", "c"))
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("resolvedPath=%q want %q", got, want)
	}
	// ".." at the root stays at the root.
	root, _ := splitVolumeRoot(dir)
	got, err = resolvedPath(root + ".." + sep + "..")
	if err != nil {
		t.Fatal(err)
	}
	if got != root {
		t.Fatalf("resolvedPath(root/../..)=%q want %q", got, root)
	}
}

func TestResolvedPathSiblingSymlinkChainBounded(t *testing.T) {
	if runtime.GOOS == "windows" {
		// The ".." in each symlink target is applied lexically on Windows,
		// so the chain does not expand and resolves without an error.
		t.Skip("POSIX filesystem-order test")
	}
	dir := t.TempDir()
	sep := string(filepath.Separator)
	if err := os.Mkdir(filepath.Join(dir, "real"), 0o700); err != nil {
		t.Fatal(err)
	}
	// X0 -> real, and Xn -> X(n-1)/../X(n-1). Each level follows the
	// previous level twice, so the work doubles per level.
	prev := "real"
	const depth = 25
	for n := 0; n <= depth; n++ {
		name := fmt.Sprintf("X%d", n)
		target := "real"
		if n > 0 {
			target = prev + sep + ".." + sep + prev
		}
		if err := os.Symlink(target, filepath.Join(dir, name)); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
		prev = name
	}
	type result struct {
		path string
		err  error
	}
	done := make(chan result, 1)
	go func() {
		p, err := resolvedPath(filepath.Join(dir, prev, "scan.checkpoint"))
		done <- result{p, err}
	}()
	select {
	case r := <-done:
		if r.err == nil {
			t.Fatalf("expected a too-many-symlinks error, got %q", r.path)
		}
		if !strings.Contains(r.err.Error(), "too many symlinks") {
			t.Fatalf("unexpected error: %v", r.err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("resolving a chain of sibling symlinks did not finish quickly")
	}
}
