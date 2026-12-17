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
	"strings"
	"testing"
)

// Names in a case-sensitive directory keep their case; names elsewhere are
// folded. Missing components inherit the last existing directory's setting.
func TestFoldPathKey_CaseSensitiveDirectories(t *testing.T) {
	// The directory lookup ignores case, as Windows opens C:\CERTS and
	// C:\Certs as the same directory.
	cs := func(dir string) dirCase {
		if strings.EqualFold(dir, `C:\Certs\`) || strings.HasPrefix(strings.ToLower(dir), `c:\certs\new\`) {
			return dirCaseSensitive
		}
		return dirCaseInsensitive
	}
	upper := foldPathKey("C:", []string{"Certs", "A.pem"}, 2, `\`, cs)
	lower := foldPathKey("C:", []string{"Certs", "a.pem"}, 2, `\`, cs)
	if upper == lower {
		t.Fatalf("case-only different names in a case-sensitive directory share key %q", upper)
	}
	if upper != `c:\certs\A.pem` {
		t.Fatalf("key %q", upper)
	}
	// The directory name itself sits in C:\, which is case-insensitive.
	if got := foldPathKey("C:", []string{"CERTS", "A.pem"}, 2, `\`, cs); got != upper {
		t.Fatalf("folded parent: %q, want %q", got, upper)
	}
	// Elsewhere case folds.
	a := foldPathKey("C:", []string{"Misc", "A.pem"}, 2, `\`, cs)
	b := foldPathKey("C:", []string{"misc", "a.pem"}, 2, `\`, cs)
	if a != b || a != `c:\misc\a.pem` {
		t.Fatalf("case-insensitive keys %q %q", a, b)
	}
	// A missing subdirectory of a case-sensitive directory is case-sensitive.
	m1 := foldPathKey("C:", []string{"Certs", "New", "X.pem"}, 1, `\`, cs)
	m2 := foldPathKey("C:", []string{"Certs", "New", "x.pem"}, 1, `\`, cs)
	if m1 == m2 {
		t.Fatalf("missing components lost case sensitivity: %q", m1)
	}
}

// When a directory's case setting cannot be read, its names and the names
// below it keep their case and never share a key with a name that differs
// only in case, whether that other name was folded or kept.
func TestFoldPathKey_UnknownCaseIsNeverFolded(t *testing.T) {
	unknown := func(dir string) dirCase {
		if strings.EqualFold(dir, `C:\Locked\`) {
			return dirCaseUnknown
		}
		return dirCaseInsensitive
	}
	upper := foldPathKey("C:", []string{"Locked", "A.pem"}, 2, `\`, unknown)
	lower := foldPathKey("C:", []string{"Locked", "a.pem"}, 2, `\`, unknown)
	folded := foldPathKey("C:", []string{"Other", "a.pem"}, 2, `\`, unknown)
	if upper == lower {
		t.Fatalf("case-only different names under an unknown setting share key %q", upper)
	}
	if lower == `c:\locked\a.pem` || lower == folded {
		t.Fatalf("unknown name was folded: %q", lower)
	}
	// The directory name itself is in C:\, which is known to fold.
	if got := foldPathKey("C:", []string{"LOCKED", "A.pem"}, 2, `\`, unknown); got != upper {
		t.Fatalf("parent of the unknown directory: %q, want %q", got, upper)
	}
	// Names below an unknown directory stay unfolded too, even when a
	// later directory could be read.
	known := func(dir string) dirCase {
		if strings.EqualFold(dir, `C:\Locked\`) {
			return dirCaseUnknown
		}
		return dirCaseInsensitive
	}
	d1 := foldPathKey("C:", []string{"Locked", "Sub", "B.pem"}, 3, `\`, known)
	d2 := foldPathKey("C:", []string{"Locked", "sub", "b.pem"}, 3, `\`, known)
	if d1 == d2 {
		t.Fatalf("names below an unknown directory were folded: %q", d1)
	}
	// A missing name below an unknown directory inherits the unknown state.
	m1 := foldPathKey("C:", []string{"Locked", "New"}, 1, `\`, unknown)
	m2 := foldPathKey("C:", []string{"Locked", "new"}, 1, `\`, unknown)
	if m1 == m2 {
		t.Fatalf("missing names below an unknown directory were folded: %q", m1)
	}
	// A known case-insensitive directory elsewhere still folds.
	if foldPathKey("C:", []string{"Other", "X"}, 2, `\`, unknown) != foldPathKey("C:", []string{"other", "x"}, 2, `\`, unknown) {
		t.Fatal("known case-insensitive names no longer fold")
	}
}
