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
	cs := func(dir string) bool {
		return strings.EqualFold(dir, `C:\Certs\`) || strings.HasPrefix(strings.ToLower(dir), `c:\certs\new\`)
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
