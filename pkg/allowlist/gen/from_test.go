// Copyright 2018 Adam Shannon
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

package gen

import (
	"slices"
	"strings"
	"testing"
)

func TestFromSources(t *testing.T) {
	t.Parallel()

	got := FromSources()
	wantPrefix := []string{"browser", "browsers"}
	if !slices.Equal(got[:2], wantPrefix) {
		t.Fatalf("prefix = %q, want %q", got[:2], wantPrefix)
	}
	wantSuffix := []string{"firefox", "safari", "file"}
	if !slices.Equal(got[len(got)-3:], wantSuffix) {
		t.Fatalf("suffix = %q, want %q", got[len(got)-3:], wantSuffix)
	}
	for _, b := range chromiumBrowsers {
		if !slices.Contains(got, b.name) {
			t.Errorf("FromSources missing registry name %q: %q", b.name, got)
		}
	}
	// Aliases are accepted but not listed, so the help stays canonical.
	for _, alias := range []string{"google-chrome", "microsoft-edge", "brave-browser"} {
		if slices.Contains(got, alias) {
			t.Errorf("FromSources should not list alias %q", alias)
		}
	}
}

func TestKnownFromSource(t *testing.T) {
	t.Parallel()

	for _, name := range FromSources() {
		if !KnownFromSource(name) {
			t.Errorf("%q should be known", name)
		}
		if !KnownFromSource(" " + strings.ToUpper(name) + " ") {
			t.Errorf("%q should be known after trim and case fold", name)
		}
	}
	for _, alias := range []string{"google-chrome", "microsoft-edge", "brave-browser"} {
		if !KnownFromSource(alias) {
			t.Errorf("alias %q should be known", alias)
		}
	}
	for _, name := range []string{"nope", "chrom", "iexplore", ""} {
		if KnownFromSource(name) {
			t.Errorf("%q should be unknown", name)
		}
	}
}

func TestParseFromSources(t *testing.T) {
	t.Parallel()

	got, err := ParseFromSources(" firefox, BRAVE ")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, []string{"firefox", "BRAVE"}) {
		t.Errorf("got %q", got)
	}
	got, err = ParseFromSources("google-chrome")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, []string{"google-chrome"}) {
		t.Errorf("alias: got %q", got)
	}

	if _, err := ParseFromSources(" , , "); err == nil {
		t.Fatal("expected error for commas only")
	}
	_, err = ParseFromSources("nope")
	if err == nil || !strings.Contains(err.Error(), `unknown --from source "nope"`) {
		t.Fatalf("nope: %v", err)
	}
	if !strings.Contains(err.Error(), "Valid sources:") || !strings.Contains(err.Error(), "brave") {
		t.Errorf("error should list valid sources: %v", err)
	}
	_, err = ParseFromSources("firefox,nope")
	if err == nil || !strings.Contains(err.Error(), `unknown --from source "nope"`) {
		t.Fatalf("typo beside valid: %v", err)
	}
}
