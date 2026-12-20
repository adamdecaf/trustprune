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

package cmd

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// fromEmptyHome points HOME at a temporary directory with no browsers.
func fromEmptyHome(t *testing.T) string {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("uses the linux layout under HOME")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("MOZ_LEGACY_HOME", "")
	return home
}

func installChromeHistory(t *testing.T, home string) string {
	t.Helper()
	dst := filepath.Join(home, ".config", "google-chrome", "Default", "History")
	data, err := os.ReadFile("../../testdata/chrome-history.sqlite") // 3 urls from 2017
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, data, 0o644); err != nil {
		t.Fatal(err)
	}
	return dst
}

func TestGenerateAllowlist__fromChromeMissingNamesSearchedPaths(t *testing.T) {
	home := fromEmptyHome(t)
	out := filepath.Join(t.TempDir(), "allowlist.yaml")
	err := GenerateAllowlist(GenerateAllowlistOptions{Output: out, From: "chrome", NoPresets: true})
	if err == nil {
		t.Fatal("expected an error")
	}
	want := "unable to find chrome History file; searched " + strings.Join([]string{
		filepath.Join(home, ".config", "google-chrome", "History"),
		filepath.Join(home, ".config", "google-chrome", "Default", "History"),
	}, ", ")
	if err.Error() != want {
		t.Errorf("got  %q\nwant %q", err.Error(), want)
	}
	if _, statErr := os.Stat(out); !os.IsNotExist(statErr) {
		t.Errorf("allowlist should not be written: %v", statErr)
	}
}

func TestGenerateAllowlist__fromChromeOldHistoryNamesFileAndDrops(t *testing.T) {
	home := fromEmptyHome(t)
	hist := installChromeHistory(t, home)
	out := filepath.Join(t.TempDir(), "allowlist.yaml")
	err := GenerateAllowlist(GenerateAllowlistOptions{Output: out, From: "chrome", NoPresets: true})
	if err == nil {
		t.Fatal("expected an error")
	}
	want := "no urls found to generate allowlist from (chrome: read " + hist + "; dropped 3 URLs older than 90 days)"
	if err.Error() != want {
		t.Errorf("got  %q\nwant %q", err.Error(), want)
	}
}

func TestGenerateAllowlist__fromBrowsersOldHistoryNamesFilesAndDrops(t *testing.T) {
	home := fromEmptyHome(t)
	hist := installChromeHistory(t, home)
	out := filepath.Join(t.TempDir(), "allowlist.yaml")
	err := GenerateAllowlist(GenerateAllowlistOptions{Output: out, From: "browsers", NoPresets: true})
	if err == nil {
		t.Fatal("expected an error")
	}
	msg := err.Error()
	if !strings.HasPrefix(msg, "no browser history found (") ||
		!strings.Contains(msg, "chrome: read "+hist+"; dropped 3 URLs older than 90 days") ||
		!strings.Contains(msg, "firefox: no History file; searched ") {
		t.Errorf("err=%q", msg)
	}
}

func TestGenerateAllowlist__fromChromeOldHistoryWithHostsSucceeds(t *testing.T) {
	home := fromEmptyHome(t)
	installChromeHistory(t, home)
	// Hosts that do not resolve are skipped, so this only checks that an
	// empty --from does not fail the run when another source adds URLs.
	out := filepath.Join(t.TempDir(), "allowlist.yaml")
	err := GenerateAllowlist(GenerateAllowlistOptions{Output: out, From: "chrome", Hosts: "no-such-host.invalid", NoPresets: true})
	if err != nil && strings.Contains(err.Error(), "no urls found") {
		t.Errorf("empty history failed a run with --hosts: %v", err)
	}
}

func TestGenerateAllowlist__noFromKeepsPlainEmptyError(t *testing.T) {
	fromEmptyHome(t)
	out := filepath.Join(t.TempDir(), "allowlist.yaml")
	err := GenerateAllowlist(GenerateAllowlistOptions{Output: out, NoPresets: true})
	if err == nil || err.Error() != "no urls found to generate allowlist from" {
		t.Errorf("err=%v", err)
	}
}
