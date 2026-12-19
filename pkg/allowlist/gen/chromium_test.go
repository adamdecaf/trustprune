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
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

const (
	fixtureChrome    = "../../../testdata/chrome-history.sqlite"     // 3 urls
	fixtureChromeWin = "../../../testdata/chrome-history-win.sqlite" // 8 urls
)

var testOSes = []string{"darwin", "linux", "windows"}

func noEnv(string) string { return "" }

func envMap(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func mustBrowser(t *testing.T, name string) chromiumBrowser {
	t.Helper()
	b, ok := chromiumBrowserByName(name)
	if !ok {
		t.Fatalf("no browser %q", name)
	}
	return b
}

func installFixture(t *testing.T, fixture, dst string) {
	t.Helper()
	data, err := os.ReadFile(fixture)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestChromiumUserDataDirs(t *testing.T) {
	home := filepath.Join("home", "me")
	j := filepath.Join
	// XDG_CONFIG_HOME is used only when it is absolute, which on Windows
	// needs a drive letter.
	xdg, err := filepath.Abs(j("xdg"))
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		browser string
		goos    string
		env     map[string]string
		want    string // first directory
	}{
		{"chrome", "darwin", nil, j(home, "Library", "Application Support", "Google", "Chrome")},
		{"chrome", "linux", nil, j(home, ".config", "google-chrome")},
		{"chrome", "windows", nil, j(home, "AppData", "Local", "Google", "Chrome", "User Data")},
		{"chrome", "windows", map[string]string{"LOCALAPPDATA": j("X", "Local")}, j("X", "Local", "Google", "Chrome", "User Data")},
		{"chromium", "darwin", nil, j(home, "Library", "Application Support", "Chromium")},
		{"chromium", "linux", nil, j(home, ".config", "chromium")},
		{"chromium", "windows", nil, j(home, "AppData", "Local", "Chromium", "User Data")},
		{"brave", "darwin", nil, j(home, "Library", "Application Support", "BraveSoftware", "Brave-Browser")},
		{"brave", "linux", nil, j(home, ".config", "BraveSoftware", "Brave-Browser")},
		{"brave", "linux", map[string]string{"XDG_CONFIG_HOME": xdg}, j(xdg, "BraveSoftware", "Brave-Browser")},
		{"brave", "windows", nil, j(home, "AppData", "Local", "BraveSoftware", "Brave-Browser", "User Data")},
		{"edge", "darwin", nil, j(home, "Library", "Application Support", "Microsoft Edge")},
		{"edge", "linux", nil, j(home, ".config", "microsoft-edge")},
		{"edge", "windows", nil, j(home, "AppData", "Local", "Microsoft", "Edge", "User Data")},
		{"vivaldi", "darwin", nil, j(home, "Library", "Application Support", "Vivaldi")},
		{"vivaldi", "linux", nil, j(home, ".config", "vivaldi")},
		{"vivaldi", "windows", nil, j(home, "AppData", "Local", "Vivaldi", "User Data")},
		{"arc", "darwin", nil, j(home, "Library", "Application Support", "Arc", "User Data")},
		{"opera", "darwin", nil, j(home, "Library", "Application Support", "com.operasoftware.Opera")},
		{"opera", "linux", nil, j(home, ".config", "opera")},
		{"opera", "windows", nil, j(home, "AppData", "Roaming", "Opera Software", "Opera Stable")},
		{"opera", "windows", map[string]string{"APPDATA": j("X", "Roaming")}, j("X", "Roaming", "Opera Software", "Opera Stable")},
	}
	for _, tt := range tests {
		dirs := mustBrowser(t, tt.browser).dirs(tt.goos, home, envMap(tt.env))
		if len(dirs) == 0 || dirs[0] != tt.want {
			t.Errorf("%s on %s: got %v, want first %q", tt.browser, tt.goos, dirs, tt.want)
		}
	}

	if dirs := mustBrowser(t, "arc").dirs("linux", home, noEnv); len(dirs) != 0 {
		t.Errorf("arc on linux: got %v, want none", dirs)
	}
}

func TestChromiumBrowserByName(t *testing.T) {
	for _, name := range []string{"chrome", "Chrome", "google-chrome", "chromium", "brave", "brave-browser", "edge", "microsoft-edge", "vivaldi", "arc", "opera"} {
		if _, ok := chromiumBrowserByName(name); !ok {
			t.Errorf("%q not found", name)
		}
	}
	for _, name := range []string{"", "firefox", "safari", "nope"} {
		if _, ok := chromiumBrowserByName(name); ok {
			t.Errorf("%q should not be a chromium browser", name)
		}
	}
}

// Every browser on every OS it supports is found and read from its default
// profile. Opera keeps History in the data directory itself.
func TestChromiumURLs__everyBrowserEveryOS(t *testing.T) {
	for _, b := range chromiumBrowsers {
		for _, goos := range testOSes {
			t.Run(b.name+"/"+goos, func(t *testing.T) {
				home := t.TempDir()
				dirs := b.dirs(goos, home, noEnv)
				if len(dirs) == 0 {
					t.Skipf("%s has no %s build", b.name, goos)
				}
				dst := filepath.Join(dirs[0], "Default", "History")
				if b.name == "opera" {
					dst = filepath.Join(dirs[0], "History")
				}
				installFixture(t, fixtureChrome, dst)

				urls, err := chromiumURLs(b, goos, home, noEnv)
				if err != nil {
					t.Fatal(err)
				}
				if len(urls) != 3 {
					t.Fatalf("got %d urls, want 3", len(urls))
				}
			})
		}
	}
}

func TestChromiumURLs__multipleProfiles(t *testing.T) {
	home := t.TempDir()
	b := mustBrowser(t, "brave")
	dir := b.dirs("linux", home, noEnv)[0]
	installFixture(t, fixtureChrome, filepath.Join(dir, "Default", "History"))
	installFixture(t, fixtureChromeWin, filepath.Join(dir, "Profile 1", "History"))
	installFixture(t, fixtureChromeWin, filepath.Join(dir, "Profile 2", "History"))
	// not profiles
	installFixture(t, fixtureChrome, filepath.Join(dir, "Guest Profile", "History"))
	installFixture(t, fixtureChrome, filepath.Join(dir, "System Profile", "History"))

	urls, err := chromiumURLs(b, "linux", home, noEnv)
	if err != nil {
		t.Fatal(err)
	}
	if want := 3 + 8 + 8; len(urls) != want {
		t.Fatalf("got %d urls, want %d", len(urls), want)
	}
}

func TestChromiumURLs__notInstalled(t *testing.T) {
	home := t.TempDir()
	for _, b := range chromiumBrowsers {
		if _, err := chromiumURLs(b, "linux", home, noEnv); err == nil {
			t.Errorf("%s: expected an error with no History file", b.name)
		}
	}
}

func TestChromiumURLs__corruptProfileIsSkipped(t *testing.T) {
	home := t.TempDir()
	b := mustBrowser(t, "edge")
	dir := b.dirs("linux", home, noEnv)[0]
	bad := filepath.Join(dir, "Default", "History")
	if err := os.MkdirAll(filepath.Dir(bad), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bad, []byte("this is not a sqlite database"), 0o644); err != nil {
		t.Fatal(err)
	}
	empty := filepath.Join(dir, "Profile 1", "History")
	if err := os.MkdirAll(filepath.Dir(empty), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(empty, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	installFixture(t, fixtureChromeWin, filepath.Join(dir, "Profile 2", "History"))

	urls, err := chromiumURLs(b, "linux", home, noEnv)
	if err != nil {
		t.Fatal(err)
	}
	if len(urls) != 8 {
		t.Fatalf("got %d urls, want 8 from the readable profile", len(urls))
	}
}

// A History file the process cannot read stands in for a file the browser
// holds locked. The profile is skipped and the others are still read.
func TestChromiumURLs__unreadableProfileIsSkipped(t *testing.T) {
	if runtime.GOOS == "windows" || os.Getuid() == 0 {
		t.Skip("file modes are not enforced here")
	}
	home := t.TempDir()
	b := mustBrowser(t, "vivaldi")
	dir := b.dirs("linux", home, noEnv)[0]
	locked := filepath.Join(dir, "Default", "History")
	installFixture(t, fixtureChrome, locked)
	if err := os.Chmod(locked, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o644) })
	installFixture(t, fixtureChromeWin, filepath.Join(dir, "Profile 1", "History"))

	urls, err := chromiumURLs(b, "linux", home, noEnv)
	if err != nil {
		t.Fatal(err)
	}
	if len(urls) != 8 {
		t.Fatalf("got %d urls, want 8", len(urls))
	}
}

// The original History file is read, never changed, and the temporary copy
// is removed.
func TestReadChromiumHistory__copiesAndCleansUp(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	t.Setenv("TMP", tmp)
	t.Setenv("TEMP", tmp)

	src := filepath.Join(t.TempDir(), "History")
	installFixture(t, fixtureChrome, src)
	before, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	infoBefore, err := os.Stat(src)
	if err != nil {
		t.Fatal(err)
	}

	urls, _, err := readChromiumHistory(src)
	if err != nil {
		t.Fatal(err)
	}
	if len(urls) != 3 {
		t.Fatalf("got %d urls", len(urls))
	}

	after, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("the original History file changed")
	}
	infoAfter, err := os.Stat(src)
	if err != nil {
		t.Fatal(err)
	}
	if !infoAfter.ModTime().Equal(infoBefore.ModTime()) {
		t.Fatal("the original History file mtime changed")
	}
	left, err := os.ReadDir(tmp)
	if err != nil {
		t.Fatal(err)
	}
	if len(left) != 0 {
		t.Fatalf("temporary copy left behind: %v", left)
	}
}

func TestReadChromiumHistory__copiesJournal(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "History")
	installFixture(t, fixtureChrome, src)
	if err := os.WriteFile(src+"-journal", []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	// The journal copy must not break reading a database that is whole.
	if _, _, err := readChromiumHistory(src); err != nil {
		t.Fatal(err)
	}
}

func TestCopyFile__missingSource(t *testing.T) {
	err := copyFile(filepath.Join(t.TempDir(), "nope"), filepath.Join(t.TempDir(), "dst"))
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("err=%v", err)
	}
}

func TestChromiumURLs__oldHistoryIsCut(t *testing.T) {
	old := oldestBrowserHistoryItemDate
	oldestBrowserHistoryItemDate = time.Now().Add(time.Hour)
	t.Cleanup(func() { oldestBrowserHistoryItemDate = old })

	home := t.TempDir()
	b := mustBrowser(t, "arc")
	dir := b.dirs("darwin", home, noEnv)[0]
	installFixture(t, fixtureChrome, filepath.Join(dir, "Default", "History"))

	urls, err := chromiumURLs(b, "darwin", home, noEnv)
	if err != nil {
		t.Fatal(err)
	}
	if len(urls) != 0 {
		t.Fatalf("got %d urls, want none past the cutoff", len(urls))
	}
}

func TestFromBrowser__chromiumFamily(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("uses the linux layout under HOME")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", "")

	b := mustBrowser(t, "brave")
	installFixture(t, fixtureChrome, filepath.Join(b.dirs("linux", home, noEnv)[0], "Default", "History"))

	urls, err := FromBrowser("brave")
	if err != nil {
		t.Fatal(err)
	}
	if len(urls) == 0 {
		t.Fatal("no urls from brave")
	}
	if _, err := FromBrowser("edge"); err == nil {
		t.Fatal("expected an error for a browser with no history")
	}
}
