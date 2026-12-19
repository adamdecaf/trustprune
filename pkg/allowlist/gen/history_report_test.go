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

package gen

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/go-sqlite/sqlite3"
)

// linuxHome points HOME at a temporary directory and clears the
// environment variables that move browser profile roots.
func linuxHome(t *testing.T) string {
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

func setCutoff(t *testing.T, when time.Time) {
	t.Helper()
	old := oldestBrowserHistoryItemDate
	oldestBrowserHistoryItemDate = when
	t.Cleanup(func() { oldestBrowserHistoryItemDate = old })
}

var (
	cutoffKeepsFixtures = time.Date(2010, time.January, 1, 0, 0, 0, 0, time.UTC)
	cutoffDropsFixtures = time.Date(2030, time.January, 1, 0, 0, 0, 0, time.UTC)
)

func TestEmptyHistoryDetails(t *testing.T) {
	tests := []struct {
		name    string
		reports []HistoryReport
		want    string
	}{
		{"none", nil, ""},
		{
			"missing",
			[]HistoryReport{{Source: "edge", Searched: []string{"/h/.config/microsoft-edge/History", "/h/.config/microsoft-edge/Default/History"}}},
			"edge: no History file; searched /h/.config/microsoft-edge/History, /h/.config/microsoft-edge/Default/History",
		},
		{
			"missing without searched paths",
			[]HistoryReport{{Source: "arc"}},
			"arc: no History file",
		},
		{
			"read and dropped",
			[]HistoryReport{{Source: "chrome", Read: []string{"/h/Default/History", "/h/Profile 1/History"}, Dropped: 11}},
			"chrome: read /h/Default/History, /h/Profile 1/History; dropped 11 URLs older than 90 days",
		},
		{
			"one dropped",
			[]HistoryReport{{Source: "firefox", Read: []string{"/h/places.sqlite"}, Dropped: 1}},
			"firefox: read /h/places.sqlite; dropped 1 URL older than 90 days",
		},
		{
			"read with unreadable profile",
			[]HistoryReport{{Source: "brave", Read: []string{"/h/Default/History"}, Failed: []string{"/h/Profile 1/History"}, Dropped: 0}},
			"brave: read /h/Default/History; could not read /h/Profile 1/History; dropped 0 URLs older than 90 days",
		},
		{
			"all unreadable",
			[]HistoryReport{{Source: "brave", Failed: []string{"/h/Default/History"}}},
			"brave: could not read /h/Default/History; dropped 0 URLs older than 90 days",
		},
		{
			"several sources",
			[]HistoryReport{
				{Source: "chrome", Read: []string{"/c/History"}, Dropped: 3},
				{Source: "firefox", Searched: []string{"/f"}},
			},
			"chrome: read /c/History; dropped 3 URLs older than 90 days; firefox: no History file; searched /f",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := EmptyHistoryDetails(tt.reports); got != tt.want {
				t.Errorf("got  %q\nwant %q", got, tt.want)
			}
		})
	}
}

func TestHistoryLog__nilAndSorted(t *testing.T) {
	var nilLog *HistoryLog
	nilLog.add(HistoryReport{Source: "x"})
	if got := nilLog.Reports(); got != nil {
		t.Errorf("nil log reports = %v", got)
	}
	log := &HistoryLog{}
	for _, s := range []string{"safari", "chrome", "firefox"} {
		log.add(HistoryReport{Source: s})
	}
	var got []string
	for _, r := range log.Reports() {
		got = append(got, r.Source)
	}
	if strings.Join(got, ",") != "chrome,firefox,safari" {
		t.Errorf("reports order = %v", got)
	}
}

func TestHistoryCandidates(t *testing.T) {
	dir := t.TempDir()
	for _, p := range []string{"Profile 2", "Profile 1", "Guest Profile"} {
		if err := os.MkdirAll(filepath.Join(dir, p), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	missing := filepath.Join(t.TempDir(), "missing")
	got := historyCandidates([]string{dir, missing, dir})
	want := []string{
		filepath.Join(dir, "History"),
		filepath.Join(dir, "Default", "History"),
		filepath.Join(dir, "Profile 1", "History"),
		filepath.Join(dir, "Profile 2", "History"),
		filepath.Join(missing, "History"),
		filepath.Join(missing, "Default", "History"),
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("got  %v\nwant %v", got, want)
	}
}

func TestChromiumURLs__missingNamesSearchedPaths(t *testing.T) {
	home := t.TempDir()
	b := mustBrowser(t, "chrome")
	dir := b.dirs("linux", home, noEnv)[0]
	log := &HistoryLog{}
	_, err := chromiumURLsWithLog(b, "linux", home, noEnv, log)
	if err == nil {
		t.Fatal("expected an error with no History file")
	}
	want := "unable to find chrome History file; searched " + strings.Join([]string{
		filepath.Join(dir, "History"),
		filepath.Join(dir, "Default", "History"),
	}, ", ")
	if err.Error() != want {
		t.Errorf("got  %q\nwant %q", err.Error(), want)
	}
	reports := log.Reports()
	if len(reports) != 1 || reports[0].Source != "chrome" || len(reports[0].Searched) != 2 || len(reports[0].Read) != 0 {
		t.Errorf("reports = %+v", reports)
	}
}

func TestChromiumURLs__reportsReadFilesAndCutoffDrops(t *testing.T) {
	home := t.TempDir()
	b := mustBrowser(t, "brave")
	dir := b.dirs("linux", home, noEnv)[0]
	def := filepath.Join(dir, "Default", "History")
	prof := filepath.Join(dir, "Profile 1", "History")
	bad := filepath.Join(dir, "Profile 2", "History")
	installFixture(t, fixtureChrome, def)     // 3 rows
	installFixture(t, fixtureChromeWin, prof) // 8 rows
	if err := os.MkdirAll(filepath.Dir(bad), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bad, []byte("this is not a sqlite database"), 0o644); err != nil {
		t.Fatal(err)
	}

	setCutoff(t, cutoffDropsFixtures)
	log := &HistoryLog{}
	urls, err := chromiumURLsWithLog(b, "linux", home, noEnv, log)
	if err != nil {
		t.Fatal(err)
	}
	if len(urls) != 0 {
		t.Fatalf("got %d urls, want none past the cutoff", len(urls))
	}
	reports := log.Reports()
	if len(reports) != 1 {
		t.Fatalf("reports = %+v", reports)
	}
	r := reports[0]
	if r.Source != "brave" || r.Dropped != 11 {
		t.Errorf("report = %+v, want brave with 11 dropped", r)
	}
	if strings.Join(r.Read, ",") != def+","+prof {
		t.Errorf("read = %v, want %v", r.Read, []string{def, prof})
	}
	if strings.Join(r.Failed, ",") != bad {
		t.Errorf("failed = %v, want %v", r.Failed, []string{bad})
	}
	want := "brave: read " + def + ", " + prof + "; could not read " + bad + "; dropped 11 URLs older than 90 days"
	if got := EmptyHistoryDetails(reports); got != want {
		t.Errorf("got  %q\nwant %q", got, want)
	}

	setCutoff(t, cutoffKeepsFixtures)
	log = &HistoryLog{}
	urls, err = chromiumURLsWithLog(b, "linux", home, noEnv, log)
	if err != nil {
		t.Fatal(err)
	}
	if len(urls) != 11 {
		t.Errorf("got %d urls, want 11", len(urls))
	}
	if r := log.Reports()[0]; r.Dropped != 0 {
		t.Errorf("dropped = %d, want 0", r.Dropped)
	}
}

func TestHistoryReaders__countCutoffDrops(t *testing.T) {
	cases := []struct {
		name    string
		path    string
		oldest  time.Time
		urls    int
		dropped int
	}{
		{"chrome kept", fixtureChrome, cutoffKeepsFixtures, 3, 0},
		{"chrome dropped", fixtureChrome, cutoffDropsFixtures, 0, 3},
		{"chrome win dropped", fixtureChromeWin, cutoffDropsFixtures, 0, 8},
		{"firefox kept, never visited dropped", "../../../testdata/firefox-history.sqlite", cutoffKeepsFixtures, 3, 7},
		{"firefox dropped", "../../../testdata/firefox-history.sqlite", cutoffDropsFixtures, 0, 10},
		{"safari kept", "../../../testdata/safari-history-visits.sqlite", cutoffKeepsFixtures, 3, 1},
		{"safari partly dropped", "../../../testdata/safari-history-visits.sqlite", time.Date(2024, time.January, 1, 0, 0, 0, 0, time.UTC), 2, 2},
		{"safari dropped", "../../../testdata/safari-history-visits.sqlite", cutoffDropsFixtures, 0, 4},
		{"safari without visits", "../../../testdata/safari-history.sqlite", cutoffKeepsFixtures, 0, 4},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			setCutoff(t, tc.oldest)
			db, err := sqlite3.Open(tc.path)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = db.Close() }()
			var urls int
			var dropped int
			switch {
			case strings.Contains(tc.path, "firefox"):
				u, d, err := getFirefoxUrls(db)
				if err != nil {
					t.Fatal(err)
				}
				urls, dropped = len(u), d
			case strings.Contains(tc.path, "safari"):
				u, d, err := getSafariUrls(db)
				if err != nil {
					t.Fatal(err)
				}
				urls, dropped = len(u), d
			default:
				u, d, err := getChromeUrls(db)
				if err != nil {
					t.Fatal(err)
				}
				urls, dropped = len(u), d
			}
			if urls != tc.urls || dropped != tc.dropped {
				t.Errorf("urls=%d dropped=%d, want urls=%d dropped=%d", urls, dropped, tc.urls, tc.dropped)
			}
		})
	}
}

// installFirefoxProfile creates a Firefox profile with a cert9.db, and a
// places.sqlite copied from fixture when it is not empty.
func installFirefoxProfile(t *testing.T, home, fixture string) string {
	t.Helper()
	dir := filepath.Join(home, ".mozilla", "firefox", "abcd.default-release")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "cert9.db"), []byte("certdb"), 0o644); err != nil {
		t.Fatal(err)
	}
	places := filepath.Join(dir, "places.sqlite")
	if fixture != "" {
		installFixture(t, fixture, places)
	}
	return places
}

func TestFromBrowser__firefoxReportsPlacesAndDrops(t *testing.T) {
	home := linuxHome(t)
	places := installFirefoxProfile(t, home, "../../../testdata/firefox-history.sqlite")

	setCutoff(t, cutoffDropsFixtures)
	log := &HistoryLog{}
	urls, err := FromBrowserWithLog("firefox", log)
	if err != nil {
		t.Fatal(err)
	}
	if len(urls) != 0 {
		t.Fatalf("got %d urls, want none", len(urls))
	}
	want := "firefox: read " + places + "; dropped 10 URLs older than 90 days"
	if got := EmptyHistoryDetails(log.Reports()); got != want {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}

func TestFromBrowser__firefoxMissingNamesSearchedPaths(t *testing.T) {
	home := linuxHome(t)

	// No Firefox profile at all: the profile roots are named.
	_, err := FromBrowser("firefox")
	if err == nil {
		t.Fatal("expected an error with no places.sqlite")
	}
	want := "unable to find firefox places.sqlite; searched " + strings.Join([]string{
		filepath.Join(home, ".config", "mozilla", "firefox"),
		filepath.Join(home, ".mozilla", "firefox"),
		filepath.Join(home, "Library", "Application Support", "Firefox", "Profiles"),
	}, ", ")
	if err.Error() != want {
		t.Errorf("got  %q\nwant %q", err.Error(), want)
	}

	// A profile directory without a certificate DB is not read, but it is
	// named as searched.
	prof := filepath.Join(home, ".mozilla", "firefox", "xyz.default")
	if err := os.MkdirAll(prof, 0o755); err != nil {
		t.Fatal(err)
	}
	_, err = FromBrowser("firefox")
	if err == nil || !strings.Contains(err.Error(), "searched ") || !strings.Contains(err.Error(), filepath.Join(prof, "places.sqlite")) {
		t.Errorf("profile without cert db: err=%v", err)
	}

	// A profile with a certificate DB but no places.sqlite.
	places := installFirefoxProfile(t, home, "")
	_, err = FromBrowser("firefox")
	if err == nil || err.Error() != "unable to find firefox places.sqlite; searched "+places {
		t.Errorf("profile without places: err=%v", err)
	}
}

func TestFromBrowser__safariMissingNamesSearchedPath(t *testing.T) {
	home := t.TempDir()
	old := safariProfileLocations
	safariProfileLocations = []string{filepath.Join(home, "Library", "Safari", "History.db")}
	t.Cleanup(func() { safariProfileLocations = old })

	log := &HistoryLog{}
	_, err := FromBrowserWithLog("safari", log)
	want := "unable to find safari History.db file; searched " + safariProfileLocations[0]
	if err == nil || err.Error() != want {
		t.Errorf("got %v, want %q", err, want)
	}
	if r := log.Reports(); len(r) != 1 || len(r[0].Searched) != 1 || len(r[0].Read) != 0 {
		t.Errorf("reports = %+v", r)
	}
}

func TestFromBrowser__safariReportsReadFileAndDrops(t *testing.T) {
	home := t.TempDir()
	path := filepath.Join(home, "Library", "Safari", "History.db")
	installFixture(t, "../../../testdata/safari-history-visits.sqlite", path)
	old := safariProfileLocations
	safariProfileLocations = []string{path}
	t.Cleanup(func() { safariProfileLocations = old })

	setCutoff(t, cutoffDropsFixtures)
	log := &HistoryLog{}
	urls, err := FromBrowserWithLog("safari", log)
	if err != nil {
		t.Fatal(err)
	}
	if len(urls) != 0 {
		t.Fatalf("got %d urls, want none", len(urls))
	}
	want := "safari: read " + path + "; dropped 4 URLs older than 90 days"
	if got := EmptyHistoryDetails(log.Reports()); got != want {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}

func TestFromAllBrowsers__emptyNamesFilesAndDrops(t *testing.T) {
	home := linuxHome(t)
	chrome := mustBrowser(t, "chrome")
	hist := filepath.Join(chrome.dirs("linux", home, noEnv)[0], "Default", "History")
	installFixture(t, fixtureChrome, hist)

	setCutoff(t, cutoffDropsFixtures)
	_, err := FromAllBrowsers()
	if err == nil {
		t.Fatal("expected an error when every history is empty")
	}
	msg := err.Error()
	for _, want := range []string{
		"no browser history found (",
		"chrome: read " + hist + "; dropped 3 URLs older than 90 days",
		"edge: no History file; searched ",
		"firefox: no History file; searched ",
	} {
		if !strings.Contains(msg, want) {
			t.Errorf("error %q does not contain %q", msg, want)
		}
	}
	// Sources are listed in name order, so the message is stable.
	if strings.Index(msg, "chrome:") > strings.Index(msg, "edge:") || strings.Index(msg, "edge:") > strings.Index(msg, "firefox:") {
		t.Errorf("sources out of order: %q", msg)
	}

	// Without a log the public function still reports the same details.
	setCutoff(t, cutoffKeepsFixtures)
	urls, err := FromAllBrowsers()
	if err != nil || len(urls) == 0 {
		t.Errorf("recent history: urls=%d err=%v", len(urls), err)
	}
}
