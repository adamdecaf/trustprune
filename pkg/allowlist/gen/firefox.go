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
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/adamdecaf/trustprune/pkg/file"
	"github.com/adamdecaf/trustprune/pkg/store"
	"github.com/go-sqlite/sqlite3"
)

func firefoxWithLog(log *HistoryLog) ([]*url.URL, error) {
	report := HistoryReport{Source: "firefox"}
	db, path, searched, err := findFirefoxPlacesDB()
	report.Searched = searched
	if err != nil {
		log.add(report)
		if len(searched) > 0 {
			return nil, fmt.Errorf("%w; searched %s", err, strings.Join(searched, ", "))
		}
		return nil, err
	}
	urls, dropped, err := getFirefoxUrls(db)
	_ = db.Close()
	if err != nil {
		report.Failed = []string{path}
		log.add(report)
		return nil, err
	}
	report.Read = []string{path}
	report.Dropped = dropped
	log.add(report)
	return urls, nil
}

// getFirefoxUrls returns the recent URLs and how many records the 90-day
// cutoff dropped.
func getFirefoxUrls(db *sqlite3.DbFile) ([]*url.URL, int, error) {
	getter := func(rec sqlite3.Record) *record {
		u, _ := rec.Values[1].(string)
		when, _ := rec.Values[8].(int64) // last_visit_time
		return &record{
			URL:        u,
			VisistedAt: time.Unix(when/1e6, 0).UTC(), // throw away nsec
		}
	}
	urls, counts, err := getSqliteHistoryUrlsCounted(db, "Firefox", "moz_places", getter, oldestBrowserHistoryItemDate)
	return urls, counts.dropped, err
}

// findFirefoxPlacesDB opens the places.sqlite that findFirefoxPlacesPath
// picks. It also returns that path and the places.sqlite path in every
// profile directory searched.
func findFirefoxPlacesDB() (*sqlite3.DbFile, string, []string, error) {
	dirs := store.FirefoxProfileDirs(file.HomeDir(), os.Getenv("APPDATA"), os.Getenv)
	path := findFirefoxPlacesPath(dirs)
	searched := firefoxPlacesSearched(dirs, file.HomeDir(), os.Getenv("APPDATA"), os.Getenv)
	if path == "" {
		return nil, "", searched, errors.New("unable to find firefox places.sqlite")
	}
	db, err := sqlite3.Open(path)
	return db, path, searched, err
}

// firefoxPlacesSearched lists the places.sqlite paths the Firefox reader
// looks at: one in each profile directory FirefoxProfileDirs returns. When
// there is no such profile, it lists the places.sqlite of every profile
// directory under the Firefox profile roots, or the roots themselves when
// they hold no profile, so a missing file can be reported with the paths
// that were checked.
func firefoxPlacesSearched(dirs []string, home, appdata string, getenv func(string) string) []string {
	var out []string
	if len(dirs) > 0 {
		for _, dir := range dirs {
			out = append(out, filepath.Join(dir, "places.sqlite"))
		}
		return out
	}
	for _, root := range firefoxProfileRoots(home, appdata, getenv) {
		entries, err := os.ReadDir(root)
		found := false
		if err == nil {
			for _, ent := range entries {
				if ent.IsDir() {
					out = append(out, filepath.Join(root, ent.Name(), "places.sqlite"))
					found = true
				}
			}
		}
		if !found {
			out = append(out, root)
		}
	}
	return out
}

// firefoxProfileRoots lists the directories that hold Firefox profiles,
// in the order store.FirefoxProfileDirs searches them.
func firefoxProfileRoots(home, appdata string, getenv func(string) string) []string {
	if getenv == nil {
		getenv = os.Getenv
	}
	xdg := getenv("XDG_CONFIG_HOME")
	if xdg == "" || !filepath.IsAbs(xdg) {
		xdg = ""
		if home != "" {
			xdg = filepath.Join(home, ".config")
		}
	}
	var xdgRoot, legacy, macos string
	if xdg != "" {
		xdgRoot = filepath.Join(xdg, "mozilla", "firefox")
	}
	if home != "" {
		legacy = filepath.Join(home, ".mozilla", "firefox")
		macos = filepath.Join(home, "Library", "Application Support", "Firefox", "Profiles")
	}
	var roots []string
	add := func(p string) {
		if p != "" {
			roots = append(roots, p)
		}
	}
	if getenv("MOZ_LEGACY_HOME") == "1" {
		add(legacy)
		add(xdgRoot)
	} else {
		add(xdgRoot)
		add(legacy)
	}
	add(macos)
	if appdata != "" {
		add(filepath.Join(appdata, "Mozilla", "Firefox", "Profiles"))
	}
	return roots
}

// findFirefoxPlacesPath returns the places.sqlite in the first profile dir
// that has one. dirs is the FirefoxProfileDirs order (newest cert DB first).
func findFirefoxPlacesPath(dirs []string) string {
	for _, dir := range dirs {
		path := filepath.Join(dir, "places.sqlite")
		if file.Exists(path) {
			return path
		}
	}
	return ""
}
