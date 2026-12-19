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
	"io"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/go-sqlite/sqlite3"
)

// Chromium-family browsers keep history in a SQLite file named History in
// each profile directory. The schema (the urls table, with last_visit_time
// in microseconds since 1601-01-01 UTC) is the same one Chrome uses, so
// getChromeUrls reads all of them. Only the locations differ.
//
// The browser holds History locked while it runs, so the file is copied to a
// temporary directory and the copy is read.

// chromiumBrowser is a browser that stores history in Chrome's format.
type chromiumBrowser struct {
	// name is the --from value
	name string

	// dirs returns the user data directories to search, most specific
	// first, for one OS. A directory holds either profile directories
	// (Default, Profile 1, ...) or, for Opera, the History file itself.
	dirs func(goos, home string, getenv func(string) string) []string
}

// chromiumBrowsers is every Chromium-family browser with a history reader.
var chromiumBrowsers = []chromiumBrowser{
	{name: "chrome", dirs: chromeDirs("Google/Chrome", "google-chrome", `Google\Chrome\User Data`)},
	{name: "chrome-beta", dirs: chromeDirs("Google/Chrome Beta", "google-chrome-beta", `Google\Chrome Beta\User Data`)},
	{name: "chromium", dirs: func(goos, home string, getenv func(string) string) []string {
		switch goos {
		case "darwin":
			return []string{filepath.Join(home, "Library", "Application Support", "Chromium")}
		case "windows":
			return []string{filepath.Join(localAppData(home, getenv), "Chromium", "User Data")}
		}
		return []string{
			filepath.Join(xdgConfigHome(home, getenv), "chromium"),
			filepath.Join(home, "snap", "chromium", "common", "chromium"),
			filepath.Join(home, ".var", "app", "org.chromium.Chromium", "config", "chromium"),
		}
	}},
	{name: "brave", dirs: func(goos, home string, getenv func(string) string) []string {
		switch goos {
		case "darwin":
			return []string{filepath.Join(home, "Library", "Application Support", "BraveSoftware", "Brave-Browser")}
		case "windows":
			return []string{filepath.Join(localAppData(home, getenv), "BraveSoftware", "Brave-Browser", "User Data")}
		}
		return []string{
			filepath.Join(xdgConfigHome(home, getenv), "BraveSoftware", "Brave-Browser"),
			filepath.Join(home, "snap", "brave", "current", ".config", "BraveSoftware", "Brave-Browser"),
			filepath.Join(home, ".var", "app", "com.brave.Browser", "config", "BraveSoftware", "Brave-Browser"),
		}
	}},
	{name: "edge", dirs: func(goos, home string, getenv func(string) string) []string {
		switch goos {
		case "darwin":
			return []string{filepath.Join(home, "Library", "Application Support", "Microsoft Edge")}
		case "windows":
			return []string{filepath.Join(localAppData(home, getenv), "Microsoft", "Edge", "User Data")}
		}
		return []string{filepath.Join(xdgConfigHome(home, getenv), "microsoft-edge")}
	}},
	{name: "vivaldi", dirs: func(goos, home string, getenv func(string) string) []string {
		switch goos {
		case "darwin":
			return []string{filepath.Join(home, "Library", "Application Support", "Vivaldi")}
		case "windows":
			return []string{filepath.Join(localAppData(home, getenv), "Vivaldi", "User Data")}
		}
		return []string{
			filepath.Join(xdgConfigHome(home, getenv), "vivaldi"),
			filepath.Join(home, ".var", "app", "com.vivaldi.Vivaldi", "config", "vivaldi"),
		}
	}},
	{name: "arc", dirs: func(goos, home string, getenv func(string) string) []string {
		switch goos {
		case "darwin":
			return []string{filepath.Join(home, "Library", "Application Support", "Arc", "User Data")}
		case "windows":
			return []string{filepath.Join(localAppData(home, getenv), "Packages", "TheBrowserCompany.Arc_ttt1ap7aakyb4", "LocalCache", "Local", "Arc", "User Data")}
		}
		return nil // Arc is not available on Linux
	}},
	{name: "opera", dirs: func(goos, home string, getenv func(string) string) []string {
		switch goos {
		case "darwin":
			return []string{
				filepath.Join(home, "Library", "Application Support", "com.operasoftware.Opera"),
				filepath.Join(home, "Library", "Application Support", "com.operasoftware.OperaGX"),
			}
		case "windows":
			return []string{
				filepath.Join(roamingAppData(home, getenv), "Opera Software", "Opera Stable"),
				filepath.Join(roamingAppData(home, getenv), "Opera Software", "Opera GX Stable"),
			}
		}
		return []string{
			filepath.Join(xdgConfigHome(home, getenv), "opera"),
			filepath.Join(home, ".var", "app", "com.opera.Opera", "config", "opera"),
		}
	}},
}

// chromeDirs builds the user data directories for Chrome and Chrome Beta.
// mac and linux are relative to Application Support and the XDG config
// directory; win is relative to %LOCALAPPDATA%.
func chromeDirs(mac, linux, win string) func(string, string, func(string) string) []string {
	return func(goos, home string, getenv func(string) string) []string {
		switch goos {
		case "darwin":
			return []string{filepath.Join(home, "Library", "Application Support", filepath.FromSlash(mac))}
		case "windows":
			return []string{filepath.Join(localAppData(home, getenv), filepath.Join(strings.Split(win, `\`)...))}
		}
		return []string{filepath.Join(xdgConfigHome(home, getenv), linux)}
	}
}

func xdgConfigHome(home string, getenv func(string) string) string {
	if v := getenv("XDG_CONFIG_HOME"); filepath.IsAbs(v) {
		return v
	}
	return filepath.Join(home, ".config")
}

func localAppData(home string, getenv func(string) string) string {
	if v := getenv("LOCALAPPDATA"); v != "" {
		return v
	}
	return filepath.Join(home, "AppData", "Local")
}

func roamingAppData(home string, getenv func(string) string) string {
	if v := getenv("APPDATA"); v != "" {
		return v
	}
	return filepath.Join(home, "AppData", "Roaming")
}

// chromiumBrowserByName returns the browser for a --from value.
func chromiumBrowserByName(name string) (chromiumBrowser, bool) {
	name = strings.ToLower(strings.TrimSpace(name))
	switch name {
	case "google-chrome":
		name = "chrome"
	case "microsoft-edge":
		name = "edge"
	case "brave-browser":
		name = "brave"
	}
	for _, b := range chromiumBrowsers {
		if b.name == name {
			return b, true
		}
	}
	return chromiumBrowser{}, false
}

// historyFiles returns the History file in every profile under each user
// data directory: the directory itself (Opera), Default, and Profile N.
func historyFiles(userDataDirs []string) []string {
	var found []string
	seen := make(map[string]struct{})
	add := func(path string) {
		if _, dup := seen[path]; dup {
			return
		}
		if info, err := os.Stat(path); err == nil && !info.IsDir() {
			seen[path] = struct{}{}
			found = append(found, path)
		}
	}
	for _, dir := range userDataDirs {
		add(filepath.Join(dir, "History"))

		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		var profiles []string
		for _, ent := range entries {
			name := ent.Name()
			if name == "Default" || strings.HasPrefix(name, "Profile ") {
				profiles = append(profiles, name)
			}
		}
		sort.Strings(profiles)
		for _, name := range profiles {
			add(filepath.Join(dir, name, "History"))
		}
	}
	return found
}

// chromiumURLs reads the URLs from every profile of b. A profile whose
// History cannot be copied or read is skipped, with a line under DEBUG.
// It returns an error only when the browser has no History file at all.
func chromiumURLs(b chromiumBrowser, goos, home string, getenv func(string) string) ([]*url.URL, error) {
	return chromiumURLsWithLog(b, goos, home, getenv, nil)
}

func chromiumURLsWithLog(b chromiumBrowser, goos, home string, getenv func(string) string, log *HistoryLog) ([]*url.URL, error) {
	dirs := b.dirs(goos, home, getenv)
	files := historyFiles(dirs)
	report := HistoryReport{Source: b.name}
	if len(files) == 0 {
		report.Searched = historyCandidates(dirs)
		log.add(report)
		if len(report.Searched) == 0 {
			return nil, fmt.Errorf("unable to find %s History file", b.name)
		}
		return nil, fmt.Errorf("unable to find %s History file; searched %s", b.name, strings.Join(report.Searched, ", "))
	}

	var acc []*url.URL
	for _, path := range files {
		urls, dropped, err := readChromiumHistory(path)
		if err != nil {
			if debug {
				fmt.Printf("allowlist/gen: (%s) skipping %s, err=%v\n", b.name, path, err)
			}
			report.Failed = append(report.Failed, path)
			continue
		}
		report.Read = append(report.Read, path)
		report.Dropped += dropped
		acc = append(acc, urls...)
	}
	log.add(report)
	return acc, nil
}

// historyCandidates lists the History paths historyFiles checks under
// each user data directory: the directory itself, Default, and each
// Profile N directory that exists.
func historyCandidates(userDataDirs []string) []string {
	var paths []string
	seen := make(map[string]struct{})
	add := func(path string) {
		if _, dup := seen[path]; !dup {
			seen[path] = struct{}{}
			paths = append(paths, path)
		}
	}
	for _, dir := range userDataDirs {
		add(filepath.Join(dir, "History"))
		add(filepath.Join(dir, "Default", "History"))
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		var profiles []string
		for _, ent := range entries {
			if strings.HasPrefix(ent.Name(), "Profile ") {
				profiles = append(profiles, ent.Name())
			}
		}
		sort.Strings(profiles)
		for _, name := range profiles {
			add(filepath.Join(dir, name, "History"))
		}
	}
	return paths
}

// readChromiumHistory copies a History file, and its journal files if the
// browser left any, into a temporary directory and reads the copy. The
// browser holds the original locked, and the original is never opened for
// writing. The copy is removed before returning.
// readChromiumHistory returns the recent URLs and how many records the
// 90-day cutoff dropped.
func readChromiumHistory(path string) ([]*url.URL, int, error) {
	dir, err := os.MkdirTemp("", "trustprune-history-")
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = os.RemoveAll(dir) }()

	copied := filepath.Join(dir, "History")
	if err := copyFile(path, copied); err != nil {
		return nil, 0, fmt.Errorf("copying history: %w", err)
	}
	for _, suffix := range []string{"-wal", "-journal"} {
		if err := copyFile(path+suffix, copied+suffix); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, 0, fmt.Errorf("copying history: %w", err)
		}
	}

	db, err := sqlite3.Open(copied)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = db.Close() }()
	return getChromeUrls(db)
}

// copyFile copies src to dst with mode 0600. A missing src returns an error
// that wraps os.ErrNotExist.
func copyFile(src, dst string) (err error) {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()

	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer func() {
		if cerr := out.Close(); err == nil {
			err = cerr
		}
	}()
	_, err = io.Copy(out, in)
	return err
}
