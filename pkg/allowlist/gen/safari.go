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
	"path/filepath"
	"strings"
	"time"

	"github.com/adamdecaf/trustprune/pkg/file"
	"github.com/go-sqlite/sqlite3"
)

var (
	safariProfileLocations = []string{
		filepath.Join(file.HomeDir(), `Library/Safari/History.db`), // OSX
	}
)

func safariWithLog(log *HistoryLog) ([]*url.URL, error) {
	report := HistoryReport{Source: "safari", Searched: append([]string(nil), safariProfileLocations...)}
	db, path, err := findSafariHistoryDB()
	if err != nil {
		log.add(report)
		return nil, fmt.Errorf("%w; searched %s", err, strings.Join(safariProfileLocations, ", "))
	}
	urls, dropped, err := getSafariUrls(db)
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

// coreDataEpoch is the zero time of Safari's visit_time column: seconds
// since 2001-01-01 00:00:00 UTC.
var coreDataEpoch = time.Date(2001, time.January, 1, 0, 0, 0, 0, time.UTC)

// getSafariUrls returns the URLs in History.db that were visited since
// oldestBrowserHistoryItemDate. history_items has no visit time, so the
// latest visit_time per item comes from history_visits. An item with no
// visit row cannot be placed in the window and is skipped.
//
// getSafariUrls also returns how many addresses the 90-day cutoff
// dropped, including addresses with no recorded visit.
func getSafariUrls(db *sqlite3.DbFile) ([]*url.URL, int, error) {
	lastVisit, err := safariLastVisits(db)
	if err != nil {
		return nil, 0, err
	}

	// history_items.url is UNIQUE, so the url is a safe key for the getter.
	byURL := make(map[string]time.Time, len(lastVisit))
	err = db.VisitTableRecords("history_items", func(rowId *int64, rec sqlite3.Record) error {
		if rowId == nil || len(rec.Values) < 2 {
			return nil
		}
		if u, _ := rec.Values[1].(string); u != "" {
			byURL[u] = lastVisit[*rowId]
		}
		return nil
	})
	if err != nil {
		return nil, 0, err
	}

	getter := func(rec sqlite3.Record) *record {
		u, _ := rec.Values[1].(string)
		return &record{URL: u, VisistedAt: byURL[u]} // zero time when never visited
	}
	urls, counts, err := getSqliteHistoryUrlsCounted(db, "Safari", "history_items", getter, oldestBrowserHistoryItemDate)
	return urls, counts.dropped, err
}

// safariLastVisits maps a history_items id to its newest visit time.
// history_visits columns: id (rowid, stored as NULL), history_item,
// visit_time (REAL, Core Data seconds).
func safariLastVisits(db *sqlite3.DbFile) (map[int64]time.Time, error) {
	last := make(map[int64]time.Time)
	err := db.VisitTableRecords("history_visits", func(_ *int64, rec sqlite3.Record) error {
		if len(rec.Values) < 3 {
			return nil
		}
		item, ok := sqliteInt(rec.Values[1])
		if !ok {
			return nil
		}
		secs, ok := sqliteFloat(rec.Values[2])
		if !ok {
			return nil
		}
		when := coreDataEpoch.Add(time.Duration(secs * float64(time.Second)))
		if when.After(last[item]) {
			last[item] = when
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return last, nil
}

// findSafariHistoryDB opens the first History.db that exists and returns
// its path.
func findSafariHistoryDB() (*sqlite3.DbFile, string, error) {
	for i := range safariProfileLocations {
		if file.Exists(safariProfileLocations[i]) {
			db, err := sqlite3.Open(safariProfileLocations[i])
			return db, safariProfileLocations[i], err
		}
	}
	return nil, "", errors.New("unable to find safari History.db file")
}

// sqliteInt reads an integer column. The reader returns the narrowest Go
// integer type that holds the stored value.
func sqliteInt(v any) (int64, bool) {
	switch n := v.(type) {
	case int8:
		return int64(n), true
	case int16:
		return int64(n), true
	case int32:
		return int64(n), true
	case int64:
		return n, true
	case int:
		return int64(n), true
	}
	return 0, false
}

// sqliteFloat reads a REAL column. SQLite stores a whole-number REAL as an
// integer, so integer types are accepted too.
func sqliteFloat(v any) (float64, bool) {
	if f, ok := v.(float64); ok {
		return f, true
	}
	if n, ok := sqliteInt(v); ok {
		return float64(n), true
	}
	return 0, false
}
