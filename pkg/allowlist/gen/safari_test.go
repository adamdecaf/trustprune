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
	"sort"
	"testing"
	"time"

	"github.com/adamdecaf/trustprune/pkg/file"
	"github.com/go-sqlite/sqlite3"
)

func TestAllowlistGen__findSafariPlacesDB(t *testing.T) {
	if !file.Exists("/Applications/Safari.app") {
		t.Skip("safari not installed")
	}
	db, _, err := findSafariHistoryDB()
	if err != nil {
		t.Skip(err.Error())
	}
	if db == nil {
		t.Skip("safari installed, but no History.db")
	}
}

func TestAllowlistGen__getSafariUrls(t *testing.T) {
	// safari-history.sqlite has four history_items and no history_visits, so
	// no item can be placed in a time window.
	// safari-history-visits.sqlite adds visits (Core Data seconds):
	//   566 (apple.com/)            2020-03-01 and 2024-05-06  newest 2024-05-06
	//   619 (apple.com/iphone/)     2024-06-01
	//   621 (.../buy-iphone/...)    2015-01-01
	//   623 (.../goto/iphone6s)     never visited
	cases := []struct {
		name   string
		path   string
		oldest time.Time
		urls   []string
	}{
		{
			name:   "no visits are skipped",
			path:   "../../../testdata/safari-history.sqlite",
			oldest: time.Date(2010, time.January, 1, 0, 0, 0, 0, time.UTC),
		},
		{
			name:   "old cutoff keeps every visited item",
			path:   "../../../testdata/safari-history-visits.sqlite",
			oldest: time.Date(2010, time.January, 1, 0, 0, 0, 0, time.UTC),
			urls: []string{
				"https://www.apple.com/",
				"https://www.apple.com/iphone/",
				"https://www.apple.com/shop/buy-iphone/iphone6s",
			},
		},
		{
			name:   "cutoff drops items last visited before it",
			path:   "../../../testdata/safari-history-visits.sqlite",
			oldest: time.Date(2024, time.January, 1, 0, 0, 0, 0, time.UTC),
			urls: []string{
				"https://www.apple.com/",
				"https://www.apple.com/iphone/",
			},
		},
		{
			name:   "newest visit decides, not the oldest",
			path:   "../../../testdata/safari-history-visits.sqlite",
			oldest: time.Date(2024, time.May, 20, 0, 0, 0, 0, time.UTC),
			urls:   []string{"https://www.apple.com/iphone/"},
		},
		{
			name:   "cutoff after every visit",
			path:   "../../../testdata/safari-history-visits.sqlite",
			oldest: time.Date(2025, time.January, 1, 0, 0, 0, 0, time.UTC),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			prev := oldestBrowserHistoryItemDate
			oldestBrowserHistoryItemDate = tc.oldest
			t.Cleanup(func() { oldestBrowserHistoryItemDate = prev })

			db, err := sqlite3.Open(tc.path)
			if err != nil {
				t.Fatalf("%s - err=%v", tc.path, err)
			}
			urls, _, err := getSafariUrls(db)
			if err != nil {
				t.Fatalf("store %s, err=%v", tc.path, err)
			}
			var got []string
			for _, u := range urls {
				got = append(got, u.String())
			}
			sort.Strings(got)
			if !slices.Equal(got, tc.urls) {
				t.Fatalf("got %v, want %v", got, tc.urls)
			}
		})
	}
}
