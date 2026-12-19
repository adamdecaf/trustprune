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
	"fmt"
	"sort"
	"strings"
	"sync"
)

// HistoryReport is what one browser history reader looked at: the
// --from source, the History files it searched for, the ones it read,
// the ones it found but could not read, and how many URLs it dropped
// because their last visit is older than the 90-day cutoff (or has no
// recorded visit). gen-allowlist uses it to explain an empty --from.
type HistoryReport struct {
	Source   string
	Searched []string
	Read     []string
	Failed   []string
	Dropped  int
}

// HistoryLog collects the reports of the history readers of one
// gen-allowlist run. A nil log records nothing.
type HistoryLog struct {
	mu      sync.Mutex
	reports []HistoryReport
}

// Reports returns the reports recorded so far, in the order the readers
// finished.
func (l *HistoryLog) Reports() []HistoryReport {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	out := append([]HistoryReport(nil), l.reports...)
	sort.SliceStable(out, func(i, j int) bool { return out[i].Source < out[j].Source })
	return out
}

func (l *HistoryLog) add(r HistoryReport) {
	if l == nil {
		return
	}
	l.mu.Lock()
	l.reports = append(l.reports, r)
	l.mu.Unlock()
}

// EmptyHistoryDetails describes the reports of sources that returned no
// URLs, for an error or message about an empty --from. It is empty when
// nothing was recorded. Each source gets one clause:
//
//	chrome: read <files>; dropped N URLs older than 90 days
//	edge: no History file; searched <paths>
func EmptyHistoryDetails(reports []HistoryReport) string {
	var parts []string
	for _, r := range reports {
		parts = append(parts, r.describe())
	}
	return strings.Join(parts, "; ")
}

func (r HistoryReport) describe() string {
	var b strings.Builder
	b.WriteString(r.Source)
	b.WriteString(": ")
	switch {
	case len(r.Read) == 0 && len(r.Failed) == 0:
		b.WriteString("no History file")
		if len(r.Searched) > 0 {
			b.WriteString("; searched ")
			b.WriteString(strings.Join(r.Searched, ", "))
		}
	default:
		if len(r.Read) > 0 {
			b.WriteString("read ")
			b.WriteString(strings.Join(r.Read, ", "))
		} else {
			b.WriteString("could not read ")
			b.WriteString(strings.Join(r.Failed, ", "))
		}
		if len(r.Read) > 0 && len(r.Failed) > 0 {
			b.WriteString("; could not read ")
			b.WriteString(strings.Join(r.Failed, ", "))
		}
		fmt.Fprintf(&b, "; dropped %s older than 90 days", pluralURLs(r.Dropped))
	}
	return b.String()
}

func pluralURLs(n int) string {
	if n == 1 {
		return "1 URL"
	}
	return fmt.Sprintf("%d URLs", n)
}

// historyCounts is the per-record outcome of reading one history table.
type historyCounts struct {
	dropped int
}
