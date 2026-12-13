// Copyright 2018 Adam Shannon
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package gen

import (
	"fmt"
	"strings"
	"sync"
)

// skipOrder is the order reasons are listed in a summary.
var skipOrder = []failClass{failResolve, failUnreachable, failUntrusted, failTLS}

// SkippedHosts counts the hosts a scan left out because their certificate
// chain could not be read, by reason. It does not need --stats. A nil
// *SkippedHosts counts nothing.
type SkippedHosts struct {
	mu       sync.Mutex
	total    int
	byReason map[failClass]int
}

func (s *SkippedHosts) note(class failClass) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.byReason == nil {
		s.byReason = make(map[failClass]int)
	}
	s.byReason[class]++
	s.total++
}

// Total is how many hosts were skipped.
func (s *SkippedHosts) Total() int {
	if s == nil {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.total
}

// Summary lists the skipped hosts by reason in a fixed order, for example
// "does not resolve 2, certificate not trusted 1". It is empty when no host
// was skipped.
func (s *SkippedHosts) Summary() string {
	if s == nil {
		return ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var parts []string
	for _, class := range skipOrder {
		if n := s.byReason[class]; n > 0 {
			parts = append(parts, fmt.Sprintf("%s %d", class, n))
		}
	}
	return strings.Join(parts, ", ")
}

// String is "skipped N host(s): <reason counts>", or empty when no host was
// skipped.
func (s *SkippedHosts) String() string {
	n := s.Total()
	if n == 0 {
		return ""
	}
	noun := "hosts"
	if n == 1 {
		noun = "host"
	}
	return fmt.Sprintf("skipped %d %s: %s", n, noun, s.Summary())
}
