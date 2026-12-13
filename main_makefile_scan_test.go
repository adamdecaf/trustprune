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

package main

import (
	"os"
	"strings"
	"testing"
)

// TestMakefileNeverScansByDefault keeps the network scans out of the targets
// that CI and make generate run. web-allowlist and top1m-allowlist dial
// thousands of hosts and must be invoked by name.
func TestMakefileNeverScansByDefault(t *testing.T) {
	body, err := os.ReadFile("makefile")
	if err != nil {
		t.Fatal(err)
	}
	guarded := map[string]bool{
		"build": true, "check": true, "test": true, "dist": true, "lint": true,
		"coverage-floor": true, "generate": true, "allowlists": true, "denylists": true,
	}
	scans := []string{"web-allowlist", "top1m-allowlist", "web_allowlist_gen"}
	var current string
	seen := map[string]bool{}
	for _, line := range strings.Split(string(body), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !strings.HasPrefix(line, "\t") && !strings.HasPrefix(line, " ") {
			current = ""
			head, _, ok := strings.Cut(line, ":")
			if ok && !strings.ContainsAny(head, " =?+") && guarded[head] {
				current = head
				seen[head] = true
			}
		}
		if current == "" {
			continue
		}
		for _, scan := range scans {
			if strings.Contains(line, scan) {
				t.Errorf("makefile target %q mentions %q: %q", current, scan, line)
			}
		}
	}
	for _, name := range []string{"check", "test", "generate", "allowlists"} {
		if !seen[name] {
			t.Errorf("makefile target %q not found; update this test if it was renamed", name)
		}
	}
	if !strings.Contains(string(body), "\ntop1m-allowlist:") {
		t.Error("makefile has no top1m-allowlist target")
	}
}
