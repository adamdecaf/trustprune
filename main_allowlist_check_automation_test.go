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
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// The Chef and Puppet examples for allowlist --check live in docs/usage.md
// between HTML comment markers. These tests run the documented logic with a
// stub trustprune whose --check exits with a scripted series of statuses.

// docsSnippet returns the fenced code between the named markers in docs/usage.md.
func docsSnippet(t *testing.T, name string) string {
	t.Helper()
	doc, err := os.ReadFile(filepath.Join("docs", "usage.md"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(doc)
	start := "<!-- " + name + ":start -->\n"
	end := "<!-- " + name + ":end -->"
	i := strings.Index(text, start)
	j := strings.Index(text, end)
	if i < 0 || j < i {
		t.Fatalf("docs/usage.md has no %s markers", name)
	}
	block := text[i+len(start) : j]
	lines := strings.Split(strings.TrimSpace(block), "\n")
	if len(lines) < 3 || !strings.HasPrefix(lines[0], "```") || lines[len(lines)-1] != "```" {
		t.Fatalf("%s block is not a fenced code block:\n%s", name, block)
	}
	return strings.Join(lines[1:len(lines)-1], "\n") + "\n"
}

// stubTrustprune writes a trustprune stub into dir. Each --check call appends a
// line to checks and exits with the next status in checkStatuses, repeating the
// last one. Any other call appends a line to applies and exits 0.
func stubTrustprune(t *testing.T, dir string, checkStatuses ...int) {
	t.Helper()
	var statuses []string
	for _, s := range checkStatuses {
		statuses = append(statuses, strconv.Itoa(s))
	}
	script := fmt.Sprintf(`#!/bin/sh
dir=%q
for arg in "$@"; do
  if [ "$arg" = "--check" ]; then
    n=$(cat "$dir/checks" 2>/dev/null | wc -l)
    echo check >> "$dir/checks"
    set -- %s
    i=1
    last=0
    for s in "$@"; do
      last=$s
      if [ "$i" -gt "$n" ]; then exit "$s"; fi
      i=$((i + 1))
    done
    exit "$last"
  fi
done
echo apply >> "$dir/applies"
exit 0
`, dir, strings.Join(statuses, " "))
	if err := os.WriteFile(filepath.Join(dir, "trustprune"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
}

func countLines(dir, name string) int {
	b, err := os.ReadFile(filepath.Join(dir, name)) //nolint:gosec // G304: path is inside the test temp dir
	if err != nil {
		return 0
	}
	return len(strings.Fields(string(b)))
}

type automationCase struct {
	name        string
	statuses    []int
	wantFail    bool
	wantRuns    int // applies
	wantChecks  int
	wantCmdRuns bool
}

// The stub returns the next status for each --check call: the guard first,
// then the command.
var automationCases = []automationCase{
	{"clean guard skips command", []int{0}, false, 0, 1, false},
	{"drift then drift applies", []int{3, 3}, false, 1, 2, true},
	{"drift then error fails", []int{3, 1}, true, 0, 2, true},
	{"error then error fails", []int{1, 1}, true, 0, 2, true},
	{"usage error then usage error fails", []int{2, 2}, true, 0, 2, true},
	{"drift then clean is a no-op", []int{3, 0}, false, 0, 2, true},
}

func requirePOSIXShell(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("needs a POSIX shell")
	}
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("sh not found")
	}
}

// quotedAfter returns the string literal that follows key in snippet, with
// the escapes of its quote style undone.
func quotedAfter(t *testing.T, snippet, key string, quote byte) string {
	t.Helper()
	i := strings.Index(snippet, key)
	if i < 0 {
		t.Fatalf("snippet has no %s:\n%s", key, snippet)
	}
	rest := snippet[i+len(key):]
	var b strings.Builder
	for j := 0; j < len(rest); j++ {
		c := rest[j]
		if c == '\\' && j+1 < len(rest) {
			n := rest[j+1]
			if quote == '\'' {
				// Puppet single-quoted strings only escape \' and \\.
				if n == '\'' || n == '\\' {
					b.WriteByte(n)
					j++
					continue
				}
			} else if n == '"' || n == '\\' {
				b.WriteByte(n)
				j++
				continue
			}
		}
		if c == quote {
			return strings.ReplaceAll(b.String(), "/usr/local/bin/trustprune", "trustprune")
		}
		b.WriteByte(c)
	}
	t.Fatalf("unterminated string after %s:\n%s", key, snippet)
	return ""
}

// guardedCommands returns the guard and command shell strings of a documented
// Chef or Puppet snippet.
func guardedCommands(t *testing.T, tool string) (guard, command string) {
	t.Helper()
	snippet := docsSnippet(t, tool+"-allowlist-check")
	switch tool {
	case "chef":
		guard = quotedAfter(t, snippet, `not_if "`, '"')
		command = quotedAfter(t, snippet, `command "`, '"')
	case "puppet":
		guard = quotedAfter(t, snippet, `unless  => '`, '\'')
		command = quotedAfter(t, snippet, `command => '`, '\'')
		if !strings.Contains(snippet, "returns => 0") {
			t.Fatalf("puppet exec does not use returns => 0:\n%s", snippet)
		}
	}
	return guard, command
}

func TestAllowlistCheckAutomation__guardedCommand(t *testing.T) {
	requirePOSIXShell(t)
	for _, tool := range []string{"chef", "puppet"} {
		guard, command := guardedCommands(t, tool)
		for _, tc := range automationCases {
			t.Run(tool+"/"+tc.name, func(t *testing.T) {
				dir := t.TempDir()
				stubTrustprune(t, dir, tc.statuses...)
				env := append(os.Environ(), "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"))
				run := func(script string) (string, bool) {
					c := exec.Command("sh", "-c", script)
					c.Env = env
					out, err := c.CombinedOutput()
					return string(out), err != nil
				}
				// not_if and unless skip the command only when the guard exits 0.
				_, guardFailed := run(guard)
				failed, cmdRan := false, false
				if guardFailed {
					cmdRan = true
					_, failed = run(command)
				}
				if failed != tc.wantFail {
					t.Errorf("failed=%v, want %v", failed, tc.wantFail)
				}
				if cmdRan != tc.wantCmdRuns {
					t.Errorf("command ran=%v, want %v", cmdRan, tc.wantCmdRuns)
				}
				if got := countLines(dir, "applies"); got != tc.wantRuns {
					t.Errorf("apply ran %d times, want %d", got, tc.wantRuns)
				}
				if got := countLines(dir, "checks"); got != tc.wantChecks {
					t.Errorf("--check ran %d times, want %d", got, tc.wantChecks)
				}
			})
		}
	}
}
