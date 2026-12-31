// Copyright 2026 Adam Shannon
//
// SPDX-License-Identifier: GPL-3.0-only
//
// Licensed under the GNU General Public License v3.0 only (GPL-3.0-only).
// You may obtain a copy of the License at
//
//     https://www.gnu.org/licenses/gpl-3.0.html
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

// The Chef and Puppet examples for allowlist --check live in docs/usage-allowlist.md
// between HTML comment markers. These tests run the documented logic with a
// stub trustprune whose --check exits with a scripted series of statuses.

// docsSnippet returns the fenced code between the named markers in docs/usage-allowlist.md.
func docsSnippet(t *testing.T, name string) string {
	t.Helper()
	doc, err := os.ReadFile(filepath.Join("docs", "usage-allowlist.md"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(doc)
	start := "<!-- " + name + ":start -->\n"
	end := "<!-- " + name + ":end -->"
	i := strings.Index(text, start)
	j := strings.Index(text, end)
	if i < 0 || j < i {
		t.Fatalf("docs/usage-allowlist.md has no %s markers", name)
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
	name     string
	statuses []int
	wantFail bool
	wantRuns int // applies
	wantCmd  bool
}

// The stub returns the next status for each --check call. Only the first
// status may decide the run: the later ones are what a second check would
// return, and they must not change the outcome.
var automationCases = []automationCase{
	{"guard 0 skips command", []int{0, 3}, false, 0, false},
	{"guard 3 applies", []int{3, 1}, false, 1, true},
	{"guard 3 then clean still applies", []int{3, 0}, false, 1, true},
	{"guard 1 fails", []int{1, 1}, true, 0, true},
	{"guard 1 then drift fails", []int{1, 3}, true, 0, true},
	{"guard 1 then clean fails", []int{1, 0}, true, 0, true},
	{"guard 2 fails", []int{2, 2}, true, 0, true},
	{"guard 2 then drift fails", []int{2, 3}, true, 0, true},
	{"guard 2 then clean fails", []int{2, 0}, true, 0, true},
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
			return b.String()
		}
		b.WriteByte(c)
	}
	t.Fatalf("unterminated string after %s:\n%s", key, snippet)
	return ""
}

const docsStateDir = "/var/lib/trustprune"

// guardedCommands returns the guard and command shell strings of a documented
// Chef or Puppet snippet, with the trustprune path and the status directory
// moved to places the test controls.
func guardedCommands(t *testing.T, tool, stateDir string) (guard, command string) {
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
	for _, s := range []*string{&guard, &command} {
		if !strings.Contains(*s, docsStateDir+"/") {
			t.Fatalf("%s script does not use %s:\n%s", tool, docsStateDir, *s)
		}
		*s = strings.ReplaceAll(*s, "/usr/local/bin/trustprune", "trustprune")
		*s = strings.ReplaceAll(*s, docsStateDir, stateDir)
	}
	return guard, command
}

// runGuarded runs the guard and, when it exits nonzero, the command, as
// Chef's not_if and Puppet's unless do. It returns whether the command ran
// and whether the run failed.
func runGuarded(t *testing.T, env []string, guard, command string) (cmdRan, failed bool) {
	t.Helper()
	run := func(script string) bool {
		c := exec.Command("sh", "-c", script)
		c.Env = env
		return c.Run() != nil
	}
	if !run(guard) {
		return false, false
	}
	return true, run(command)
}

func TestAllowlistCheckAutomation__guardedCommand(t *testing.T) {
	requirePOSIXShell(t)
	for _, tool := range []string{"chef", "puppet"} {
		for _, tc := range automationCases {
			t.Run(tool+"/"+tc.name, func(t *testing.T) {
				dir := t.TempDir()
				stateDir := filepath.Join(t.TempDir(), "trustprune")
				guard, command := guardedCommands(t, tool, stateDir)
				stubTrustprune(t, dir, tc.statuses...)
				env := append(os.Environ(), "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"))
				cmdRan, failed := runGuarded(t, env, guard, command)
				if failed != tc.wantFail {
					t.Errorf("failed=%v, want %v", failed, tc.wantFail)
				}
				if cmdRan != tc.wantCmd {
					t.Errorf("command ran=%v, want %v", cmdRan, tc.wantCmd)
				}
				if got := countLines(dir, "applies"); got != tc.wantRuns {
					t.Errorf("apply ran %d times, want %d", got, tc.wantRuns)
				}
				if got := countLines(dir, "checks"); got != 1 {
					t.Errorf("--check ran %d times, want exactly 1", got)
				}
			})
		}

		t.Run(tool+"/missing status file fails", func(t *testing.T) {
			dir := t.TempDir()
			_, command := guardedCommands(t, tool, filepath.Join(t.TempDir(), "trustprune"))
			stubTrustprune(t, dir, 3)
			c := exec.Command("sh", "-c", command)
			c.Env = append(os.Environ(), "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"))
			if err := c.Run(); err == nil {
				t.Error("command succeeded without a recorded status")
			}
			if got := countLines(dir, "applies"); got != 0 {
				t.Errorf("apply ran %d times, want 0", got)
			}
		})

		t.Run(tool+"/stale status is not reused", func(t *testing.T) {
			dir := t.TempDir()
			stateDir := filepath.Join(t.TempDir(), "trustprune")
			guard, command := guardedCommands(t, tool, stateDir)
			env := append(os.Environ(), "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"))
			// An earlier run recorded drift.
			stubTrustprune(t, dir, 3)
			if _, failed := runGuarded(t, env, guard, command); failed {
				t.Fatal("first run failed")
			}
			// The next check fails, and the guard cannot record that
			// because the status directory is not writable.
			if err := os.Chmod(stateDir, 0o500); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(stateDir, 0o700) })
			if os.Geteuid() == 0 {
				t.Skip("root can write a read-only directory")
			}
			stubTrustprune(t, dir, 1)
			if _, failed := runGuarded(t, env, guard, command); !failed {
				t.Error("run succeeded, want failure")
			}
			if got := countLines(dir, "applies"); got != 1 {
				t.Errorf("apply ran %d times in total, want only the first run's", got)
			}
		})

		// An interrupted run left a recorded 3, and the status directory
		// and the status file then became read-only, so the guard can
		// neither remove nor empty the file. The command must not apply
		// from that stale status.
		for _, check := range []int{0, 3} {
			t.Run(fmt.Sprintf("%s/stale 3 in read-only dir, guard check %d", tool, check), func(t *testing.T) {
				if os.Geteuid() == 0 {
					t.Skip("root ignores read-only modes")
				}
				dir := t.TempDir()
				stateDir := filepath.Join(t.TempDir(), "trustprune")
				if err := os.Mkdir(stateDir, 0o755); err != nil {
					t.Fatal(err)
				}
				state := filepath.Join(stateDir, "allowlist-check.status")
				if err := os.WriteFile(state, []byte("3\n"), 0o444); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(stateDir, 0o555); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					_ = os.Chmod(stateDir, 0o700)
					_ = os.Chmod(state, 0o600)
				})
				guard, command := guardedCommands(t, tool, stateDir)
				stubTrustprune(t, dir, check)
				env := append(os.Environ(), "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"))
				cmdRan, failed := runGuarded(t, env, guard, command)
				if cmdRan && !failed {
					t.Error("command ran and succeeded, want failure")
				}
				if got := countLines(dir, "applies"); got != 0 {
					t.Errorf("apply ran %d times, want 0", got)
				}
			})
		}
	}
}
