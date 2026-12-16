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
	name     string
	statuses []int
	wantFail bool
	wantRuns int // applies
}

var automationCases = []automationCase{
	{"clean", []int{0}, false, 0},
	{"drift", []int{3}, false, 1},
	{"runtime error", []int{1}, true, 0},
	{"usage error", []int{2}, true, 0},
	{"drift then error", []int{3, 1}, false, 1},
	{"clean then error", []int{0, 1}, false, 0},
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

// puppetCommand returns the shell command a Puppet exec runs for the documented
// snippet: the single-quoted command string with Puppet's \' turned into '.
func puppetCommand(t *testing.T, snippet string) string {
	t.Helper()
	const key = "command => '"
	i := strings.Index(snippet, key)
	if i < 0 {
		t.Fatalf("puppet snippet has no %s:\n%s", key, snippet)
	}
	rest := snippet[i+len(key):]
	j := strings.Index(rest, "',\n")
	if j < 0 {
		t.Fatalf("puppet command string is not closed:\n%s", snippet)
	}
	cmd := strings.ReplaceAll(rest[:j], `\'`, `'`)
	if !strings.Contains(snippet, "returns => 0") {
		t.Fatalf("puppet exec does not use returns => 0:\n%s", snippet)
	}
	return strings.ReplaceAll(cmd, "/usr/local/bin/trustprune", "trustprune")
}

func TestAllowlistCheckAutomation__puppetScript(t *testing.T) {
	requirePOSIXShell(t)
	cmd := puppetCommand(t, docsSnippet(t, "puppet-allowlist-check"))
	for _, tc := range automationCases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			stubTrustprune(t, dir, tc.statuses...)
			c := exec.Command("sh", "-c", cmd)
			c.Env = append(os.Environ(), "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"))
			out, err := c.CombinedOutput()
			failed := err != nil
			if failed != tc.wantFail {
				t.Errorf("failed=%v, want %v (output %q)", failed, tc.wantFail, out)
			}
			if got := countLines(dir, "applies"); got != tc.wantRuns {
				t.Errorf("apply ran %d times, want %d", got, tc.wantRuns)
			}
			if got := countLines(dir, "checks"); got != 1 {
				t.Errorf("--check ran %d times, want 1", got)
			}
		})
	}
}

// chefDriver runs the documented Chef snippet with small stand-ins for the
// ruby_block and execute resources, shell_out, and node.run_state.
const chefDriver = `
require "open3"
$resources = []
$run_state = {}
Ctx = Struct.new(:r) do
  def block(&b); r[:block] = b; end
  def command(c); r[:command] = c; end
  def only_if(&b); r[:only_if] = b; end
end
def ruby_block(name, &b); r = {kind: :ruby_block}; Ctx.new(r).instance_eval(&b); $resources << r; end
def execute(name, &b); r = {kind: :execute}; Ctx.new(r).instance_eval(&b); $resources << r; end
def shell_out(*args)
  out, err, st = Open3.capture3(*args)
  Struct.new(:exitstatus).new(st.exitstatus)
end
def node; Struct.new(:run_state).new($run_state); end
eval(File.read(ARGV[0]))
failed = false
applied = false
begin
  $resources.each do |r|
    case r[:kind]
    when :ruby_block
      r[:block].call
    when :execute
      next if r[:only_if] && !r[:only_if].call
      system(r[:command])
      applied = true
    end
  end
rescue RuntimeError
  failed = true
end
puts "failed=#{failed} applied=#{applied}"
`

func TestAllowlistCheckAutomation__chefSnippet(t *testing.T) {
	requirePOSIXShell(t)
	ruby, err := exec.LookPath("ruby")
	if err != nil {
		t.Skip("ruby not found")
	}
	snippet := docsSnippet(t, "chef-allowlist-check")
	for _, tc := range automationCases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			stubTrustprune(t, dir, tc.statuses...)
			snip := filepath.Join(dir, "snippet.rb")
			driver := filepath.Join(dir, "driver.rb")
			if err := os.WriteFile(snip, []byte(snippet), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(driver, []byte(chefDriver), 0o644); err != nil {
				t.Fatal(err)
			}
			c := exec.Command(ruby, driver, snip)
			c.Env = append(os.Environ(), "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"))
			out, err := c.CombinedOutput()
			if err != nil {
				t.Fatalf("driver failed: %v\n%s", err, out)
			}
			got := strings.TrimSpace(string(out))
			want := fmt.Sprintf("failed=%v applied=%v", tc.wantFail, tc.wantRuns == 1)
			if got != want {
				t.Errorf("got %q, want %q", got, want)
			}
			if got := countLines(dir, "applies"); got != tc.wantRuns {
				t.Errorf("apply ran %d times, want %d", got, tc.wantRuns)
			}
			if got := countLines(dir, "checks"); got != 1 {
				t.Errorf("--check ran %d times, want 1", got)
			}
		})
	}
}
