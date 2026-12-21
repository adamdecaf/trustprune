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
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestHelpCommandCLI covers "trustprune help <command>" and "h <command>".
func TestHelpCommandCLI(t *testing.T) {
	bin := cliBinary(t)
	home := t.TempDir()

	root := runCLI(t, bin, home, "--help")
	if root.code != 0 {
		t.Fatalf("--help code=%d stderr=%s", root.code, root.stderr)
	}
	listHelp := runCLI(t, bin, home, "list", "--help")
	if listHelp.code != 0 {
		t.Fatalf("list --help code=%d stderr=%s", listHelp.code, listHelp.stderr)
	}

	for _, args := range [][]string{{"help"}, {"h"}} {
		res := runCLI(t, bin, home, args...)
		if res.code != 0 || res.stdout != root.stdout || res.stderr != "" {
			t.Errorf("%v: code=%d stdout matches root help=%v stderr=%q", args, res.code, res.stdout == root.stdout, res.stderr)
		}
	}

	helpHelp := runCLI(t, bin, home, "help", "--help")
	for _, args := range [][]string{{"help", "--help"}, {"help", "-h"}, {"h", "--help"}, {"help", "help"}} {
		res := runCLI(t, bin, home, args...)
		if res.code != 0 || res.stderr != "" || !strings.HasPrefix(res.stdout, "NAME:") || !strings.Contains(res.stdout, "trustprune help - ") {
			t.Errorf("%v: code=%d stdout=%q stderr=%q", args, res.code, res.stdout, res.stderr)
		}
		if args[len(args)-1] != "help" && res.stdout != helpHelp.stdout {
			t.Errorf("%v: differs from help --help", args)
		}
	}

	for _, args := range [][]string{
		{"help", "list"},
		{"h", "list"},
		{"help", "LIST"},
		{"help", "gen-allowlist"},
		{"--root", home, "help", "list"},
	} {
		res := runCLI(t, bin, home, args...)
		if res.code != 0 || res.stderr != "" {
			t.Errorf("%v: code=%d stderr=%q", args, res.code, res.stderr)
		}
		want := listHelp.stdout
		if args[len(args)-1] == "gen-allowlist" {
			want = runCLI(t, bin, home, "gen-allowlist", "--help").stdout
		}
		if args[len(args)-1] == "help" {
			want = runCLI(t, bin, home, "help", "--help").stdout
		}
		if res.stdout != want {
			t.Errorf("%v: stdout does not match the command's --help\ngot:\n%s\nwant:\n%s", args, res.stdout, want)
		}
	}

	for _, tc := range []struct {
		args []string
		msg  string
	}{
		{[]string{"help", "nope"}, `unknown command "nope"`},
		{[]string{"h", "nope"}, `unknown command "nope"`},
		{[]string{"help", "list", "extra"}, "unexpected argument(s): extra"},
		{[]string{"help", "--bogus"}, "unknown flag --bogus"},
	} {
		res := runCLI(t, bin, home, tc.args...)
		assertUsageError(t, res, tc.msg)
		if !strings.Contains(res.stderr, "run 'trustprune --help' for usage") {
			t.Errorf("%v: hint should point at trustprune --help: %q", tc.args, res.stderr)
		}
		if strings.Contains(res.stderr, "help --help") {
			t.Errorf("%v: hint points at the broken help --help: %q", tc.args, res.stderr)
		}
	}
}

// assertNoTempLeftovers fails when dir holds a .trustprune-* staging file.
func assertNoTempLeftovers(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".trustprune-") {
			t.Errorf("temporary file left in %s: %s", dir, e.Name())
		}
	}
}

// matchingAllowlist writes an allowlist that keeps every certificate in store.
func matchingAllowlist(t *testing.T, bin, home, store string) string {
	t.Helper()
	res := runCLI(t, bin, home, "list", "--app", "certifi", "--store", store, "--format", "json")
	if res.code != 0 {
		t.Fatalf("list json code=%d stderr=%s", res.code, res.stderr)
	}
	var certs []struct {
		SHA256 string `json:"sha256"`
	}
	if err := json.Unmarshal([]byte(res.stdout), &certs); err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	b.WriteString("fingerprints:\n")
	for _, c := range certs {
		b.WriteString("  - \"" + c.SHA256 + "\"\n")
	}
	path := filepath.Join(t.TempDir(), "allowlist.yaml")
	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestOutWriteErrorsNameDestination covers --out write failures: the error
// names the --out path, never a staging file, and an existing directory is
// rejected.
func TestOutWriteErrorsNameDestination(t *testing.T) {
	bin := cliBinary(t)
	home := t.TempDir()
	dir := t.TempDir()
	lots, err := filepath.Abs(filepath.Join("testdata", "lots.crt"))
	if err != nil {
		t.Fatal(err)
	}
	urls, err := filepath.Abs(filepath.Join("testdata", "file-with-urls"))
	if err != nil {
		t.Fatal(err)
	}
	allow := matchingAllowlist(t, bin, home, lots)
	missing := filepath.Join(dir, "missing", "out.txt")
	existingDir := filepath.Join(dir, "adir")
	if err := os.Mkdir(existingDir, 0o755); err != nil {
		t.Fatal(err)
	}

	type outCase struct {
		name string
		args func(out string) []string
		// tool is an executable the case needs, or "" when it needs none.
		tool string
	}
	cases := []outCase{
		{"list", func(out string) []string {
			return []string{"list", "--file", lots, "--format", "json", "--out", out}
		}, ""},
		{"create pem", func(out string) []string {
			return []string{"create", "--app", "certifi", "--store", lots, "--file", allow, "--out", out}
		}, ""},
		{"create mobileconfig", func(out string) []string {
			return []string{"create", "--app", "certifi", "--store", lots, "--file", allow, "--format", "mobileconfig", "--out", out}
		}, ""},
		{"create jks", func(out string) []string {
			return []string{"create", "--app", "certifi", "--store", lots, "--file", allow, "--format", "jks", "--out", out}
		}, "keytool"},
		// Both gen-allowlist destination errors are reported before any
		// scanning, so this case needs no network and runs no baseline write.
		{"gen-allowlist", func(out string) []string {
			return []string{"gen-allowlist", "--from", "file", "--file", urls, "--out", out}
		}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.tool != "" {
				if _, err := exec.LookPath(tc.tool); err != nil {
					t.Skipf("%s not on PATH", tc.tool)
				}
			}
			if tc.name != "gen-allowlist" {
				if ok := runCLI(t, bin, home, tc.args(filepath.Join(t.TempDir(), "ok"))...); ok.code != 0 {
					t.Fatalf("baseline write failed: code=%d stderr=%s", ok.code, ok.stderr)
				}
			}
			res := runCLI(t, bin, home, tc.args(missing)...)
			// gen-allowlist may print skipped-host lines before the error.
			if res.code != 1 || !strings.Contains(res.stderr, "ERROR: cannot write "+missing+": ") {
				t.Errorf("missing parent: code=%d stdout=%q stderr=%q", res.code, res.stdout, res.stderr)
			}
			if strings.Contains(res.stderr, ".trustprune-") {
				t.Errorf("error exposes a staging file: %q", res.stderr)
			}

			res = runCLI(t, bin, home, tc.args(existingDir)...)
			if res.code != 1 || !strings.Contains(res.stderr, "ERROR: cannot write ") || !strings.Contains(res.stderr, "is a directory") {
				t.Errorf("existing directory: code=%d stdout=%q stderr=%q", res.code, res.stdout, res.stderr)
			}
			if !strings.Contains(res.stderr, "adir") {
				t.Errorf("directory error should name the --out path: %q", res.stderr)
			}
			if strings.Contains(res.stderr, ".trustprune-") {
				t.Errorf("error exposes a staging file: %q", res.stderr)
			}
			assertNoTempLeftovers(t, dir)
			if st, err := os.Stat(existingDir); err != nil || !st.IsDir() {
				t.Errorf("existing directory was replaced: %v", err)
			}
		})
	}
}

// TestBackupDryRunPrintsResolvedDestination checks that backup --dry-run
// names the resolved backup directory, as a real backup does.
func TestBackupDryRunPrintsResolvedDestination(t *testing.T) {
	bin := cliBinary(t)
	home := t.TempDir()
	lots, err := filepath.Abs(filepath.Join("testdata", "lots.crt"))
	if err != nil {
		t.Fatal(err)
	}
	parent := filepath.Join(home, ".trustprune")
	if runtime.GOOS == "darwin" {
		parent = filepath.Join(home, "Library", "trustprune")
	}
	want := filepath.Join(parent, "certifi")

	res := runCLI(t, bin, home, "backup", "--app", "certifi", "--store", lots, "--dry-run")
	if res.code != 0 {
		t.Fatalf("dry-run code=%d stderr=%s", res.code, res.stderr)
	}
	out := res.stdout + res.stderr
	if strings.Contains(out, "$HOME") || strings.Contains(out, "~/Library") {
		t.Errorf("dry-run prints an unresolved home: %q", out)
	}
	// Windows accepts either separator, and TEMP may be an 8.3 short name.
	resolvedHome, err := filepath.EvalSymlinks(home)
	if err != nil {
		t.Fatal(err)
	}
	norm := strings.ToLower(filepath.ToSlash(out))
	hasWant := strings.Contains(filepath.ToSlash(out), filepath.ToSlash(want)) ||
		strings.Contains(filepath.ToSlash(out), filepath.ToSlash(filepath.Join(resolvedHome, filepath.Base(parent), "certifi"))) ||
		(runtime.GOOS == "windows" && strings.Contains(norm, strings.ToLower(filepath.ToSlash(filepath.Join(filepath.Base(home), ".trustprune", "certifi")))))
	if !hasWant {
		t.Errorf("dry-run missing resolved backup dir %s: %q", want, out)
	}
	if _, err := os.Stat(parent); err == nil {
		t.Errorf("dry-run created %s", parent)
	}

	real := runCLI(t, bin, home, "backup", "--app", "certifi", "--store", lots)
	if real.code != 0 {
		t.Fatalf("backup code=%d stderr=%s", real.code, real.stderr)
	}
	if !strings.Contains(real.stdout+real.stderr, want) {
		t.Errorf("real backup missing %s: %q", want, real.stdout+real.stderr)
	}
}

// TestListEmptyStoreNamesPath checks that listing an empty store names the
// store path, as list --file does for an empty file.
func TestListEmptyStoreNamesPath(t *testing.T) {
	bin := cliBinary(t)
	home := t.TempDir()
	empty := filepath.Join(t.TempDir(), "empty.pem")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"list", "--app", "certifi", "--store", empty},
		{"list", "--app", "openssl", "--bundle", empty},
		{"list", "--app", "certifi", "--store", empty, "--format", "json"},
		{"list", "--app", "certifi", "--store", empty, "--format", "observatory"},
		{"list", "--file", empty},
	} {
		res := runCLI(t, bin, home, args...)
		assertRuntimeError(t, res, "ERROR: no certificates in ")
		// The store reports its own path, which on macOS resolves /var to
		// /private/var and on Windows may expand an 8.3 short name.
		if !strings.Contains(res.stderr, "empty.pem") || strings.Contains(res.stderr, "no certificates to display") {
			t.Errorf("%v: stderr=%q", args, res.stderr)
		}
	}
	// --count still prints 0 for an empty store.
	res := runCLI(t, bin, home, "list", "--app", "certifi", "--store", empty, "--count")
	if res.code != 0 || strings.TrimSpace(res.stdout) != "0" {
		t.Errorf("count: code=%d stdout=%q stderr=%q", res.code, res.stdout, res.stderr)
	}
}

// TestUnknownFormatAndUIAreUsageErrors checks apps --format and list --ui.
func TestUnknownFormatAndUIAreUsageErrors(t *testing.T) {
	bin := cliBinary(t)
	home := t.TempDir()
	lots := filepath.Join("testdata", "lots.crt")

	res := runCLI(t, bin, home, "apps", "--format", "nope")
	assertUsageError(t, res, `unknown format "nope" (formats: json, short)`)
	if !strings.Contains(res.stderr, "trustprune apps --help") {
		t.Errorf("apps hint: %q", res.stderr)
	}
	for _, f := range []string{"json", "short", "JSON"} {
		if res := runCLI(t, bin, home, "apps", "--format", f); res.code != 0 {
			t.Errorf("apps --format %s: code=%d stderr=%s", f, res.code, res.stderr)
		}
	}

	res = runCLI(t, bin, home, "list", "--file", lots, "--ui", "nope")
	assertUsageError(t, res, `unknown ui "nope" (uis: cli, web)`)
	if !strings.Contains(res.stderr, "trustprune list --help") {
		t.Errorf("list hint: %q", res.stderr)
	}
	res = runCLI(t, bin, home, "list", "--file", lots, "--ui", "")
	assertUsageError(t, res, `unknown ui "" (uis: cli, web)`)

	// --count ignores --ui, so an unknown --ui is not checked there.
	res = runCLI(t, bin, home, "list", "--file", lots, "--ui", "nope", "--count")
	if res.code != 0 {
		t.Errorf("--count --ui nope: code=%d stderr=%s", res.code, res.stderr)
	}
	if res := runCLI(t, bin, home, "list", "--file", lots, "--ui", "CLI"); res.code != 0 {
		t.Errorf("--ui CLI: code=%d stderr=%s", res.code, res.stderr)
	}
}
