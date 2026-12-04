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
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// On macOS and Windows --app chrome is the built-in Chrome Root Store: it
// lists, and every command that would change a store refuses. Other
// systems keep the NSS database, which is covered by the distro suites.
func TestCLIChromeRootStore(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "windows" {
		t.Skip("--app chrome is the Chrome Root Store on macOS and Windows only")
	}
	bin := cliBinary(t)
	home := t.TempDir()

	// #nosec G304 -- fixed path in this repository
	pem, err := os.ReadFile(filepath.Join("pkg", "store", "chrome_root_store.pem"))
	if err != nil {
		t.Fatal(err)
	}
	want := bytes.Count(pem, []byte("-----BEGIN CERTIFICATE-----"))
	if want < 50 {
		t.Fatalf("snapshot has %d certificates", want)
	}

	t.Run("list", func(t *testing.T) {
		res := runCLI(t, bin, home, "list", "--app", "chrome", "--count")
		if res.code != 0 || strings.TrimSpace(res.stdout) != fmt.Sprint(want) {
			t.Fatalf("code=%d want count %d\nstdout=%s\nstderr=%s", res.code, want, res.stdout, res.stderr)
		}
	})

	t.Run("apps", func(t *testing.T) {
		res := runCLI(t, bin, home, "apps")
		var row string
		for _, line := range strings.Split(res.stdout, "\n") {
			if strings.HasPrefix(line, "chrome") {
				row = line
			}
		}
		if res.code != 0 || !strings.Contains(row, "list only") || !strings.Contains(row, "Chrome Root Store") {
			t.Fatalf("code=%d chrome row %q\nstdout=%s", res.code, row, res.stdout)
		}
	})

	allowlistFile := filepath.Join(t.TempDir(), "allowlist.json")
	if err := os.WriteFile(allowlistFile, []byte(`{"Fingerprints":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	lots := filepath.Join("testdata", "lots.crt")
	// apps keeps a cache under HOME, so the refusals get a home of their own.
	refuseHome := t.TempDir()
	for _, args := range [][]string{
		{"add", "--app", "chrome", "--file", lots},
		{"add", "--app", "chrome", "--file", lots, "--dry-run"},
		{"backup", "--app", "chrome"},
		{"backup", "--app", "chrome", "--dry-run"},
		{"restore", "--app", "chrome"},
		{"allowlist", "--app", "chrome", "--file", allowlistFile},
		{"allowlist", "--app", "chrome", "--file", allowlistFile, "--dry-run"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			res := runCLI(t, bin, refuseHome, args...)
			if res.code != 1 || !strings.Contains(res.stderr, "Chrome Root Store") || !strings.Contains(res.stderr, "read-only") {
				t.Fatalf("code=%d, want exit 1 naming the read-only Chrome Root Store\nstdout=%s\nstderr=%s", res.code, res.stdout, res.stderr)
			}
		})
	}

	// Nothing was written to the home directory by any of the above.
	entries, err := os.ReadDir(refuseHome)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		t.Errorf("unexpected %s in HOME", e.Name())
	}
}
