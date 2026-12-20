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
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func setupOfflineRootFixture(t *testing.T) string {
	t.Helper()
	pem, err := os.ReadFile(filepath.Join("testdata", "example.crt"))
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	for _, rel := range []string{
		"etc/ssl/certs/ca-certificates.crt",
		"usr/share/ca-certificates/example.crt",
		"usr/lib/python3/dist-packages/certifi/cacert.pem",
	} {
		full := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, pem, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// captureProcessStdout runs fn with os.Stdout redirected to a pipe and
// returns what was written. list --count and backup messages go to
// os.Stdout directly.
func captureProcessStdout(t *testing.T, fn func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = w
	done := make(chan string)
	go func() {
		var b bytes.Buffer
		_, _ = b.ReadFrom(r)
		done <- b.String()
	}()
	fn()
	os.Stdout = old
	_ = w.Close()
	out := <-done
	_ = r.Close()
	return out
}

// offlineBackupDirs returns the backup directories under home's offline
// roots namespace for store, across all roots.
func offlineBackupDirs(t *testing.T, home, storeName string) []string {
	t.Helper()
	parent := filepath.Join(home, ".trustprune")
	if runtime.GOOS == "darwin" {
		parent = filepath.Join(home, "Library", "trustprune")
	}
	roots, _ := filepath.Glob(filepath.Join(parent, "roots", "*", storeName))
	var out []string
	for _, dir := range roots {
		ents, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range ents {
			if e.IsDir() && strings.HasPrefix(e.Name(), "trustprune-backup-") {
				out = append(out, filepath.Join(dir, e.Name()))
			}
		}
	}
	return out
}

func TestCLI_RootFlag_ListAndBackup(t *testing.T) {
	root := setupOfflineRootFixture(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)

	// Host SSL_CERT_FILE must be ignored when --root is set.
	t.Setenv("SSL_CERT_FILE", filepath.Join(t.TempDir(), "nonexistent.pem"))

	cases := []struct {
		name string
		args []string
	}{
		{"list after subcommand", []string{"trustprune", "list", "--root", root, "--count"}},
		{"list before subcommand", []string{"trustprune", "--root", root, "list", "--count"}},
		{"list openssl in root", []string{"trustprune", "list", "--root", root, "--app", "openssl", "--count"}},
		{"list certifi in root", []string{"trustprune", "list", "--root", root, "--app", "certifi", "--count"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out, errBuf bytes.Buffer
			var code int
			printed := captureProcessStdout(t, func() {
				code = run(tc.args, &out, &errBuf)
			})
			if code != 0 {
				t.Fatalf("code=%d stderr=%q stdout=%q", code, errBuf.String(), out.String())
			}
			if strings.Contains(errBuf.String(), "ERROR:") {
				t.Fatalf("unexpected error: %q", errBuf.String())
			}
			// The fixture holds one certificate in each store.
			if got := strings.TrimSpace(printed + out.String()); got != "1" {
				t.Fatalf("list --count printed %q, want 1", got)
			}
		})
	}

	// backup --root succeeds and copies the CA source directory.
	var out, errBuf bytes.Buffer
	if code := run([]string{"trustprune", "backup", "--root", root}, &out, &errBuf); code != 0 {
		t.Fatalf("backup --root: code=%d stderr=%q", code, errBuf.String())
	}
	backups := offlineBackupDirs(t, home, "linux")
	if len(backups) != 1 {
		t.Fatalf("offline linux backups = %v, want exactly 1", backups)
	}
	want, err := os.ReadFile(filepath.Join(root, "usr", "share", "ca-certificates", "example.crt")) //nolint:gosec // a temp test root
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(backups[0], "example.crt")) //nolint:gosec // a temp test backup
	if err != nil {
		t.Fatalf("backup does not hold the mirrored source certificate: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("backup example.crt differs from the root's source certificate")
	}
	if _, err := os.Stat(filepath.Join(home, ".trustprune", "linux")); !os.IsNotExist(err) {
		if runtime.GOOS != "darwin" {
			t.Fatalf("offline backup created the host linux backup directory: %v", err)
		}
	}

	// --if-changed skips on the second run and creates no additional backup.
	out.Reset()
	errBuf.Reset()
	var code int
	printed := captureProcessStdout(t, func() {
		code = run([]string{"trustprune", "backup", "--root", root, "--if-changed"}, &out, &errBuf)
	})
	if code != 0 {
		t.Fatalf("backup --root --if-changed: code=%d stderr=%q", code, errBuf.String())
	}
	if !strings.Contains(printed, "Backup skipped") {
		t.Fatalf("--if-changed output %q, want a skip message", printed)
	}
	if after := offlineBackupDirs(t, home, "linux"); len(after) != 1 {
		t.Fatalf("offline linux backups after --if-changed = %v, want the same 1", after)
	}
}

func TestCLI_RootFlag_Errors(t *testing.T) {
	root := setupOfflineRootFixture(t)
	missing := filepath.Join(t.TempDir(), "missing-root")
	example := filepath.Join("testdata", "example.crt")

	cases := []struct {
		name     string
		args     []string
		wantCode int
		wantErr  string
	}{
		{"empty root", []string{"trustprune", "list", "--root", ""}, usageExitCode, "--root requires a non-empty directory path"},
		{"missing root", []string{"trustprune", "list", "--root", missing}, 1, "root"},
		{"list with file", []string{"trustprune", "list", "--root", root, "--file", example}, usageExitCode, "cannot be combined"},
		{"backup with bundle", []string{"trustprune", "backup", "--root", root, "--app", "openssl", "--bundle", example}, usageExitCode, "cannot be combined"},
		{"unsupported restore", []string{"trustprune", "restore", "--root", root}, usageExitCode, "not yet supported"},
		{"unsupported allowlist", []string{"trustprune", "allowlist", "--root", root, "--file", filepath.Join("testdata", "complete-whitelist.json")}, usageExitCode, "not yet supported"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out, errBuf bytes.Buffer
			code := run(tc.args, &out, &errBuf)
			if code != tc.wantCode {
				t.Fatalf("code=%d, want %d; stderr=%q stdout=%q", code, tc.wantCode, errBuf.String(), out.String())
			}
			if !strings.Contains(errBuf.String(), tc.wantErr) {
				t.Fatalf("stderr=%q, want substring %q", errBuf.String(), tc.wantErr)
			}
		})
	}
}
