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
			code := run(tc.args, &out, &errBuf)
			if code != 0 {
				t.Fatalf("code=%d stderr=%q stdout=%q", code, errBuf.String(), out.String())
			}
			// list --count writes to os.Stdout via ui; verify no error occurred.
			if strings.Contains(errBuf.String(), "ERROR:") {
				t.Fatalf("unexpected error: %q", errBuf.String())
			}
		})
	}

	// backup --root succeeds and --if-changed skips on the second run.
	var out, errBuf bytes.Buffer
	if code := run([]string{"trustprune", "backup", "--root", root}, &out, &errBuf); code != 0 {
		t.Fatalf("backup --root: code=%d stderr=%q", code, errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"trustprune", "backup", "--root", root, "--if-changed"}, &out, &errBuf); code != 0 {
		t.Fatalf("backup --root --if-changed: code=%d stderr=%q", code, errBuf.String())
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
