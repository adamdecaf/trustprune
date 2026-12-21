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

package cmd

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/adamdecaf/trustprune/pkg/allowlist"
	"github.com/adamdecaf/trustprune/pkg/certutil"
)

func debianGuardRoot(t *testing.T, withSourceDir bool) (root string, alPath string) {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	t.Setenv("USERPROFILE", os.Getenv("HOME"))
	root = t.TempDir()
	local, err := os.ReadFile(filepath.Join("..", "..", "testdata", "localcert.pem"))
	if err != nil {
		t.Fatal(err)
	}
	example, err := os.ReadFile(filepath.Join("..", "..", "testdata", "example.crt"))
	if err != nil {
		t.Fatal(err)
	}
	write := func(guest string, data []byte) {
		t.Helper()
		p := filepath.Join(root, filepath.FromSlash(guest))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if withSourceDir {
		write("usr/share/ca-certificates/mozilla/Local.crt", local)
		write("usr/share/ca-certificates/mozilla/Example.crt", example)
	}
	write("usr/local/share/ca-certificates/Extra.crt", example)
	write("etc/ca-certificates.conf", []byte("mozilla/Local.crt\nmozilla/Example.crt\n"))
	write("etc/ssl/certs/ca-certificates.crt", append(append([]byte{}, local...), example...))
	certs, err := certutil.ParsePEM(local)
	if err != nil || len(certs) == 0 {
		t.Fatalf("localcert.pem: %v", err)
	}
	return root, writeCreateAllowlist(t, allowlist.FromCertificates(certs[:1]))
}

func TestCreateInRoot_CheckMayCompareAgainstCASource(t *testing.T) {
	root, alPath := debianGuardRoot(t, true)
	for _, guest := range []string{
		"usr/share/ca-certificates/mozilla/Local.crt",
		"usr/local/share/ca-certificates/Extra.crt",
	} {
		out := filepath.Join(root, filepath.FromSlash(guest))
		before, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		// A "changes pending" result is the comparison itself, not a refusal.
		if err := CreateInRoot("", root, CreateOptions{AllowlistPath: alPath, Out: out, Check: true, Stdout: &buf}); err != nil && !errors.Is(err, ErrChangesPending) {
			t.Errorf("create --check --out %s: %v", guest, err)
		}
		if after, err := os.ReadFile(out); err != nil || !bytes.Equal(after, before) {
			t.Errorf("create --check changed %s: %v", guest, err)
		}
	}
}

func TestCreateInRoot_RefusesLocalAndConfigInBundleOnlyRoot(t *testing.T) {
	root, alPath := debianGuardRoot(t, false)
	for _, guest := range []string{
		"usr/local/share/ca-certificates/Extra.crt",
		"usr/local/share/ca-certificates/new.pem",
		"etc/ca-certificates.conf",
	} {
		out := filepath.Join(root, filepath.FromSlash(guest))
		err := CreateInRoot("", root, CreateOptions{AllowlistPath: alPath, Out: out})
		if err == nil || !strings.Contains(err.Error(), "CA source") {
			t.Errorf("create --out %s in bundle-only root: err = %v, want refusal of the CA source", guest, err)
		}
		if strings.HasSuffix(guest, "new.pem") {
			if _, err := os.Lstat(out); err == nil {
				t.Errorf("create --out %s wrote into the local CA directory", guest)
			}
		}
	}
}

func TestCreateInRoot_RefusesLinkedLocalDirTarget(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need extra privileges on Windows")
	}
	root, alPath := debianGuardRoot(t, true)
	if err := os.MkdirAll(filepath.Join(root, "opt", "local-cas"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(root, "usr", "local", "share", "ca-certificates", "Extra.crt"), filepath.Join(root, "opt", "local-cas", "Extra.crt")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(root, "usr", "local", "share", "ca-certificates")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/opt/local-cas", filepath.Join(root, "usr", "local", "share", "ca-certificates")); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(root, "opt", "local-cas", "Extra.crt")
	before, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if err := CreateInRoot("", root, CreateOptions{AllowlistPath: alPath, Out: out}); err == nil || !strings.Contains(err.Error(), "CA source") {
		t.Errorf("create --out on the target of the linked local CA directory: err = %v, want refusal", err)
	}
	if after, err := os.ReadFile(out); err != nil || !bytes.Equal(after, before) {
		t.Errorf("linked local CA directory target changed: %v", err)
	}
}
