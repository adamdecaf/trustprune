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
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func skipGuardSymlinks(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need extra privileges on Windows")
	}
}

func TestCreateInRoot_RefusesOutputSymlinkInsideCASource(t *testing.T) {
	skipGuardSymlinks(t)
	root, alPath := debianGuardRoot(t, true)
	if err := os.MkdirAll(filepath.Join(root, "opt"), 0o755); err != nil {
		t.Fatal(err)
	}
	real := filepath.Join(root, "opt", "real.crt")
	if err := os.WriteFile(real, []byte("real"), 0o644); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(root, "usr", "share", "ca-certificates", "mozilla", "Alias.crt")
	if err := os.Symlink("../../../../opt/real.crt", alias); err != nil {
		t.Fatal(err)
	}
	err := CreateInRoot("", root, CreateOptions{AllowlistPath: alPath, Out: alias})
	if err == nil || !strings.Contains(err.Error(), "CA source") {
		t.Errorf("create --out on a symlink inside the CA source: err = %v, want refusal", err)
	}
	if fi, lerr := os.Lstat(alias); lerr != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Errorf("CA source symlink was replaced: %v", lerr)
	}
	if data, rerr := os.ReadFile(real); rerr != nil || string(data) != "real" {
		t.Errorf("symlink target changed: %v", rerr)
	}
}

func TestCreateInRoot_RefusesDanglingConfigSymlinkEntry(t *testing.T) {
	skipGuardSymlinks(t)
	root, alPath := debianGuardRoot(t, true)
	if err := os.MkdirAll(filepath.Join(root, "opt"), 0o755); err != nil {
		t.Fatal(err)
	}
	conf := filepath.Join(root, "etc", "ca-certificates.conf")
	if err := os.Remove(conf); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/opt/ca-policy.conf", conf); err != nil {
		t.Fatal(err)
	}
	err := CreateInRoot("", root, CreateOptions{AllowlistPath: alPath, Out: conf})
	if err == nil || !strings.Contains(err.Error(), "CA source") {
		t.Errorf("create --out on the dangling config symlink: err = %v, want refusal", err)
	}
	if fi, lerr := os.Lstat(conf); lerr != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Errorf("config symlink was replaced: %v", lerr)
	}
}

func TestCreateInRoot_AllowsHostPathOfDanglingGuestLink(t *testing.T) {
	skipGuardSymlinks(t)
	root, alPath := debianGuardRoot(t, true)
	if err := os.MkdirAll(filepath.Join(root, "opt"), 0o755); err != nil {
		t.Fatal(err)
	}
	conf := filepath.Join(root, "etc", "ca-certificates.conf")
	if err := os.Remove(conf); err != nil {
		t.Fatal(err)
	}
	host := filepath.Join(t.TempDir(), "host-policy.conf")
	if err := os.WriteFile(host, []byte("host"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Absolute guest link that dangles inside the root but resolves on the host.
	if err := os.Symlink(host, conf); err != nil {
		t.Fatal(err)
	}
	if err := CreateInRoot("", root, CreateOptions{AllowlistPath: alPath, Out: host}); err != nil {
		t.Errorf("create --out on the host target of a dangling guest link: %v", err)
	}
	if fi, lerr := os.Lstat(conf); lerr != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Errorf("config symlink in the root changed: %v", lerr)
	}
}
