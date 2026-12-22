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

func TestCreateOutputOverlapsStore_HostStoreSymlinkTarget(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need extra privileges on Windows")
	}
	dir := t.TempDir()
	real := filepath.Join(dir, "real.jks")
	if err := os.WriteFile(real, []byte("jks"), 0o644); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(dir, "alias.jks")
	if err := os.WriteFile(real, []byte("jks"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("real.jks", alias); err != nil {
		t.Fatal(err)
	}
	for _, out := range []string{real, alias} {
		got, err := createOutputOverlapsStore(alias, out)
		if err != nil || !got {
			t.Errorf("createOutputOverlapsStore(%s, %s) = %v, %v; want overlap", alias, out, got, err)
		}
	}
	other := filepath.Join(dir, "other.jks")
	if got, err := createOutputOverlapsStore(alias, other); err != nil || got {
		t.Errorf("unrelated output reported as overlap: %v, %v", got, err)
	}
}

func TestCreate_HostJavaStoreSymlinkTargetRefused(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need extra privileges on Windows")
	}
	t.Setenv("HOME", t.TempDir())
	dir := t.TempDir()
	real := filepath.Join(dir, "real.jks")
	alias := filepath.Join(dir, "alias.jks")
	if err := os.WriteFile(real, []byte("jks"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("real.jks", alias); err != nil {
		t.Fatal(err)
	}
	overlaps, err := createOutputOverlapsStore(alias, real)
	if err != nil {
		t.Fatal(err)
	}
	if !overlaps {
		t.Errorf("output on the target of a symlinked host store was not refused")
	}
}

func TestCreateInRoot_RefusesLinkedSourceDirEntry(t *testing.T) {
	skipGuardSymlinks(t)
	root, alPath := debianGuardRoot(t, true)
	if err := os.MkdirAll(filepath.Join(root, "opt"), 0o755); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(root, "usr", "share", "ca-certificates")
	if err := os.Rename(src, filepath.Join(root, "opt", "cas")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/opt/cas", src); err != nil {
		t.Fatal(err)
	}
	if err := CreateInRoot("", root, CreateOptions{AllowlistPath: alPath, Out: src}); err == nil || !strings.Contains(err.Error(), "CA source") {
		t.Errorf("create --out on the symlinked CA source directory entry: err = %v, want refusal", err)
	}
	if fi, err := os.Lstat(src); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Errorf("CA source directory symlink was replaced: %v", err)
	}
}

func TestCreateInRoot_AllowsHostTargetOfSymlinkedSourceParent(t *testing.T) {
	skipGuardSymlinks(t)
	root, alPath := debianGuardRoot(t, true)
	outside := t.TempDir()
	hostDir := filepath.Join(outside, "share", "ca-certificates")
	if err := os.MkdirAll(hostDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(root, "usr", "local")); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "usr", "local"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "share"), filepath.Join(root, "usr", "local", "share")); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(hostDir, "export.pem")
	if err := CreateInRoot("", root, CreateOptions{AllowlistPath: alPath, Out: out}); err != nil {
		t.Errorf("create --out on the host target of a guest parent link: %v", err)
	}
}

func TestCreateInRoot_RefusesSymlinkedBundleEntry(t *testing.T) {
	skipGuardSymlinks(t)
	root, alPath := debianGuardRoot(t, true)
	bundle := filepath.Join(root, "etc", "ssl", "certs", "ca-certificates.crt")
	data, err := os.ReadFile(bundle)
	if err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "opt", "bundle.crt")
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, data, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(bundle); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/opt/bundle.crt", bundle); err != nil {
		t.Fatal(err)
	}
	for _, app := range []string{"", "openssl"} {
		if err := CreateInRoot(app, root, CreateOptions{AllowlistPath: alPath, Out: bundle}); err == nil || !strings.Contains(err.Error(), "certificate store") {
			t.Errorf("app %q: create --out on the symlinked bundle entry: err = %v, want refusal", app, err)
		}
		if fi, err := os.Lstat(bundle); err != nil || fi.Mode()&os.ModeSymlink == 0 {
			t.Errorf("app %q: bundle symlink was replaced: %v", app, err)
		}
		if err := CreateInRoot(app, root, CreateOptions{AllowlistPath: alPath, Out: target}); err == nil || !strings.Contains(err.Error(), "certificate store") {
			t.Errorf("app %q: create --out on the resolved bundle: err = %v, want refusal", app, err)
		}
	}
}
