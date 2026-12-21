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

package store

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func readTestdata(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func writeRootFile(t *testing.T, root, guest string, data []byte) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(guest))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

// debianTestRoot builds a Debian/Ubuntu/Alpine-style root with two mozilla
// certificates, both listed in /etc/ca-certificates.conf.
func debianTestRoot(t *testing.T) (root string, a, b []byte) {
	t.Helper()
	root = t.TempDir()
	a = readTestdata(t, "localcert.pem")
	b = readTestdata(t, "example.crt")
	writeRootFile(t, root, "usr/share/ca-certificates/mozilla/Local.crt", a)
	writeRootFile(t, root, "usr/share/ca-certificates/mozilla/Example.crt", b)
	writeRootFile(t, root, "etc/ca-certificates.conf", []byte("mozilla/Local.crt\nmozilla/Example.crt\n"))
	if err := os.MkdirAll(filepath.Join(root, "etc", "ssl", "certs"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeRootFile(t, root, "etc/ssl/certs/ca-certificates.crt", append(append([]byte{}, a...), b...))
	return root, a, b
}

// regenerateInRoot opens root as an offline Linux store and rebuilds
// /etc/ssl/certs in it.
func regenerateInRoot(t *testing.T, root string) error {
	t.Helper()
	s, err := PlatformInRoot(root)
	if err != nil {
		return err
	}
	defer func() { _ = CloseOfflineRoot(s) }()
	ls, ok := s.(offlineLinuxStore)
	if !ok {
		t.Fatalf("PlatformInRoot returned %T, want offlineLinuxStore", s)
	}
	return ls.regenerateDebian()
}

func snapshotRootTree(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		switch {
		case info.Mode()&os.ModeSymlink != 0:
			target, err := os.Readlink(p)
			if err != nil {
				return err
			}
			out[rel] = "link:" + target
		case info.Mode().IsRegular():
			data, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			out[rel] = string(data)
		default:
			out[rel] = "dir"
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func hashAndPemLinks(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Type()&os.ModeSymlink == 0 {
			continue
		}
		target, err := os.Readlink(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		out[e.Name()] = target
	}
	return out
}

func copyTreeForTest(src, dst string) error {
	return filepath.Walk(src, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		d := filepath.Join(dst, rel)
		switch {
		case info.IsDir():
			return os.MkdirAll(d, 0o755)
		case info.Mode()&os.ModeSymlink != 0:
			target, err := os.Readlink(p)
			if err != nil {
				return err
			}
			return os.Symlink(target, d)
		default:
			data, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			return os.WriteFile(d, data, info.Mode().Perm())
		}
	})
}

func TestOfflineRebuild_MatchesUpdateCaCertificates(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks and update-ca-certificates")
	}
	tool, err := exec.LookPath("update-ca-certificates")
	if err != nil {
		t.Skip("update-ca-certificates not installed")
	}
	offlineHome(t)
	root, _, _ := debianTestRoot(t)
	writeRootFile(t, root, "usr/local/share/ca-certificates/extra.crt", readTestdata(t, "lots.crt"))
	// A certificate that is present but not listed in the configuration
	// must stay out of the bundle, and a "!" line removes its link.
	writeRootFile(t, root, "usr/share/ca-certificates/mozilla/Unlisted.crt", readTestdata(t, "lots.crt"))
	ref := t.TempDir()
	if err := copyTreeForTest(root, ref); err != nil {
		t.Fatal(err)
	}
	// Point the tool at the reference tree with the per-path options.
	// Ubuntu's update-ca-certificates has no --sysroot: it prints its usage
	// and exits 0, leaving the tree unchanged.
	cmd := exec.Command(tool, "--fresh", //nolint:gosec // test reference tool
		"--certsconf", filepath.Join(ref, "etc/ca-certificates.conf"),
		"--certsdir", filepath.Join(ref, "usr/share/ca-certificates"),
		"--localcertsdir", filepath.Join(ref, "usr/local/share/ca-certificates"),
		"--etccertsdir", filepath.Join(ref, "etc/ssl/certs"),
		"--hooksdir", filepath.Join(ref, "etc/ca-certificates/update.d"),
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Skipf("update-ca-certificates on the reference tree failed: %v: %s", err, out)
	}
	if !strings.Contains(string(out), "Updating certificates in") {
		t.Skipf("update-ca-certificates did not process the reference tree: %s", out)
	}
	if err := regenerateInRoot(t, root); err != nil {
		t.Fatalf("regenerateDebian: %v", err)
	}
	want, err := os.ReadFile(filepath.Join(ref, "etc/ssl/certs/ca-certificates.crt"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(root, "etc/ssl/certs/ca-certificates.crt"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("bundle differs from update-ca-certificates output:\n got %d bytes\nwant %d bytes", len(got), len(want))
	}
	if bytes.Count(got, []byte("BEGIN CERTIFICATE")) != 7 {
		t.Errorf("bundle holds %d certificates, want 2 listed plus 5 local", bytes.Count(got, []byte("BEGIN CERTIFICATE")))
	}
	refLinks := hashAndPemLinks(t, filepath.Join(ref, "etc/ssl/certs"))
	gotLinks := hashAndPemLinks(t, filepath.Join(root, "etc/ssl/certs"))
	if len(gotLinks) != len(refLinks) {
		t.Errorf("root has %d links, update-ca-certificates made %d: got %v want %v", len(gotLinks), len(refLinks), gotLinks, refLinks)
	}
	for name, target := range refLinks {
		g, ok := gotLinks[name]
		if !ok {
			t.Errorf("link %s missing; update-ca-certificates made it -> %s", name, target)
			continue
		}
		// The tool writes absolute targets inside the reference tree.
		if strings.HasPrefix(target, ref) {
			target = strings.TrimPrefix(target, ref)
			target = "/" + strings.TrimLeft(target, "/")
		}
		if g != target {
			t.Errorf("link %s -> %s, update-ca-certificates -> %s", name, g, target)
		}
	}
	// Running again changes nothing.
	before := snapshotRootTree(t, root)
	if err := regenerateInRoot(t, root); err != nil {
		t.Fatal(err)
	}
	after := snapshotRootTree(t, root)
	for p, v := range before {
		if after[p] != v {
			t.Errorf("second regeneration changed %s", p)
		}
	}
}

func TestOfflineRebuild_RemovesStaleLinksAndKeepsMode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks")
	}
	offlineHome(t)
	root, a, _ := debianTestRoot(t)
	certs := filepath.Join(root, "etc/ssl/certs")
	// Example is no longer listed in the configuration.
	writeRootFile(t, root, "etc/ca-certificates.conf", []byte("mozilla/Local.crt\n"))
	for name, target := range map[string]string{
		"Local.pem":   "/usr/share/ca-certificates/mozilla/Local.crt",
		"Example.pem": "/usr/share/ca-certificates/mozilla/Example.crt",
		"17306e7d.0":  "Local.pem",
		"ce100da1.0":  "Example.pem",
	} {
		if err := os.Symlink(target, filepath.Join(certs, name)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(filepath.Join(certs, "ca-certificates.crt"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := regenerateInRoot(t, root); err != nil {
		t.Fatalf("regenerateDebian: %v", err)
	}
	links := hashAndPemLinks(t, certs)
	// Without --fresh, update-ca-certificates leaves the <name>.pem link of
	// a certificate that is no longer listed, and its hash link, in place.
	if links["Example.pem"] != "/usr/share/ca-certificates/mozilla/Example.crt" || links["ce100da1.0"] != "Example.pem" {
		t.Errorf("links of the unlisted Example changed: %v", links)
	}
	if links["Local.pem"] != "/usr/share/ca-certificates/mozilla/Local.crt" || links["17306e7d.0"] != "Local.pem" {
		t.Errorf("Local links = %v", links)
	}
	got, err := os.ReadFile(filepath.Join(certs, "ca-certificates.crt"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(bytes.TrimSpace(got), bytes.TrimSpace(a)) {
		t.Errorf("bundle does not hold only Local")
	}
	st, err := os.Stat(filepath.Join(certs, "ca-certificates.crt"))
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o640 {
		t.Errorf("bundle mode = %o, want 0640 preserved", st.Mode().Perm())
	}
	if tmps, _ := filepath.Glob(filepath.Join(certs, offlineTempPrefix+"*")); len(tmps) != 0 {
		t.Errorf("temporary files left: %v", tmps)
	}
}

func TestOfflineRebuild_RejectsEscapingSymlinks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need extra privileges on Windows")
	}
	offlineHome(t)
	escape := func(t *testing.T, link, target string) {
		t.Helper()
		rel, err := filepath.Rel(filepath.Dir(link), target)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(link); err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(rel, link); err != nil {
			t.Fatal(err)
		}
	}

	// A trusted source file is a symlink to a file outside the root.
	root, a, _ := debianTestRoot(t)
	outside := filepath.Join(t.TempDir(), "outside.crt")
	if err := os.WriteFile(outside, a, 0o644); err != nil {
		t.Fatal(err)
	}
	escape(t, filepath.Join(root, "usr/share/ca-certificates/mozilla/Local.crt"), outside)
	if err := regenerateInRoot(t, root); err == nil {
		t.Errorf("regeneration through a source symlink leaving the root succeeded, want error")
	}

	// The bundle path is a symlink to a file outside the root.
	root3, _, b := debianTestRoot(t)
	outsideBundle := filepath.Join(t.TempDir(), "outside-bundle.crt")
	if err := os.WriteFile(outsideBundle, b, 0o644); err != nil {
		t.Fatal(err)
	}
	escape(t, filepath.Join(root3, "etc/ssl/certs/ca-certificates.crt"), outsideBundle)
	if err := regenerateInRoot(t, root3); err == nil {
		t.Errorf("regeneration with a bundle symlink leaving the root succeeded, want error")
	}
	if got, err := os.ReadFile(outsideBundle); err != nil || !bytes.Equal(got, b) {
		t.Errorf("bundle target outside the root was modified: %v", err)
	}

	// The local directory is a symlink to a directory outside the root.
	root2, _, _ := debianTestRoot(t)
	outsideDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(outsideDir, "leak.crt"), a, 0o644); err != nil {
		t.Fatal(err)
	}
	escape(t, filepath.Join(root2, "usr/local/share/ca-certificates"), outsideDir)
	if err := regenerateInRoot(t, root2); err == nil {
		t.Errorf("regeneration through a local directory symlink leaving the root succeeded, want error")
	}
	if got, err := os.ReadFile(outside); err != nil || !bytes.Equal(got, a) {
		t.Errorf("file outside the root was modified: %v", err)
	}
}

func TestOfflineRebuild_RefusesP11KitLayout(t *testing.T) {
	offlineHome(t)
	root := t.TempDir()
	writeRootFile(t, root, "etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", readTestdata(t, "example.crt"))
	writeRootFile(t, root, "etc/pki/ca-trust/source/anchors/a.crt", readTestdata(t, "example.crt"))
	err := regenerateInRoot(t, root)
	if err == nil {
		t.Fatalf("regeneration of a p11-kit root succeeded, want refusal")
	}
}

func TestOfflineRebuild_AtomicWriteFollowsInternalSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks")
	}
	root := t.TempDir()
	writeRootFile(t, root, "etc/ssl/certs/real.crt", []byte("old"))
	if err := os.Symlink("certs/real.crt", filepath.Join(root, "etc/ssl/bundle.pem")); err != nil {
		t.Fatal(err)
	}
	o, err := openOfflineRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = o.Close() }()
	if err := o.writeFileAtomic("etc/ssl/bundle.pem", []byte("new"), 0o644); err != nil {
		t.Fatalf("writeFileAtomic: %v", err)
	}
	if target, err := os.Readlink(filepath.Join(root, "etc/ssl/bundle.pem")); err != nil || target != "certs/real.crt" {
		t.Errorf("bundle.pem link = %q, %v; want it kept pointing at certs/real.crt", target, err)
	}
	if got, _ := os.ReadFile(filepath.Join(root, "etc/ssl/certs/real.crt")); string(got) != "new" {
		t.Errorf("real.crt = %q, want new", got)
	}
}
