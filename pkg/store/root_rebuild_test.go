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
		if rel == offlineRootLockName {
			return nil
		}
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

// symlinkForTest creates link -> target inside root, replacing link.
func symlinkForTest(t *testing.T, root, guest, target string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(guest))
	_ = os.Remove(p)
	if err := os.Symlink(target, p); err != nil {
		t.Fatal(err)
	}
}

// runUpdateCaCertificates runs the installed update-ca-certificates against
// root with the per-path options, and skips when it cannot.
func runUpdateCaCertificates(t *testing.T, root string) {
	t.Helper()
	tool, err := exec.LookPath("update-ca-certificates")
	if err != nil {
		t.Skip("update-ca-certificates not installed")
	}
	out, err := exec.Command(tool, //nolint:gosec // test reference tool
		"--certsconf", filepath.Join(root, "etc/ca-certificates.conf"),
		"--certsdir", filepath.Join(root, "usr/share/ca-certificates"),
		"--localcertsdir", filepath.Join(root, "usr/local/share/ca-certificates"),
		"--etccertsdir", filepath.Join(root, "etc/ssl/certs"),
		"--hooksdir", filepath.Join(root, "etc/ca-certificates/update.d"),
	).CombinedOutput()
	if err != nil || !strings.Contains(string(out), "Updating certificates in") {
		t.Skipf("update-ca-certificates did not process the tree: %v: %s", err, out)
	}
}

// compareWithReference fails when the links in root differ from ref.
func compareWithReference(t *testing.T, root, ref string) {
	t.Helper()
	refLinks := hashAndPemLinks(t, filepath.Join(ref, "etc/ssl/certs"))
	gotLinks := hashAndPemLinks(t, filepath.Join(root, "etc/ssl/certs"))
	for name, target := range refLinks {
		if strings.HasPrefix(target, ref) {
			target = "/" + strings.TrimLeft(strings.TrimPrefix(target, ref), "/")
		}
		if g, ok := gotLinks[name]; !ok || g != target {
			t.Errorf("link %s -> %q (present %v), update-ca-certificates -> %s", name, g, ok, target)
		}
	}
	for name := range gotLinks {
		if _, ok := refLinks[name]; !ok {
			t.Errorf("link %s -> %s not made by update-ca-certificates", name, gotLinks[name])
		}
	}
}

func TestOfflineRebuild_ExplicitBangRemoval(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks")
	}
	offlineHome(t)
	root, _, _ := debianTestRoot(t)
	certs := filepath.Join(root, "etc/ssl/certs")
	for name, target := range map[string]string{
		"Local.pem":   "/usr/share/ca-certificates/mozilla/Local.crt",
		"Example.pem": "/usr/share/ca-certificates/mozilla/Example.crt",
		"17306e7d.0":  "Local.pem",
		"ce100da1.0":  "Example.pem",
	} {
		symlinkForTest(t, root, "etc/ssl/certs/"+name, target)
	}
	// Example is explicitly disabled; Local stays listed.
	writeRootFile(t, root, "etc/ca-certificates.conf", []byte("mozilla/Local.crt\n!mozilla/Example.crt\n"))
	ref := t.TempDir()
	if err := copyTreeForTest(root, ref); err != nil {
		t.Fatal(err)
	}
	if err := regenerateInRoot(t, root); err != nil {
		t.Fatalf("regenerateDebian: %v", err)
	}
	links := hashAndPemLinks(t, certs)
	if _, ok := links["Example.pem"]; ok {
		t.Errorf("Example.pem of the disabled Example is still present: %v", links)
	}
	if _, ok := links["ce100da1.0"]; ok {
		t.Errorf("hash link of the disabled Example is still present: %v", links)
	}
	if links["Local.pem"] == "" || links["17306e7d.0"] != "Local.pem" {
		t.Errorf("Local links = %v", links)
	}
	runUpdateCaCertificates(t, ref)
	compareWithReference(t, root, ref)

	// A certificate that is both disabled and listed is removed and then
	// added again, as update-ca-certificates does.
	writeRootFile(t, root, "etc/ca-certificates.conf", []byte("!mozilla/Example.crt\nmozilla/Local.crt\nmozilla/Example.crt\n"))
	if err := regenerateInRoot(t, root); err != nil {
		t.Fatal(err)
	}
	if links := hashAndPemLinks(t, certs); links["Example.pem"] != "/usr/share/ca-certificates/mozilla/Example.crt" {
		t.Errorf("Example listed after its ! line was not added back: %v", links)
	}
}

func TestOfflineRebuild_RehashSeesPreviousBundle(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks")
	}
	offlineHome(t)
	root, _, b := debianTestRoot(t)
	// Only Local is listed; the old bundle holds only Example, one
	// certificate, so rehash links it.
	writeRootFile(t, root, "etc/ca-certificates.conf", []byte("mozilla/Local.crt\n"))
	writeRootFile(t, root, "etc/ssl/certs/ca-certificates.crt", b)
	ref := t.TempDir()
	if err := copyTreeForTest(root, ref); err != nil {
		t.Fatal(err)
	}
	if err := regenerateInRoot(t, root); err != nil {
		t.Fatalf("regenerateDebian: %v", err)
	}
	links := hashAndPemLinks(t, certs(root))
	// update-ca-certificates rehashes before it replaces the bundle, so the
	// link to the previous one-certificate bundle is made in this run.
	if links["ce100da1.0"] != "ca-certificates.crt" {
		t.Errorf("links = %v, want ce100da1.0 -> ca-certificates.crt from the previous bundle", links)
	}
	runUpdateCaCertificates(t, ref)
	compareWithReference(t, root, ref)
}

func certs(root string) string { return filepath.Join(root, "etc", "ssl", "certs") }

func TestOfflineRebuild_RemovesDanglingAbsoluteLinks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks")
	}
	offlineHome(t)
	root, _, _ := debianTestRoot(t)
	symlinkForTest(t, root, "etc/ssl/certs/Gone.pem", "/usr/share/ca-certificates/mozilla/Missing.crt")
	symlinkForTest(t, root, "etc/ssl/certs/GoneRel.pem", "../../../nonexistent/rel.crt")
	symlinkForTest(t, root, "etc/ssl/certs/Escape.pem", "../../../../outside.crt")
	if err := regenerateInRoot(t, root); err != nil {
		t.Fatalf("regenerateDebian: %v", err)
	}
	for _, name := range []string{"Gone.pem", "GoneRel.pem"} {
		if _, err := os.Lstat(filepath.Join(certs(root), name)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("dangling %s was not removed: %v", name, err)
		}
	}
	// A link that leaves the root is not treated as dangling.
	if _, err := os.Lstat(filepath.Join(certs(root), "Escape.pem")); err != nil {
		t.Errorf("escaping link Escape.pem was removed: %v", err)
	}
}

func TestOfflineRebuild_DeduplicatesCertificateDER(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks")
	}
	offlineHome(t)
	root, a, _ := debianTestRoot(t)
	writeRootFile(t, root, "etc/ca-certificates.conf", []byte("mozilla/Local.crt\n"))
	// The same certificate under another name.
	writeRootFile(t, root, "usr/local/share/ca-certificates/copy.crt", a)
	if err := regenerateInRoot(t, root); err != nil {
		t.Fatalf("regenerateDebian: %v", err)
	}
	links := hashAndPemLinks(t, certs(root))
	count := 0
	for name, target := range links {
		if strings.HasPrefix(name, "17306e7d.") {
			count++
			if target != "Local.pem" {
				t.Errorf("%s -> %s, want Local.pem (first in scan order)", name, target)
			}
		}
	}
	if count != 1 {
		t.Errorf("%d hash links for the duplicated Local certificate, want 1: %v", count, links)
	}
	if links["copy.pem"] == "" {
		t.Errorf("copy.pem missing: %v", links)
	}

	// A different certificate with the same subject keeps its own link.
	dir := t.TempDir()
	same := filepath.Join(dir, "same.pem")
	if out, err := exec.Command("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", filepath.Join(dir, "k.pem"), //nolint:gosec // builds a test certificate
		"-subj", "/O=Acme Co", "-days", "2", "-out", same).CombinedOutput(); err != nil {
		t.Skipf("openssl cannot create a certificate: %v: %s", err, out)
	}
	data, err := os.ReadFile(same)
	if err != nil {
		t.Fatal(err)
	}
	writeRootFile(t, root, "usr/local/share/ca-certificates/same.crt", data)
	if err := regenerateInRoot(t, root); err != nil {
		t.Fatal(err)
	}
	links = hashAndPemLinks(t, certs(root))
	if links["17306e7d.0"] != "Local.pem" || links["17306e7d.1"] != "same.pem" || links["17306e7d.2"] != "" {
		t.Errorf("same-subject links = %v, want 17306e7d.0 -> Local.pem and 17306e7d.1 -> same.pem", links)
	}
}

func TestOfflineRebuild_CompactsCollisionIndices(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks")
	}
	offlineHome(t)
	root, _, _ := debianTestRoot(t)
	writeRootFile(t, root, "etc/ca-certificates.conf", []byte("mozilla/Local.crt\n"))
	symlinkForTest(t, root, "etc/ssl/certs/Local.pem", "/usr/share/ca-certificates/mozilla/Local.crt")
	symlinkForTest(t, root, "etc/ssl/certs/17306e7d.1", "Local.pem")
	if err := regenerateInRoot(t, root); err != nil {
		t.Fatalf("regenerateDebian: %v", err)
	}
	links := hashAndPemLinks(t, certs(root))
	if links["17306e7d.0"] != "Local.pem" {
		t.Errorf("links = %v, want 17306e7d.0 -> Local.pem", links)
	}
	if _, ok := links["17306e7d.1"]; ok {
		t.Errorf("links = %v, want 17306e7d.1 moved to .0", links)
	}
}

func TestOfflineRebuild_RefusesRegularFileAtHashLink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks")
	}
	offlineHome(t)
	root, a, _ := debianTestRoot(t)
	writeRootFile(t, root, "etc/ca-certificates.conf", []byte("mozilla/Local.crt\n"))
	occupied := filepath.Join(certs(root), "17306e7d.0")
	if err := os.WriteFile(occupied, a, 0o644); err != nil {
		t.Fatal(err)
	}
	err := regenerateInRoot(t, root)
	if err == nil || !strings.Contains(err.Error(), "not a symlink") {
		t.Fatalf("regenerateDebian = %v, want refusal to replace the regular file 17306e7d.0", err)
	}
	st, lerr := os.Lstat(occupied)
	if lerr != nil || !st.Mode().IsRegular() {
		t.Fatalf("17306e7d.0 is no longer a regular file: %v", lerr)
	}
	if got, _ := os.ReadFile(occupied); !bytes.Equal(got, a) {
		t.Errorf("regular file 17306e7d.0 was modified")
	}
}

func TestOfflineRebuild_NoncanonicalHashLinkNameKeepsRegularFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks")
	}
	offlineHome(t)
	root, _, _ := debianTestRoot(t)
	writeRootFile(t, root, "etc/ca-certificates.conf", []byte("mozilla/Local.crt\n"))
	symlinkForTest(t, root, "etc/ssl/certs/Local.pem", "/usr/share/ca-certificates/mozilla/Local.crt")
	// Parsed as index 1, but named .01. The canonical .1 is a regular file.
	symlinkForTest(t, root, "etc/ssl/certs/17306e7d.01", "Local.pem")
	regular := filepath.Join(certs(root), "17306e7d.1")
	if err := os.WriteFile(regular, []byte("keep me"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := regenerateInRoot(t, root); err != nil {
		t.Fatalf("regenerateDebian: %v", err)
	}
	st, err := os.Lstat(regular)
	if err != nil || !st.Mode().IsRegular() {
		t.Fatalf("regular 17306e7d.1 was removed or replaced: %v", err)
	}
	if got, _ := os.ReadFile(regular); string(got) != "keep me" {
		t.Errorf("regular 17306e7d.1 changed: %q", got)
	}
	links := hashAndPemLinks(t, certs(root))
	if links["17306e7d.0"] != "Local.pem" {
		t.Errorf("links = %v, want 17306e7d.0 -> Local.pem", links)
	}
}

func TestOfflineRebuild_HashLinkConflictRefusesBeforeChanges(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks")
	}
	offlineHome(t)
	root, a, b := debianTestRoot(t)
	// Example is disabled and still linked; Local is listed but not linked
	// yet. 17306e7d.0 is a regular file, so creating Local's hash link fails.
	writeRootFile(t, root, "etc/ca-certificates.conf", []byte("mozilla/Local.crt\n!mozilla/Example.crt\n"))
	symlinkForTest(t, root, "etc/ssl/certs/Example.pem", "/usr/share/ca-certificates/mozilla/Example.crt")
	if err := os.WriteFile(filepath.Join(certs(root), "17306e7d.0"), []byte("occupied"), 0o644); err != nil {
		t.Fatal(err)
	}
	writeRootFile(t, root, "etc/ssl/certs/ca-certificates.crt", append(append([]byte{}, a...), b...))
	before := snapshotRootTree(t, root)
	err := regenerateInRoot(t, root)
	if err == nil || !strings.Contains(err.Error(), "not a symlink") {
		t.Fatalf("regenerateDebian = %v, want hash link conflict", err)
	}
	after := snapshotRootTree(t, root)
	for p, v := range before {
		if after[p] != v {
			t.Errorf("refused rebuild changed %s: %q -> %q", p, v, after[p])
		}
	}
	for p := range after {
		if _, ok := before[p]; !ok {
			t.Errorf("refused rebuild created %s", p)
		}
	}
}

func TestOfflineRebuild_BangRemovalOfNormalizedLinkName(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks")
	}
	offlineHome(t)
	root, a, b := debianTestRoot(t)
	name := "My Root (1),x.crt"
	writeRootFile(t, root, "usr/share/ca-certificates/mozilla/"+name, a)
	writeRootFile(t, root, "etc/ca-certificates.conf", []byte("mozilla/"+name+"\nmozilla/Example.crt\n"))
	if err := regenerateInRoot(t, root); err != nil {
		t.Fatal(err)
	}
	links := hashAndPemLinks(t, certs(root))
	if links["My_Root_=1=_x.pem"] == "" || links["17306e7d.0"] != "My_Root_=1=_x.pem" {
		t.Fatalf("normalized link missing after install: %v", links)
	}
	writeRootFile(t, root, "etc/ca-certificates.conf", []byte("!mozilla/"+name+"\nmozilla/Example.crt\n"))
	if err := regenerateInRoot(t, root); err != nil {
		t.Fatal(err)
	}
	links = hashAndPemLinks(t, certs(root))
	if _, ok := links["My_Root_=1=_x.pem"]; ok {
		t.Errorf("normalized link of the disabled certificate remains: %v", links)
	}
	for n, target := range links {
		if strings.HasPrefix(n, "17306e7d.") {
			t.Errorf("hash link %s -> %s still indexes the disabled certificate", n, target)
		}
	}
	got, _ := os.ReadFile(filepath.Join(certs(root), "ca-certificates.crt"))
	if !bytes.Equal(bytes.TrimSpace(got), bytes.TrimSpace(b)) {
		t.Errorf("bundle should hold only Example")
	}
}

func TestOfflineRebuild_BundleSymlinkToSourceKeepsSource(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks")
	}
	offlineHome(t)
	root, a, b := debianTestRoot(t)
	bundle := filepath.Join(certs(root), "ca-certificates.crt")
	if err := os.Remove(bundle); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/usr/share/ca-certificates/mozilla/Local.crt", bundle); err != nil {
		t.Fatal(err)
	}
	if err := regenerateInRoot(t, root); err != nil {
		t.Fatalf("regenerateDebian: %v", err)
	}
	src, err := os.ReadFile(filepath.Join(root, "usr/share/ca-certificates/mozilla/Local.crt"))
	if err != nil || !bytes.Equal(src, a) {
		t.Fatalf("CA source Local.crt was overwritten: %v", err)
	}
	st, err := os.Lstat(bundle)
	if err != nil || !st.Mode().IsRegular() {
		t.Fatalf("bundle is not a regular file: %v", err)
	}
	got, _ := os.ReadFile(bundle)
	if !bytes.Equal(got, append(append([]byte{}, a...), b...)) {
		t.Errorf("bundle does not hold Local and Example")
	}
	// A second rebuild stays stable.
	if err := regenerateInRoot(t, root); err != nil {
		t.Fatal(err)
	}
	if src, _ := os.ReadFile(filepath.Join(root, "usr/share/ca-certificates/mozilla/Local.crt")); !bytes.Equal(src, a) {
		t.Errorf("CA source Local.crt changed on the second rebuild")
	}
}

func TestOfflineRebuild_PreflightResolvesAliasOfDisabledLink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks")
	}
	offlineHome(t)
	root, _, _ := debianTestRoot(t)
	// Alias.pem -> Local.pem, and Local is disabled. The rebuild removes
	// Local.pem, so Alias.pem dangles and is removed too. The regular file
	// at Local's hash path is then not a conflict.
	writeRootFile(t, root, "etc/ca-certificates.conf", []byte("!mozilla/Local.crt\nmozilla/Example.crt\n"))
	symlinkForTest(t, root, "etc/ssl/certs/Local.pem", "/usr/share/ca-certificates/mozilla/Local.crt")
	symlinkForTest(t, root, "etc/ssl/certs/Alias.pem", "Local.pem")
	// An absolute alias and a two-step chain through the disabled link.
	symlinkForTest(t, root, "etc/ssl/certs/AbsAlias.pem", "/etc/ssl/certs/Local.pem")
	symlinkForTest(t, root, "etc/ssl/certs/Chain.pem", "Alias.pem")
	regular := filepath.Join(certs(root), "17306e7d.0")
	if err := os.WriteFile(regular, []byte("occupied"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := regenerateInRoot(t, root); err != nil {
		t.Fatalf("regenerateDebian refused a rebuild that succeeds: %v", err)
	}
	if st, err := os.Lstat(regular); err != nil || !st.Mode().IsRegular() {
		t.Fatalf("regular 17306e7d.0 was removed or replaced: %v", err)
	}
	if got, _ := os.ReadFile(regular); string(got) != "occupied" {
		t.Errorf("regular 17306e7d.0 changed: %q", got)
	}
	for _, name := range []string{"Local.pem", "Alias.pem", "AbsAlias.pem", "Chain.pem"} {
		if _, err := os.Lstat(filepath.Join(certs(root), name)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s still present: %v", name, err)
		}
	}
	links := hashAndPemLinks(t, certs(root))
	if links["Example.pem"] == "" || links["ce100da1.0"] != "Example.pem" {
		t.Errorf("links = %v, want Example.pem and ce100da1.0 -> Example.pem", links)
	}
	// A second rebuild is stable.
	before := snapshotRootTree(t, root)
	if err := regenerateInRoot(t, root); err != nil {
		t.Fatal(err)
	}
	after := snapshotRootTree(t, root)
	for p, v := range before {
		if after[p] != v {
			t.Errorf("second rebuild changed %s: %q -> %q", p, v, after[p])
		}
	}
}

func TestOfflineRebuild_PreflightRefusesConflictThroughAlias(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks")
	}
	offlineHome(t)
	root, _, _ := debianTestRoot(t)
	// Local is listed but Local.pem does not exist yet; only the relative
	// alias Alias.pem -> Local.pem is present. The rebuild creates Local.pem,
	// so Alias.pem resolves to Local and needs Local's hash link, which is
	// a regular file. The refusal must come before any link changes.
	writeRootFile(t, root, "etc/ca-certificates.conf", []byte("mozilla/Local.crt\nmozilla/Example.crt\n"))
	symlinkForTest(t, root, "etc/ssl/certs/Alias.pem", "Local.pem")
	if err := os.WriteFile(filepath.Join(certs(root), "17306e7d.0"), []byte("occupied"), 0o644); err != nil {
		t.Fatal(err)
	}
	before := snapshotRootTree(t, root)
	err := regenerateInRoot(t, root)
	if err == nil || !strings.Contains(err.Error(), "not a symlink") {
		t.Fatalf("regenerateDebian = %v, want hash link conflict", err)
	}
	after := snapshotRootTree(t, root)
	for p, v := range before {
		if after[p] != v {
			t.Errorf("refused rebuild changed %s: %q -> %q", p, v, after[p])
		}
	}
	for p := range after {
		if _, ok := before[p]; !ok {
			t.Errorf("refused rebuild created %s", p)
		}
	}
}

func TestOfflineRebuild_BundleSymlinkChainDanglingAfterRehash(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks")
	}
	offlineHome(t)
	root, a, b := debianTestRoot(t)
	// ca-certificates.crt -> Local.pem -> Local.crt, and Local is disabled.
	// The rebuild removes Local.pem, so the bundle symlink dangles and the
	// rehash removes it before the bundle is written.
	writeRootFile(t, root, "etc/ca-certificates.conf", []byte("!mozilla/Local.crt\nmozilla/Example.crt\n"))
	symlinkForTest(t, root, "etc/ssl/certs/Local.pem", "/usr/share/ca-certificates/mozilla/Local.crt")
	bundle := filepath.Join(certs(root), "ca-certificates.crt")
	if err := os.Remove(bundle); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("Local.pem", bundle); err != nil {
		t.Fatal(err)
	}
	if err := regenerateInRoot(t, root); err != nil {
		t.Fatalf("regenerateDebian: %v", err)
	}
	st, err := os.Lstat(bundle)
	if err != nil || !st.Mode().IsRegular() {
		t.Fatalf("bundle is not a regular file: %v", err)
	}
	got, _ := os.ReadFile(bundle)
	if !bytes.Equal(bytes.TrimSpace(got), bytes.TrimSpace(b)) {
		t.Errorf("bundle should hold only Example")
	}
	if src, err := os.ReadFile(filepath.Join(root, "usr/share/ca-certificates/mozilla/Local.crt")); err != nil || !bytes.Equal(src, a) {
		t.Errorf("Local.crt changed: %v", err)
	}
	entries, _ := os.ReadDir(certs(root))
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".trustprune-tmp-") {
			t.Errorf("temporary file %s left behind", e.Name())
		}
	}
}

func TestOfflineRebuild_BundleSymlinkKeepsTargetMode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks and modes")
	}
	offlineHome(t)
	root, a, _ := debianTestRoot(t)
	src := filepath.Join(root, "usr/share/ca-certificates/mozilla/Local.crt")
	if err := os.Chmod(src, 0o640); err != nil {
		t.Fatal(err)
	}
	bundle := filepath.Join(certs(root), "ca-certificates.crt")
	if err := os.Remove(bundle); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/usr/share/ca-certificates/mozilla/Local.crt", bundle); err != nil {
		t.Fatal(err)
	}
	if err := regenerateInRoot(t, root); err != nil {
		t.Fatalf("regenerateDebian: %v", err)
	}
	st, err := os.Lstat(bundle)
	if err != nil || !st.Mode().IsRegular() {
		t.Fatalf("bundle is not a regular file: %v", err)
	}
	if st.Mode().Perm() != 0o640 {
		t.Errorf("bundle mode = %o, want 640 from the symlink target", st.Mode().Perm())
	}
	if sst, _ := os.Stat(src); sst.Mode().Perm() != 0o640 {
		t.Errorf("Local.crt mode = %o, want 640", sst.Mode().Perm())
	}
	if got, _ := os.ReadFile(src); !bytes.Equal(got, a) {
		t.Errorf("Local.crt changed")
	}
}

func TestOfflineRebuild_SameInstanceReadsReplacedBundle(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks")
	}
	offlineHome(t)
	root, a, b := debianTestRoot(t)
	// The bundle is a symlink to Local.crt, and Local is disabled, so the
	// new bundle holds only Example.
	writeRootFile(t, root, "etc/ca-certificates.conf", []byte("!mozilla/Local.crt\nmozilla/Example.crt\n"))
	bundle := filepath.Join(certs(root), "ca-certificates.crt")
	if err := os.Remove(bundle); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/usr/share/ca-certificates/mozilla/Local.crt", bundle); err != nil {
		t.Fatal(err)
	}
	s, err := PlatformInRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = CloseOfflineRoot(s) }()
	ls := s.(offlineLinuxStore)
	before, err := ls.List(nil)
	if err != nil || len(before) != 1 || !bytes.Equal(before[0].Raw, pemCertificates(a)[0].Raw) {
		t.Fatalf("List before rebuild = %d certs, %v; want Local", len(before), err)
	}
	if err := ls.regenerateDebian(); err != nil {
		t.Fatalf("regenerateDebian: %v", err)
	}
	after, err := ls.List(nil)
	if err != nil {
		t.Fatalf("List after rebuild: %v", err)
	}
	if len(after) != 1 || !bytes.Equal(after[0].Raw, pemCertificates(b)[0].Raw) {
		t.Errorf("List after rebuild returned %d certs, want only Example", len(after))
	}
	info := ls.GetInfo()
	if info == nil || filepath.Clean(info.Path) != filepath.Clean(bundle) {
		t.Errorf("GetInfo path = %+v, want %s", info, bundle)
	}
	if src, _ := os.ReadFile(filepath.Join(root, "usr/share/ca-certificates/mozilla/Local.crt")); !bytes.Equal(src, a) {
		t.Errorf("Local.crt changed")
	}
}

func TestOfflineRebuild_BangKeepsUnrelatedLinkWithNormalizedName(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks")
	}
	offlineHome(t)
	root, a, b := debianTestRoot(t)
	// "My Root.crt" is disabled; its normalized link name is My_Root.pem.
	// My_Root.pem belongs to the unlisted mozilla/My_Root.crt instead.
	writeRootFile(t, root, "usr/share/ca-certificates/mozilla/My Root.crt", a)
	writeRootFile(t, root, "usr/share/ca-certificates/mozilla/My_Root.crt", b)
	writeRootFile(t, root, "etc/ca-certificates.conf", []byte("!mozilla/My Root.crt\nmozilla/Example.crt\n"))
	symlinkForTest(t, root, "etc/ssl/certs/My_Root.pem", "/usr/share/ca-certificates/mozilla/My_Root.crt")
	if err := regenerateInRoot(t, root); err != nil {
		t.Fatalf("regenerateDebian: %v", err)
	}
	target, err := os.Readlink(filepath.Join(certs(root), "My_Root.pem"))
	if err != nil || target != "/usr/share/ca-certificates/mozilla/My_Root.crt" {
		t.Errorf("My_Root.pem = %q, %v; want the unlisted My_Root.crt link kept", target, err)
	}

	// The disabled certificate's own normalized link is still removed.
	root2, a2, _ := debianTestRoot(t)
	writeRootFile(t, root2, "usr/share/ca-certificates/mozilla/My Root.crt", a2)
	writeRootFile(t, root2, "etc/ca-certificates.conf", []byte("!mozilla/My Root.crt\nmozilla/Example.crt\n"))
	symlinkForTest(t, root2, "etc/ssl/certs/My_Root.pem", "/usr/share/ca-certificates/mozilla/My Root.crt")
	if err := regenerateInRoot(t, root2); err != nil {
		t.Fatalf("regenerateDebian: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(certs(root2), "My_Root.pem")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("normalized link of the disabled certificate remains: %v", err)
	}
}

func TestOfflineRebuild_BangKeepsLinkThroughDirectorySymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks")
	}
	offlineHome(t)
	root, a, b := debianTestRoot(t)
	// My_Root.crt is disabled. The unlisted mozilla/sub/My_Root.crt is
	// reached through alias -> sub, so alias/../My_Root.crt names
	// mozilla/My_Root.crt lexically but leads to mozilla/sub/My_Root.crt.
	writeRootFile(t, root, "usr/share/ca-certificates/mozilla/My_Root.crt", a)
	writeRootFile(t, root, "usr/share/ca-certificates/mozilla/sub/My_Root.crt", b)
	if err := os.MkdirAll(filepath.Join(root, "usr/share/ca-certificates/mozilla/sub/nested"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("sub/nested", filepath.Join(root, "usr/share/ca-certificates/mozilla/alias")); err != nil {
		t.Fatal(err)
	}
	writeRootFile(t, root, "etc/ca-certificates.conf", []byte("!mozilla/My_Root.crt\nmozilla/Example.crt\n"))
	symlinkForTest(t, root, "etc/ssl/certs/My_Root.pem", "/usr/share/ca-certificates/mozilla/alias/../My_Root.crt")
	if err := regenerateInRoot(t, root); err != nil {
		t.Fatalf("regenerateDebian: %v", err)
	}
	if target, err := os.Readlink(filepath.Join(certs(root), "My_Root.pem")); err != nil || target != "/usr/share/ca-certificates/mozilla/alias/../My_Root.crt" {
		t.Errorf("My_Root.pem = %q, %v; want the unrelated link kept", target, err)
	}

	// A dangling link that leads to the disabled source is still removed.
	root2, a2, _ := debianTestRoot(t)
	writeRootFile(t, root2, "etc/ca-certificates.conf", []byte("!mozilla/Local.crt\nmozilla/Example.crt\n"))
	symlinkForTest(t, root2, "etc/ssl/certs/Local.pem", "/usr/share/ca-certificates/mozilla/Local.crt")
	if err := os.Remove(filepath.Join(root2, "usr/share/ca-certificates/mozilla/Local.crt")); err != nil {
		t.Fatal(err)
	}
	_ = a2
	if err := regenerateInRoot(t, root2); err != nil {
		t.Fatalf("regenerateDebian: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(certs(root2), "Local.pem")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("dangling link of the disabled certificate remains: %v", err)
	}
}

func TestOfflineRebuild_RetryAfterMissingBundleUpdatesStorePath(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks")
	}
	offlineHome(t)
	root, a, b := debianTestRoot(t)
	writeRootFile(t, root, "etc/ca-certificates.conf", []byte("!mozilla/Local.crt\nmozilla/Example.crt\n"))
	bundle := filepath.Join(certs(root), "ca-certificates.crt")
	if err := os.Remove(bundle); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/usr/share/ca-certificates/mozilla/Local.crt", bundle); err != nil {
		t.Fatal(err)
	}
	s, err := PlatformInRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = CloseOfflineRoot(s) }()
	ls := s.(offlineLinuxStore)
	// An earlier attempt removed the dangling bundle symlink and stopped
	// before publishing the new bundle.
	if err := os.Remove(bundle); err != nil {
		t.Fatal(err)
	}
	if err := ls.regenerateDebian(); err != nil {
		t.Fatalf("retry regenerateDebian: %v", err)
	}
	after, err := ls.List(nil)
	if err != nil {
		t.Fatalf("List after retry: %v", err)
	}
	if len(after) != 1 || !bytes.Equal(after[0].Raw, pemCertificates(b)[0].Raw) {
		t.Errorf("List after retry returned %d certs, want only Example", len(after))
	}
	if info := ls.GetInfo(); info == nil || filepath.Clean(info.Path) != filepath.Clean(bundle) {
		t.Errorf("GetInfo path = %+v, want %s", info, bundle)
	}
	if src, _ := os.ReadFile(filepath.Join(root, "usr/share/ca-certificates/mozilla/Local.crt")); !bytes.Equal(src, a) {
		t.Errorf("Local.crt changed")
	}
}

func TestOfflineRebuild_RefusesSourceThroughRemovedLink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks")
	}
	offlineHome(t)
	root, a, b := debianTestRoot(t)
	// Example.crt is listed but is a symlink through Local.pem, which the
	// rebuild removes because Local is disabled.
	writeRootFile(t, root, "etc/ca-certificates.conf", []byte("!mozilla/Local.crt\nmozilla/Example.crt\n"))
	symlinkForTest(t, root, "etc/ssl/certs/Local.pem", "/usr/share/ca-certificates/mozilla/Local.crt")
	ex := filepath.Join(root, "usr/share/ca-certificates/mozilla/Example.crt")
	if err := os.Remove(ex); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/ssl/certs/Local.pem", ex); err != nil {
		t.Fatal(err)
	}
	before := snapshotRootTree(t, root)
	err := regenerateInRoot(t, root)
	if err == nil || !strings.Contains(err.Error(), "would no longer resolve") {
		t.Fatalf("regenerateDebian = %v, want refusal for the source through Local.pem", err)
	}
	after := snapshotRootTree(t, root)
	for p, v := range before {
		if after[p] != v {
			t.Errorf("refused rebuild changed %s", p)
		}
	}
	for p := range after {
		if _, ok := before[p]; !ok {
			t.Errorf("refused rebuild created %s", p)
		}
	}
	_, _ = a, b
}

func TestOfflineRebuild_UnreadableBundleSymlinkTargetNotFatal(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("symlinks and file permissions")
	}
	offlineHome(t)
	// The bundle symlink points to an unreadable file that is not selected.
	root, _, b := debianTestRoot(t)
	secret := filepath.Join(root, "etc/ssl/private/secret.pem")
	writeRootFile(t, root, "etc/ssl/private/secret.pem", []byte("unreadable"))
	if err := os.Chmod(secret, 0); err != nil {
		t.Fatal(err)
	}
	bundle := filepath.Join(certs(root), "ca-certificates.crt")
	if err := os.Remove(bundle); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../private/secret.pem", bundle); err != nil {
		t.Fatal(err)
	}
	if err := regenerateInRoot(t, root); err != nil {
		t.Fatalf("regenerateDebian: %v", err)
	}
	st, err := os.Lstat(bundle)
	if err != nil || !st.Mode().IsRegular() {
		t.Fatalf("bundle is not a regular file: %v", err)
	}
	_ = b

	// The bundle symlink reaches an unreadable target through Local.pem,
	// which the rebuild removes because Local is disabled. Preservation
	// cannot read the content, so the rebuild falls back to replacing the
	// symlink at the end.
	root2, a2, b2 := debianTestRoot(t)
	writeRootFile(t, root2, "etc/ca-certificates.conf", []byte("!mozilla/Local.crt\nmozilla/Example.crt\n"))
	symlinkForTest(t, root2, "etc/ssl/certs/Local.pem", "/usr/share/ca-certificates/mozilla/Local.crt")
	if err := os.Chmod(filepath.Join(root2, "usr/share/ca-certificates/mozilla/Local.crt"), 0); err != nil {
		t.Fatal(err)
	}
	bundle2 := filepath.Join(certs(root2), "ca-certificates.crt")
	if err := os.Remove(bundle2); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("Local.pem", bundle2); err != nil {
		t.Fatal(err)
	}
	if err := regenerateInRoot(t, root2); err != nil {
		t.Fatalf("regenerateDebian with unreadable dependent bundle target: %v", err)
	}
	st, err = os.Lstat(bundle2)
	if err != nil || !st.Mode().IsRegular() {
		t.Fatalf("bundle is not a regular file: %v", err)
	}
	if err := os.Chmod(bundle2, 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(bundle2)
	if err != nil || !bytes.Equal(bytes.TrimSpace(got), bytes.TrimSpace(b2)) {
		t.Errorf("bundle should hold only Example")
	}
	_ = a2
}

func TestOfflineRebuild_PreservedBundleConflictRefusesBeforeChanges(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks")
	}
	offlineHome(t)
	root, _, _ := debianTestRoot(t)
	// ca-certificates.crt -> Local.pem -> Local.crt, Local disabled. The
	// bundle is preserved as a regular copy holding Local, so rehash needs
	// Local's hash link, and 17306e7d.0 is a regular file.
	writeRootFile(t, root, "etc/ca-certificates.conf", []byte("!mozilla/Local.crt\nmozilla/Example.crt\n"))
	symlinkForTest(t, root, "etc/ssl/certs/Local.pem", "/usr/share/ca-certificates/mozilla/Local.crt")
	bundle := filepath.Join(certs(root), "ca-certificates.crt")
	if err := os.Remove(bundle); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("Local.pem", bundle); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(certs(root), "17306e7d.0"), []byte("occupied"), 0o644); err != nil {
		t.Fatal(err)
	}
	before := snapshotRootTree(t, root)
	err := regenerateInRoot(t, root)
	if err == nil || !strings.Contains(err.Error(), "not a symlink") {
		t.Fatalf("regenerateDebian = %v, want hash link conflict", err)
	}
	after := snapshotRootTree(t, root)
	for p, v := range before {
		if after[p] != v {
			t.Errorf("refused rebuild changed %s", p)
		}
	}
	for p := range after {
		if _, ok := before[p]; !ok {
			t.Errorf("refused rebuild created %s", p)
		}
	}
}

func TestOfflineRebuild_RefusesSourceThroughRenumberedHashLink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks")
	}
	offlineHome(t)
	root, _, _ := debianTestRoot(t)
	// Example.crt is a symlink to 17306e7d.1 -> Local.pem. Local's bucket
	// ends with one link, so rehash removes 17306e7d.1 and creates
	// 17306e7d.0, and Example.crt would dangle.
	writeRootFile(t, root, "etc/ca-certificates.conf", []byte("mozilla/Local.crt\nmozilla/Example.crt\n"))
	symlinkForTest(t, root, "etc/ssl/certs/Local.pem", "/usr/share/ca-certificates/mozilla/Local.crt")
	symlinkForTest(t, root, "etc/ssl/certs/17306e7d.1", "Local.pem")
	ex := filepath.Join(root, "usr/share/ca-certificates/mozilla/Example.crt")
	if err := os.Remove(ex); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/ssl/certs/17306e7d.1", ex); err != nil {
		t.Fatal(err)
	}
	before := snapshotRootTree(t, root)
	err := regenerateInRoot(t, root)
	if err == nil || !strings.Contains(err.Error(), "would no longer resolve") {
		t.Fatalf("regenerateDebian = %v, want refusal for the source through 17306e7d.1", err)
	}
	after := snapshotRootTree(t, root)
	for p, v := range before {
		if after[p] != v {
			t.Errorf("refused rebuild changed %s", p)
		}
	}
	for p := range after {
		if _, ok := before[p]; !ok {
			t.Errorf("refused rebuild created %s", p)
		}
	}
}

func TestOfflineRebuild_RefusesDuplicateGeneratedLinkName(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks")
	}
	offlineHome(t)
	root, a, b := debianTestRoot(t)
	// mozilla/My Root.crt and local/My_Root.crt both map to My_Root.pem.
	writeRootFile(t, root, "usr/share/ca-certificates/mozilla/My Root.crt", a)
	writeRootFile(t, root, "usr/local/share/ca-certificates/My_Root.crt", b)
	writeRootFile(t, root, "etc/ca-certificates.conf", []byte("mozilla/My Root.crt\nmozilla/Example.crt\n"))
	before := snapshotRootTree(t, root)
	err := regenerateInRoot(t, root)
	if err == nil || !strings.Contains(err.Error(), "both map to") {
		t.Fatalf("regenerateDebian = %v, want refusal for duplicate link name", err)
	}
	after := snapshotRootTree(t, root)
	for p, v := range before {
		if after[p] != v {
			t.Errorf("refused rebuild changed %s", p)
		}
	}
	for p := range after {
		if _, ok := before[p]; !ok {
			t.Errorf("refused rebuild created %s", p)
		}
	}
}

func TestOfflineRebuild_UnreadableBundleTargetPublishesReadableBundle(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("symlinks and file permissions")
	}
	offlineHome(t)
	root, _, b := debianTestRoot(t)
	writeRootFile(t, root, "etc/ssl/private/secret.pem", []byte("unreadable"))
	if err := os.Chmod(filepath.Join(root, "etc/ssl/private/secret.pem"), 0); err != nil {
		t.Fatal(err)
	}
	bundle := filepath.Join(certs(root), "ca-certificates.crt")
	if err := os.Remove(bundle); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../private/secret.pem", bundle); err != nil {
		t.Fatal(err)
	}
	if err := regenerateInRoot(t, root); err != nil {
		t.Fatalf("regenerateDebian: %v", err)
	}
	st, err := os.Lstat(bundle)
	if err != nil || !st.Mode().IsRegular() {
		t.Fatalf("bundle is not a regular file: %v", err)
	}
	if st.Mode().Perm()&0o444 == 0 {
		t.Errorf("bundle mode = %o, want a readable mode", st.Mode().Perm())
	}
	s, err := PlatformInRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = CloseOfflineRoot(s) }()
	list, err := s.(Lister).List(nil)
	if err != nil {
		t.Fatalf("List after rebuild: %v", err)
	}
	if len(list) != 2 {
		t.Errorf("List returned %d certs, want 2", len(list))
	}
	_ = b
}

func TestOfflineRebuild_MissingBundleRootCanBeReopenedAndRebuilt(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks")
	}
	offlineHome(t)
	root, _, b := debianTestRoot(t)
	bundle := filepath.Join(certs(root), "ca-certificates.crt")
	// An interrupted rebuild removed a dangling bundle symlink during
	// rehash and stopped before publishing the new bundle.
	if err := os.Remove(bundle); err != nil {
		t.Fatal(err)
	}
	s, err := PlatformInRoot(root)
	if err != nil {
		t.Fatalf("PlatformInRoot with missing bundle: %v", err)
	}
	defer func() { _ = CloseOfflineRoot(s) }()
	ls, ok := s.(offlineLinuxStore)
	if !ok {
		t.Fatalf("PlatformInRoot returned %T", s)
	}
	if err := ls.debianLayout(); err != nil {
		t.Fatalf("debianLayout: %v", err)
	}
	if info := ls.GetInfo(); info == nil || filepath.Clean(info.Path) != filepath.Clean(bundle) {
		t.Errorf("GetInfo path = %+v, want %s", info, bundle)
	}
	if err := ls.regenerateDebian(); err != nil {
		t.Fatalf("retry regenerateDebian: %v", err)
	}
	list, err := ls.List(nil)
	if err != nil {
		t.Fatalf("List after retry: %v", err)
	}
	if len(list) != 2 {
		t.Errorf("List returned %d certs, want 2", len(list))
	}
	_ = b

	// A root without the Debian certificate directory is still not found.
	empty := t.TempDir()
	if err := os.MkdirAll(filepath.Join(empty, "usr/share/ca-certificates"), 0o755); err != nil {
		t.Fatal(err)
	}
	if s, err := PlatformInRoot(empty); err == nil {
		_ = CloseOfflineRoot(s)
		t.Errorf("PlatformInRoot opened a root without /etc/ssl/certs")
	}
}
