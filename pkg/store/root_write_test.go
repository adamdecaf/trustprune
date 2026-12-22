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
	"crypto/x509"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/adamdecaf/trustprune/pkg/allowlist"
	"github.com/adamdecaf/trustprune/pkg/certutil"
)

func fingerprintOf(t *testing.T, pem []byte) string {
	t.Helper()
	certs, err := certutil.ParsePEM(pem)
	if err != nil || len(certs) == 0 {
		t.Fatalf("parse: %v", err)
	}
	return certutil.GetHexSHA256Fingerprint(*certs[0])
}

func allowlistOf(fps ...string) allowlist.Allowlist {
	return allowlist.Allowlist{Fingerprints: fps}
}

func bundleCerts(t *testing.T, root string) []*x509.Certificate {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(root, "etc", "ssl", "certs", "ca-certificates.crt"))
	if err != nil {
		t.Fatal(err)
	}
	certs, err := certutil.ParsePEM(data)
	if err != nil {
		t.Fatal(err)
	}
	return certs
}

func withLinuxRoot(t *testing.T, root string, fn func(s Store)) {
	t.Helper()
	s, err := PlatformInRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = CloseOfflineRoot(s) }()
	fn(s)
}

func TestOfflineRootWrite_AllowlistRegeneratesDebianBundle(t *testing.T) {
	offlineHome(t)
	root, a, b := debianTestRoot(t)
	withLinuxRoot(t, root, func(s Store) {
		if err := s.Remove(allowlistOf(fingerprintOf(t, a))); err != nil {
			t.Fatalf("Remove: %v", err)
		}
	})
	got := bundleCerts(t, root)
	if len(got) != 1 || certutil.GetHexSHA256Fingerprint(*got[0]) != fingerprintOf(t, a) {
		t.Fatalf("bundle has %d certs after allowlist, want only Local", len(got))
	}
	example, err := os.ReadFile(filepath.Join(root, "usr/share/ca-certificates/mozilla/Example.crt"))
	if err != nil {
		t.Fatal(err)
	}
	if len(bytes.TrimSpace(example)) != 0 {
		t.Errorf("Example.crt still holds a certificate: %q", example)
	}
	_ = b
	if target, err := os.Readlink(filepath.Join(root, "etc/ssl/certs/Local.pem")); err != nil || target != "/usr/share/ca-certificates/mozilla/Local.crt" {
		t.Errorf("Local.pem -> %q, %v; want /usr/share/ca-certificates/mozilla/Local.crt", target, err)
	}
}

func TestOfflineRootWrite_AddAndRestore(t *testing.T) {
	offlineHome(t)
	root, a, b := debianTestRoot(t)
	// Start with only Local trusted.
	writeRootFile(t, root, "etc/ca-certificates.conf", []byte("mozilla/Local.crt\n"))
	writeRootFile(t, root, "etc/ssl/certs/ca-certificates.crt", a)
	var backup string
	withLinuxRoot(t, root, func(s Store) {
		var err error
		backup, err = BackupWithPath(s)
		if err != nil {
			t.Fatal(err)
		}
	})
	added := readTestdata(t, "lots.crt")
	addedCerts, err := certutil.Decode(added)
	if err != nil || len(addedCerts) == 0 {
		t.Fatalf("lots.crt: %v", err)
	}
	withLinuxRoot(t, root, func(s Store) {
		if err := s.Add(addedCerts[:1]); err != nil {
			t.Fatalf("Add: %v", err)
		}
	})
	fp := certutil.GetHexSHA256Fingerprint(*addedCerts[0])
	if _, err := os.Stat(filepath.Join(root, "usr/local/share/ca-certificates", fp+".crt")); err != nil {
		t.Errorf("added certificate not written to local dir: %v", err)
	}
	before := len(bundleCerts(t, root))
	if before != 1+1 {
		t.Fatalf("bundle has %d certs after add, want 2", before)
	}
	withLinuxRoot(t, root, func(s Store) {
		if err := s.Restore(backup); err != nil {
			t.Fatalf("Restore: %v", err)
		}
	})
	// Example is in the restored source directory but not listed in
	// /etc/ca-certificates.conf, so it stays untrusted. The backup also
	// records /usr/local/share/ca-certificates, so the added local
	// certificate is removed again.
	got := map[string]bool{}
	for _, c := range bundleCerts(t, root) {
		got[certutil.GetHexSHA256Fingerprint(*c)] = true
	}
	if !got[fingerprintOf(t, a)] || got[fingerprintOf(t, b)] || got[fp] || len(got) != 1 {
		t.Fatalf("bundle after restore has Local=%v Example=%v added=%v (%d certs); want only Local", got[fingerprintOf(t, a)], got[fingerprintOf(t, b)], got[fp], len(got))
	}
	if _, err := os.Stat(filepath.Join(root, "usr/local/share/ca-certificates", fp+".crt")); !os.IsNotExist(err) {
		t.Errorf("added local certificate still present after restore: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "usr/share/ca-certificates/mozilla/Example.crt")); err != nil {
		t.Errorf("Example.crt not restored to the source directory: %v", err)
	}
	_ = b
}

func TestOfflineRootWrite_MatchesUpdateCaCertificates(t *testing.T) {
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
	// Restore from the backup of the unchanged root regenerates the bundle
	// and links from the same inputs update-ca-certificates used.
	withLinuxRoot(t, root, func(s Store) {
		backup, err := BackupWithPath(s)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Restore(backup); err != nil {
			t.Fatalf("Restore: %v", err)
		}
	})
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
	refLinks := hashAndPemLinks(t, filepath.Join(ref, "etc/ssl/certs"))
	gotLinks := hashAndPemLinks(t, filepath.Join(root, "etc/ssl/certs"))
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
}

func TestOfflineRootWrite_RejectsEscapingSymlinks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need extra privileges on Windows")
	}
	offlineHome(t)
	root, a, b0 := debianTestRoot(t)
	outside := filepath.Join(t.TempDir(), "outside.crt")
	if err := os.WriteFile(outside, a, 0o644); err != nil {
		t.Fatal(err)
	}
	// A trusted source file is a symlink to a file outside the root, so
	// regenerating the bundle would have to read through it.
	src := filepath.Join(root, "usr/share/ca-certificates/mozilla/Local.crt")
	if err := os.Remove(src); err != nil {
		t.Fatal(err)
	}
	relOutside, err := filepath.Rel(filepath.Dir(src), outside)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(relOutside, src); err != nil {
		t.Fatal(err)
	}
	// The bundle path itself is a symlink to a file outside the root.
	root3, _, b := debianTestRoot(t)
	outsideBundle := filepath.Join(t.TempDir(), "outside-bundle.crt")
	if err := os.WriteFile(outsideBundle, b, 0o644); err != nil {
		t.Fatal(err)
	}
	bundle := filepath.Join(root3, "etc/ssl/certs/ca-certificates.crt")
	if err := os.Remove(bundle); err != nil {
		t.Fatal(err)
	}
	relBundle, err := filepath.Rel(filepath.Dir(bundle), outsideBundle)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(relBundle, bundle); err != nil {
		t.Fatal(err)
	}
	withLinuxRoot(t, root, func(s Store) {
		if err := s.Remove(allowlistOf(fingerprintOf(t, b0))); err == nil {
			t.Errorf("Remove through a source symlink leaving the root succeeded, want error")
		}
	})
	got, err := os.ReadFile(outside)
	if err != nil || !bytes.Equal(got, a) {
		t.Errorf("file outside the root was modified: %v", err)
	}
	if s, err := PlatformInRoot(root3); err == nil {
		err := s.Remove(allowlistOf(fingerprintOf(t, a)))
		_ = CloseOfflineRoot(s)
		if err == nil {
			t.Errorf("Remove with a bundle symlink leaving the root succeeded, want error")
		}
	}
	if got, err := os.ReadFile(outsideBundle); err != nil || !bytes.Equal(got, b) {
		t.Errorf("bundle target outside the root was modified: %v", err)
	}

	// The local add directory is a symlink to a directory outside the root.
	root2, _, _ := debianTestRoot(t)
	outsideDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root2, "usr/local/share"), 0o755); err != nil {
		t.Fatal(err)
	}
	relDir, err := filepath.Rel(filepath.Join(root2, "usr/local/share"), outsideDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(relDir, filepath.Join(root2, "usr/local/share/ca-certificates")); err != nil {
		t.Fatal(err)
	}
	certs, _ := certutil.ParsePEM(readTestdata(t, "lots.crt"))
	withLinuxRoot(t, root2, func(s Store) {
		if err := s.Add(certs[:1]); err == nil {
			t.Errorf("Add through a local directory symlink leaving the root succeeded, want error")
		}
	})
	if ents, _ := os.ReadDir(outsideDir); len(ents) != 0 {
		t.Errorf("directory outside the root was written: %v", ents)
	}
}

func TestOfflineRootWrite_OpenSSLBundle(t *testing.T) {
	offlineHome(t)
	root := t.TempDir()
	a := readTestdata(t, "localcert.pem")
	b := readTestdata(t, "example.crt")
	writeRootFile(t, root, "etc/ssl/certs/ca-certificates.crt", a)
	open := func() Store {
		s, err := ForAppInRoot("openssl", root)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	s := open()
	backup, err := BackupWithPath(s)
	if err != nil {
		t.Fatal(err)
	}
	bc, _ := certutil.ParsePEM(b)
	if err := s.Add(bc); err != nil {
		t.Fatalf("Add: %v", err)
	}
	_ = CloseOfflineRoot(s)
	data, _ := os.ReadFile(filepath.Join(root, "etc/ssl/certs/ca-certificates.crt"))
	if certs, _ := certutil.ParsePEM(data); len(certs) != 2 {
		t.Fatalf("bundle has %d certs after add, want 2", len(certs))
	}
	s = open()
	if err := s.Remove(allowlistOf(fingerprintOf(t, a))); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	_ = CloseOfflineRoot(s)
	data, _ = os.ReadFile(filepath.Join(root, "etc/ssl/certs/ca-certificates.crt"))
	if certs, _ := certutil.ParsePEM(data); len(certs) != 1 || certutil.GetHexSHA256Fingerprint(*certs[0]) != fingerprintOf(t, a) {
		t.Fatalf("bundle after allowlist does not hold only Local")
	}
	s = open()
	if err := s.Restore(backup); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	_ = CloseOfflineRoot(s)
	data, _ = os.ReadFile(filepath.Join(root, "etc/ssl/certs/ca-certificates.crt"))
	if !bytes.Equal(data, a) {
		t.Fatalf("bundle after restore differs from the backup")
	}
}
