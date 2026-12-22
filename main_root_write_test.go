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
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/adamdecaf/trustprune/pkg/certutil"
)

// offlineWriteRoot builds a Debian/Ubuntu/Alpine-style root holding Local
// and Example, both listed in /etc/ca-certificates.conf.
func offlineWriteRoot(t *testing.T) (root string, local, example []byte) {
	t.Helper()
	root = t.TempDir()
	local = readOfflineTestFile(t, filepath.Join("testdata", "localcert.pem"))
	example = readOfflineTestFile(t, filepath.Join("testdata", "example.crt"))
	files := map[string][]byte{
		"usr/share/ca-certificates/mozilla/Local.crt":   local,
		"usr/share/ca-certificates/mozilla/Example.crt": example,
		"etc/ca-certificates.conf":                      []byte("mozilla/Local.crt\nmozilla/Example.crt\n"),
		"etc/ssl/certs/ca-certificates.crt":             append(append([]byte{}, local...), example...),
	}
	for rel, data := range files {
		full := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if runtime.GOOS != "windows" {
		links := map[string]string{
			"etc/ssl/certs/Local.pem":   "/usr/share/ca-certificates/mozilla/Local.crt",
			"etc/ssl/certs/Example.pem": "/usr/share/ca-certificates/mozilla/Example.crt",
		}
		for rel, target := range links {
			if err := os.Symlink(target, filepath.Join(root, filepath.FromSlash(rel))); err != nil {
				t.Fatal(err)
			}
		}
	}
	return root, local, example
}

func readOfflineTestFile(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path) //nolint:gosec // test fixture or temp file
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func countCerts(t *testing.T, pem []byte) int {
	t.Helper()
	certs, err := certutil.ParsePEM(pem)
	if err != nil {
		t.Fatalf("parse PEM: %v", err)
	}
	return len(certs)
}

func fingerprintOfPEM(t *testing.T, pem []byte) string {
	t.Helper()
	certs, err := certutil.ParsePEM(pem)
	if err != nil || len(certs) == 0 {
		t.Fatalf("parse PEM: %v", err)
	}
	return certutil.GetHexSHA256Fingerprint(*certs[0])
}

// blockHostRefresh puts fake sudo and refresh binaries first on PATH. Each
// records that it ran, so a test can prove offline writes never call them.
func blockHostRefresh(t *testing.T) (marker string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		return ""
	}
	dir := t.TempDir()
	marker = filepath.Join(dir, "called")
	for _, name := range []string{"sudo", "update-ca-certificates", "update-ca-trust", "trust", "openssl"} {
		script := "#!/bin/sh\necho " + name + " >> '" + marker + "'\nexit 1\n"
		if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0o755); err != nil { //nolint:gosec // test helper binary
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return marker
}

// hostStoreSnapshot records the host CA bundle and source directory so a
// test can prove offline writes leave them alone.
func hostStoreSnapshot(t *testing.T) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, p := range []string{"/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/cert.pem"} {
		if data, err := os.ReadFile(p); err == nil { //nolint:gosec // host path read for comparison only
			out[p] = string(data)
		}
	}
	for _, dir := range []string{"/usr/share/ca-certificates", "/usr/local/share/ca-certificates", "/etc/ssl/certs"} {
		_ = filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
			if err != nil || info.IsDir() {
				return nil //nolint:nilerr // missing host dirs are fine
			}
			if info.Mode()&os.ModeSymlink != 0 {
				target, _ := os.Readlink(p)
				out[p] = "link:" + target
				return nil
			}
			if info.Mode().IsRegular() {
				data, _ := os.ReadFile(p) //nolint:gosec // host path read for comparison only
				out[p] = string(data)
			}
			return nil
		})
	}
	return out
}

func runOfflineCLI(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errBuf bytes.Buffer
	var code int
	printed := captureProcessStdout(t, func() {
		code = run(append([]string{"trustprune"}, args...), &out, &errBuf)
	})
	return code, printed + out.String(), errBuf.String()
}

func TestCLI_RootFlag_OfflineWrites(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	marker := blockHostRefresh(t)
	hostBefore := hostStoreSnapshot(t)

	for _, layout := range []string{"debian", "ubuntu", "alpine"} {
		t.Run(layout, func(t *testing.T) {
			root, local, example := offlineWriteRoot(t)
			bundlePath := filepath.Join(root, "etc", "ssl", "certs", "ca-certificates.crt")

			// create reads the root and writes the allowlisted certificates.
			al := filepath.Join(t.TempDir(), "allowlist.json")
			body, _ := json.Marshal(map[string]any{"fingerprints": []string{fingerprintOfPEM(t, local)}})
			if err := os.WriteFile(al, body, 0o644); err != nil {
				t.Fatal(err)
			}
			created := filepath.Join(t.TempDir(), "created.pem")
			if code, out, errOut := runOfflineCLI(t, "create", "--root", root, "--file", al, "--out", created); code != 0 {
				t.Fatalf("create --root: code=%d stdout=%q stderr=%q", code, out, errOut)
			}
			got := readOfflineTestFile(t, created)
			if countCerts(t, got) != 1 || fingerprintOfPEM(t, got) != fingerprintOfPEM(t, local) {
				t.Fatalf("create --root wrote %d certs, want only Local", countCerts(t, got))
			}
			if !bytes.Equal(readOfflineTestFile(t, bundlePath), append(append([]byte{}, local...), example...)) {
				t.Fatalf("create --root modified the bundle")
			}

			// backup, then allowlist removes Example and regenerates the bundle.
			if code, out, errOut := runOfflineCLI(t, "backup", "--root", root); code != 0 {
				t.Fatalf("backup --root: code=%d stdout=%q stderr=%q", code, out, errOut)
			}
			if code, out, errOut := runOfflineCLI(t, "allowlist", "--root", root, "--file", al); code != 0 {
				t.Fatalf("allowlist --root: code=%d stdout=%q stderr=%q", code, out, errOut)
			}
			got = readOfflineTestFile(t, bundlePath)
			if countCerts(t, got) != 1 || fingerprintOfPEM(t, got) != fingerprintOfPEM(t, local) {
				t.Fatalf("bundle after allowlist --root has %d certs, want only Local", countCerts(t, got))
			}

			// add puts a certificate in the local directory and regenerates.
			lots := filepath.Join(t.TempDir(), "lots.crt")
			if err := os.WriteFile(lots, readOfflineTestFile(t, filepath.Join("testdata", "lots.crt")), 0o644); err != nil {
				t.Fatal(err)
			}
			if code, out, errOut := runOfflineCLI(t, "add", "--root", root, "--file", lots); code != 0 {
				t.Fatalf("add --root: code=%d stdout=%q stderr=%q", code, out, errOut)
			}
			afterAdd := countCerts(t, readOfflineTestFile(t, bundlePath))
			if afterAdd <= 1 {
				t.Fatalf("bundle after add --root has %d certs, want Local plus added", afterAdd)
			}

			// restore brings Example back from the offline backup.
			if code, out, errOut := runOfflineCLI(t, "restore", "--root", root); code != 0 {
				t.Fatalf("restore --root: code=%d stdout=%q stderr=%q", code, out, errOut)
			}
			restored := readOfflineTestFile(t, filepath.Join(root, "usr", "share", "ca-certificates", "mozilla", "Example.crt"))
			if !bytes.Equal(restored, example) {
				t.Fatalf("restore --root did not restore Example.crt")
			}
			found := false
			certs, err := certutil.ParsePEM(readOfflineTestFile(t, bundlePath))
			if err != nil {
				t.Fatal(err)
			}
			for _, c := range certs {
				if certutil.GetHexSHA256Fingerprint(*c) == fingerprintOfPEM(t, example) {
					found = true
				}
			}
			if !found {
				t.Fatalf("bundle after restore --root does not hold Example")
			}
			if leftovers, _ := filepath.Glob(filepath.Join(root, "usr", "share", "ca-certificates.restore-*")); len(leftovers) != 0 {
				t.Errorf("restore left temporary directories: %v", leftovers)
			}
			if tmps, _ := filepath.Glob(filepath.Join(root, "etc", "ssl", "certs", ".trustprune-tmp-*")); len(tmps) != 0 {
				t.Errorf("writes left temporary files: %v", tmps)
			}
		})
	}

	if marker != "" {
		if called, err := os.ReadFile(marker); err == nil { //nolint:gosec // test marker
			t.Errorf("offline writes ran host binaries: %s", strings.TrimSpace(string(called)))
		}
	}
	hostAfter := hostStoreSnapshot(t)
	if len(hostAfter) != len(hostBefore) {
		t.Errorf("host store entries changed: before %d after %d", len(hostBefore), len(hostAfter))
	}
	for p, before := range hostBefore {
		if hostAfter[p] != before {
			t.Errorf("host path %s changed during offline writes", p)
		}
	}
	if _, err := os.Stat(filepath.Join(home, ".trustprune", "linux")); err == nil && runtime.GOOS != "darwin" {
		t.Errorf("offline writes created the host linux backup directory")
	}
}

func TestCLI_RootFlag_OfflineWriteErrors(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	root, _, _ := offlineWriteRoot(t)
	for _, args := range [][]string{
		{"add", "--root", root, "--store", "x.pem", "--file", "testdata/lots.crt"},
		{"restore", "--root", root, "--bundle", "x.pem"},
		{"create", "--root", root, "--store", "x.pem", "--file", "testdata/complete-whitelist.json"},
		{"allowlist", "--root", root, "--bundle", "x.pem", "--file", "testdata/complete-whitelist.json"},
		{"allowlist", "--root", root, "--verify-hosts", "example.com", "--file", "testdata/complete-whitelist.json"},
		{"apps", "--root", root},
	} {
		code, _, errOut := runOfflineCLI(t, args...)
		if code == 0 {
			t.Errorf("%v succeeded, want a usage error", args)
		}
		if !strings.Contains(errOut, "--root") {
			t.Errorf("%v stderr %q, want a --root message", args, errOut)
		}
	}
}
