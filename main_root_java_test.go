// Copyright 2026 Adam Shannon
//
// SPDX-License-Identifier: GPL-3.0-only
//
// Licensed under the GNU General Public License v3.0 only (GPL-3.0-only).
// You may obtain a copy of the License at
//
//     https://www.gnu.org/licenses/gpl-3.0.html
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package main

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/adamdecaf/trustprune/pkg/certutil"
)

// javaCLIRoot builds a root with a cacerts holding the Local certificate at
// usr/lib/jvm/java-21/lib/security/cacerts, copied from a checked-in keystore
// so the test does not need keytool.
func javaCLIRoot(t *testing.T, fixture string) (root, keystore string) {
	t.Helper()
	root = t.TempDir()
	keystore = filepath.Join(root, "usr", "lib", "jvm", "java-21", "lib", "security", "cacerts")
	if err := os.MkdirAll(filepath.Dir(keystore), 0o755); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join("testdata", "java-root", fixture)) //nolint:gosec // test fixture path
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keystore, data, 0o644); err != nil {
		t.Fatal(err)
	}
	return root, keystore
}

func mustCert(t *testing.T, p string) *x509.Certificate {
	t.Helper()
	data, err := os.ReadFile(p) //nolint:gosec // test fixture path
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(data)
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func readJavaTestFile(t *testing.T, p string) []byte {
	t.Helper()
	data, err := os.ReadFile(p) //nolint:gosec // test path
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestCLI_RootFlag_Java(t *testing.T) {
	for _, fixture := range []string{"local-jks.cacerts", "local-p12.cacerts"} {
		t.Run(fixture, func(t *testing.T) {
			testCLIRootFlagJava(t, fixture)
		})
	}
}

func testCLIRootFlagJava(t *testing.T, fixture string) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("TRUSTPRUNE_JAVA_STOREPASS", "")
	marker := blockHostRefresh(t)
	root, keystore := javaCLIRoot(t, fixture)
	before, _ := os.ReadFile(keystore) //nolint:gosec // test keystore path

	code, out, errOut := runOfflineCLI(t, "list", "--app", "java", "--root", root)
	if code != 0 || !strings.Contains(out, "Acme") {
		t.Fatalf("list: code %d out %q err %q", code, out, errOut)
	}
	if code, _, errOut = runOfflineCLI(t, "backup", "--app", "java", "--root", root); code != 0 {
		t.Fatalf("backup: code %d err %q", code, errOut)
	}
	example, _ := filepath.Abs(filepath.Join("testdata", "example.crt"))
	if code, _, errOut = runOfflineCLI(t, "add", "--app", "java", "--root", root, "--file", example); code != 0 {
		t.Fatalf("add: code %d err %q", code, errOut)
	}
	code, out, _ = runOfflineCLI(t, "list", "--app", "java", "--root", root)
	if code != 0 || !strings.Contains(out, "Starfield") {
		t.Fatalf("list after add: code %d out %q", code, out)
	}
	allow := filepath.Join(t.TempDir(), "allow.yaml")
	if err := os.WriteFile(allow, []byte("fingerprints:\n  - \""+certutil.GetHexSHA256Fingerprint(*mustCert(t, "testdata/localcert.pem"))+"\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut = runOfflineCLI(t, "allowlist", "--app", "java", "--root", root, "--file", allow); code != 0 {
		t.Fatalf("allowlist: code %d err %q", code, errOut)
	}
	code, out, _ = runOfflineCLI(t, "list", "--app", "java", "--root", root)
	if code != 0 || strings.Contains(out, "Starfield") || !strings.Contains(out, "Acme") {
		t.Fatalf("list after allowlist: code %d out %q", code, out)
	}
	if code, _, errOut = runOfflineCLI(t, "restore", "--app", "java", "--root", root); code != 0 {
		t.Fatalf("restore: code %d err %q", code, errOut)
	}
	after, _ := os.ReadFile(keystore) //nolint:gosec // test keystore path
	if !bytes.Equal(before, after) {
		t.Fatal("restore did not bring back the backup")
	}

	// --store picks a keystore inside the root, as a guest path
	custom := filepath.Join(root, "opt", "cacerts")
	if err := os.MkdirAll(filepath.Dir(custom), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(custom, before, 0o644); err != nil {
		t.Fatal(err)
	}
	if code, out, errOut = runOfflineCLI(t, "list", "--app", "java", "--root", root, "--store", "/opt/cacerts"); code != 0 || !strings.Contains(out, "Acme") {
		t.Fatalf("list --store: code %d out %q err %q", code, out, errOut)
	}
	if code, _, errOut = runOfflineCLI(t, "list", "--app", "openssl", "--root", root, "--store", "/opt/cacerts"); code == 0 {
		t.Fatalf("--store with --root accepted for openssl: %q", errOut)
	}
	if marker != "" {
		if _, err := os.Stat(marker); err == nil {
			t.Fatal("offline java ran sudo or a host refresh binary")
		}
	}
}

func TestCLI_RootFlag_JavaStoreOverride(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("TRUSTPRUNE_JAVA_STOREPASS", "")
	marker := blockHostRefresh(t)
	root, discovered := javaCLIRoot(t, "local-jks.cacerts")
	discoveredBefore := readJavaTestFile(t, discovered)
	custom := filepath.Join(root, "opt", "cacerts")
	if err := os.MkdirAll(filepath.Dir(custom), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(custom, discoveredBefore, 0o644); err != nil {
		t.Fatal(err)
	}
	example, _ := filepath.Abs(filepath.Join("testdata", "example.crt"))

	// backup and add with --store change only the named keystore
	if code, _, errOut := runOfflineCLI(t, "backup", "--app", "java", "--root", root, "--store", "/opt/cacerts"); code != 0 {
		t.Fatalf("backup --store: code %d err %q", code, errOut)
	}
	if code, _, errOut := runOfflineCLI(t, "add", "--app", "java", "--root", root, "--store", "/opt/cacerts", "--file", example); code != 0 {
		t.Fatalf("add --store: code %d err %q", code, errOut)
	}
	code, out, errOut := runOfflineCLI(t, "list", "--app", "java", "--root", root, "--store", custom)
	if code != 0 || !strings.Contains(out, "Starfield") {
		t.Fatalf("list --store after add: code %d out %q err %q", code, out, errOut)
	}
	if !bytes.Equal(discoveredBefore, readJavaTestFile(t, discovered)) {
		t.Fatal("add --store changed the discovered keystore")
	}

	// create --store reads the named keystore and writes its certificates
	al := filepath.Join(t.TempDir(), "allow-all.yaml")
	localFP := certutil.GetHexSHA256Fingerprint(*mustCert(t, "testdata/localcert.pem"))
	exampleFP := certutil.GetHexSHA256Fingerprint(*mustCert(t, "testdata/example.crt"))
	if err := os.WriteFile(al, []byte("fingerprints:\n  - \""+localFP+"\"\n  - \""+exampleFP+"\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	created := filepath.Join(t.TempDir(), "created.pem")
	if code, _, errOut = runOfflineCLI(t, "create", "--app", "java", "--root", root, "--store", "/opt/cacerts", "--file", al, "--out", created); code != 0 {
		t.Fatalf("create --store: code %d err %q", code, errOut)
	}
	if got := readJavaTestFile(t, created); !strings.Contains(string(got), "BEGIN CERTIFICATE") || strings.Count(string(got), "BEGIN CERTIFICATE") != 2 {
		t.Fatalf("create --store output:\n%s", got)
	}
	created = filepath.Join(t.TempDir(), "created-discovered.pem")
	if code, _, errOut = runOfflineCLI(t, "create", "--app", "java", "--root", root, "--file", al, "--out", created); code != 0 {
		t.Fatalf("create discovered: code %d err %q", code, errOut)
	}
	if got := readJavaTestFile(t, created); strings.Count(string(got), "BEGIN CERTIFICATE") != 1 {
		t.Fatalf("create without --store output:\n%s", got)
	}

	// allowlist --store removes from the named keystore only
	allow := filepath.Join(t.TempDir(), "allow-local.yaml")
	if err := os.WriteFile(allow, []byte("fingerprints:\n  - \""+localFP+"\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut = runOfflineCLI(t, "allowlist", "--app", "java", "--root", root, "--store", "/opt/cacerts", "--file", allow); code != 0 {
		t.Fatalf("allowlist --store: code %d err %q", code, errOut)
	}
	code, out, _ = runOfflineCLI(t, "list", "--app", "java", "--root", root, "--store", "/opt/cacerts")
	if code != 0 || strings.Contains(out, "Starfield") || !strings.Contains(out, "Acme") {
		t.Fatalf("list --store after allowlist: code %d out %q", code, out)
	}

	// restore --store brings back the backup of the named keystore
	if code, _, errOut = runOfflineCLI(t, "restore", "--app", "java", "--root", root, "--store", "/opt/cacerts"); code != 0 {
		t.Fatalf("restore --store: code %d err %q", code, errOut)
	}
	if !bytes.Equal(discoveredBefore, readJavaTestFile(t, custom)) {
		t.Fatal("restore --store did not bring back the backup")
	}
	if !bytes.Equal(discoveredBefore, readJavaTestFile(t, discovered)) {
		t.Fatal("discovered keystore changed")
	}

	// --store with --root is refused for other apps, on every command
	for _, c := range []string{"add", "allowlist", "backup", "restore", "create"} {
		args := []string{c, "--app", "certifi", "--root", root, "--store", "/opt/cacerts"}
		if c == "add" {
			args = append(args, "--file", example)
		}
		if c == "allowlist" {
			args = append(args, "--file", allow)
		}
		if code, _, errOut = runOfflineCLI(t, args...); code != 2 {
			t.Fatalf("%s --root --store for certifi: code %d err %q", c, code, errOut)
		}
	}
	if marker != "" {
		if _, err := os.Stat(marker); err == nil {
			t.Fatal("offline java ran sudo or a host refresh binary")
		}
	}
}
