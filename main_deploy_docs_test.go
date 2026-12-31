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
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// The shell examples in docs/deploy.md live between HTML comment markers.
// These tests run those commands against fixture stores.

func deploySnippet(t *testing.T, name string) string {
	t.Helper()
	doc, err := os.ReadFile(filepath.Join("docs", "deploy.md"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(doc)
	start := "<!-- " + name + ":start -->\n"
	end := "<!-- " + name + ":end -->"
	i := strings.Index(text, start)
	j := strings.Index(text, end)
	if i < 0 || j < i {
		t.Fatalf("docs/deploy.md has no %s markers", name)
	}
	block := text[i+len(start) : j]
	lines := strings.Split(strings.TrimSpace(block), "\n")
	if len(lines) < 3 || !strings.HasPrefix(lines[0], "```") || lines[len(lines)-1] != "```" {
		t.Fatalf("%s block is not a fenced code block:\n%s", name, block)
	}
	return strings.Join(lines[1:len(lines)-1], "\n") + "\n"
}

func deployCommands(t *testing.T, name string) [][]string {
	t.Helper()
	var cmds [][]string
	for _, line := range strings.Split(deploySnippet(t, name), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] != "trustprune" {
			t.Fatalf("%s command does not start with trustprune: %q", name, line)
		}
		cmds = append(cmds, fields[1:])
	}
	if len(cmds) == 0 {
		t.Fatalf("%s has no trustprune commands", name)
	}
	return cmds
}

func writeDeployAllowlist(t *testing.T, dir string, keep []byte) string {
	t.Helper()
	path := filepath.Join(dir, "allowlist.yaml")
	body := "fingerprints:\n  - \"" + fingerprintOfPEM(t, keep) + "\"\n"
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func countPEM(t *testing.T, path string) int {
	t.Helper()
	data, err := os.ReadFile(path) //nolint:gosec // G304: path is inside the test temp dir
	if err != nil {
		t.Fatal(err)
	}
	return strings.Count(string(data), "BEGIN CERTIFICATE")
}

func TestDeployGuideOpenSSLBundleExample(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("docs/deploy.md examples are written for Linux image builds")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	dir := t.TempDir()
	local := readOfflineTestFile(t, filepath.Join("testdata", "localcert.pem"))
	example := readOfflineTestFile(t, filepath.Join("testdata", "example.crt"))
	bundle := filepath.Join(dir, "ca-bundle.pem")
	if err := os.WriteFile(bundle, append(append([]byte{}, local...), example...), 0o644); err != nil {
		t.Fatal(err)
	}
	writeDeployAllowlist(t, dir, local)

	cmds := deployCommands(t, "deploy-openssl-bundle")
	if len(cmds) != 1 {
		t.Fatalf("openssl bundle example has %d commands, want 1", len(cmds))
	}
	t.Chdir(dir)
	code, out, errOut := runOfflineCLI(t, cmds[0]...)
	if code != 0 {
		t.Fatalf("documented openssl bundle command: code=%d stdout=%q stderr=%q", code, out, errOut)
	}
	if n := countPEM(t, bundle); n != 1 {
		t.Fatalf("bundle has %d certificates after the documented command, want 1", n)
	}
}

func TestDeployGuideCreateBundleExample(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("docs/deploy.md examples are written for Linux image builds")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	dir := t.TempDir()
	local := readOfflineTestFile(t, filepath.Join("testdata", "localcert.pem"))
	example := readOfflineTestFile(t, filepath.Join("testdata", "example.crt"))
	bundle := filepath.Join(dir, "source.pem")
	if err := os.WriteFile(bundle, append(append([]byte{}, local...), example...), 0o644); err != nil {
		t.Fatal(err)
	}
	writeDeployAllowlist(t, dir, local)

	cmds := deployCommands(t, "deploy-create-bundle")
	if len(cmds) != 1 {
		t.Fatalf("create bundle example has %d commands, want 1", len(cmds))
	}
	// The documented command reads the platform store. Point it at the fixture
	// bundle so the test does not depend on the host store.
	args := append([]string{}, cmds[0]...)
	args = append(args, "--app", "openssl", "--bundle", bundle)
	t.Chdir(dir)
	code, out, errOut := runOfflineCLI(t, args...)
	if code != 0 {
		t.Fatalf("documented create command: code=%d stdout=%q stderr=%q", code, out, errOut)
	}
	if n := countPEM(t, filepath.Join(dir, "ca-certificates.crt")); n != 1 {
		t.Fatalf("created bundle has %d certificates, want 1", n)
	}
	if n := countPEM(t, bundle); n != 2 {
		t.Fatalf("create changed the source bundle: %d certificates, want 2", n)
	}
}

func TestDeployGuideOfflineRootExample(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("docs/deploy.md examples are written for Linux image builds")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	marker := blockHostRefresh(t)
	root, local, _ := offlineWriteRoot(t)
	dir := t.TempDir()
	writeDeployAllowlist(t, dir, local)
	if err := os.Symlink(root, filepath.Join(dir, "rootfs")); err != nil {
		t.Fatal(err)
	}

	cmds := deployCommands(t, "deploy-offline-root")
	if len(cmds) != 2 {
		t.Fatalf("offline root example has %d commands, want 2", len(cmds))
	}
	t.Chdir(dir)
	code, out, errOut := runOfflineCLI(t, cmds[0]...)
	if code != 3 {
		t.Fatalf("documented --check: code=%d stdout=%q stderr=%q, want 3", code, out, errOut)
	}
	bundle := filepath.Join(root, "etc", "ssl", "certs", "ca-certificates.crt")
	if n := countPEM(t, bundle); n != 2 {
		t.Fatalf("--check changed the root bundle: %d certificates, want 2", n)
	}
	code, out, errOut = runOfflineCLI(t, cmds[1]...)
	if code != 0 {
		t.Fatalf("documented allowlist --root: code=%d stdout=%q stderr=%q", code, out, errOut)
	}
	if n := countPEM(t, bundle); n != 1 {
		t.Fatalf("root bundle has %d certificates after allowlist, want 1", n)
	}
	code, out, errOut = runOfflineCLI(t, cmds[0]...)
	if code != 0 {
		t.Fatalf("documented --check after apply: code=%d stdout=%q stderr=%q, want 0", code, out, errOut)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("offline root example ran the host refresh command")
	}
}
