// Copyright 2026 Adam Shannon
//
// SPDX-License-Identifier: GPL-3.0-only
//
// Licensed under the GNU General Public License v3.0 only (GPL-3.0-only).
// You may obtain a copy of the License at
//
//	https://www.gnu.org/licenses/gpl-3.0.html
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func discoverCLIWrite(t *testing.T, root, rel string, data []byte) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func discoverCLIRead(t *testing.T, rel string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", filepath.FromSlash(rel)))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func discoverCLIImage(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	bundle := discoverCLIRead(t, "lots.crt")
	discoverCLIWrite(t, root, "app/.venv/lib/python3.12/site-packages/certifi/cacert.pem", bundle)
	discoverCLIWrite(t, root, "app/.venv/lib/python3.12/site-packages/pip/_vendor/certifi/cacert.pem", bundle)
	discoverCLIWrite(t, root, "app/.venv/lib/python3.12/site-packages/botocore/vendored/cacert.pem", bundle)
	discoverCLIWrite(t, root, "app/node_modules/example/cacert.pem", bundle)
	discoverCLIWrite(t, root, "usr/lib/jvm/java-21/lib/security/cacerts", discoverCLIRead(t, "java-root/local-jks.cacerts"))
	discoverCLIWrite(t, root, "etc/ssl/certs/ca-certificates.crt", bundle)
	if err := os.Symlink("/etc/ssl/certs/ca-certificates.crt", filepath.Join(root, "etc", "ssl", "cert.pem")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if err := os.Symlink("/app", filepath.Join(root, "app", "loop")); err != nil {
		t.Fatal(err)
	}
	return root
}

type discoverJSONRow struct {
	Path         string   `json:"path"`
	Owner        string   `json:"owner"`
	Kind         string   `json:"kind"`
	Certificates *int     `json:"certificates"`
	Aliases      []string `json:"aliases"`
}

func TestDiscoverCLIAppImageRoot(t *testing.T) {
	bin := cliBinary(t)
	home := t.TempDir()
	root := discoverCLIImage(t)
	want := []discoverJSONRow{
		{"/app/.venv/lib/python3.12/site-packages/botocore/vendored/cacert.pem", "botocore", "pem", nil, nil},
		{"/app/.venv/lib/python3.12/site-packages/certifi/cacert.pem", "certifi", "pem", nil, nil},
		{"/app/.venv/lib/python3.12/site-packages/pip/_vendor/certifi/cacert.pem", "pip", "pem", nil, nil},
		{"/app/node_modules/example/cacert.pem", "node", "pem", nil, nil},
		{"/etc/ssl/certs/ca-certificates.crt", "system", "pem", nil, nil},
		{"/usr/lib/jvm/java-21/lib/security/cacerts", "java", "jks", nil, nil},
	}

	js := runCLI(t, bin, home, "--root", root, "discover", "--format", "json")
	if js.code != 0 || js.stderr != "" {
		t.Fatalf("json: code=%d stderr=%q", js.code, js.stderr)
	}
	var rows []discoverJSONRow
	if err := json.Unmarshal([]byte(js.stdout), &rows); err != nil {
		t.Fatalf("json: %v in %q", err, js.stdout)
	}
	if len(rows) != len(want) {
		t.Fatalf("json rows = %d, want %d: %s", len(rows), len(want), js.stdout)
	}
	for i, w := range want {
		got := rows[i]
		if got.Path != w.Path || got.Owner != w.Owner || got.Kind != w.Kind {
			t.Errorf("row %d = %+v, want %+v", i, got, w)
		}
		wantCount := 5
		if w.Kind == "jks" {
			wantCount = 1
		}
		if got.Certificates == nil || *got.Certificates != wantCount {
			t.Errorf("row %s count = %v, want %d", got.Path, got.Certificates, wantCount)
		}
		if got.Aliases == nil {
			t.Errorf("row %s aliases is null", got.Path)
		}
	}
	if a := rows[4].Aliases; len(a) != 1 || a[0] != "/etc/ssl/cert.pem" {
		t.Errorf("system bundle aliases = %v", a)
	}

	tbl := runCLI(t, bin, home, "discover", "--root", root)
	if tbl.code != 0 || tbl.stderr != "" {
		t.Fatalf("table: code=%d stderr=%q", tbl.code, tbl.stderr)
	}
	lines := strings.Split(strings.TrimRight(tbl.stdout, "\n"), "\n")
	if len(lines) != len(want)+1 || !strings.HasPrefix(lines[0], "PATH") || !strings.HasSuffix(lines[0], "CERTIFICATES") {
		t.Fatalf("table lines = %q", lines)
	}
	for i, w := range want {
		fields := strings.Fields(lines[i+1])
		if len(fields) != 4 || fields[0] != w.Path || fields[1] != w.Owner || fields[2] != w.Kind {
			t.Errorf("table line %d = %q, want %s %s %s", i+1, lines[i+1], w.Path, w.Owner, w.Kind)
		}
	}
	if strings.Contains(tbl.stdout, root) {
		t.Errorf("root output leaks host root path: %s", tbl.stdout)
	}
}

func TestDiscoverCLIHostAndErrors(t *testing.T) {
	bin := cliBinary(t)
	home := t.TempDir()
	root := discoverCLIImage(t)

	host := runCLI(t, bin, home, "discover", root, "--format", "json")
	if host.code != 0 {
		t.Fatalf("host: code=%d stderr=%q", host.code, host.stderr)
	}
	var rows []discoverJSONRow
	if err := json.Unmarshal([]byte(host.stdout), &rows); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 6 || !strings.HasPrefix(rows[0].Path, filepath.ToSlash(root)+"/") {
		t.Fatalf("host rows = %+v", rows)
	}

	empty := runCLI(t, bin, home, "discover", t.TempDir(), "--format", "json")
	if empty.code != 0 || strings.TrimSpace(empty.stdout) != "[]" {
		t.Fatalf("empty: code=%d stdout=%q", empty.code, empty.stdout)
	}

	assertUsageError(t, runCLI(t, bin, home, "discover", "--format", "yaml"), "unknown format")
	assertUsageError(t, runCLI(t, bin, home, "discover", root, root), "unexpected argument")
	assertUsageError(t, runCLI(t, bin, home, "--root", "", "discover"), "--root requires a non-empty directory path")
	assertRuntimeError(t, runCLI(t, bin, home, "--root", root, "discover", "/../../etc"), "escapes root")
	assertRuntimeError(t, runCLI(t, bin, home, "discover", filepath.Join(root, "missing")), "discover")
	assertRuntimeError(t, runCLI(t, bin, home, "--root", filepath.Join(root, "missing"), "discover"), "root")

	sub := runCLI(t, bin, home, "--root", root, "discover", "usr/lib/jvm", "--format", "json")
	if sub.code != 0 || !strings.Contains(sub.stdout, "/usr/lib/jvm/java-21/lib/security/cacerts") {
		t.Fatalf("subtree: code=%d stdout=%q stderr=%q", sub.code, sub.stdout, sub.stderr)
	}

	help := runCLI(t, bin, home, "discover", "--help")
	if help.code != 0 || !strings.Contains(help.stdout, "trustprune discover [path]") {
		t.Fatalf("help: code=%d stdout=%q", help.code, help.stdout)
	}
	top := runCLI(t, bin, home, "--help")
	if !strings.Contains(top.stdout, "discover ") {
		t.Fatalf("root help missing discover: %q", top.stdout)
	}
}
