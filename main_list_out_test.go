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
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

func TestListOutCLI(t *testing.T) {
	bin := cliBinary(t)
	lots := filepath.Join("testdata", "example.crt")
	home := t.TempDir()

	for _, format := range []string{"json", "long", "table", "openssl"} {
		t.Run(format, func(t *testing.T) {
			if format == "openssl" {
				if _, err := exec.LookPath("openssl"); err != nil {
					t.Skip("openssl not on PATH")
				}
			}
			stdoutRun := runCLI(t, bin, home, "list", "-file", lots, "-format", format)
			if stdoutRun.code != 0 {
				t.Fatalf("code=%d\nstdout=%s\nstderr=%s", stdoutRun.code, stdoutRun.stdout, stdoutRun.stderr)
			}
			if stdoutRun.stdout == "" {
				t.Fatal("expected stdout")
			}

			outPath := filepath.Join(t.TempDir(), "out.txt")
			fileRun := runCLI(t, bin, home, "list", "-file", lots, "-format", format, "-out", outPath)
			if fileRun.code != 0 {
				t.Fatalf("code=%d\nstdout=%s\nstderr=%s", fileRun.code, fileRun.stdout, fileRun.stderr)
			}
			if fileRun.stdout != "" {
				t.Fatalf("stdout = %q, want empty", fileRun.stdout)
			}
			// #nosec G304 -- output path under t.TempDir
			got, err := os.ReadFile(outPath)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != stdoutRun.stdout {
				t.Fatalf("file differs from stdout\nfile:\n%s\nstdout:\n%s", got, stdoutRun.stdout)
			}
		})
	}

	t.Run("observatory", func(t *testing.T) {
		stdoutRun := runCLI(t, bin, home, "list", "-file", lots, "-format", "observatory")
		if stdoutRun.code != 0 {
			t.Fatalf("code=%d\nstdout=%s\nstderr=%s", stdoutRun.code, stdoutRun.stdout, stdoutRun.stderr)
		}
		outPath := filepath.Join(t.TempDir(), "report.yaml")
		fileRun := runCLI(t, bin, home, "list", "-file", lots, "-format", "observatory", "-out", outPath)
		if fileRun.code != 0 {
			t.Fatalf("code=%d\nstdout=%s\nstderr=%s", fileRun.code, fileRun.stdout, fileRun.stderr)
		}
		if fileRun.stdout != "" {
			t.Fatalf("stdout = %q, want empty", fileRun.stdout)
		}
		// #nosec G304 -- output path under t.TempDir
		got, err := os.ReadFile(outPath)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != stdoutRun.stdout {
			t.Fatalf("file differs from stdout\nfile:\n%s\nstdout:\n%s", got, stdoutRun.stdout)
		}
		if !strings.Contains(string(got), "trusted_certificates:") {
			t.Fatalf("observatory file missing report body:\n%s", got)
		}
	})

	t.Run("count", func(t *testing.T) {
		stdoutRun := runCLI(t, bin, home, "list", "-file", lots, "-count")
		if stdoutRun.code != 0 {
			t.Fatalf("code=%d\nstdout=%s\nstderr=%s", stdoutRun.code, stdoutRun.stdout, stdoutRun.stderr)
		}
		outPath := filepath.Join(t.TempDir(), "count.txt")
		fileRun := runCLI(t, bin, home, "list", "-file", lots, "-count", "-out", outPath)
		if fileRun.code != 0 {
			t.Fatalf("code=%d\nstdout=%s\nstderr=%s", fileRun.code, fileRun.stdout, fileRun.stderr)
		}
		if fileRun.stdout != "" {
			t.Fatalf("stdout = %q, want empty", fileRun.stdout)
		}
		// #nosec G304 -- output path under t.TempDir
		got, err := os.ReadFile(outPath)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != stdoutRun.stdout {
			t.Fatalf("file = %q, stdout = %q", got, stdoutRun.stdout)
		}
	})

	t.Run("empty", func(t *testing.T) {
		empty := filepath.Join(t.TempDir(), "empty.pem")
		if err := os.WriteFile(empty, nil, 0o644); err != nil {
			t.Fatal(err)
		}
		outPath := filepath.Join(t.TempDir(), "should-not-exist.json")
		res := runCLI(t, bin, home, "list", "-file", empty, "-format", "json", "-out", outPath)
		if res.code == 0 {
			t.Fatalf("expected failure, stdout=%q stderr=%q", res.stdout, res.stderr)
		}
		if !strings.Contains(res.stderr, "no certificates in "+empty) {
			t.Fatalf("stdout=%q stderr=%q", res.stdout, res.stderr)
		}
		if res.stdout != "" {
			t.Fatalf("stdout=%q, want empty", res.stdout)
		}
		if strings.Contains(res.stdout, "no certificates to display") {
			t.Fatalf("stdout=%q stderr=%q", res.stdout, res.stderr)
		}
		if _, err := os.Stat(outPath); !os.IsNotExist(err) {
			t.Fatalf("outfile created: %v", err)
		}
	})
}

func TestListCountFormatJSONCLI(t *testing.T) {
	bin := cliBinary(t)
	home := t.TempDir()
	lots := filepath.Join("testdata", "lots.crt")

	plain := runCLI(t, bin, home, "list", "-file", lots, "-count")
	if plain.code != 0 {
		t.Fatalf("code=%d\nstdout=%s\nstderr=%s", plain.code, plain.stdout, plain.stderr)
	}
	n, err := strconv.Atoi(strings.TrimSuffix(plain.stdout, "\n"))
	if err != nil || plain.stdout != fmt.Sprintf("%d\n", n) || n == 0 {
		t.Fatalf("plain count = %q", plain.stdout)
	}

	jsonRun := runCLI(t, bin, home, "list", "-file", lots, "-count", "-format", "json")
	if jsonRun.code != 0 {
		t.Fatalf("code=%d\nstdout=%s\nstderr=%s", jsonRun.code, jsonRun.stdout, jsonRun.stderr)
	}
	assertCLICountJSON(t, jsonRun.stdout, n)

	outPath := filepath.Join(t.TempDir(), "count.json")
	fileRun := runCLI(t, bin, home, "list", "-file", lots, "-count", "-format", "json", "-out", outPath)
	if fileRun.code != 0 {
		t.Fatalf("code=%d\nstdout=%s\nstderr=%s", fileRun.code, fileRun.stdout, fileRun.stderr)
	}
	if fileRun.stdout != "" {
		t.Fatalf("stdout = %q, want empty", fileRun.stdout)
	}
	// #nosec G304 -- output path under t.TempDir
	got, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != jsonRun.stdout {
		t.Fatalf("file = %q, stdout = %q", got, jsonRun.stdout)
	}

	empty := filepath.Join(t.TempDir(), "empty.pem")
	if err := os.WriteFile(empty, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	zero := runCLI(t, bin, home, "list", "-file", empty, "-count", "-format", "json")
	if zero.code != 1 {
		t.Fatalf("code=%d\nstdout=%s\nstderr=%s", zero.code, zero.stdout, zero.stderr)
	}
	assertRuntimeError(t, zero, "ERROR: no certificates in "+empty)
	if strings.Contains(zero.stdout, "no certificates to display") || strings.TrimSpace(zero.stdout) == "0" {
		t.Fatalf("stdout=%q", zero.stdout)
	}
	if strings.Contains(zero.stdout, `"count"`) || strings.Contains(zero.stderr, `"count"`) {
		t.Fatalf("printed a count on parse failure: stdout=%q stderr=%q", zero.stdout, zero.stderr)
	}
}

func assertCLICountJSON(t *testing.T, got string, n int) {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal([]byte(got), &doc); err != nil {
		t.Fatalf("unmarshal %q: %v", got, err)
	}
	raw, ok := doc["count"]
	if !ok || len(doc) != 1 {
		t.Fatalf("object = %#v, want count %d", doc, n)
	}
	f, ok := raw.(float64)
	if !ok || f != float64(n) {
		t.Fatalf("count = %#v, want %d", raw, n)
	}
	wantBytes, err := json.MarshalIndent(map[string]int{"count": n}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	want := string(wantBytes) + "\n"
	if got != want {
		t.Fatalf("output = %q, want %q", got, want)
	}
}

func TestOutHelpText(t *testing.T) {
	bin := cliBinary(t)
	home := t.TempDir()

	top := runCLI(t, bin, home, "-h")
	if top.code != 0 {
		t.Fatalf("code=%d\nstdout=%s\nstderr=%s", top.code, top.stdout, top.stderr)
	}
	if !strings.Contains(top.stdout, "COMMANDS") {
		t.Fatal("root help missing COMMANDS")
	}
	if !strings.Contains(top.stdout, "APPS") {
		t.Fatal("root help missing APPS")
	}
	if !strings.Contains(top.stdout, "DEBUGGING") {
		t.Fatal("root help missing DEBUGGING")
	}
	if !strings.Contains(top.stdout, "TRUSTPRUNE_JAVA_STOREPASS") {
		t.Fatal("root help missing TRUSTPRUNE_JAVA_STOREPASS")
	}
	if !strings.Contains(top.stdout, "Run 'trustprune <command> --help' for that command's flags.") {
		t.Fatalf("root help missing per-command flags line:\n%s", top.stdout)
	}
	if strings.Contains(top.stdout, "\nFLAGS") || strings.Contains(top.stdout, "\nOUTPUT") {
		t.Fatalf("root help still has FLAGS/OUTPUT:\n%s", top.stdout)
	}

	list := runCLI(t, bin, home, "list", "-h")
	if list.code != 0 {
		t.Fatalf("expected list -h to exit 0, code=%d stdout=%q stderr=%q", list.code, list.stdout, list.stderr)
	}
	if strings.Contains(list.stdout, "used by -format observatory") {
		t.Fatal("list help still limits -out to observatory")
	}
	if !strings.Contains(list.stdout, "every --format") {
		t.Fatalf("list help missing every-format -out text:\n%s", list.stdout)
	}
	if !strings.Contains(list.stdout, "--format json --out") {
		t.Fatalf("list help missing json -out example:\n%s", list.stdout)
	}
	if !strings.Contains(list.stdout, "Default: table") {
		t.Fatalf("list help should say the default format is table:\n%s", list.stdout)
	}
	if !strings.Contains(list.stdout, "--format long") {
		t.Fatalf("list help should mention --format long:\n%s", list.stdout)
	}
	if !strings.Contains(list.stdout, "PEM") || !strings.Contains(list.stdout, "DER") || !strings.Contains(list.stdout, "gzip") {
		t.Fatalf("list help should say --url accepts PEM, DER, and gzip:\n%s", list.stdout)
	}
	if !strings.Contains(list.stdout, "not a TLS site lookup") {
		t.Fatalf("list help should say --url is not a TLS site lookup:\n%s", list.stdout)
	}
	if !strings.Contains(list.stdout, "--allowlist") || !strings.Contains(list.stdout, "--ui web --allowlist") {
		t.Fatalf("list help missing web allowlist checklist:\n%s", list.stdout)
	}
	if !strings.Contains(list.stdout, "signed CMS/PKCS#7") || !strings.Contains(list.stdout, "list --file roots.mobileconfig") {
		t.Fatalf("list help missing mobileconfig file example:\n%s", list.stdout)
	}
}

func TestListURLBundleCLI(t *testing.T) {
	bin := cliBinary(t)
	home := t.TempDir()

	t.Run("html", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			if _, err := io.WriteString(w, "<!DOCTYPE html><html><body>not certificates</body></html>"); err != nil {
				t.Errorf("write: %v", err)
			}
		}))
		defer ts.Close()

		res := runCLI(t, bin, home, "list", "--url", ts.URL)
		if res.code != 1 {
			t.Fatalf("code=%d stdout=%q stderr=%q", res.code, res.stdout, res.stderr)
		}
		assertRuntimeError(t, res, "no PEM/DER certificates at "+ts.URL)
		u, err := url.Parse(ts.URL)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(res.stderr, "trustprune chain "+u.Hostname()+" --remote") {
			t.Fatalf("stderr=%q", res.stderr)
		}
		if strings.Contains(res.stdout, "no certificates to display") || strings.Contains(res.stderr, "no certificates to display") {
			t.Fatalf("stdout=%q stderr=%q", res.stdout, res.stderr)
		}

		count := runCLI(t, bin, home, "list", "--url", ts.URL, "--count")
		assertRuntimeError(t, count, "no PEM/DER certificates at "+ts.URL)
		if strings.TrimSpace(count.stdout) == "0" || strings.Contains(count.stdout, "no certificates to display") {
			t.Fatalf("stdout=%q", count.stdout)
		}
		if !strings.Contains(count.stderr, "trustprune chain "+u.Hostname()+" --remote") {
			t.Fatalf("stderr=%q", count.stderr)
		}
	})

	t.Run("pem", func(t *testing.T) {
		// #nosec G304 -- testdata fixture
		pem, err := os.ReadFile(filepath.Join("testdata", "example.crt"))
		if err != nil {
			t.Fatal(err)
		}
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if _, err := w.Write(pem); err != nil {
				t.Errorf("write: %v", err)
			}
		}))
		defer ts.Close()

		res := runCLI(t, bin, home, "list", "--url", ts.URL, "--count")
		if res.code != 0 {
			t.Fatalf("code=%d stdout=%q stderr=%q", res.code, res.stdout, res.stderr)
		}
		if strings.TrimSpace(res.stdout) != "1" {
			t.Fatalf("stdout=%q stderr=%q", res.stdout, res.stderr)
		}
	})

	t.Run("gzip certdata", func(t *testing.T) {
		// #nosec G304 -- testdata fixture
		raw, err := os.ReadFile(filepath.Join("testdata", "certdata.txt.gz"))
		if err != nil {
			t.Fatal(err)
		}
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/gzip")
			if _, err := w.Write(raw); err != nil {
				t.Errorf("write: %v", err)
			}
		}))
		defer ts.Close()

		file := runCLI(t, bin, home, "list", "--file", filepath.Join("testdata", "certdata.txt.gz"), "--count")
		if file.code != 0 {
			t.Fatalf("file code=%d stdout=%q stderr=%q", file.code, file.stdout, file.stderr)
		}
		res := runCLI(t, bin, home, "list", "--url", ts.URL+"/certdata.txt.gz", "--count")
		if res.code != 0 {
			t.Fatalf("url code=%d stdout=%q stderr=%q", res.code, res.stdout, res.stderr)
		}
		if strings.TrimSpace(res.stdout) != strings.TrimSpace(file.stdout) || strings.TrimSpace(res.stdout) == "0" {
			t.Fatalf("url count=%q file count=%q stderr=%q", res.stdout, file.stdout, res.stderr)
		}
	})
}

func TestListFileParseCLI(t *testing.T) {
	bin := cliBinary(t)
	home := t.TempDir()
	garbage := filepath.Join(home, "garbage.txt")
	if err := os.WriteFile(garbage, []byte("not a certificate"), 0o644); err != nil {
		t.Fatal(err)
	}

	res := runCLI(t, bin, home, "list", "--file", garbage)
	if res.code != 1 {
		t.Fatalf("code=%d stdout=%q stderr=%q", res.code, res.stdout, res.stderr)
	}
	assertRuntimeError(t, res, "no certificates in "+garbage)
	if strings.Contains(res.stdout, "no certificates to display") {
		t.Fatalf("stdout=%q", res.stdout)
	}

	count := runCLI(t, bin, home, "list", "--file", garbage, "--count")
	if count.code != 1 {
		t.Fatalf("code=%d stdout=%q stderr=%q", count.code, count.stdout, count.stderr)
	}
	assertRuntimeError(t, count, "ERROR: no certificates in "+garbage)
	if strings.TrimSpace(count.stdout) == "0" || strings.Contains(count.stdout, "no certificates to display") {
		t.Fatalf("stdout=%q", count.stdout)
	}

	gz := filepath.Join("testdata", "certdata.txt.gz")
	ok := runCLI(t, bin, home, "list", "--file", gz, "--count")
	if ok.code != 0 {
		t.Fatalf("code=%d stdout=%q stderr=%q", ok.code, ok.stdout, ok.stderr)
	}
	n, err := strconv.Atoi(strings.TrimSpace(ok.stdout))
	if err != nil {
		t.Fatalf("stdout=%q stderr=%q", ok.stdout, ok.stderr)
	}
	if n <= 0 {
		t.Fatalf("certdata.txt.gz count = %d", n)
	}
}

func TestListFormatJSONErrorGoesToStderr(t *testing.T) {
	bin := cliBinary(t)
	home := t.TempDir()
	missing := filepath.Join(home, "no-such.pem")

	res := runCLI(t, bin, home, "list", "--file", missing, "--format", "json")
	assertRuntimeError(t, res, missing)
	if res.stdout != "" {
		t.Fatalf("stdout=%q, want empty so a redirect does not capture the error", res.stdout)
	}
	if strings.Contains(res.stderr, "{") || strings.Contains(res.stderr, `"certificates"`) {
		t.Fatalf("stderr looked like JSON: %q", res.stderr)
	}
}

func TestListAllowlistRequiresWeb(t *testing.T) {
	bin := cliBinary(t)
	home := t.TempDir()
	pem := filepath.Join("testdata", "example.crt")
	res := runCLI(t, bin, home, "list", "--file", pem, "--allowlist", filepath.Join(home, "keep.json"))
	if res.code != 2 {
		t.Fatalf("code=%d stdout=%q stderr=%q", res.code, res.stdout, res.stderr)
	}
	if res.stdout != "" {
		t.Fatalf("stdout=%q, want empty", res.stdout)
	}
	if !strings.Contains(res.stderr, "--allowlist requires --ui web or --app android") {
		t.Fatalf("stderr=%q", res.stderr)
	}
}

func TestListFormatDefaultAndUnknown(t *testing.T) {
	bin := cliBinary(t)
	home := t.TempDir()
	lots := filepath.Join("testdata", "lots.crt")
	// #nosec G304 -- testdata fixture
	pem, err := os.ReadFile(lots)
	if err != nil {
		t.Fatal(err)
	}
	certCount := strings.Count(string(pem), "-----BEGIN CERTIFICATE-----")
	if certCount < 2 {
		t.Fatalf("lots.crt has %d certs", certCount)
	}

	const formats = "formats: json, long, observatory, openssl, table, tsv"
	for _, format := range []string{"short", "nope"} {
		t.Run(format, func(t *testing.T) {
			res := runCLI(t, bin, home, "list", "--file", lots, "--format", format)
			if res.code != 2 {
				t.Fatalf("code=%d stdout=%q stderr=%q", res.code, res.stdout, res.stderr)
			}
			if res.stdout != "" {
				t.Fatalf("stdout=%q, want empty", res.stdout)
			}
			want := `unknown format "` + format + `" (` + formats + `)`
			if !strings.Contains(res.stderr, want) {
				t.Fatalf("stderr=%q", res.stderr)
			}
			if strings.Contains(formats, "short") {
				t.Fatal("valid format list includes short")
			}
			if !strings.Contains(res.stderr, "run 'trustprune list --help' for usage") {
				t.Fatalf("missing help hint: %q", res.stderr)
			}
			if !strings.HasPrefix(res.stderr, "ERROR: ") {
				t.Fatalf("usage error missing ERROR: prefix: %q", res.stderr)
			}
		})
	}

	t.Run("before file open", func(t *testing.T) {
		missing := filepath.Join(t.TempDir(), "missing.crt")
		res := runCLI(t, bin, home, "list", "--file", missing, "--format", "nope")
		if res.code != 2 {
			t.Fatalf("code=%d stdout=%q stderr=%q", res.code, res.stdout, res.stderr)
		}
		body := res.stdout + res.stderr
		if strings.Contains(body, "no such file") || strings.Contains(body, missing) {
			t.Fatalf("format check ran after opening the file: stdout=%q stderr=%q", res.stdout, res.stderr)
		}
		if !strings.Contains(res.stderr, `unknown format "nope"`) {
			t.Fatalf("stderr=%q", res.stderr)
		}
	})

	t.Run("default table", func(t *testing.T) {
		res := runCLI(t, bin, home, "list", "--file", lots)
		if res.code != 0 {
			t.Fatalf("code=%d stdout=%s stderr=%s", res.code, res.stdout, res.stderr)
		}
		lines := strings.Split(strings.TrimRight(res.stdout, "\n"), "\n")
		if len(lines) != certCount+1 {
			t.Fatalf("got %d lines, want %d (header + one per cert)\n%s", len(lines), certCount+1, res.stdout)
		}
		if !strings.Contains(lines[0], "SUBJECT") || !strings.Contains(lines[0], "SHA256-FINGERPRINT") {
			t.Fatalf("header=%q", lines[0])
		}
		if strings.Contains(res.stdout, "SHA256 Fingerprint:") || strings.Contains(lines[0], "SHA256 FINGERPRINT") {
			t.Fatalf("default list looked like the long dump or old header:\n%s", res.stdout)
		}
		for _, line := range lines {
			if line == "Certificate" {
				t.Fatalf("default list included the multi-line dump:\n%s", res.stdout)
			}
		}
	})

	t.Run("format long", func(t *testing.T) {
		res := runCLI(t, bin, home, "list", "--file", lots, "--format", "long")
		if res.code != 0 {
			t.Fatalf("code=%d stdout=%s stderr=%s", res.code, res.stdout, res.stderr)
		}
		if !strings.HasPrefix(res.stdout, "Certificate\n") || !strings.Contains(res.stdout, "  SHA256 Fingerprint: ") {
			t.Fatalf("long output:\n%s", res.stdout)
		}
		if strings.Count(res.stdout, "\nCertificate\n")+1 != certCount && strings.Count(res.stdout, "Certificate\n") != certCount {
			t.Fatalf("long dump cert blocks=%d want %d", strings.Count(res.stdout, "Certificate\n"), certCount)
		}
		if strings.Contains(res.stdout, "SHA256-FINGERPRINT") {
			t.Fatalf("long format included the table header:\n%s", res.stdout)
		}
		const validity = "  NotBefore: 1999-12-24T17:50:51Z\n  NotAfter: 2029-07-24T14:15:12Z\n"
		if !strings.Contains(res.stdout, validity) {
			t.Fatalf("long format timestamps are not RFC3339 UTC on separate lines:\n%s", res.stdout)
		}
		if strings.Contains(res.stdout, "NotBefore:") && strings.Contains(res.stdout, " | NotAfter:") {
			t.Fatalf("NotBefore and NotAfter still share a line:\n%s", res.stdout)
		}
		if strings.Contains(res.stdout, "+0000 UTC") {
			t.Fatalf("long format still uses time.Time.String():\n%s", res.stdout)
		}
	})

	t.Run("format case", func(t *testing.T) {
		res := runCLI(t, bin, home, "list", "--file", lots, "--format", "LONG")
		if res.code != 0 || !strings.HasPrefix(res.stdout, "Certificate\n") {
			t.Fatalf("code=%d stdout=%s stderr=%s", res.code, res.stdout, res.stderr)
		}
		res = runCLI(t, bin, home, "list", "--file", lots, "--format", "TABLE")
		if res.code != 0 || !strings.Contains(res.stdout, "SHA256-FINGERPRINT") {
			t.Fatalf("code=%d stdout=%s stderr=%s", res.code, res.stdout, res.stderr)
		}
		res = runCLI(t, bin, home, "list", "--file", lots, "--format", "Short")
		if res.code != 2 || !strings.Contains(res.stderr, `unknown format "Short"`) || !strings.Contains(res.stderr, formats) {
			t.Fatalf("code=%d stdout=%q stderr=%q", res.code, res.stdout, res.stderr)
		}
	})

	t.Run("verbose table", func(t *testing.T) {
		res := runCLI(t, bin, home, "list", "--file", lots, "-v")
		if res.code != 0 {
			t.Fatalf("code=%d stdout=%s stderr=%s", res.code, res.stdout, res.stderr)
		}
		lines := strings.Split(strings.TrimRight(res.stdout, "\n"), "\n")
		if len(lines) < 2 {
			t.Fatalf("verbose output:\n%s", res.stdout)
		}
		if lines[0] != "PATH: "+lots {
			t.Fatalf("shared path line=%q", lines[0])
		}
		for _, header := range []string{"SUBJECT", "ISSUER", "KEY", "DAYS", "SHA256-FINGERPRINT", "SERIAL", "NOT-BEFORE", "NOT-AFTER", "LABELS"} {
			if !strings.Contains(lines[1], header) {
				t.Fatalf("verbose header %q missing from %q", header, lines[1])
			}
		}
		if strings.Contains(lines[1], "PATH") {
			t.Fatalf("shared path kept the PATH column: %q", lines[1])
		}
		if strings.Contains(lines[1], "SHA256 FINGERPRINT") || strings.Contains(lines[1], "NOT BEFORE") || strings.Contains(lines[1], "NOT AFTER") {
			t.Fatalf("old verbose header: %q", lines[1])
		}
	})
}

func TestAppsFormatIndependentOfList(t *testing.T) {
	bin := cliBinary(t)
	home := t.TempDir()

	res := runCLI(t, bin, home, "apps")
	if res.code != 0 {
		t.Fatalf("code=%d stdout=%s stderr=%s", res.code, res.stdout, res.stderr)
	}
	if !strings.Contains(res.stdout, "APP") || !strings.Contains(res.stdout, "STATUS") || strings.Contains(res.stdout, "SHA256-FINGERPRINT") {
		t.Fatalf("default apps output:\n%s", res.stdout)
	}

	res = runCLI(t, bin, home, "apps", "--format", "short")
	if res.code != 0 || !strings.Contains(res.stdout, "APP") || !strings.Contains(res.stdout, "STATUS") {
		t.Fatalf("apps --format short code=%d stdout=%s stderr=%s", res.code, res.stdout, res.stderr)
	}

	res = runCLI(t, bin, home, "apps", "--format", "json")
	if res.code != 0 || !strings.Contains(res.stdout, `"name"`) {
		t.Fatalf("apps --format json code=%d stdout=%s stderr=%s", res.code, res.stdout, res.stderr)
	}

	res = runCLI(t, bin, home, "apps", "--format", "table")
	if res.code == 0 || strings.Contains(res.stdout, "SHA256-FINGERPRINT") {
		t.Fatalf("apps accepted list table format: code=%d stdout=%s stderr=%s", res.code, res.stdout, res.stderr)
	}

	help := runCLI(t, bin, home, "apps", "--help")
	if help.code != 0 {
		t.Fatalf("code=%d stdout=%s stderr=%s", help.code, help.stdout, help.stderr)
	}
	if !strings.Contains(help.stdout, "output format (default: short, options: json, short)") {
		t.Fatalf("apps help should advertise the accepted formats json and short:\n%s", help.stdout)
	}
	if strings.Contains(help.stdout, "terse") {
		t.Fatalf("apps help names terse, which apps rejects:\n%s", help.stdout)
	}
	if strings.Contains(help.stdout, "observatory") || strings.Contains(help.stdout, "options: json, long") {
		t.Fatalf("apps help advertises list formats:\n%s", help.stdout)
	}
}

func TestListAcrobatTrustReportCLI(t *testing.T) {
	bin := cliBinary(t)
	home := t.TempDir()
	const wantErr = "ERROR: acrobat: store not found: no Acrobat or Reader registry key, preferences plist, or address book"
	outPath := filepath.Join(t.TempDir(), "report.txt")

	for _, args := range [][]string{
		{"list", "--app", "acrobat"},
		{"list", "--app", "acrobat", "--format", "json"},
		{"list", "--app", "acrobat", "--out", outPath},
	} {
		res := runCLI(t, bin, home, args...)
		if runtime.GOOS == "windows" && res.code == 0 {
			// A Windows machine that has Acrobat or Reader settings reads
			// them instead of reporting a missing store.
			continue
		}
		// Not installed matches every other missing store: exit 1, an
		// ERROR on stderr that names the app and what was looked for, and
		// nothing on stdout, including with --format json.
		if res.code != 1 || res.stdout != "" {
			t.Fatalf("%v: code=%d stdout=%q stderr=%q", args, res.code, res.stdout, res.stderr)
		}
		if !strings.Contains(res.stderr, wantErr) {
			t.Fatalf("%v: stderr=%q, want %q", args, res.stderr, wantErr)
		}
	}
	if runtime.GOOS != "windows" {
		if _, err := os.Stat(outPath); !os.IsNotExist(err) {
			t.Fatalf("--out wrote a file for a missing Acrobat: %v", err)
		}
	}
}

func TestListLabelsCLI(t *testing.T) {
	bin := cliBinary(t)
	home := t.TempDir()

	res := runCLI(t, bin, home, "list", "--file", filepath.Join("testdata", "lots.crt"))
	if res.code != 0 {
		t.Fatalf("code=%d stdout=%s stderr=%s", res.code, res.stdout, res.stderr)
	}
	if !strings.Contains(res.stdout, "LABELS") {
		t.Fatalf("missing LABELS header:\n%s", res.stdout)
	}
	if !strings.Contains(res.stdout, "distrusted,blocklist:mozilla") {
		t.Fatalf("missing Entrust labels:\n%s", res.stdout)
	}

	js := runCLI(t, bin, home, "list", "--file", filepath.Join("testdata", "lots.crt"), "--format", "json")
	if js.code != 0 {
		t.Fatalf("json code=%d stdout=%s stderr=%s", js.code, js.stdout, js.stderr)
	}
	if !strings.Contains(js.stdout, `"blocklists"`) || !strings.Contains(js.stdout, `"mozilla"`) {
		t.Fatalf("json missing blocklists:\n%s", js.stdout)
	}
	if !strings.Contains(js.stdout, `"distrust_after"`) || !strings.Contains(js.stdout, "2024-11-30T23:59:59Z") {
		t.Fatalf("json missing distrust_after:\n%s", js.stdout)
	}

	gz := runCLI(t, bin, home, "list", "--file", filepath.Join("testdata", "certdata.txt.gz"), "--format", "json")
	if gz.code != 0 {
		t.Fatalf("certdata code=%d stdout=%s stderr=%s", gz.code, gz.stdout, gz.stderr)
	}
	if !strings.Contains(gz.stdout, "2026-09-14T23:59:59Z") || !strings.Contains(gz.stdout, "2026-11-16T23:59:59Z") {
		t.Fatalf("certdata json missing DigiCert G4 or emSign distrust_after:\n%s", gz.stdout)
	}
	if !strings.Contains(gz.stdout, "DigiCert Trusted Root G4") || !strings.Contains(gz.stdout, "emSign Root CA - G1") {
		t.Fatalf("certdata json missing expected subjects:\n%s", gz.stdout)
	}
}
