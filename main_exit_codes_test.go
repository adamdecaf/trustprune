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
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/adamdecaf/trustprune/pkg/certutil"
)

// exitRow is one row of the "Exit codes" table in docs/usage.md. A "-" means
// the case does not apply to the command.
type exitRow struct {
	success, usage, runtime, notFound string
}

// exitContract is the documented exit-code table. TestExitCodesMatchDocs keeps
// it equal to docs/usage.md, and TestExitCodes runs each command to check the
// binary against it.
var exitContract = map[string]exitRow{
	"add":           {"0", "2", "1", "1"},
	"allowlist":     {"0", "2", "1", "1"},
	"apps":          {"0", "2", "1", "-"},
	"backup":        {"0", "2", "1", "1"},
	"chain":         {"0", "2", "1", "1"},
	"connect":       {"0", "2", "1", "1"},
	"create":        {"0", "2", "1", "1"},
	"diff":          {"0", "2", "1", "-"},
	"discover":      {"0", "2", "1", "-"},
	"gen-allowlist": {"0", "2", "1", "-"},
	"list":          {"0", "2", "1", "1"},
	"restore":       {"0", "2", "1", "1"},
	"version":       {"0", "2", "-", "-"},
}

// exitDocRow matches a table row such as "| `add` | 0 | 2 | 1 | 1 | notes |".
var exitDocRow = regexp.MustCompile("^\\|\\s*`([a-z-]+)`\\s*\\|\\s*(\\S+)\\s*\\|\\s*(\\S+)\\s*\\|\\s*(\\S+)\\s*\\|\\s*(\\S+)\\s*\\|")

func TestExitCodesMatchDocs(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("docs", "usage.md"))
	if err != nil {
		t.Fatal(err)
	}
	// Windows checkouts may have CRLF line endings.
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	documented := map[string]exitRow{}
	inSection := false
	for _, line := range lines {
		switch {
		case strings.TrimSpace(line) == "## Exit codes":
			inSection = true
		case strings.HasPrefix(line, "## "):
			inSection = false
		case inSection:
			if m := exitDocRow.FindStringSubmatch(line); m != nil {
				documented[m[1]] = exitRow{m[2], m[3], m[4], m[5]}
			}
		}
	}
	if len(documented) == 0 {
		t.Fatal("docs/usage.md has no \"Exit codes\" section with table rows")
	}
	for cmd, want := range exitContract {
		got, ok := documented[cmd]
		if !ok {
			t.Errorf("docs/usage.md exit-code table has no row for %q", cmd)
			continue
		}
		if got != want {
			t.Errorf("%s: docs say %+v, tests expect %+v", cmd, got, want)
		}
	}
	for cmd := range documented {
		if _, ok := exitContract[cmd]; !ok {
			t.Errorf("docs/usage.md documents %q, which the exit-code test does not cover", cmd)
		}
	}

	// Every command in the top-level help has a row.
	res := runCLI(t, cliBinary(t), t.TempDir(), "--help")
	if res.code != 0 {
		t.Fatalf("--help code=%d stderr=%s", res.code, res.stderr)
	}
	inCommands := false
	for _, line := range strings.Split(res.stdout, "\n") {
		switch {
		case strings.HasPrefix(line, "COMMANDS:"):
			inCommands = true
		case inCommands && !strings.HasPrefix(line, " "):
			inCommands = false
		case inCommands:
			if f := strings.Fields(line); len(f) > 0 && f[0] != "help," {
				if _, ok := exitContract[f[0]]; !ok {
					t.Errorf("command %q in --help is not in the exit-code table", f[0])
				}
			}
		}
	}
}

// genEnv is the environment for one exit-code run. gen-allowlist verifies
// the chains it scans against the system trust store, which does not trust
// the self-signed test server. On Unix systems other than macOS, Go reads
// SSL_CERT_FILE, so point it at the server certificate. macOS and Windows
// ignore it, so there the gen-allowlist success subcase is skipped.
func genEnv(home, srvPEM string, args []string) []string {
	env := envWithHome(home)
	if len(args) > 0 && args[0] == "gen-allowlist" && sslCertFileHonored() {
		env = append(env, "SSL_CERT_FILE="+srvPEM)
	}
	return env
}

func sslCertFileHonored() bool {
	return runtime.GOOS != "darwin" && runtime.GOOS != "windows"
}

func TestExitCodes(t *testing.T) {
	bin := cliBinary(t)
	home := t.TempDir()
	lots := filepath.Join("testdata", "lots.crt")
	example := filepath.Join("testdata", "example.crt")
	allow := filepath.Join("testdata", "complete-whitelist.yaml")

	newCertifi := func(src string) string {
		path := filepath.Join(t.TempDir(), "venv", "lib", "python3.12", "site-packages", "certifi", "cacert.pem")
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		// #nosec G304 -- test fixture path
		data, err := os.ReadFile(src)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0o644); err != nil {
			t.Fatal(err)
		}
		return path
	}
	store := newCertifi(lots)
	missing := filepath.Join(t.TempDir(), "missing", "cacert.pem")
	gone := filepath.Join(t.TempDir(), "does-not-exist")

	// A self-signed server certificate is a complete chain when it is in the
	// store, so chain and connect can succeed without the network.
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)
	srvPEM := filepath.Join(t.TempDir(), "server.pem")
	if err := certutil.ToFile(srvPEM, []*x509.Certificate{srv.Certificate()}); err != nil {
		t.Fatal(err)
	}
	srvStore := newCertifi(srvPEM)

	// allowlist and restore need a backup of the store.
	if res := runCLI(t, bin, home, "backup", "--app", "certifi", "--store", store); res.code != 0 {
		t.Fatalf("backup setup code=%d stderr=%s", res.code, res.stderr)
	}

	out := func(name string) string { return filepath.Join(t.TempDir(), name) }
	scenarios := map[string]struct{ success, runtime, notFound []string }{
		"add": {
			[]string{"add", "--dry-run", "--app", "certifi", "--store", store, "--file", example},
			[]string{"add", "--app", "certifi", "--store", store, "--file", gone},
			[]string{"add", "--app", "certifi", "--store", missing, "--file", example},
		},
		"allowlist": {
			[]string{"allowlist", "--dry-run", "--app", "certifi", "--store", store, "--file", allow},
			[]string{"allowlist", "--app", "certifi", "--store", store, "--file", gone},
			[]string{"allowlist", "--app", "certifi", "--store", missing, "--file", allow},
		},
		"apps": {
			[]string{"apps"},
			// Runtime failure: stdout cannot be written (see checkAppsOutputFailure).
			[]string{"apps"},
			nil,
		},
		"backup": {
			[]string{"backup", "--app", "certifi", "--store", store},
			[]string{"backup", "--app", "nope"},
			[]string{"backup", "--app", "certifi", "--store", missing},
		},
		"chain": {
			[]string{"chain", "--file", srvPEM, "--app", "certifi", "--store", srvStore},
			[]string{"chain", "--file", gone},
			[]string{"chain", "--file", srvPEM, "--app", "certifi", "--store", missing},
		},
		"connect": {
			[]string{"connect", "--app", "certifi", "--store", srvStore, srv.URL},
			[]string{"connect", "--app", "certifi", "--store", srvStore, "https://127.0.0.1:1"},
			[]string{"connect", "--app", "certifi", "--store", missing, srv.URL},
		},
		"create": {
			[]string{"create", "--app", "certifi", "--store", store, "--file", allow, "--out", out("create.pem")},
			[]string{"create", "--app", "certifi", "--store", store, "--file", gone, "--out", out("create.pem")},
			[]string{"create", "--app", "certifi", "--store", missing, "--file", allow, "--out", out("create.pem")},
		},
		"discover": {
			[]string{"discover", filepath.Dir(lots)},
			[]string{"discover", gone},
			nil,
		},
		"diff": {
			[]string{"diff", example, example},
			[]string{"diff", example, gone},
			nil,
		},
		"gen-allowlist": {
			// Scan the local test server only (see genEnv). The old
			// 127.0.0.1:1 relied on the default platform presets, which
			// FreeBSD does not have and which need outside network access.
			[]string{"gen-allowlist", "--out", out("gen.yaml"), "--no-presets", "--hosts", srv.URL},
			[]string{"gen-allowlist", "--out", out("gen.yaml"), "--file", gone},
			nil,
		},
		"list": {
			[]string{"list", "--file", lots, "--count"},
			[]string{"list", "--file", gone},
			[]string{"list", "--app", "certifi", "--store", missing},
		},
		"restore": {
			[]string{"restore", "--dry-run", "--app", "certifi", "--store", store},
			[]string{"restore", "--app", "certifi", "--store", store, "--backup", gone},
			[]string{"restore", "--app", "certifi", "--store", missing},
		},
		"version": {
			[]string{"version"},
			nil,
			nil,
		},
	}

	check := func(t *testing.T, cmd, kind, want string, args []string) {
		t.Helper()
		if want == "-" {
			if args != nil {
				t.Fatalf("%s %s: table says it does not apply, but a scenario is defined", cmd, kind)
			}
			return
		}
		if args == nil {
			t.Fatalf("%s %s: table says exit %s, but no scenario is defined", cmd, kind, want)
		}
		res := runCLIWithEnv(t, bin, genEnv(home, srvPEM, args), args...)
		if got := strconv.Itoa(res.code); got != want {
			t.Errorf("%s %s: exit %s, want %s\nargs: %v\nstdout: %s\nstderr: %s", cmd, kind, got, want, args, res.stdout, res.stderr)
		}
	}
	for cmd, row := range exitContract {
		sc, ok := scenarios[cmd]
		if !ok {
			t.Errorf("no scenarios for %q", cmd)
			continue
		}
		t.Run(cmd, func(t *testing.T) {
			if cmd == "gen-allowlist" && !sslCertFileHonored() {
				// macOS and Windows verify TLS with the system verifier,
				// which ignores SSL_CERT_FILE, so the local test server
				// cannot be trusted without installing it in the system
				// store. The default presets would need outbound network
				// access, so skip only this subcase there.
				t.Run("success", func(t *testing.T) {
					t.Skip("gen-allowlist success needs the local TLS server to be trusted; on " + runtime.GOOS + " Go uses the system verifier, which ignores SSL_CERT_FILE")
				})
			} else {
				check(t, cmd, "success", row.success, sc.success)
			}
			check(t, cmd, "usage error", row.usage, []string{cmd, "--no-such-flag"})
			if cmd == "apps" {
				t.Run("runtime error", func(t *testing.T) {
					checkAppsOutputFailure(t, bin, home, row.runtime)
				})
			} else {
				check(t, cmd, "runtime error", row.runtime, sc.runtime)
			}
			check(t, cmd, "store not found", row.notFound, sc.notFound)
		})
	}
	if len(scenarios) != len(exitContract) {
		t.Errorf("%d scenario sets for %d commands", len(scenarios), len(exitContract))
	}

	// Exit 3, "changes pending", from allowlist --check and create --check.
	// These use the temp certifi store only, so they are hermetic on every
	// platform.
	checkOut := out("checked.pem")
	if res := runCLI(t, bin, home, "create", "--app", "certifi", "--store", store, "--file", allow, "--out", checkOut); res.code != 0 {
		t.Fatalf("create setup code=%d stderr=%s", res.code, res.stderr)
	}
	pendingStore := newCertifi(lots)
	for name, tc := range map[string]struct {
		args []string
		want int
	}{
		"allowlist --check, changes pending": {[]string{"allowlist", "--check", "--app", "certifi", "--store", store, "--file", allow}, 3},
		"create --check, output missing":     {[]string{"create", "--check", "--app", "certifi", "--store", store, "--file", allow, "--out", out("absent.pem")}, 3},
		"create --check, up to date":         {[]string{"create", "--check", "--app", "certifi", "--store", store, "--file", allow, "--out", checkOut}, 0},
		"create --check, output differs":     {[]string{"create", "--check", "--app", "certifi", "--store", store, "--file", allow, "--out", example}, 3},
	} {
		t.Run(name, func(t *testing.T) {
			res := runCLIWithEnv(t, bin, envWithHome(home), tc.args...)
			if res.code != tc.want {
				t.Errorf("%s: exit %d, want %d\nstdout: %s\nstderr: %s", name, res.code, tc.want, res.stdout, res.stderr)
			}
		})
	}
	// After a real allowlist run, the same --check finds nothing pending.
	t.Run("allowlist --check, nothing pending", func(t *testing.T) {
		if res := runCLI(t, bin, home, "backup", "--app", "certifi", "--store", pendingStore); res.code != 0 {
			t.Fatalf("backup setup code=%d stderr=%s", res.code, res.stderr)
		}
		if res := runCLI(t, bin, home, "allowlist", "--app", "certifi", "--store", pendingStore, "--file", allow); res.code != 0 {
			t.Fatalf("allowlist setup code=%d stderr=%s", res.code, res.stderr)
		}
		res := runCLI(t, bin, home, "allowlist", "--check", "--app", "certifi", "--store", pendingStore, "--file", allow)
		if res.code != 0 {
			t.Errorf("allowlist --check after allowlist: exit %d, want 0\nstdout: %s\nstderr: %s", res.code, res.stdout, res.stderr)
		}
	})

	// The other documented statuses.
	for name, tc := range map[string]struct {
		args []string
		want int
	}{
		"no subcommand":                   {nil, 2},
		"--help":                          {[]string{"--help"}, 0},
		"-h":                              {[]string{"-h"}, 0},
		"help":                            {[]string{"help"}, 0},
		"command -h":                      {[]string{"list", "-h"}, 0},
		"--version":                       {[]string{"--version"}, 0},
		"-V":                              {[]string{"-V"}, 0},
		"unknown command":                 {[]string{"nope"}, 2},
		"stray argument":                  {[]string{"list", "extra"}, 2},
		"diff differs":                    {[]string{"diff", example, filepath.Join("testdata", "localcert.pem")}, 1},
		"chain incomplete":                {[]string{"chain", "--file", example, "--expired", "--app", "certifi", "--store", srvStore}, 1},
		"connect unknown authority":       {[]string{"connect", "--app", "certifi", "--store", store, srv.URL}, 1},
		"gen-allowlist --out, no sources": {[]string{"gen-allowlist", "--out", out("none.yaml")}, 0},
		// Every host skipped and no CA collected is a runtime error.
		"gen-allowlist collects no CAs": {[]string{"gen-allowlist", "--out", out("noca.yaml"), "--no-presets", "--hosts", "127.0.0.1:1"}, 1},
		// Global flags from #641 do not change the status of a successful run.
		"--non-interactive list":                {[]string{"--non-interactive", "list", "--file", lots, "--count"}, 0},
		"list --no-escalate":                    {[]string{"list", "--file", lots, "--count", "--no-escalate"}, 0},
		"TRUSTPRUNE_NONINTERACTIVE add dry-run": {[]string{"add", "--dry-run", "--app", "certifi", "--store", store, "--file", example}, 0},
		"--no-escalate add dry-run":             {[]string{"add", "--dry-run", "--no-escalate", "--app", "certifi", "--store", store, "--file", example}, 0},
	} {
		env := genEnv(home, srvPEM, tc.args)
		if name == "TRUSTPRUNE_NONINTERACTIVE add dry-run" {
			env = append(env, "TRUSTPRUNE_NONINTERACTIVE=1")
		}
		res := runCLIWithEnv(t, bin, env, tc.args...)
		if res.code != tc.want {
			t.Errorf("%s: exit %d, want %d\nstdout: %s\nstderr: %s", name, res.code, tc.want, res.stdout, res.stderr)
		}
	}
}

// checkAppsOutputFailure runs apps with stdout on /dev/full, so writing the
// output fails. That is a runtime error (exit 1), unlike an unknown
// --format, which is a usage error (exit 2). Windows has no /dev/full, so
// it only checks that the contract documents runtime exit 1.
func checkAppsOutputFailure(t *testing.T, bin, home, want string) {
	t.Helper()
	if want != "1" {
		t.Errorf("apps runtime exit in the contract = %s, want 1", want)
	}
	if runtime.GOOS == "windows" {
		t.Skip("/dev/full is not available on windows")
	}
	full, err := os.OpenFile("/dev/full", os.O_WRONLY, 0)
	if err != nil {
		t.Skipf("/dev/full unavailable: %v", err)
	}
	defer func() { _ = full.Close() }()
	cmd := exec.Command(bin, "apps")
	cmd.Env = envWithHome(home)
	cmd.Stdout = full
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	code := 0
	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		if !errors.As(err, &ee) {
			t.Fatalf("run: %v", err)
		}
		code = ee.ExitCode()
	}
	if got := strconv.Itoa(code); got != want {
		t.Errorf("apps >/dev/full: exit %s, want %s\nstderr: %s", got, want, stderr.String())
	}
	if !strings.Contains(stderr.String(), "writing apps output failed") {
		t.Errorf("apps >/dev/full: stderr=%q", stderr.String())
	}
}
