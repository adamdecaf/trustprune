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
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/adamdecaf/trustprune/pkg/certutil"
)

func TestCLIStoreFlag(t *testing.T) {
	bin := cliBinary(t)
	lots := filepath.Join("testdata", "lots.crt")
	certs, err := certutil.FromFile(lots)
	if err != nil || len(certs) == 0 {
		t.Fatalf("lots.crt: %d %v", len(certs), err)
	}
	bundle := filepath.Join(t.TempDir(), "venv", "lib", "python3.12", "site-packages", "certifi", "cacert.pem")
	if err := os.MkdirAll(filepath.Dir(bundle), 0o755); err != nil {
		t.Fatal(err)
	}
	// #nosec G304 -- test fixture path
	src, err := os.ReadFile(lots)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bundle, src, 0o644); err != nil {
		t.Fatal(err)
	}
	home := t.TempDir()

	t.Run("list store certifi", func(t *testing.T) {
		res := runCLI(t, bin, home, "list", "-app", "certifi", "-store", bundle, "-count")
		if res.code != 0 {
			t.Fatalf("code=%d\nstdout=%s\nstderr=%s", res.code, res.stdout, res.stderr)
		}
		if strings.TrimSpace(res.stdout) != fmt.Sprint(len(certs)) {
			t.Fatalf("count %q want %d", res.stdout, len(certs))
		}
		if strings.Contains(res.stderr, "use -store instead") {
			t.Fatalf("unexpected deprecation warning:\n%s", res.stderr)
		}
	})

	t.Run("list --app --file is rejected", func(t *testing.T) {
		res := runCLI(t, bin, home, "list", "--app", "certifi", "--file", bundle, "--count")
		assertUsageError(t, res, "--file lists a PEM")
		if strings.TrimSpace(res.stdout) == fmt.Sprint(len(certs)) {
			t.Fatal("listed certificates after --file/--app conflict")
		}
	})

	t.Run("platform list file is pem", func(t *testing.T) {
		res := runCLI(t, bin, home, "list", "-file", lots, "-count")
		if res.code != 0 {
			t.Fatalf("code=%d\nstdout=%s\nstderr=%s", res.code, res.stdout, res.stderr)
		}
		if strings.TrimSpace(res.stdout) != fmt.Sprint(len(certs)) {
			t.Fatalf("count %q want %d", res.stdout, len(certs))
		}
		if strings.Contains(res.stderr, "use -store instead") {
			t.Fatalf("platform list -file warned:\n%s", res.stderr)
		}
	})

	t.Run("add store without file", func(t *testing.T) {
		// #nosec G304 -- test fixture path
		before, err := os.ReadFile(bundle)
		if err != nil {
			t.Fatal(err)
		}
		res := runCLI(t, bin, home, "add", "-app", "certifi", "-store", bundle, "-dry-run")
		if res.code != 2 {
			t.Fatalf("missing --file should be a usage error, code=%d stdout=%q stderr=%q", res.code, res.stdout, res.stderr)
		}
		if !strings.Contains(res.stderr, "required flag --file not set") {
			t.Fatalf("expected required --file error, stdout=%q stderr=%q", res.stdout, res.stderr)
		}
		if strings.Contains(res.stdout, "would add") || strings.Contains(res.stderr, "would add") {
			t.Fatalf("treated -store as the certificate:\nstdout=%s\nstderr=%s", res.stdout, res.stderr)
		}
		// #nosec G304 -- test fixture path
		after, err := os.ReadFile(bundle)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(before, after) {
			t.Fatal("add -store modified the bundle")
		}
	})
}

// TestCLIStoreOverrideRejectedBeforeWrite checks every command that accepts
// --store. An unsupported app, and no --app, are usage errors before TRACE
// opens and before any write.
func TestCLIStoreOverrideRejectedBeforeWrite(t *testing.T) {
	bin := cliBinary(t)
	cert := filepath.Join("testdata", "example.crt")
	if _, err := os.Stat(cert); err != nil {
		t.Fatal(err)
	}
	const sentinel = "preserve-me\n"
	const wantFirefox = "--store with --app firefox is only supported for java (keystore override), certifi (cacert.pem override) and poppler (nss db override)"
	const wantNoApp = "--store overrides the trust store path and is only supported with --app java, --app certifi or --app poppler"

	// Commands that take --store: add, allowlist, backup, chain, connect, create, list, restore.
	// --file is required on add, allowlist, and create. chain and connect get a URL so a
	// missed store check cannot be mistaken for a missing input, and http fails before any dial.
	commands := []struct {
		name  string
		extra []string
	}{
		{"add", []string{"--file", cert}},
		{"allowlist", []string{"--file", cert}},
		{"backup", nil},
		{"chain", []string{"--url", "http://127.0.0.1"}},
		{"connect", []string{"--url", "http://127.0.0.1"}},
		{"create", []string{"--file", cert}},
		{"list", nil},
		{"restore", nil},
	}
	modes := []struct {
		name   string
		prefix []string
		want   string
	}{
		{"firefox", []string{"--app", "firefox"}, wantFirefox},
		{"no app", nil, wantNoApp},
	}

	for _, cmd := range commands {
		for _, mode := range modes {
			t.Run(cmd.name+" "+mode.name, func(t *testing.T) {
				home := t.TempDir()
				storePath := filepath.Join(home, "not-a-store")
				tracePath := writeTestFile(t, "trace.out", []byte(sentinel))
				args := append([]string{cmd.name}, mode.prefix...)
				args = append(args, "--store", storePath)
				args = append(args, cmd.extra...)
				res := runCLIWithEnv(t, bin, envWithTRACE(home, tracePath), args...)
				if res.code != 2 {
					t.Fatalf("code=%d stdout=%q stderr=%q", res.code, res.stdout, res.stderr)
				}
				if !strings.Contains(res.stderr, mode.want) || !strings.Contains(res.stderr, "--help") {
					t.Fatalf("stderr=%q\nwant %q", res.stderr, mode.want)
				}
				if strings.TrimSpace(res.stdout) != "" {
					t.Fatalf("stdout=%q", res.stdout)
				}
				assertSameBytes(t, tracePath, []byte(sentinel))
				if _, err := os.Stat(storePath); !os.IsNotExist(err) {
					t.Fatalf("store path created: %v", err)
				}
				entries, err := os.ReadDir(home)
				if err != nil {
					t.Fatal(err)
				}
				if len(entries) != 0 {
					t.Fatalf("HOME not empty: %v", entries)
				}
			})
		}
	}
}

// TestCLIUnknownAppWithStoreKeepsUnknownError records the unknown-app choice:
// --store with an unknown app still returns ForApp's error (exit 1), and
// Before returns it so TRACE is not opened.
func TestCLIUnknownAppWithStoreKeepsUnknownError(t *testing.T) {
	bin := cliBinary(t)
	const sentinel = "preserve-me\n"
	home := t.TempDir()
	storePath := filepath.Join(home, "not-a-store")
	tracePath := writeTestFile(t, "trace.out", []byte(sentinel))
	res := runCLIWithEnv(t, bin, envWithTRACE(home, tracePath), "list", "--app", "nope", "--store", storePath)
	if res.code != 1 {
		t.Fatalf("code=%d stdout=%q stderr=%q", res.code, res.stdout, res.stderr)
	}
	if res.stdout != "" {
		t.Fatalf("stdout=%q, want empty", res.stdout)
	}
	if !strings.Contains(res.stderr, "ERROR: unknown app nope (apps:") || !strings.Contains(res.stderr, "java") {
		t.Fatalf("stdout=%q stderr=%q", res.stdout, res.stderr)
	}
	if strings.Contains(res.stderr, "--store with --app") || strings.Contains(res.stdout, "--store with --app") {
		t.Fatalf("unknown app was reported as an unsupported --store app\nstdout=%q stderr=%q", res.stdout, res.stderr)
	}
	assertSameBytes(t, tracePath, []byte(sentinel))
	if _, err := os.Stat(storePath); !os.IsNotExist(err) {
		t.Fatalf("store path created: %v", err)
	}
	entries, err := os.ReadDir(home)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("HOME not empty: %v", entries)
	}
}

var (
	cliOnce sync.Once
	cliBin  string
	cliErr  error
)

func cliBinary(t *testing.T) string {
	t.Helper()
	cliOnce.Do(func() {
		dir, err := os.MkdirTemp("", "trustprune-cli")
		if err != nil {
			cliErr = err
			return
		}
		cliBin = filepath.Join(dir, "trustprune")
		// go build -o writes trustprune.exe on Windows.
		if runtime.GOOS == "windows" {
			cliBin += ".exe"
		}
		_, file, _, ok := runtime.Caller(0)
		if !ok {
			cliErr = errors.New("runtime.Caller failed")
			return
		}
		cmd := exec.Command("go", "build", "-o", cliBin, ".")
		cmd.Dir = filepath.Dir(file)
		out, err := cmd.CombinedOutput()
		if err != nil {
			cliErr = fmt.Errorf("go build: %w\n%s", err, out)
		}
	})
	if cliErr != nil {
		t.Fatal(cliErr)
	}
	return cliBin
}

type cliResult struct {
	stdout string
	stderr string
	code   int
}

// assertRuntimeError checks a runtime failure: exit 1, an ERROR: line on
// stderr, and no ERROR: on stdout. substr, when set, must appear in stderr.
func assertRuntimeError(t *testing.T, res cliResult, substr string) {
	t.Helper()
	if res.code != 1 {
		t.Fatalf("code=%d stdout=%q stderr=%q", res.code, res.stdout, res.stderr)
	}
	if strings.Contains(res.stdout, "ERROR:") {
		t.Fatalf("runtime error leaked onto stdout, stdout=%q stderr=%q", res.stdout, res.stderr)
	}
	if !strings.HasPrefix(strings.TrimSpace(res.stderr), "ERROR:") {
		t.Fatalf("stderr missing ERROR: prefix: stdout=%q stderr=%q", res.stdout, res.stderr)
	}
	if substr != "" && !strings.Contains(res.stderr, substr) {
		t.Fatalf("stderr missing %q: stdout=%q stderr=%q", substr, res.stdout, res.stderr)
	}
}

// assertUsageError checks a usage failure: exit 2, the message on stderr
// with an ERROR: prefix, an unprefixed --help hint, and no usage text on stdout.
func assertUsageError(t *testing.T, res cliResult, msg string) {
	t.Helper()
	if res.code != 2 {
		t.Fatalf("code=%d stdout=%q stderr=%q", res.code, res.stdout, res.stderr)
	}
	if strings.Contains(res.stdout, "ERROR:") || (msg != "" && strings.Contains(res.stdout, msg)) {
		t.Fatalf("usage error leaked onto stdout, stdout=%q stderr=%q", res.stdout, res.stderr)
	}
	body := strings.TrimSpace(res.stderr)
	first, rest, ok := strings.Cut(body, "\n")
	if !ok {
		t.Fatalf("stderr missing help hint: %q", res.stderr)
	}
	if !strings.HasPrefix(first, "ERROR: ") || strings.HasPrefix(first, "ERROR: ERROR:") {
		t.Fatalf("stderr missing single ERROR: prefix: %q", res.stderr)
	}
	if msg != "" && !strings.Contains(first, msg) {
		t.Fatalf("error line %q missing %q (stderr=%q)", first, msg, res.stderr)
	}
	hint := rest
	if i := strings.LastIndex(rest, "\n"); i >= 0 {
		hint = rest[i+1:]
	}
	if strings.HasPrefix(hint, "ERROR:") || !strings.Contains(hint, "--help") {
		t.Fatalf("help hint = %q stderr=%q", hint, res.stderr)
	}
}

func runCLI(t *testing.T, bin, home string, args ...string) cliResult {
	t.Helper()
	return runCLIWithEnv(t, bin, envWithHome(home), args...)
}

func runCLIWithEnv(t *testing.T, bin string, env []string, args ...string) cliResult {
	t.Helper()
	cmd := exec.Command(bin, args...)
	cmd.Env = env
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	code := 0
	if err != nil {
		var ee *exec.ExitError
		if !errors.As(err, &ee) {
			t.Fatalf("run: %v", err)
		}
		code = ee.ExitCode()
	}
	return cliResult{stdout: stdout.String(), stderr: stderr.String(), code: code}
}

func envWithHome(home string) []string {
	out := make([]string, 0, len(os.Environ())+2)
	for _, e := range os.Environ() {
		if strings.HasPrefix(e, "HOME=") || strings.HasPrefix(e, "USERPROFILE=") {
			continue
		}
		out = append(out, e)
	}
	return append(out, "HOME="+home, "USERPROFILE="+home)
}

func TestPreservedStorePath(t *testing.T) {
	t.Parallel()
	if got := preservedStorePath(" /tmp/custom cacerts "); got != " /tmp/custom cacerts " {
		t.Fatalf("nonblank path was trimmed: %q", got)
	}
	if got := preservedStorePath("   "); got != "" {
		t.Fatalf("whitespace-only path should be unset: %q", got)
	}
	if got := preservedStorePath(""); got != "" {
		t.Fatalf("empty path should stay empty: %q", got)
	}
}

func TestCLIOpenSSLBundleAddAndConnect(t *testing.T) {
	bin := cliBinary(t)
	home := t.TempDir()
	src, err := os.ReadFile(filepath.Join("testdata", "lots.crt"))
	if err != nil {
		t.Fatal(err)
	}
	bundle := filepath.Join(t.TempDir(), "ca-bundle.pem")
	if err := os.WriteFile(bundle, src, 0o644); err != nil {
		t.Fatal(err)
	}
	cert := filepath.Join("testdata", "example.crt")

	res := runCLI(t, bin, home, "add", "--file", cert, "--app", "openssl", "--bundle", bundle, "--dry-run")
	if res.code != 0 {
		t.Fatalf("dry-run add: code=%d\nstdout=%s\nstderr=%s", res.code, res.stdout, res.stderr)
	}
	wantBundle, err := filepath.EvalSymlinks(bundle)
	if err != nil {
		wantBundle = bundle
	}
	if !strings.Contains(res.stdout, "openssl") || !strings.Contains(res.stdout, wantBundle) {
		t.Fatalf("dry-run add did not name openssl bundle:\n%s", res.stdout)
	}
	// #nosec G304 -- test fixture path
	after, err := os.ReadFile(bundle)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(src, after) {
		t.Fatal("dry-run add modified the bundle")
	}

	res = runCLI(t, bin, home, "add", "--file", cert, "--app", "openssl", "--store", bundle, "--dry-run")
	assertUsageError(t, res, "use --bundle <pem> to select a PEM CA bundle")
	// #nosec G304 -- test fixture path
	after, err = os.ReadFile(bundle)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(src, after) {
		t.Fatal("--store add modified the bundle")
	}

	res = runCLI(t, bin, home, "add", "--file", cert, "--app", "openssl", "--bundle", bundle, "--store", bundle, "--dry-run")
	assertUsageError(t, res, "--bundle names the openssl PEM")
	if !bytes.Equal(src, mustRead(t, bundle)) {
		t.Fatal("bundle+store add modified the bundle")
	}

	res = runCLI(t, bin, home, "connect", "--app", "java", "--bundle", bundle, "--url", "https://example.com")
	assertUsageError(t, res, "--bundle requires --app openssl")

	res = runCLI(t, bin, home, "connect", "--app", "openssl", "--bundle", bundle, "--url", "http://127.0.0.1")
	if res.code == 2 && strings.Contains(res.stderr+res.stdout, "unknown flag") {
		t.Fatalf("connect rejected --bundle as unknown:\nstdout=%s\nstderr=%s", res.stdout, res.stderr)
	}
	// http is rejected after flag checks; the important part is --bundle was accepted.
	if !strings.Contains(res.stderr+res.stdout, "non-secure") && !strings.Contains(res.stderr+res.stdout, "http://") {
		t.Fatalf("expected http rejection after accepting --bundle:\nstdout=%s\nstderr=%s", res.stdout, res.stderr)
	}
}

func TestCLIAddSkipsAlreadyPresent(t *testing.T) {
	bin := cliBinary(t)
	home := t.TempDir()
	src, err := os.ReadFile(filepath.Join("testdata", "lots.crt"))
	if err != nil {
		t.Fatal(err)
	}
	bundle := filepath.Join(t.TempDir(), "ca-bundle.pem")
	if err := os.WriteFile(bundle, src, 0o644); err != nil {
		t.Fatal(err)
	}
	cert := filepath.Join("testdata", "example.crt")

	res := runCLI(t, bin, home, "add", "--file", cert, "--app", "openssl", "--bundle", bundle)
	if res.code != 0 {
		t.Fatalf("first add: code=%d\nstdout=%s\nstderr=%s", res.code, res.stdout, res.stderr)
	}
	afterFirst := mustRead(t, bundle)
	if bytes.Equal(src, afterFirst) {
		t.Fatal("first add did not change the bundle")
	}

	res = runCLI(t, bin, home, "add", "--file", cert, "--app", "openssl", "--bundle", bundle)
	if res.code != 0 {
		t.Fatalf("second add: code=%d\nstdout=%s\nstderr=%s", res.code, res.stdout, res.stderr)
	}
	if !strings.Contains(res.stdout, "already present") {
		t.Fatalf("second add should say already present:\nstdout=%s\nstderr=%s", res.stdout, res.stderr)
	}
	if !bytes.Equal(afterFirst, mustRead(t, bundle)) {
		t.Fatal("second add rewrote the bundle")
	}

	res = runCLI(t, bin, home, "add", "--file", cert, "--app", "openssl", "--bundle", bundle, "--dry-run")
	if res.code != 0 {
		t.Fatalf("dry-run add: code=%d\nstdout=%s\nstderr=%s", res.code, res.stdout, res.stderr)
	}
	if strings.Contains(res.stdout, "would add") || strings.Contains(res.stderr, "would add") {
		t.Fatalf("dry-run of an already-present cert should not say would add:\nstdout=%s\nstderr=%s", res.stdout, res.stderr)
	}
	if !strings.Contains(res.stdout, "already present") {
		t.Fatalf("dry-run missing already present:\nstdout=%s\nstderr=%s", res.stdout, res.stderr)
	}
	if !bytes.Equal(afterFirst, mustRead(t, bundle)) {
		t.Fatal("dry-run add mutated the bundle")
	}

	// certifi --store follows the same skip rule.
	certifiBundle := filepath.Join(t.TempDir(), "cacert.pem")
	if err := os.WriteFile(certifiBundle, afterFirst, 0o644); err != nil {
		t.Fatal(err)
	}
	res = runCLI(t, bin, home, "add", "--file", cert, "--app", "certifi", "--store", certifiBundle)
	if res.code != 0 {
		t.Fatalf("certifi add: code=%d\nstdout=%s\nstderr=%s", res.code, res.stdout, res.stderr)
	}
	if !strings.Contains(res.stdout, "already present") {
		t.Fatalf("certifi add should say already present:\nstdout=%s\nstderr=%s", res.stdout, res.stderr)
	}
	if !bytes.Equal(afterFirst, mustRead(t, certifiBundle)) {
		t.Fatal("certifi add rewrote the bundle")
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	// #nosec G304 -- test fixture path
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
