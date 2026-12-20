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

package cmd

import (
	"bytes"
	"encoding/json"
	"errors"
	"net"
	"os"
	"runtime"
	"strings"
	"testing"

	"github.com/adamdecaf/trustprune/pkg/allowlist"
	"github.com/adamdecaf/trustprune/pkg/certutil"
	"github.com/adamdecaf/trustprune/pkg/store"
)

// failWriter fails every write.
type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("injected write failure") }

func TestAllowlistVerify_CommentOnlyChangeRollsBackByteIdentical(t *testing.T) {
	e := newVerifyEnv(t)
	captureStdout(t, func() error { return BackupForAppWithFile("certifi", e.bundle) })
	// Add a comment. The content hash ignores it, so the earlier backup
	// still matches, but its bytes differ.
	f, err := os.OpenFile(e.bundle, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("# added after the backup\n"); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	before := e.contents(t)

	_, stderr, err := e.run(t, e.host, "", true)
	if !errors.Is(err, ErrVerifyRolledBack) {
		t.Fatalf("err=%v, want ErrVerifyRolledBack; stderr=%q", err, stderr)
	}
	if !bytes.Equal(e.contents(t), before) {
		t.Fatalf("rollback lost the comment:\n%s", e.contents(t))
	}
}

func TestAllowlistVerify_RunsWhenOutcomePrintFails(t *testing.T) {
	e := newVerifyEnv(t)
	SetAllowlistBackup(true)
	SetAllowlistVerify(e.host, "")
	if err := PrepareAllowlistVerify("certifi", true); err != nil {
		t.Fatal(err)
	}
	store.SetAllowlistFormat(store.AllowlistFormatJSON)
	t.Cleanup(func() { store.SetAllowlistFormat("") })
	var err error
	stderr := captureStderr(t, func() {
		err = AllowlistForAppWithStore("certifi", e.bundle, e.alPath, allowlist.FetchOptions{}, failWriter{})
	})
	if !errors.Is(err, ErrVerifyRolledBack) {
		t.Fatalf("err=%v, want ErrVerifyRolledBack; stderr=%q", err, stderr)
	}
	if !bytes.Equal(e.contents(t), e.before) {
		t.Fatal("store is not byte-identical after rollback")
	}

	// When verification passes, the print error is still returned.
	e = newVerifyEnv(t)
	ln := closedPort(t)
	SetAllowlistBackup(true)
	SetAllowlistVerify(ln, "")
	if err := PrepareAllowlistVerify("certifi", true); err != nil {
		t.Fatal(err)
	}
	store.SetAllowlistFormat(store.AllowlistFormatJSON)
	_ = captureStderr(t, func() {
		err = AllowlistForAppWithStore("certifi", e.bundle, e.alPath, allowlist.FetchOptions{}, failWriter{})
	})
	if err == nil || !strings.Contains(err.Error(), "injected write failure") {
		t.Fatalf("err=%v, want the print error", err)
	}
}

func TestVerifyThenPrintError(t *testing.T) {
	printErr := errors.New("print")
	verifyErr := errors.New("verify")
	if err := verifyThenPrintError(nil, printErr); !errors.Is(err, printErr) {
		t.Errorf("got %v, want print error", err)
	}
	if err := verifyThenPrintError(verifyErr, printErr); !errors.Is(err, verifyErr) {
		t.Errorf("got %v, want verify error", err)
	}
	if err := verifyThenPrintError(ErrVerifyRolledBack, printErr); !errors.Is(err, ErrVerifyRolledBack) {
		t.Errorf("got %v, want rollback", err)
	}
	if err := verifyThenPrintError(nil, nil); err != nil {
		t.Errorf("got %v, want nil", err)
	}
}

func closedPort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func TestVerifyStoreSupported_PlatformDefault(t *testing.T) {
	want := map[string]bool{"linux": true, "freebsd": true}
	if got := verifyStoreSupported(""); got != want[runtime.GOOS] {
		t.Errorf("default platform store on %s: supported=%v", runtime.GOOS, got)
	}
	if got := verifyStoreSupported("linux"); got != (runtime.GOOS == "linux") {
		t.Errorf("--app linux on %s: supported=%v", runtime.GOOS, got)
	}
	if got := verifyStoreSupported("freebsd"); got != (runtime.GOOS == "freebsd") {
		t.Errorf("--app freebsd on %s: supported=%v", runtime.GOOS, got)
	}
}

func TestVerifyAfterAllowlist_NilStdout(t *testing.T) {
	e := newVerifyEnv(t)
	SetAllowlistVerify(e.host, "")
	if err := PrepareAllowlistVerify("certifi", true); err != nil {
		t.Fatal(err)
	}
	store.SetDryRun(true)
	t.Cleanup(func() { store.SetDryRun(false) })
	var err error
	out := captureStdout(t, func() error {
		_ = captureStderr(t, func() {
			err = verifyAfterAllowlist(nil, "", false, nil)
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "dry-run: would verify 1 hosts") {
		t.Fatalf("stdout %q", out)
	}
}

func TestAllowlistVerify_MachineReadableStdout(t *testing.T) {
	for _, mode := range []string{"json", "count"} {
		t.Run(mode, func(t *testing.T) {
			setMode := func() {
				if mode == "json" {
					store.SetAllowlistFormat(store.AllowlistFormatJSON)
				} else {
					store.SetAllowlistCountOnly(true)
				}
			}
			t.Cleanup(func() {
				store.SetAllowlistFormat("")
				store.SetAllowlistCountOnly(false)
			})

			// Passing real run.
			e := newVerifyEnv(t)
			keepAllRoots(t, e)
			setMode()
			stdout, stderr, err := e.run(t, e.host, "", true)
			if err != nil {
				t.Fatalf("pass: err=%v stderr=%q", err, stderr)
			}
			checkMachineStdout(t, mode, stdout)
			if !strings.Contains(stderr, "verified ") {
				t.Errorf("pass: stderr %q lacks verified line", stderr)
			}

			// Rollback real run: stdout is still the JSON or count only.
			e = newVerifyEnv(t)
			setMode()
			stdout, _, err = e.run(t, e.host, "", true)
			if !errors.Is(err, ErrVerifyRolledBack) {
				t.Fatalf("rollback: err=%v", err)
			}
			checkMachineStdout(t, mode, stdout)

			// Dry run and check.
			e = newVerifyEnv(t)
			setMode()
			SetAllowlistBackup(true)
			SetAllowlistVerify(e.host, "")
			if err := PrepareAllowlistVerify("certifi", true); err != nil {
				t.Fatal(err)
			}
			store.SetDryRun(true)
			var out bytes.Buffer
			stderr = captureStderr(t, func() {
				_ = AllowlistForAppWithStore("certifi", e.bundle, e.alPath, allowlist.FetchOptions{}, &out)
			})
			store.SetDryRun(false)
			if strings.Contains(out.String(), "would verify") {
				t.Errorf("dry-run stdout %q", out.String())
			}
			if !strings.Contains(stderr, "dry-run: would verify 1 hosts") {
				t.Errorf("dry-run stderr %q", stderr)
			}

			resetAllowlistCheckState(t)
			setMode()
			SetAllowlistBackup(true)
			SetAllowlistCheck(true)
			store.SetDryRun(true)
			out.Reset()
			stderr = captureStderr(t, func() {
				_ = AllowlistForAppWithStore("certifi", e.bundle, e.alPath, allowlist.FetchOptions{}, &out)
			})
			store.SetDryRun(false)
			if strings.Contains(out.String(), "would verify") {
				t.Errorf("check stdout %q", out.String())
			}
			if !strings.Contains(stderr, "check: would verify 1 hosts") {
				t.Errorf("check stderr %q", stderr)
			}
		})
	}
}

func checkMachineStdout(t *testing.T, mode, stdout string) {
	t.Helper()
	if strings.Contains(stdout, "verified") || strings.Contains(stdout, "would verify") {
		t.Errorf("%s stdout has verification text: %q", mode, stdout)
	}
	if mode == "json" {
		var v any
		if err := json.Unmarshal([]byte(stdout), &v); err != nil {
			t.Errorf("json stdout does not parse: %v: %q", err, stdout)
		}
		return
	}
	if strings.TrimSpace(stdout) == "" || strings.Contains(strings.TrimSpace(stdout), "\n") {
		t.Errorf("count stdout %q", stdout)
	}
}

func keepAllRoots(t *testing.T, e verifyEnv) {
	t.Helper()
	certs, err := certutil.FromFile(e.bundle)
	if err != nil {
		t.Fatal(err)
	}
	var fps []string
	for _, c := range certs {
		fps = append(fps, certutil.GetHexSHA256Fingerprint(*c))
	}
	if err := (allowlist.Allowlist{Fingerprints: fps}).ToFile(e.alPath); err != nil {
		t.Fatal(err)
	}
}
