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
	"context"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/adamdecaf/trustprune/pkg/allowlist"
	"github.com/adamdecaf/trustprune/pkg/certutil"
	"github.com/adamdecaf/trustprune/pkg/store"
	"github.com/adamdecaf/trustprune/pkg/verify"
)

// verifyEnv is a certifi bundle holding the httptest server's root plus the
// testdata roots, and an allowlist that keeps every root except that one.
type verifyEnv struct {
	bundle, backups, alPath string
	host                    string
	before                  []byte
}

func newVerifyEnv(t *testing.T) verifyEnv {
	t.Helper()
	bundle, backups := certifiBackupEnv(t)
	SetAllowlistVerify("", "")
	t.Cleanup(func() {
		SetAllowlistVerify("", "")
		SetVerifyDialContext(verify.Options{})
	})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	t.Cleanup(srv.Close)
	root := srv.Certificate()
	f, err := os.OpenFile(bundle, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw})); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()

	certs, err := certutil.FromFile(bundle)
	if err != nil {
		t.Fatal(err)
	}
	var keep []string
	for _, c := range certs {
		if !bytes.Equal(c.Raw, root.Raw) {
			keep = append(keep, certutil.GetHexSHA256Fingerprint(*c))
		}
	}
	al := allowlist.Allowlist{Fingerprints: keep}
	alPath := filepath.Join(t.TempDir(), "allowlist.yaml")
	if err := al.ToFile(alPath); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(bundle)
	if err != nil {
		t.Fatal(err)
	}
	return verifyEnv{bundle: bundle, backups: backups, alPath: alPath, host: srv.Listener.Addr().String(), before: before}
}

func (e verifyEnv) run(t *testing.T, hosts, file string, backup bool) (stdout, stderr string, err error) {
	t.Helper()
	SetAllowlistBackup(backup)
	SetAllowlistVerify(hosts, file)
	if err := PrepareAllowlistVerify("certifi", backup); err != nil {
		return "", "", err
	}
	var out bytes.Buffer
	captureStdout(t, func() error {
		stderr = captureStderr(t, func() {
			err = AllowlistForAppWithStore("certifi", e.bundle, e.alPath, allowlist.FetchOptions{}, &out)
		})
		return nil
	})
	stdout = out.String()
	return stdout, stderr, err
}

func (e verifyEnv) contents(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile(e.bundle)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestAllowlistVerify_RemovedRootRollsBack(t *testing.T) {
	e := newVerifyEnv(t)
	_, stderr, err := e.run(t, e.host, "", true)
	if !errors.Is(err, ErrVerifyRolledBack) {
		t.Fatalf("err=%v, want ErrVerifyRolledBack; stderr=%q", err, stderr)
	}
	if !strings.Contains(stderr, "verification failed for 1 host(s)") || !strings.Contains(stderr, "Rolled back to ") {
		t.Fatalf("stderr %q", stderr)
	}
	if !bytes.Equal(e.contents(t), e.before) {
		t.Fatal("store is not byte-identical to before the allowlist")
	}
}

func TestAllowlistVerify_ReusedBackupRollsBack(t *testing.T) {
	e := newVerifyEnv(t)
	// Take the backup first, so allowlist --backup reuses it.
	captureStdout(t, func() error { return BackupForAppWithFile("certifi", e.bundle) })
	if got := trustpruneBackups(t, e.backups); len(got) != 1 {
		t.Fatalf("backups %v", got)
	}
	_, stderr, err := e.run(t, e.host, "", true)
	if !errors.Is(err, ErrVerifyRolledBack) {
		t.Fatalf("err=%v, want ErrVerifyRolledBack; stderr=%q", err, stderr)
	}
	// A verification run takes a fresh copy instead of reusing the matching
	// backup, so a rollback restores exactly the bytes the store had.
	if strings.Contains(stderr, "Backup up to date") {
		t.Fatalf("verification run reused an older backup: %q", stderr)
	}
	if got := trustpruneBackups(t, e.backups); len(got) != 2 {
		t.Fatalf("backups %v, want the earlier one plus a fresh snapshot", got)
	}
	if !bytes.Equal(e.contents(t), e.before) {
		t.Fatal("store is not byte-identical after rollback to the reused backup")
	}
}

func TestAllowlistVerify_PassingRunKeepsPrunedStore(t *testing.T) {
	e := newVerifyEnv(t)
	// Verify a host whose chain the pruned store still trusts: point the
	// dialer at the test server but keep the server certificate trusted by
	// leaving it allowlisted.
	certs, _ := certutil.FromFile(e.bundle)
	var keep []string
	for _, c := range certs {
		keep = append(keep, certutil.GetHexSHA256Fingerprint(*c))
	}
	al := allowlist.Allowlist{Fingerprints: keep}
	if err := al.ToFile(e.alPath); err != nil {
		t.Fatal(err)
	}
	stdout, stderr, err := e.run(t, e.host, "", true)
	if err != nil {
		t.Fatalf("err=%v stderr=%q", err, stderr)
	}
	if !strings.Contains(stdout, "verified ") {
		t.Fatalf("stdout %q", stdout)
	}
}

func TestAllowlistVerify_RetainedOtherRootPasses(t *testing.T) {
	e := newVerifyEnv(t)
	// The allowlist removes the server root, but verification dials a
	// second server whose root stays. Build it by trusting nothing new:
	// instead, verify with an allowlist that keeps the server root.
	certs, _ := certutil.FromFile(e.bundle)
	var keep []string
	for _, c := range certs {
		keep = append(keep, certutil.GetHexSHA256Fingerprint(*c))
	}
	if len(keep) < 2 {
		t.Fatal("need roots")
	}
	// Remove one unrelated root, keep the server root.
	al := allowlist.Allowlist{Fingerprints: keep[1:]}
	if err := al.ToFile(e.alPath); err != nil {
		t.Fatal(err)
	}
	_, stderr, err := e.run(t, e.host, "", true)
	if err != nil {
		t.Fatalf("err=%v stderr=%q", err, stderr)
	}
	if bytes.Equal(e.contents(t), e.before) {
		t.Fatal("store was not pruned")
	}
}

func TestAllowlistVerify_NetworkFailureDoesNotRollBack(t *testing.T) {
	e := newVerifyEnv(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := ln.Addr().String()
	_ = ln.Close()
	_, stderr, err := e.run(t, closed, "", true)
	if err != nil {
		t.Fatalf("err=%v, want success; stderr=%q", err, stderr)
	}
	if !strings.Contains(stderr, "could not check 1 host(s)") {
		t.Fatalf("stderr %q", stderr)
	}
	if bytes.Equal(e.contents(t), e.before) {
		t.Fatal("network failure rolled the store back")
	}
}

func TestAllowlistVerify_RollbackFailureIsAnError(t *testing.T) {
	e := newVerifyEnv(t)
	orig := verifyRestore
	verifyRestore = func(store.Saver, string) error { return errors.New("injected restore failure") }
	t.Cleanup(func() { verifyRestore = orig })
	_, stderr, err := e.run(t, e.host, "", true)
	if err == nil || errors.Is(err, ErrVerifyRolledBack) || !strings.Contains(err.Error(), "rollback failed") || !strings.Contains(err.Error(), "manually") {
		t.Fatalf("err=%v stderr=%q", err, stderr)
	}
	var vu ErrVerifyUsage
	if errors.As(err, &vu) {
		t.Fatal("rollback failure reported as a usage error")
	}
}

func TestAllowlistVerify_DryRunAndCheckDoNotDial(t *testing.T) {
	e := newVerifyEnv(t)
	dialed := false
	SetAllowlistVerify(e.host+",localhost", "")
	SetVerifyDialContext(verify.Options{DialContext: func(context.Context, string, string) (net.Conn, error) {
		dialed = true
		return nil, errors.New("must not dial")
	}})
	if err := PrepareAllowlistVerify("certifi", true); err != nil {
		t.Fatal(err)
	}
	SetAllowlistBackup(true)
	store.SetDryRun(true)
	var out bytes.Buffer
	captureStdout(t, func() error {
		_ = captureStderr(t, func() {
			if err := AllowlistForAppWithStore("certifi", e.bundle, e.alPath, allowlist.FetchOptions{}, &out); err != nil {
				t.Errorf("dry-run: %v", err)
			}
		})
		return nil
	})
	store.SetDryRun(false)
	if !strings.Contains(out.String(), "dry-run: would verify 2 hosts") {
		t.Fatalf("dry-run stdout %q", out.String())
	}

	resetAllowlistCheckState(t)
	SetAllowlistBackup(true)
	SetAllowlistCheck(true)
	store.SetDryRun(true)
	out.Reset()
	var checkErr error
	_ = captureStderr(t, func() {
		checkErr = AllowlistForAppWithStore("certifi", e.bundle, e.alPath, allowlist.FetchOptions{}, &out)
	})
	if !errors.Is(checkErr, ErrChangesPending) {
		t.Fatalf("check err=%v", checkErr)
	}
	if !strings.Contains(out.String(), "check: would verify 2 hosts") {
		t.Fatalf("check stdout %q", out.String())
	}
	if dialed {
		t.Fatal("dry-run or check dialed a host")
	}
	if !bytes.Equal(e.contents(t), e.before) {
		t.Fatal("dry-run or check changed the store")
	}
	if got := trustpruneBackups(t, e.backups); len(got) != 0 {
		t.Fatalf("dry-run or check made a backup: %v", got)
	}
}

func TestPrepareAllowlistVerify_UsageErrors(t *testing.T) {
	t.Cleanup(func() { SetAllowlistVerify("", "") })
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.txt")
	if err := os.WriteFile(bad, []byte("good.example\nbad host\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name, hosts, file, app string
		backup                 bool
		want                   string
	}{
		{"no backup", "example.com", "", "certifi", false, "require --backup"},
		{"invalid host", "bad host", "", "certifi", true, "invalid host"},
		{"invalid file", "", bad, "certifi", true, "invalid host"},
		{"missing file", "", filepath.Join(dir, "missing.txt"), "certifi", true, "--verify-file"},
		{"nss", "example.com", "", "firefox", true, "do not support firefox"},
		{"nss chrome", "example.com", "", "chrome", true, "do not support chrome"},
	}
	for _, tc := range cases {
		SetAllowlistVerify(tc.hosts, tc.file)
		err := PrepareAllowlistVerify(tc.app, tc.backup)
		var vu ErrVerifyUsage
		if !errors.As(err, &vu) || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err=%v, want usage error containing %q", tc.name, err, tc.want)
		}
	}
	// The default platform store is supported on Linux and FreeBSD only.
	SetAllowlistVerify("example.com", "")
	err := PrepareAllowlistVerify("", true)
	switch runtime.GOOS {
	case "linux", "freebsd":
		if err != nil {
			t.Errorf("platform store on %s rejected: %v", runtime.GOOS, err)
		}
	default:
		var vu ErrVerifyUsage
		if !errors.As(err, &vu) {
			t.Errorf("platform store on %s: err=%v, want a usage error", runtime.GOOS, err)
		}
	}
	// Supported stores and combined, deduplicated hosts.
	for _, app := range []string{"certifi", "openssl", "ssl", "java"} {
		SetAllowlistVerify("example.com", "")
		if err := PrepareAllowlistVerify(app, true); err != nil {
			t.Errorf("%s: %v", app, err)
		}
	}
	f := filepath.Join(dir, "hosts.txt")
	if err := os.WriteFile(f, []byte("# c\nEXAMPLE.com\nb.example:443\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	SetAllowlistVerify("example.com,a.example", f)
	if err := PrepareAllowlistVerify("certifi", true); err != nil {
		t.Fatal(err)
	}
	if len(verifyHosts) != 3 {
		t.Fatalf("combined hosts %+v", verifyHosts)
	}

}
