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
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/adamdecaf/trustprune/pkg/allowlist"
	"github.com/adamdecaf/trustprune/pkg/certutil"
	"github.com/adamdecaf/trustprune/pkg/store"
)

func resetAllowlistCheckState(t *testing.T) {
	t.Helper()
	reset := func() {
		SetAllowlistCheck(false)
		store.SetDryRun(false)
		store.SetDryRunVerbose(false)
		store.SetAllowlistCountOnly(false)
		store.SetAllowlistFormat("")
		store.SetDryRunOutput(nil)
	}
	reset()
	t.Cleanup(reset)
}

func TestAllowlistCheck_PendingNeedsNoBackup(t *testing.T) {
	resetAllowlistCheckState(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	bundle := writeLotsBundle(t, filepath.Join(t.TempDir(), "cacert.pem"))
	certs, err := certutil.FromFile(bundle)
	if err != nil || len(certs) < 2 {
		t.Fatalf("bundle: %d %v", len(certs), err)
	}
	alPath := filepath.Join(t.TempDir(), "allowlist.yaml")
	if err := os.WriteFile(alPath, []byte(allFingerprintAllowlist(t, bundle)), 0o600); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(bundle)
	if err != nil {
		t.Fatal(err)
	}
	run := func() (string, error) {
		var buf bytes.Buffer
		err := AllowlistForAppWithStore("certifi", bundle, alPath, allowlist.FetchOptions{}, &buf)
		return buf.String(), err
	}

	// A real or dry run with no backup is refused.
	store.SetDryRun(true)
	if _, err := run(); err == nil || errors.Is(err, ErrChangesPending) {
		t.Fatalf("dry-run without backup: err=%v, want the no-backup refusal", err)
	}

	// --check runs anyway. Everything in the bundle is allowlisted except
	// what the built-in blocklists remove, so only a count is asserted.
	SetAllowlistCheck(true)
	store.SetDryRun(true)
	store.SetAllowlistCountOnly(true)
	out, err := run()
	want := 0
	for _, c := range certs {
		if !(allowlist.Allowlist{Fingerprints: []string{certutil.GetHexSHA256Fingerprint(*c)}}).Matches(c) {
			want++
		}
	}
	switch {
	case want > 0 && !errors.Is(err, ErrChangesPending):
		t.Fatalf("err=%v, want ErrChangesPending (%d blocked certs)", err, want)
	case want == 0 && err != nil:
		t.Fatalf("err=%v, want nil", err)
	}
	if strings.TrimSpace(out) != strconv.Itoa(want) {
		t.Fatalf("count output %q, want %d", out, want)
	}
	after, err := os.ReadFile(bundle)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("--check changed the store")
	}
	if _, err := os.Stat(filepath.Join(home, ".trustprune")); !os.IsNotExist(err) {
		t.Fatalf("--check created a backup root: %v", err)
	}
}

func TestAllowlistCheck_ZeroAfterRealRun(t *testing.T) {
	resetAllowlistCheckState(t)
	bundle, certs := certifiAllowlistEnv(t)
	keep := certs[0]
	for _, c := range certs {
		if (allowlist.Allowlist{Fingerprints: []string{certutil.GetHexSHA256Fingerprint(*c)}}).Matches(c) {
			keep = c
			break
		}
	}
	alPath := writeCreateAllowlist(t, allowlist.Allowlist{Fingerprints: []string{certutil.GetHexSHA256Fingerprint(*keep)}})
	opts := allowlist.FetchOptions{}

	SetAllowlistCheck(true)
	store.SetDryRun(true)
	if err := AllowlistForAppWithStore("certifi", bundle, alPath, opts, &bytes.Buffer{}); !errors.Is(err, ErrChangesPending) {
		t.Fatalf("before: err=%v, want ErrChangesPending", err)
	}

	SetAllowlistCheck(false)
	store.SetDryRun(false)
	if err := AllowlistForAppWithStore("certifi", bundle, alPath, opts, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}

	SetAllowlistCheck(true)
	store.SetDryRun(true)
	if err := AllowlistForAppWithStore("certifi", bundle, alPath, opts, &bytes.Buffer{}); err != nil {
		t.Fatalf("after: err=%v, want nil", err)
	}
}

func TestAllowlistCheck_MissingStoreIsNotPending(t *testing.T) {
	resetAllowlistCheckState(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	alPath := writeCreateAllowlist(t, allowlist.Allowlist{Fingerprints: []string{strings.Repeat("ab", 32)}})
	SetAllowlistCheck(true)
	store.SetDryRun(true)
	err := AllowlistForAppWithStore("certifi", filepath.Join(t.TempDir(), "missing.pem"), alPath, allowlist.FetchOptions{}, &bytes.Buffer{})
	if err == nil || errors.Is(err, ErrChangesPending) {
		t.Fatalf("err=%v, want a store error", err)
	}
}

func TestCreateCheck_Pem(t *testing.T) {
	keep := mustCreateCert(t, "Keep", "US", 1)
	drop := mustCreateCert(t, "Drop", "DE", 2)
	extra := mustCreateCert(t, "Extra", "US", 3)
	dir := t.TempDir()
	st := &fakeCreateStore{
		info:  &store.Info{Name: "fake", Path: filepath.Join(dir, "store.pem")},
		certs: []*x509.Certificate{keep, drop},
	}
	alPath := writeCreateAllowlist(t, allowlist.Allowlist{Fingerprints: []string{certutil.GetHexSHA256Fingerprint(*keep)}})
	out := filepath.Join(dir, "out.pem")
	check := func() (string, error) {
		var buf bytes.Buffer
		err := CreateFromStore(st, CreateOptions{AllowlistPath: alPath, Out: out, Check: true, Stdout: &buf})
		return buf.String(), err
	}

	if _, err := check(); !errors.Is(err, ErrChangesPending) {
		t.Fatalf("missing file: err=%v", err)
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Fatalf("--check created the file: %v", err)
	}

	if err := CreateFromStore(st, CreateOptions{AllowlistPath: alPath, Out: out}); err != nil {
		t.Fatal(err)
	}
	if msg, err := check(); err != nil || !strings.Contains(msg, "up to date") {
		t.Fatalf("up to date: msg=%q err=%v", msg, err)
	}

	// Duplicates and order do not matter; the set does.
	if err := certutil.ToFile(out, []*x509.Certificate{keep, keep}); err != nil {
		t.Fatal(err)
	}
	if _, err := check(); err != nil {
		t.Fatalf("duplicate entry: err=%v", err)
	}
	if err := certutil.ToFile(out, []*x509.Certificate{keep, extra}); err != nil {
		t.Fatal(err)
	}
	msg, err := check()
	if !errors.Is(err, ErrChangesPending) || !strings.Contains(msg, "differs: 0 to add, 1 to remove") {
		t.Fatalf("extra cert: msg=%q err=%v", msg, err)
	}
	if err := certutil.ToFile(out, []*x509.Certificate{extra}); err != nil {
		t.Fatal(err)
	}
	if msg, err := check(); !errors.Is(err, ErrChangesPending) || !strings.Contains(msg, "1 to add, 1 to remove") {
		t.Fatalf("other cert: msg=%q err=%v", msg, err)
	}
	if st.mutated {
		t.Fatal("--check mutated the store")
	}
}

func TestCreateCheck_RejectsOtherFormatsAndNoOut(t *testing.T) {
	st := &fakeCreateStore{certs: []*x509.Certificate{mustCreateCert(t, "Keep", "US", 1)}}
	alPath := writeCreateAllowlist(t, allowlist.Allowlist{Countries: []string{"US"}})
	out := filepath.Join(t.TempDir(), "out")
	for _, opts := range []CreateOptions{
		{Format: "jks", Out: out},
		{Format: "pkcs12", Out: out},
		{Format: "mobileconfig", Out: out},
		{Format: "pem"},
	} {
		opts.AllowlistPath, opts.Check = alPath, true
		err := CreateFromStore(st, opts)
		var cu CheckUsageError
		if !errors.As(err, &cu) {
			t.Fatalf("%+v: err=%v, want CheckUsageError", opts, err)
		}
		if st.listCalls != 0 {
			t.Fatalf("%+v: store was read before the usage check", opts)
		}
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Fatalf("created %s: %v", out, err)
	}
}

// A library caller that turns check mode on without dry-run must still not
// change the store, even when there is no backup.
func TestAllowlistCheck_WithoutDryRunWritesNothing(t *testing.T) {
	resetAllowlistCheckState(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	bundle := writeLotsBundle(t, filepath.Join(t.TempDir(), "cacert.pem"))
	certs, err := certutil.FromFile(bundle)
	if err != nil || len(certs) < 2 {
		t.Fatalf("bundle: %d %v", len(certs), err)
	}
	alPath := filepath.Join(t.TempDir(), "allowlist.yaml")
	// Keep all but the last certificate, so the plan removes something.
	var fps []string
	for _, c := range certs[:len(certs)-1] {
		fps = append(fps, "  - \""+certutil.GetHexSHA256Fingerprint(*c)+"\"")
	}
	body := "fingerprints:\n" + strings.Join(fps, "\n") + "\n"
	if err := os.WriteFile(alPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(bundle)
	if err != nil {
		t.Fatal(err)
	}

	SetAllowlistCheck(true)
	store.SetDryRun(false)
	var buf bytes.Buffer
	err = AllowlistForAppWithStore("certifi", bundle, alPath, allowlist.FetchOptions{}, &buf)
	if !errors.Is(err, ErrChangesPending) {
		t.Fatalf("err=%v, want ErrChangesPending\n%s", err, buf.String())
	}
	after, err := os.ReadFile(bundle)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("check mode without dry-run changed the bundle")
	}
	if store.DryRun() {
		t.Fatal("dry-run left on after the check")
	}
}

// Concurrent library checks with dry-run off must not write. Each check
// plans as a dry run on its own goroutine, so no check can turn dry-run off
// for another one, and the process-wide dry-run setting stays off.
func TestAllowlistCheck_ConcurrentChecksWithoutDryRunWriteNothing(t *testing.T) {
	resetAllowlistCheckState(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)

	const n = 8
	bundles := make([]string, n)
	alPaths := make([]string, n)
	before := make([][]byte, n)
	for i := range n {
		bundles[i] = writeLotsBundle(t, filepath.Join(t.TempDir(), "cacert.pem"))
		certs, err := certutil.FromFile(bundles[i])
		if err != nil || len(certs) < 2 {
			t.Fatalf("bundle: %d %v", len(certs), err)
		}
		var fps []string
		for _, c := range certs[:len(certs)-1] {
			fps = append(fps, "  - \""+certutil.GetHexSHA256Fingerprint(*c)+"\"")
		}
		alPaths[i] = filepath.Join(t.TempDir(), "allowlist.yaml")
		if err := os.WriteFile(alPaths[i], []byte("fingerprints:\n"+strings.Join(fps, "\n")+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if before[i], err = os.ReadFile(bundles[i]); err != nil {
			t.Fatal(err)
		}
	}

	SetAllowlistCheck(true)
	store.SetDryRun(false)
	errs := make([]error, n)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for range 5 {
				if err := AllowlistForAppWithStore("certifi", bundles[i], alPaths[i], allowlist.FetchOptions{}, io.Discard); !errors.Is(err, ErrChangesPending) {
					// Always record a non-nil error, so an unexpected nil
					// result is reported too.
					errs[i] = fmt.Errorf("check %d: err=%v, want ErrChangesPending", i, err) //nolint:errorlint // diagnostic text, not a wrapped error
					return
				}
			}
		}()
	}
	close(start)
	wg.Wait()

	for i := range n {
		if errs[i] != nil {
			t.Errorf("check %d: err=%v, want ErrChangesPending", i, errs[i])
		}
		after, err := os.ReadFile(bundles[i])
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(before[i], after) {
			t.Errorf("check %d changed the bundle", i)
		}
	}
	if store.DryRun() {
		t.Error("checks left dry-run on")
	}
}
