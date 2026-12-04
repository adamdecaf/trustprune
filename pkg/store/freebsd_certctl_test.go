// Copyright 2018 Adam Shannon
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

package store

import (
	"bytes"
	"crypto/x509"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/adamdecaf/trustprune/pkg/allowlist"
	"github.com/adamdecaf/trustprune/pkg/certutil"
)

// freebsdEnv is a FreeBSD certctl layout under t.TempDir() with a fake
// certctl that records its calls.
type freebsdEnv struct {
	store freebsdStore
	base  string // stands in for /usr/share/certs
	calls [][]string

	// rehashErr makes the fake certctl fail.
	rehashErr error

	// onRehash runs inside the fake certctl rehash, like the real one
	// reading the directories at that moment.
	onRehash func()

	root string
}

func newFreebsdEnv(t *testing.T) *freebsdEnv {
	t.Helper()
	root := t.TempDir()
	// HOME holds the backups.
	t.Setenv("HOME", t.TempDir())
	t.Setenv("USERPROFILE", os.Getenv("HOME"))

	e := &freebsdEnv{base: filepath.Join(root, "usr/share/certs"), root: root}
	certctl := filepath.Join(root, "certctl")
	if err := os.WriteFile(certctl, []byte("#!/bin/sh\n"), 0o755); err != nil { //nolint:gosec // test fixture
		t.Fatal(err)
	}
	local := filepath.Join(root, "usr/local")
	e.store = freebsdStore{
		layout: freebsdLayout{
			certctl:     certctl,
			trusted:     []string{filepath.Join(e.base, "trusted"), filepath.Join(local, "share/certs"), filepath.Join(local, "etc/ssl/certs")},
			untrusted:   []string{filepath.Join(e.base, "untrusted"), filepath.Join(local, "etc/ssl/untrusted"), filepath.Join(local, "etc/ssl/blacklisted")},
			certDest:    filepath.Join(root, "etc/ssl/certs"),
			addDir:      filepath.Join(local, "share/certs"),
			distrustDir: filepath.Join(local, "etc/ssl/blacklisted"),
			version:     "14.2-RELEASE-p3",
		},
		run: func(bin string, args ...string) ([]byte, error) {
			e.calls = append(e.calls, append([]string{filepath.Base(bin)}, args...))
			if e.onRehash != nil {
				e.onRehash()
			}
			if e.rehashErr != nil {
				return []byte("rehash exploded\n"), e.rehashErr
			}
			return nil, nil
		},
	}
	return e
}

// newFreebsdEnv15 is the FreeBSD 15 layout: certctl reads any file, every
// certificate in it, and subdirectories.
func newFreebsdEnv15(t *testing.T) *freebsdEnv {
	t.Helper()
	e := newFreebsdEnv(t)
	local := filepath.Join(e.root, "usr/local")
	l := &e.store.layout
	l.recursive = true
	l.allCerts = true
	l.anyName = true
	l.version = "15.1-RELEASE-p6"
	l.trusted = []string{filepath.Join(e.base, "trusted"), filepath.Join(local, "share/certs/trusted"), filepath.Join(local, "share/certs")}
	l.untrusted = []string{filepath.Join(e.base, "untrusted"), filepath.Join(local, "share/certs/untrusted"), filepath.Join(e.root, "etc/ssl/blacklisted")}
	l.addDir = filepath.Join(local, "share/certs/trusted")
	l.distrustDir = filepath.Join(local, "share/certs/untrusted")
	return e
}

func newFreebsdEnv14_3(t *testing.T) *freebsdEnv {
	t.Helper()
	e := newFreebsdEnv(t)
	e.store.layout.version = "14.3-RELEASE"
	e.store.layout.recursive = true
	e.store.layout.allCerts = true
	e.store.layout.anyName = false
	return e
}

func writeFreebsdPEM(t *testing.T, dir, name string, c *x509.Certificate) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil { //nolint:gosec // test fixture
		t.Fatal(err)
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(certPEM(t, c)), 0o644); err != nil { //nolint:gosec // test fixture
		t.Fatal(err)
	}
	return path
}

func commandExitError(code int) error {
	var cmd *exec.Cmd
	if runtime.GOOS == "windows" {
		cmd = exec.Command("cmd", "/c", "exit "+strconv.Itoa(code))
	} else {
		cmd = exec.Command("sh", "-c", "exit "+strconv.Itoa(code))
	}
	return cmd.Run()
}

func fingerprints(certs []*x509.Certificate) map[string]bool {
	out := make(map[string]bool, len(certs))
	for _, c := range certs {
		out[certutil.GetHexSHA256Fingerprint(*c)] = true
	}
	return out
}

func TestFreebsdMajor(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]int{
		"14.2-RELEASE-p3":  14,
		"13.4-RELEASE":     13,
		"15.0-CURRENT":     15,
		" 14.3-STABLE \n":  14,
		"":                 0,
		"not-a-version":    0,
		"14":               14,
		"14.1-RELEASE-p10": 14,
	} {
		if got := freebsdMajor(in); got != want {
			t.Errorf("freebsdMajor(%q) = %d, want %d", in, got, want)
		}
	}
}

func TestFreebsdLayoutFor(t *testing.T) {
	t.Parallel()
	l := freebsdLayoutFor("/opt", "14.2-RELEASE")
	if l.addDir != "/opt/share/certs" || l.distrustDir != "/opt/etc/ssl/blacklisted" {
		t.Fatalf("localbase not used: %+v", l)
	}
	if got := freebsdLayoutFor("", "").addDir; got != "/usr/local/share/certs" {
		t.Fatalf("default localbase: %s", got)
	}
	// The distrust directory must be one certctl rehash scans.
	var scanned bool
	for _, d := range l.untrusted {
		if d == l.distrustDir {
			scanned = true
		}
	}
	if !scanned {
		t.Fatalf("distrustDir %s is not in untrusted paths %v", l.distrustDir, l.untrusted)
	}
	if !l.needRoot {
		t.Fatal("host layout should need root")
	}

	l13 := freebsdLayoutFor("/usr/local", "13.5-RELEASE")
	if got, want := l13.untrusted, []string{"/usr/share/certs/blacklisted", "/usr/local/etc/ssl/blacklisted"}; !equalStrings(got, want) {
		t.Fatalf("13 untrusted = %v, want %v", got, want)
	}
	if l13.recursive || l13.allCerts {
		t.Fatal("13 must use the legacy scan")
	}
	l142 := freebsdLayoutFor("/usr/local", "14.2-RELEASE-p3")
	want14 := []string{"/usr/share/certs/untrusted", "/usr/local/etc/ssl/untrusted", "/usr/local/etc/ssl/blacklisted"}
	if !equalStrings(l142.untrusted, want14) || l142.recursive {
		t.Fatalf("14.2 untrusted/scan = %v recursive=%v", l142.untrusted, l142.recursive)
	}
	l143 := freebsdLayoutFor("/usr/local", "14.3-RELEASE")
	if !equalStrings(l143.untrusted, want14) || !l143.recursive || !l143.allCerts || l143.anyName {
		t.Fatalf("14.3 layout = recursive=%v allCerts=%v anyName=%v untrusted=%v", l143.recursive, l143.allCerts, l143.anyName, l143.untrusted)
	}
}

func equalStrings(a, b []string) bool {
	return slices.Equal(a, b)
}

func TestFreebsdLayoutFor_WritableDirsAreScanned(t *testing.T) {
	t.Parallel()
	under := func(dir string, roots []string) bool {
		for _, r := range roots {
			if dir == r || strings.HasPrefix(dir, r+string(filepath.Separator)) {
				return true
			}
		}
		return false
	}
	for _, version := range []string{"13.4-RELEASE", "14.2-RELEASE-p3", "14.3-RELEASE", "15.0-RELEASE", "15.1-RELEASE-p6"} {
		l := freebsdLayoutFor("/usr/local", version)
		if !under(l.addDir, l.trusted) {
			t.Errorf("%s: addDir %s is not read by certctl rehash (%v)", version, l.addDir, l.trusted)
		}
		if !under(l.distrustDir, l.untrusted) {
			t.Errorf("%s: distrustDir %s is not read by certctl rehash (%v)", version, l.distrustDir, l.untrusted)
		}
		major, minor := freebsdVersionParts(version)
		wantRecurse := major >= 15 || (major == 14 && minor >= 3)
		if l.recursive != wantRecurse || l.allCerts != wantRecurse || l.anyName != (major >= 15) {
			t.Errorf("%s: recursive=%v allCerts=%v anyName=%v", version, l.recursive, l.allCerts, l.anyName)
		}
		// Restore stages outside every directory certctl reads.
		for _, live := range []string{l.addDir, l.distrustDir} {
			for _, kind := range []string{"tmp", "old", "failed"} {
				if p := l.scratchPath(live, kind); under(p, l.trusted) || under(p, l.untrusted) {
					t.Errorf("%s: scratch %s would be read by certctl", version, p)
				}
			}
		}
	}
}

func TestFreebsdList_LegacyScriptReadsFirstCertOfNamedFilesOnly(t *testing.T) {
	e := newFreebsdEnv(t)
	certs := freebsdTestCerts(t, 4)
	dir := e.store.layout.trusted[0]
	if err := os.MkdirAll(filepath.Join(dir, "sub"), 0o755); err != nil { //nolint:gosec // test fixture
		t.Fatal(err)
	}
	two := []byte(certPEM(t, certs[0]) + certPEM(t, certs[1]))
	for name, body := range map[string][]byte{"two.pem": two, "noext": []byte(certPEM(t, certs[2])), "sub/nested.pem": []byte(certPEM(t, certs[3]))} {
		if err := os.WriteFile(filepath.Join(dir, name), body, 0o644); err != nil { //nolint:gosec // test fixture
			t.Fatal(err)
		}
	}
	got, err := e.store.List(nil)
	if err != nil || len(got) != 1 || !fingerprints(got)[certutil.GetHexSHA256Fingerprint(*certs[0])] {
		t.Fatalf("13/14 should list only the first cert of two.pem: len=%d err=%v", len(got), err)
	}
}

func TestFreebsd15List(t *testing.T) {
	e := newFreebsdEnv15(t)
	certs := freebsdTestCerts(t, 6)
	l := e.store.layout
	fp := func(i int) string { return certutil.GetHexSHA256Fingerprint(*certs[i]) }

	// A bundle like ca-root-nss.crt: every certificate counts.
	bundle := []byte(certPEM(t, certs[0]) + certPEM(t, certs[1]))
	if err := os.MkdirAll(l.trusted[2], 0o755); err != nil { //nolint:gosec // test fixture
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(l.trusted[2], "ca-root-nss.crt"), bundle, 0o644); err != nil { //nolint:gosec // test fixture
		t.Fatal(err)
	}
	// No extension, and a nested directory.
	if err := os.MkdirAll(l.trusted[0], 0o755); err != nil { //nolint:gosec // test fixture
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(l.trusted[0], "noext"), []byte(certPEM(t, certs[2])), 0o644); err != nil { //nolint:gosec // test fixture
		t.Fatal(err)
	}
	writeFreebsdPEM(t, filepath.Join(l.trusted[2], "nested", "deeper"), "n.pem", certs[3])
	// Untrusted: one in the new directory, one in the legacy directory.
	// The new directory sits under a trusted one and must not count as trusted.
	writeFreebsdPEM(t, l.untrusted[1], "u.crt", certs[1])
	writeFreebsdPEM(t, l.untrusted[2], "legacy.crt", certs[3])
	writeFreebsdPEM(t, l.untrusted[1], "u2.crt", certs[4])

	got, err := e.store.List(nil)
	if err != nil {
		t.Fatal(err)
	}
	fps := fingerprints(got)
	if len(got) != 2 || !fps[fp(0)] || !fps[fp(2)] {
		t.Fatalf("want certs 0 and 2 (1, 3, 4 are untrusted), got %d", len(got))
	}
}

func TestFreebsd15AddAllowlistRestore(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("backups live under a unix home")
	}
	e := newFreebsdEnv15(t)
	l := e.store.layout
	certs := freebsdTestCerts(t, 4)

	if err := e.store.Add(certs[:2]); err != nil {
		t.Fatal(err)
	}
	if names, _ := listDirBasenames(l.addDir); len(names) != 2 {
		t.Fatalf("add wrote %v into %s", names, l.addDir)
	}
	if err := e.store.Backup(); err != nil {
		t.Fatal(err)
	}

	// Allowlist one of them: the other is distrusted in the untrusted dir.
	if err := e.store.Remove(allowlist.FromCertificates(certs[:1])); err != nil {
		t.Fatal(err)
	}
	if names, _ := listDirBasenames(l.distrustDir); len(names) != 1 {
		t.Fatalf("allowlist wrote %v into %s", names, l.distrustDir)
	}
	if got, _ := e.store.List(nil); len(got) != 1 {
		t.Fatalf("after allowlist: %d trusted", len(got))
	}

	// Restore returns both directories. While certctl rehash runs, nothing
	// from the old state may remain anywhere it searches.
	var during int
	e.onRehash = func() {
		got, err := e.store.List(nil)
		if err != nil {
			t.Error(err)
		}
		during = len(got)
	}
	if err := e.store.Restore(""); err != nil {
		t.Fatal(err)
	}
	if during != 2 {
		t.Fatalf("certctl rehash would have seen %d trusted certificates, want 2 (old copy leaked into a scanned directory?)", during)
	}
	if names, _ := listDirBasenames(l.distrustDir); len(names) != 0 {
		t.Fatalf("restore kept distrust files %v", names)
	}
}

func TestFreebsdList_TrustedMinusUntrusted(t *testing.T) {
	e := newFreebsdEnv(t)
	certs := freebsdTestCerts(t, 5)

	writeFreebsdPEM(t, e.store.layout.trusted[0], "a.pem", certs[0])
	writeFreebsdPEM(t, e.store.layout.trusted[0], "b.crt", certs[1])
	writeFreebsdPEM(t, e.store.layout.trusted[1], "c.cer", certs[2])
	writeFreebsdPEM(t, e.store.layout.trusted[2], "dup.pem", certs[0]) // same cert, second dir
	writeFreebsdPEM(t, e.store.layout.trusted[1], "ignored.txt", certs[3])
	if err := os.WriteFile(filepath.Join(e.store.layout.trusted[1], "junk.pem"), []byte("not a cert"), 0o644); err != nil { //nolint:gosec // test fixture
		t.Fatal(err)
	}
	// Distrust certs[1] under a different file name than the trusted copy.
	writeFreebsdPEM(t, e.store.layout.untrusted[1], "whatever.crt", certs[1])

	got, err := e.store.List(nil)
	if err != nil {
		t.Fatal(err)
	}
	fps := fingerprints(got)
	if len(got) != 2 || !fps[certutil.GetHexSHA256Fingerprint(*certs[0])] || !fps[certutil.GetHexSHA256Fingerprint(*certs[2])] {
		t.Fatalf("want certs 0 and 2, got %d certs", len(got))
	}
}

func TestFreebsdList_NothingInstalled(t *testing.T) {
	e := newFreebsdEnv(t)
	got, err := e.store.List(nil)
	if err != nil || len(got) != 0 {
		t.Fatalf("len=%d err=%v", len(got), err)
	}
}

func TestFreebsdUnsupportedRelease(t *testing.T) {
	e := newFreebsdEnv(t)
	e.store.layout.version = "16.0-CURRENT"
	cert := freebsdTestCerts(t, 1)
	for name, err := range map[string]error{
		"list":      func() error { _, err := e.store.List(nil); return err }(),
		"add":       e.store.Add(cert),
		"allowlist": e.store.Remove(allowlist.Allowlist{}),
		"restore":   e.store.Restore(t.TempDir()),
	} {
		if err == nil || !strings.Contains(err.Error(), "FreeBSD 13, 14, and 15 are supported") {
			t.Errorf("%s: want unsupported release error, got %v", name, err)
		}
	}
	if len(e.calls) != 0 {
		t.Fatalf("certctl ran: %v", e.calls)
	}
}

func TestFreebsdAdd(t *testing.T) {
	e := newFreebsdEnv(t)
	certs := freebsdTestCerts(t, 3)
	writeFreebsdPEM(t, e.store.layout.addDir, "have.crt", certs[0])

	if err := e.store.Add(certs); err != nil {
		t.Fatal(err)
	}
	// One new cert file per new cert, named by SHA-256, then one rehash.
	for _, c := range certs[1:] {
		path := filepath.Join(e.store.layout.addDir, certutil.GetHexSHA256Fingerprint(*c)+".crt")
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("missing %s: %v", path, err)
		}
	}
	if len(e.calls) != 1 || strings.Join(e.calls[0], " ") != "certctl rehash" {
		t.Fatalf("calls = %v", e.calls)
	}
	got, err := e.store.List(nil)
	if err != nil || len(got) != 3 {
		t.Fatalf("list after add: len=%d err=%v", len(got), err)
	}

	// Adding the same certs again changes nothing and does not rehash.
	e.calls = nil
	if err := e.store.Add(certs); err != nil {
		t.Fatal(err)
	}
	if len(e.calls) != 0 {
		t.Fatalf("second add ran certctl: %v", e.calls)
	}
}

func TestFreebsdAdd_DryRunWritesNothing(t *testing.T) {
	e := newFreebsdEnv(t)
	certs := freebsdTestCerts(t, 2)
	buf := enableDryRunCaptureAny(t)

	if err := e.store.Add(certs); err != nil {
		t.Fatal(err)
	}
	if file := e.store.layout.addDir; pathExists(file) {
		t.Fatalf("dry-run created %s", file)
	}
	if len(e.calls) != 0 {
		t.Fatalf("dry-run ran certctl: %v", e.calls)
	}
	out := buf.String()
	if !strings.Contains(out, "rehash") || !strings.Contains(out, e.store.layout.addDir) {
		t.Fatalf("dry-run output missing plan:\n%s", out)
	}
}

func pathExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

func TestFreebsdAdd_RehashFailureRollsBack(t *testing.T) {
	e := newFreebsdEnv(t)
	certs := freebsdTestCerts(t, 2)
	e.rehashErr = errors.New("exit status 1")

	err := e.store.Add(certs)
	if err == nil || !strings.Contains(err.Error(), "certctl rehash failed") || !strings.Contains(err.Error(), "rehash exploded") {
		t.Fatalf("want rehash error with output, got %v", err)
	}
	names, _ := listDirBasenames(e.store.layout.addDir)
	if len(names) != 0 {
		t.Fatalf("failed add left files behind: %v", names)
	}

	// A retry after the fix adds them, rather than finding stale files.
	e.rehashErr = nil
	if err := e.store.Add(certs); err != nil {
		t.Fatal(err)
	}
	names, _ = listDirBasenames(e.store.layout.addDir)
	if len(names) != 2 {
		t.Fatalf("retry wrote %v", names)
	}
}

func TestFreebsdAdd_UntrustedCertIsAnError(t *testing.T) {
	e := newFreebsdEnv(t)
	cert := freebsdTestCerts(t, 1)
	marker := writeFreebsdPEM(t, e.store.layout.untrusted[0], "distrusted.pem", cert[0])

	err := e.store.Add(cert)
	if err == nil || !strings.Contains(err.Error(), marker) || !strings.Contains(err.Error(), "certctl rehash") {
		t.Fatalf("want error naming %s and the rehash command, got %v", marker, err)
	}
	if len(e.calls) != 0 || pathExists(e.store.layout.addDir) {
		t.Fatal("untrusted add must not write")
	}
}

func TestFreebsdWriteNeedsRootAndCertctl(t *testing.T) {
	e := newFreebsdEnv(t)
	certs := freebsdTestCerts(t, 2)

	orig := freebsdGeteuid
	t.Cleanup(func() { freebsdGeteuid = orig })
	freebsdGeteuid = func() int { return 1000 }
	e.store.layout.needRoot = true

	err := e.store.Add(certs)
	if err == nil || !strings.Contains(err.Error(), "need root") || !strings.Contains(err.Error(), "sudo trustprune add") {
		t.Fatalf("add without root: %v", err)
	}
	err = e.store.Remove(allowlist.Allowlist{})
	if err != nil {
		t.Fatalf("nothing to remove should not need root: %v", err)
	}
	writeFreebsdPEM(t, e.store.layout.trusted[0], "x.pem", certs[0])
	err = e.store.Remove(allowlist.Allowlist{})
	if err == nil || !strings.Contains(err.Error(), "sudo trustprune allowlist") {
		t.Fatalf("allowlist without root: %v", err)
	}

	freebsdGeteuid = func() int { return 0 }
	if err := os.Remove(e.store.layout.certctl); err != nil {
		t.Fatal(err)
	}
	err = e.store.Add(certs)
	if err == nil || !strings.Contains(err.Error(), "certctl not found") || !strings.Contains(err.Error(), "certctl rehash") {
		t.Fatalf("add without certctl: %v", err)
	}
	if len(e.calls) != 0 || pathExists(e.store.layout.addDir) {
		t.Fatal("nothing should have been written")
	}
}

func TestFreebsdAllowlist(t *testing.T) {
	e := newFreebsdEnv(t)
	certs := freebsdTestCerts(t, 4)
	for i, c := range certs {
		writeFreebsdPEM(t, e.store.layout.trusted[0], string(rune('a'+i))+".pem", c)
	}
	// Base system files must survive untouched.
	baseBefore, _ := os.ReadFile(filepath.Join(e.store.layout.trusted[0], "a.pem"))

	al := allowlist.FromCertificates(certs[:1])
	if err := e.store.Remove(al); err != nil {
		t.Fatal(err)
	}
	// Distrust files for the 3 non-allowlisted certs, then one rehash.
	names, _ := listDirBasenames(e.store.layout.distrustDir)
	if len(names) != 3 {
		t.Fatalf("distrust files = %v", names)
	}
	if len(e.calls) != 1 || e.calls[0][1] != "rehash" {
		t.Fatalf("calls = %v", e.calls)
	}
	baseAfter, _ := os.ReadFile(filepath.Join(e.store.layout.trusted[0], "a.pem"))
	if !bytes.Equal(baseBefore, baseAfter) {
		t.Fatal("base trusted file changed")
	}
	for i := 1; i < 4; i++ {
		if !pathExists(filepath.Join(e.store.layout.trusted[0], string(rune('a'+i))+".pem")) {
			t.Fatal("trusted source file was deleted")
		}
	}
	got, err := e.store.List(nil)
	if err != nil || len(got) != 1 || !fingerprints(got)[certutil.GetHexSHA256Fingerprint(*certs[0])] {
		t.Fatalf("list after allowlist: len=%d err=%v", len(got), err)
	}

	// Second run is a no-op.
	e.calls = nil
	if err := e.store.Remove(al); err != nil {
		t.Fatal(err)
	}
	if len(e.calls) != 0 {
		t.Fatalf("second allowlist ran certctl: %v", e.calls)
	}
}

func TestFreebsdAllowlist_RehashFailureRollsBack(t *testing.T) {
	e := newFreebsdEnv(t)
	certs := freebsdTestCerts(t, 3)
	for i, c := range certs {
		writeFreebsdPEM(t, e.store.layout.trusted[0], string(rune('a'+i))+".pem", c)
	}
	e.rehashErr = errors.New("exit status 1")
	if err := e.store.Remove(allowlist.FromCertificates(certs[:1])); err == nil {
		t.Fatal("want error")
	}
	got, _ := e.store.List(nil)
	if len(got) != 3 {
		t.Fatalf("failed allowlist changed the trusted set: %d", len(got))
	}
}

func TestFreebsdAllowlist_DryRun(t *testing.T) {
	e := newFreebsdEnv(t)
	certs := freebsdTestCerts(t, 3)
	for i, c := range certs {
		writeFreebsdPEM(t, e.store.layout.trusted[0], string(rune('a'+i))+".pem", c)
	}
	buf := enableDryRunCaptureAny(t)
	if err := e.store.Remove(allowlist.FromCertificates(certs[:1])); err != nil {
		t.Fatal(err)
	}
	if pathExists(e.store.layout.distrustDir) || len(e.calls) != 0 {
		t.Fatal("dry-run wrote or ran certctl")
	}
	if out := buf.String(); !strings.Contains(out, "dry-run") || !strings.Contains(out, "rehash") {
		t.Fatalf("dry-run output:\n%s", out)
	}
}

func TestFreebsdBackupRestore(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("backups live under a unix home")
	}
	e := newFreebsdEnv(t)
	certs := freebsdTestCerts(t, 3)
	writeFreebsdPEM(t, e.store.layout.addDir, "one.crt", certs[0])
	writeFreebsdPEM(t, e.store.layout.distrustDir, "gone.crt", certs[1])

	if err := e.store.Backup(); err != nil {
		t.Fatal(err)
	}
	dir, err := e.store.GetLatestBackup()
	if err != nil || dir == "" {
		t.Fatalf("latest backup: %q %v", dir, err)
	}
	for _, p := range []string{"trusted/one.crt", "untrusted/gone.crt"} {
		if !pathExists(filepath.Join(dir, p)) {
			t.Fatalf("backup lacks %s", p)
		}
	}

	// Change both directories, then restore.
	writeFreebsdPEM(t, e.store.layout.addDir, "two.crt", certs[2])
	if err := os.Remove(filepath.Join(e.store.layout.distrustDir, "gone.crt")); err != nil {
		t.Fatal(err)
	}
	e.calls = nil
	if err := e.store.Restore(""); err != nil {
		t.Fatal(err)
	}
	if pathExists(filepath.Join(e.store.layout.addDir, "two.crt")) {
		t.Fatal("restore kept a file added after the backup")
	}
	for _, p := range []string{filepath.Join(e.store.layout.addDir, "one.crt"), filepath.Join(e.store.layout.distrustDir, "gone.crt")} {
		if !pathExists(p) {
			t.Fatalf("restore lost %s", p)
		}
	}
	if len(e.calls) != 1 || e.calls[0][1] != "rehash" {
		t.Fatalf("calls = %v", e.calls)
	}
	for _, p := range []string{e.store.layout.addDir, e.store.layout.distrustDir} {
		for _, kind := range []string{"tmp", "old", "failed"} {
			if path := e.store.layout.scratchPath(p, kind); pathExists(path) {
				t.Fatalf("restore left %s", path)
			}
		}
	}
}

func TestFreebsdBackup_MissingDirsAreRecordedEmpty(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("backups live under a unix home")
	}
	e := newFreebsdEnv(t)
	if err := e.store.Backup(); err != nil {
		t.Fatal(err)
	}
	dir, _ := e.store.GetLatestBackup()
	if err := checkFreebsdBackup(dir); err != nil {
		t.Fatal(err)
	}
	// Restoring an empty backup over a populated store empties it.
	cert := freebsdTestCerts(t, 1)
	writeFreebsdPEM(t, e.store.layout.addDir, "later.crt", cert[0])
	if err := e.store.Restore(dir); err != nil {
		t.Fatal(err)
	}
	if names, _ := listDirBasenames(e.store.layout.addDir); len(names) != 0 {
		t.Fatalf("addDir = %v", names)
	}
}

func TestFreebsdRestore_NoBackupFailsBeforeWriting(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("backups live under a unix home")
	}
	e := newFreebsdEnv(t)
	writeFreebsdPEM(t, e.store.layout.addDir, "keep.crt", freebsdTestCerts(t, 1)[0])

	err := e.store.Restore("")
	if err == nil || !strings.Contains(err.Error(), "backup") {
		t.Fatalf("want no-backup error, got %v", err)
	}
	if !pathExists(filepath.Join(e.store.layout.addDir, "keep.crt")) || len(e.calls) != 0 {
		t.Fatal("restore without a backup changed state")
	}

	// A directory that is not a backup is refused too.
	if err := e.store.Restore(t.TempDir()); err == nil || !strings.Contains(err.Error(), "not a freebsd backup") {
		t.Fatalf("want not-a-backup error, got %v", err)
	}
}

func TestFreebsdRestore_RehashFailureRestoresLiveState(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("backups live under a unix home")
	}
	e := newFreebsdEnv(t)
	certs := freebsdTestCerts(t, 2)
	writeFreebsdPEM(t, e.store.layout.addDir, "orig.crt", certs[0])
	if err := e.store.Backup(); err != nil {
		t.Fatal(err)
	}
	writeFreebsdPEM(t, e.store.layout.addDir, "newer.crt", certs[1])

	e.rehashErr = errors.New("exit status 1")
	if err := e.store.Restore(""); err == nil {
		t.Fatal("want error")
	}
	if !pathExists(filepath.Join(e.store.layout.addDir, "newer.crt")) {
		t.Fatal("failed restore did not put the live directory back")
	}
}

func TestFreebsdRestore_DryRun(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("backups live under a unix home")
	}
	e := newFreebsdEnv(t)
	writeFreebsdPEM(t, e.store.layout.addDir, "orig.crt", freebsdTestCerts(t, 1)[0])
	if err := e.store.Backup(); err != nil {
		t.Fatal(err)
	}
	writeFreebsdPEM(t, e.store.layout.addDir, "newer.crt", freebsdTestCerts(t, 2)[1])

	buf := enableDryRunCaptureAny(t)
	if err := e.store.Restore(""); err != nil {
		t.Fatal(err)
	}
	if !pathExists(filepath.Join(e.store.layout.addDir, "newer.crt")) || len(e.calls) != 0 {
		t.Fatal("dry-run restore changed state")
	}
	if !strings.Contains(buf.String(), "orig.crt") {
		t.Fatalf("dry-run output:\n%s", buf.String())
	}
}

func TestFreebsdBackup_DryRun(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("backups live under a unix home")
	}
	e := newFreebsdEnv(t)
	writeFreebsdPEM(t, e.store.layout.addDir, "orig.crt", freebsdTestCerts(t, 1)[0])
	buf := enableDryRunCaptureAny(t)
	if err := e.store.Backup(); err != nil {
		t.Fatal(err)
	}
	if dir, _ := e.store.GetLatestBackup(); dir != "" {
		t.Fatalf("dry-run wrote backup %s", dir)
	}
	if !strings.Contains(buf.String(), "orig.crt") {
		t.Fatalf("dry-run output:\n%s", buf.String())
	}
}

// The default runner executes certctl and reports its output on failure.
func TestFreebsdRehash_RealExec(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs a shell script")
	}
	dir := t.TempDir()
	log := filepath.Join(dir, "log")
	ok := filepath.Join(dir, "certctl-ok")
	bad := filepath.Join(dir, "certctl-bad")
	script := func(body string) []byte { return []byte("#!/bin/sh\n" + body + "\n") }
	if err := os.WriteFile(ok, script(`echo "$@" >> "$(dirname "$0")/log"`), 0o755); err != nil { //nolint:gosec // test fixture
		t.Fatal(err)
	}
	if err := os.WriteFile(bad, script(`echo "no permission to write /etc/ssl/certs" >&2; exit 3`), 0o755); err != nil { //nolint:gosec // test fixture
		t.Fatal(err)
	}

	s := freebsdStore{layout: freebsdLayout{certctl: ok}}
	if err := s.rehash(); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(log); strings.TrimSpace(string(got)) != "rehash" {
		t.Fatalf("certctl got args %q", got)
	}

	s.layout.certctl = bad
	err := s.rehash()
	if err == nil || !strings.Contains(err.Error(), "no permission to write") || !strings.Contains(err.Error(), "certctl-bad rehash failed") {
		t.Fatalf("want failure with output, got %v", err)
	}
}

func TestDetectFreebsd(t *testing.T) {
	e := newFreebsdEnv(t)
	st := detectFreebsd(e.store.layout, "freebsd")
	if !st.Found || st.Name != "freebsd" || st.Path != e.store.layout.certDest {
		t.Fatalf("with certctl: %+v", st)
	}
	l := e.store.layout
	l.certctl = filepath.Join(t.TempDir(), "missing")
	if st := detectFreebsd(l, "freebsd"); st.Found {
		t.Fatalf("nothing installed: %+v", st)
	}
	if err := os.MkdirAll(l.trusted[1], 0o755); err != nil { //nolint:gosec // test fixture
		t.Fatal(err)
	}
	if st := detectFreebsd(l, "freebsd"); !st.Found {
		t.Fatalf("trusted dir only: %+v", st)
	}
}

// freebsdTestCerts returns n distinct certificates.
func freebsdTestCerts(t *testing.T, n int) []*x509.Certificate {
	t.Helper()
	if n < 2 {
		return distinctStoreCerts(t, 2)[:n]
	}
	return distinctStoreCerts(t, n)
}

func TestFreebsdVersionParts(t *testing.T) {
	t.Parallel()
	cases := []struct {
		in           string
		major, minor int
	}{
		{"14.2-RELEASE-p3", 14, 2},
		{"14.3-RELEASE", 14, 3},
		{"13.5-RELEASE", 13, 5},
		{"15.1-RELEASE-p6", 15, 1},
		{"14", 14, 0},
		{"", 0, 0},
		{"not-a-version", 0, 0},
	}
	for _, tc := range cases {
		major, minor := freebsdVersionParts(tc.in)
		if major != tc.major || minor != tc.minor {
			t.Errorf("freebsdVersionParts(%q) = %d,%d want %d,%d", tc.in, major, minor, tc.major, tc.minor)
		}
	}
}

func TestFreebsdUnknownReleaseIsRejected(t *testing.T) {
	e := newFreebsdEnv(t)
	e.store.layout.version = ""
	if _, err := e.store.List(nil); err == nil || !strings.Contains(err.Error(), "FreeBSD 13, 14, and 15 are supported") {
		t.Fatalf("empty version: %v", err)
	}
}

func TestFreebsd14_3List_RecursiveAndEveryCert(t *testing.T) {
	e := newFreebsdEnv14_3(t)
	certs := freebsdTestCerts(t, 5)
	dir := e.store.layout.trusted[0]
	bundle := []byte(certPEM(t, certs[0]) + certPEM(t, certs[1]))
	if err := os.MkdirAll(dir, 0o755); err != nil { //nolint:gosec // test fixture
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "bundle.crt"), bundle, 0o644); err != nil { //nolint:gosec // test fixture
		t.Fatal(err)
	}
	writeFreebsdPEM(t, filepath.Join(dir, "nested", "deeper"), "n.pem", certs[2])
	if err := os.WriteFile(filepath.Join(dir, "noext"), []byte(certPEM(t, certs[3])), 0o644); err != nil { //nolint:gosec // test fixture
		t.Fatal(err)
	}
	got, err := e.store.List(nil)
	if err != nil {
		t.Fatal(err)
	}
	fps := fingerprints(got)
	if len(got) != 3 || !fps[certutil.GetHexSHA256Fingerprint(*certs[0])] || !fps[certutil.GetHexSHA256Fingerprint(*certs[1])] || !fps[certutil.GetHexSHA256Fingerprint(*certs[2])] {
		t.Fatalf("14.3 should list both bundle certs and the nested cert, not noext: %d", len(got))
	}
}

func TestFreebsdAdd_RehashSkipExitIsSuccessWhenDestUpdated(t *testing.T) {
	e := newFreebsdEnv(t)
	certs := freebsdTestCerts(t, 2)
	e.rehashErr = commandExitError(1)
	e.onRehash = func() {
		for _, c := range certs {
			writeFreebsdPEM(t, e.store.layout.certDest, certutil.GetHexSHA256Fingerprint(*c)+".0", c)
		}
	}
	if err := e.store.Add(certs); err != nil {
		t.Fatalf("finished rehash with skip exit should succeed: %v", err)
	}
	names, _ := listDirBasenames(e.store.layout.addDir)
	if len(names) != 2 {
		t.Fatalf("add files were rolled back: %v", names)
	}
}

func TestFreebsdAdd_RefusesToOverwriteDifferentCert(t *testing.T) {
	e := newFreebsdEnv(t)
	certs := freebsdTestCerts(t, 2)
	path := filepath.Join(e.store.layout.addDir, certutil.GetHexSHA256Fingerprint(*certs[0])+".crt")
	writeFreebsdPEM(t, e.store.layout.addDir, filepath.Base(path), certs[1])
	err := e.store.Add(certs[:1])
	if err == nil || !strings.Contains(err.Error(), "refusing to overwrite") || !strings.Contains(err.Error(), path) {
		t.Fatalf("want overwrite error naming %s, got %v", path, err)
	}
}

func TestFreebsdBackup_IncompleteSnapshotIsIgnored(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("backups live under a unix home")
	}
	e := newFreebsdEnv(t)
	parent, err := getBackupDir(freebsdBackupDir)
	if err != nil {
		t.Fatal(err)
	}
	incomplete := filepath.Join(parent, "1000000000")
	if err := os.MkdirAll(filepath.Join(incomplete, "trusted"), 0o755); err != nil { //nolint:gosec // test fixture
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(incomplete, "untrusted"), 0o755); err != nil { //nolint:gosec // test fixture
		t.Fatal(err)
	}
	dir, err := e.store.GetLatestBackup()
	if err != nil || dir != "" {
		t.Fatalf("incomplete snapshot should be ignored, got %q err=%v", dir, err)
	}
	if err := e.store.Restore(""); err == nil || !strings.Contains(err.Error(), "backup") {
		t.Fatalf("restore of incomplete snapshot: %v", err)
	}
	writeFreebsdPEM(t, e.store.layout.addDir, "keep.crt", freebsdTestCerts(t, 1)[0])
	if err := e.store.Backup(); err != nil {
		t.Fatal(err)
	}
	latest, err := e.store.GetLatestBackup()
	if err != nil || latest == "" || latest == incomplete {
		t.Fatalf("complete backup should win: %q %v", latest, err)
	}
}

func TestFreebsdBackup_StatErrorIsNotRecordedEmpty(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("backups live under a unix home")
	}
	e := newFreebsdEnv(t)
	blocked := filepath.Join(e.root, "blocked")
	if err := os.Mkdir(blocked, 0o755); err != nil { //nolint:gosec // test fixture
		t.Fatal(err)
	}
	child := filepath.Join(blocked, "untrusted")
	if err := os.Mkdir(child, 0o755); err != nil { //nolint:gosec // test fixture
		t.Fatal(err)
	}
	if err := os.Chmod(blocked, 0o000); err != nil { //nolint:gosec // test fixture
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(blocked, 0o755) })
	if _, err := os.Stat(child); err == nil {
		t.Skip("this process can stat through a 000 directory")
	}
	e.store.layout.distrustDir = child
	err := e.store.Backup()
	if err == nil || !strings.Contains(err.Error(), "stat") {
		t.Fatalf("want stat error, got %v", err)
	}
	if dir, _ := e.store.GetLatestBackup(); dir != "" {
		t.Fatalf("failed backup was published: %s", dir)
	}
}

func TestFreebsdLayoutFromEnv(t *testing.T) {
	t.Parallel()
	env := map[string]string{
		"LOCALBASE":   "/opt/local",
		"TRUSTPATH":   "/custom/trusted",
		"UNTRUSTPATH": "/custom/untrusted",
		"CERTDESTDIR": "/custom/certs",
	}
	getenv := func(k string) string { return env[k] }
	l, err := freebsdLayoutFromEnv("", "14.2-RELEASE", getenv)
	if err != nil {
		t.Fatal(err)
	}
	if l.addDir != "/opt/local/share/certs" {
		t.Fatalf("LOCALBASE not applied: %s", l.addDir)
	}
	if !equalStrings(l.trusted, []string{"/custom/trusted"}) || l.certDest != "/custom/certs" {
		t.Fatalf("path overrides: trusted=%v dest=%s", l.trusted, l.certDest)
	}
	env["DESTDIR"] = "/mnt"
	_, err = freebsdLayoutFromEnv("", "14.2-RELEASE", getenv)
	if err == nil || !strings.Contains(err.Error(), "DESTDIR") {
		t.Fatalf("want DESTDIR error, got %v", err)
	}
}

func TestFreebsdBackup_FollowsFileSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks")
	}
	e := newFreebsdEnv(t)
	certs := freebsdTestCerts(t, 1)
	outside := writeFreebsdPEM(t, filepath.Join(e.root, "outside"), "real.pem", certs[0])
	if err := os.MkdirAll(e.store.layout.addDir, 0o755); err != nil { //nolint:gosec // test fixture
		t.Fatal(err)
	}
	link := filepath.Join(e.store.layout.addDir, "site.crt")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	if err := e.store.Backup(); err != nil {
		t.Fatal(err)
	}
	dir, err := e.store.GetLatestBackup()
	if err != nil {
		t.Fatal(err)
	}
	copied := filepath.Join(dir, "trusted", "site.crt")
	st, err := os.Lstat(copied)
	if err != nil || st.Mode()&os.ModeSymlink != 0 {
		t.Fatalf("backup should store file content, not a symlink: %v %v", st, err)
	}
	got, err := certutil.FromFile(copied)
	if err != nil || len(got) != 1 || certutil.GetHexSHA256Fingerprint(*got[0]) != certutil.GetHexSHA256Fingerprint(*certs[0]) {
		t.Fatalf("copied content: len=%d err=%v", len(got), err)
	}
}

func TestFreebsdAllowlist_MissingDestDoesNotHideRehashFailure(t *testing.T) {
	e := newFreebsdEnv(t)
	certs := freebsdTestCerts(t, 2)
	writeFreebsdPEM(t, e.store.layout.trusted[0], "a.pem", certs[0])
	writeFreebsdPEM(t, e.store.layout.trusted[0], "b.pem", certs[1])
	e.rehashErr = errors.New("exit status 1")
	// No kept certificates, and certDest does not exist.
	if err := e.store.Remove(allowlist.Allowlist{}); err == nil {
		t.Fatal("missing dest must not count as a successful rehash")
	}
	if names, _ := listDirBasenames(e.store.layout.distrustDir); len(names) != 0 {
		t.Fatalf("distrust files should have been rolled back: %v", names)
	}
}

func TestFreebsdAdd_CertctlStartFailureIsNotSuccess(t *testing.T) {
	e := newFreebsdEnv(t)
	certs := freebsdTestCerts(t, 1)
	// dest already has the cert, but certctl never ran.
	writeFreebsdPEM(t, e.store.layout.certDest, certutil.GetHexSHA256Fingerprint(*certs[0])+".0", certs[0])
	e.rehashErr = &exec.Error{Name: e.store.layout.certctl, Err: exec.ErrNotFound}
	if err := e.store.Add(certs); err == nil || !certctlStartError(err) && !strings.Contains(err.Error(), "not found") && !strings.Contains(err.Error(), "certctl") {
		t.Fatalf("start failure should be an error, got %v", err)
	}
}

func TestFreebsdAllowlist_SkipExitSucceedsWhenDestMatches(t *testing.T) {
	e := newFreebsdEnv(t)
	certs := freebsdTestCerts(t, 2)
	writeFreebsdPEM(t, e.store.layout.trusted[0], "a.pem", certs[0])
	writeFreebsdPEM(t, e.store.layout.trusted[0], "b.pem", certs[1])
	e.rehashErr = commandExitError(1)
	e.onRehash = func() {
		writeFreebsdPEM(t, e.store.layout.certDest, certutil.GetHexSHA256Fingerprint(*certs[0])+".0", certs[0])
	}
	if err := e.store.Remove(allowlist.FromCertificates(certs[:1])); err != nil {
		t.Fatalf("finished rehash with skip exit should succeed: %v", err)
	}
	if names, _ := listDirBasenames(e.store.layout.distrustDir); len(names) != 1 {
		t.Fatalf("distrust files were rolled back: %v", names)
	}
}

func TestFreebsdAdd_CertctlPermissionErrorIsNotSuccess(t *testing.T) {
	e := newFreebsdEnv(t)
	certs := freebsdTestCerts(t, 1)
	writeFreebsdPEM(t, e.store.layout.certDest, certutil.GetHexSHA256Fingerprint(*certs[0])+".0", certs[0])
	e.rehashErr = &os.PathError{Op: "fork/exec", Path: e.store.layout.certctl, Err: os.ErrPermission}
	if err := e.store.Add(certs); err == nil {
		t.Fatal("permission error starting certctl must not be treated as success")
	}
}

func TestFreebsd15_RehashExitIsNeverSkipSuccess(t *testing.T) {
	e := newFreebsdEnv15(t)
	certs := freebsdTestCerts(t, 1)
	e.rehashErr = commandExitError(1)
	e.onRehash = func() {
		writeFreebsdPEM(t, e.store.layout.certDest, certutil.GetHexSHA256Fingerprint(*certs[0])+".0", certs[0])
	}
	if err := e.store.Add(certs); err == nil {
		t.Fatal("FreeBSD 15 must not treat a nonzero certctl exit as success")
	}
}

func TestFreebsdAdd_RehashExit3IsNotSkipSuccess(t *testing.T) {
	e := newFreebsdEnv(t) // 14.2
	certs := freebsdTestCerts(t, 1)
	e.rehashErr = commandExitError(3)
	e.onRehash = func() {
		writeFreebsdPEM(t, e.store.layout.certDest, certutil.GetHexSHA256Fingerprint(*certs[0])+".0", certs[0])
	}
	if err := e.store.Add(certs); err == nil {
		t.Fatal("exit status 3 must not be treated as the legacy skip exit")
	}
}

func TestIsCertctlHashName(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]bool{
		"05a6db38.0":  true,
		"ABCDEF01.12": true,
		"ca.pem":      false,
		"foo.1":       false,
		".0":          false,
		"ab.":         false,
	} {
		if got := isCertctlHashName(name); got != want {
			t.Errorf("isCertctlHashName(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestFreebsdRestore_RehashExit3IsNotSkipSuccess(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("backups live under a unix home")
	}
	e := newFreebsdEnv(t)
	certs := freebsdTestCerts(t, 2)
	writeFreebsdPEM(t, e.store.layout.addDir, "orig.crt", certs[0])
	if err := e.store.Backup(); err != nil {
		t.Fatal(err)
	}
	writeFreebsdPEM(t, e.store.layout.addDir, "newer.crt", certs[1])
	e.rehashErr = commandExitError(3)
	e.onRehash = func() {
		// Destination already matches the backup, but the exit is not the legacy skip.
		writeFreebsdPEM(t, e.store.layout.certDest, certutil.GetHexSHA256Fingerprint(*certs[0])+".0", certs[0])
	}
	if err := e.store.Restore(""); err == nil {
		t.Fatal("restore must not treat exit status 3 as success")
	}
	if !pathExists(filepath.Join(e.store.layout.addDir, "newer.crt")) {
		t.Fatal("failed restore should put the live directory back")
	}
}
