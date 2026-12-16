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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/adamdecaf/trustprune/pkg/allowlist"
	"github.com/adamdecaf/trustprune/pkg/certutil"
)

func TestReportAllowlistDryRun_Format(t *testing.T) {
	var buf bytes.Buffer
	SetDryRunOutput(&buf)
	SetDryRunVerbose(false)
	t.Cleanup(func() {
		SetDryRunOutput(nil)
		SetDryRunVerbose(false)
		SetAllowlistFormat("")
	})

	reportAllowlistDryRun("empty", "", nil, nil, nil, nil, dryRunTexts("remove hidden"), nil, 0, nil, allowlist.Allowlist{})
	want := "dry-run: would remove certificates from empty\ndry-run: no changes made\ndry-run: 0 kept, 0 removed\n"
	if buf.String() != want {
		t.Fatalf("stub plan:\n%q", buf.String())
	}

	buf.Reset()
	reportAllowlistDryRun("linux", "/ca", nil, nil,
		[]string{"unparsable PEM block (4 bytes) in /ca/mixed.crt"},
		[]string{"then run /bin/true"},
		dryRunTexts("remove CN=Nope (SHA256 aa) from /ca/mixed.crt", "keep unparsable PEM block (4 bytes) in /ca/mixed.crt"),
		nil, 0, nil, allowlist.Allowlist{},
	)
	want = "dry-run: would remove certificates from linux at /ca\n  then run /bin/true\nKept:\n  unparsable PEM block (4 bytes) in /ca/mixed.crt\ndry-run: no changes made\ndry-run: 0 kept, 0 removed\n"
	if buf.String() != want {
		t.Fatalf("default plan:\n%q", buf.String())
	}

	buf.Reset()
	SetDryRunVerbose(true)
	reportAllowlistDryRun("linux", "/ca", nil, nil,
		[]string{"unparsable PEM block (4 bytes) in /ca/mixed.crt"},
		[]string{"then run /bin/true"},
		dryRunTexts("remove CN=Nope (SHA256 aa) from /ca/mixed.crt", "keep unparsable PEM block (4 bytes) in /ca/mixed.crt"),
		nil, 0, nil, allowlist.Allowlist{},
	)
	want = "dry-run: would remove certificates from linux at /ca\n  then run /bin/true\nKept:\n  unparsable PEM block (4 bytes) in /ca/mixed.crt\n  remove CN=Nope (SHA256 aa) from /ca/mixed.crt\n  keep unparsable PEM block (4 bytes) in /ca/mixed.crt\ndry-run: no changes made\ndry-run: 0 kept, 0 removed\n"
	if buf.String() != want {
		t.Fatalf("verbose plan:\n%q", buf.String())
	}

	buf.Reset()
	SetDryRunVerbose(false)
	reportAllowlistDryRun("certifi", "/b", nil, nil, nil, nil, dryRunTexts("remove hidden"), []string{"aa", "bb"}, 0, nil, allowlist.Allowlist{})
	want = "dry-run: would remove certificates from certifi at /b\ndry-run: no changes made\ndry-run: 0 kept, 0 removed, 2 unmatched\n"
	if buf.String() != want {
		t.Fatalf("unmatched plan:\n%q", buf.String())
	}
	if strings.Contains(buf.String(), "Unmatched allowlist entries:") {
		t.Fatalf("default plan listed unmatched fingerprints:\n%q", buf.String())
	}

	buf.Reset()
	SetDryRunVerbose(true)
	reportAllowlistDryRun("certifi", "/b", nil, nil, nil, nil, dryRunTexts("remove CN=Nope"), []string{"aa"}, 0, nil, allowlist.Allowlist{})
	want = "dry-run: would remove certificates from certifi at /b\n  remove CN=Nope\nUnmatched allowlist entries:\n  aa\ndry-run: no changes made\ndry-run: 0 kept, 0 removed, 1 unmatched\n"
	if buf.String() != want {
		t.Fatalf("verbose plan:\n%q", buf.String())
	}
}

func TestAllowlistSummaryLine(t *testing.T) {
	t.Parallel()
	if got := AllowlistSummaryLine(3, 2, 0, 0, nil); got != "3 removed, 2 kept" {
		t.Fatalf("got %q", got)
	}
	if got := AllowlistSummaryLine(3, 2, 1, 0, nil); got != "3 removed, 2 kept, 1 unmatched" {
		t.Fatalf("got %q", got)
	}
	if got := AllowlistSummaryLine(63, 109, 0, 4, []SourceHit{{"mozilla", 4}}); got != "63 removed, 109 kept, 4 allowlisted but blocked (mozilla=4)" {
		t.Fatalf("got %q", got)
	}
	hits := []SourceHit{{"ccadb", 30}, {"empty", 0}, {allowlist.ListLabelRSA2048CA, 4}}
	if got := AllowlistSummaryLine(40, 10, 0, 33, hits); got != "40 removed, 10 kept, 33 allowlisted but blocked (ccadb=30, rsa2048-ca=4)" {
		t.Fatalf("got %q", got)
	}
	if got := AllowlistDryRunSummaryLine(2, 3, 0, 0, nil); got != "dry-run: 2 kept, 3 removed" {
		t.Fatalf("got %q", got)
	}
	if got := AllowlistDryRunSummaryLine(2, 3, 52, 0, nil); got != "dry-run: 2 kept, 3 removed, 52 unmatched" {
		t.Fatalf("got %q", got)
	}
	if got := AllowlistDryRunSummaryLine(109, 63, 1, 4, []SourceHit{{"mozilla", 4}}); got != "dry-run: 109 kept, 63 removed, 1 unmatched, 4 allowlisted but blocked (mozilla=4)" {
		t.Fatalf("got %q", got)
	}
}

func mintAllowlistTestCA(t *testing.T, cn string, serial int64) *x509.Certificate {
	t.Helper()
	return mintAllowlistTestCACurve(t, cn, serial, elliptic.P256())
}

func mintAllowlistTestCACurve(t *testing.T, cn string, serial int64, curve elliptic.Curve) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: cn, Country: []string{"US"}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func mintAllowlistTestRSACA(t *testing.T, cn string, serial int64, bits int) *x509.Certificate {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: cn, Country: []string{"US"}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func TestFinishAllowlistReportsAllowlistedButBlocked(t *testing.T) {
	keptCert := mintAllowlistTestCA(t, "kept.test", 1)
	blockedCert := mintAllowlistTestCA(t, "blocked.test", 2)
	extraCert := mintAllowlistTestCA(t, "extra.test", 3)
	keptFP := certutil.GetHexSHA256Fingerprint(*keptCert)
	blockedFP := certutil.GetHexSHA256Fingerprint(*blockedCert)
	cleanup := allowlist.AddBlocklistedForTest("mozilla", blockedFP)
	t.Cleanup(cleanup)

	al := allowlist.Allowlist{Fingerprints: []string{keptFP, blockedFP}}
	if !al.Named(blockedCert) {
		t.Fatal("blocked cert should still be named in the allowlist")
	}
	if al.Matches(blockedCert) {
		t.Fatal("blocklisted cert should not match")
	}

	var buf bytes.Buffer
	SetDryRun(true)
	SetDryRunVerbose(true)
	SetDryRunOutput(&buf)
	t.Cleanup(func() {
		SetDryRun(false)
		SetDryRunVerbose(false)
		SetDryRunOutput(nil)
		SetAllowlistFormat("")
	})

	removed := []*x509.Certificate{blockedCert, extraCert}
	details := reportDryRunCertDetails("remove", removed)
	if !finishAllowlist(al, "certifi", "/tmp/ca.pem", []*x509.Certificate{keptCert}, removed, nil, nil, details) {
		t.Fatal("dry-run finishAllowlist should skip the write")
	}

	out := buf.String()
	if !strings.Contains(out, "dry-run: 1 kept, 2 removed, 1 allowlisted but blocked (mozilla=1)") {
		t.Fatalf("missing blocked summary:\n%s", out)
	}
	if !strings.Contains(out, "unmatched") {
		// good: no unmatched clause expected
	} else {
		t.Fatalf("unexpected unmatched in summary:\n%s", out)
	}
	blockedLine := ""
	extraLine := ""
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, blockedFP) {
			blockedLine = line
		}
		if strings.Contains(line, certutil.GetHexSHA256Fingerprint(*extraCert)) {
			extraLine = line
		}
	}
	if !strings.Contains(blockedLine, "blocklist:mozilla") {
		t.Fatalf("blocked remove line missing reason: %q", blockedLine)
	}
	if strings.Contains(blockedLine, "not in allowlist") {
		t.Fatalf("named blocked cert labeled not in allowlist: %q", blockedLine)
	}
	if !strings.Contains(extraLine, "not in allowlist") {
		t.Fatalf("extra remove line missing reason: %q", extraLine)
	}

	stats, ok := LastAllowlistStats()
	if !ok {
		t.Fatal("expected allowlist stats")
	}
	if stats.Kept != 1 || stats.Removed != 2 || stats.Blocked != 1 {
		t.Fatalf("stats kept=%d removed=%d blocked=%d", stats.Kept, stats.Removed, stats.Blocked)
	}
	if len(stats.BlockedSources) != 1 || stats.BlockedSources[0] != (SourceHit{"mozilla", 1}) {
		t.Fatalf("blocked sources %v", stats.BlockedSources)
	}
}

func TestAllowlistedButBlockedDenylistSource(t *testing.T) {
	cert := mintAllowlistTestCA(t, "denied.test", 4)
	fp := certutil.GetHexSHA256Fingerprint(*cert)
	cleanup := allowlist.AddDeniedForTest("test-denied", fp, "")
	t.Cleanup(cleanup)
	al := allowlist.Allowlist{Fingerprints: []string{fp}}
	n, sources := AllowlistedButBlocked(al, []*x509.Certificate{cert})
	if n != 1 {
		t.Fatalf("n=%d", n)
	}
	if len(sources) != 1 || sources[0] != (SourceHit{"deny", 1}) {
		t.Fatalf("sources %v", sources)
	}
	if !strings.Contains(RemoveReasonSuffix(cert, al), "deny") {
		t.Fatalf("reason %q", RemoveReasonSuffix(cert, al))
	}
}

func TestAllowlistedButBlockedSourceOrder(t *testing.T) {
	// Emit sources in the documented order even when removed is inverted:
	// deny, then BlocklistIDs order, then "p256-ca".
	p256 := mintAllowlistTestCA(t, "p256-strict.test", 30)
	denied := mintAllowlistTestCACurve(t, "denied-p384.test", 31, elliptic.P384())
	blocklisted := mintAllowlistTestCACurve(t, "blocklisted-p384.test", 32, elliptic.P384())
	p256FP := certutil.GetHexSHA256Fingerprint(*p256)
	deniedFP := certutil.GetHexSHA256Fingerprint(*denied)
	blocklistedFP := certutil.GetHexSHA256Fingerprint(*blocklisted)
	t.Cleanup(allowlist.AddDeniedForTest("test-denied-order", deniedFP, ""))
	t.Cleanup(allowlist.AddBlocklistedForTest("mozilla", blocklistedFP))

	al := allowlist.Allowlist{Fingerprints: []string{p256FP, deniedFP, blocklistedFP}}.WithStrict(true)
	n, sources := AllowlistedButBlocked(al, []*x509.Certificate{p256, blocklisted, denied})
	if n != 3 {
		t.Fatalf("n=%d", n)
	}
	want := []string{"deny", "mozilla", allowlist.ListLabelP256CA}
	got := SourceNames(sources)
	if len(got) != len(want) {
		t.Fatalf("sources %v, want %v", sources, want)
	}
	for i := range want {
		if got[i] != want[i] || sources[i].Count != 1 {
			t.Fatalf("sources %v, want %v each with 1 hit", sources, want)
		}
	}
}

func TestAllowlistedButBlockedSourceOrderStrictKeys(t *testing.T) {
	// Documented order with both strict flags: deny, blocklist IDs, p256-ca,
	// then rsa2048-ca, even when removed is inverted.
	rsa2048 := mintAllowlistTestRSACA(t, "rsa2048-strict-keys.test", 33, 2048)
	p256 := mintAllowlistTestCA(t, "p256-strict.test", 34)
	denied := mintAllowlistTestCACurve(t, "denied-p384.test", 35, elliptic.P384())
	blocklisted := mintAllowlistTestCACurve(t, "blocklisted-p384.test", 36, elliptic.P384())
	rsaFP := certutil.GetHexSHA256Fingerprint(*rsa2048)
	p256FP := certutil.GetHexSHA256Fingerprint(*p256)
	deniedFP := certutil.GetHexSHA256Fingerprint(*denied)
	blocklistedFP := certutil.GetHexSHA256Fingerprint(*blocklisted)
	t.Cleanup(allowlist.AddDeniedForTest("test-denied-order-keys", deniedFP, ""))
	t.Cleanup(allowlist.AddBlocklistedForTest("mozilla", blocklistedFP))

	al := allowlist.Allowlist{Fingerprints: []string{rsaFP, p256FP, deniedFP, blocklistedFP}}.WithStrict(true).WithStrictKeys(true)
	n, sources := AllowlistedButBlocked(al, []*x509.Certificate{rsa2048, p256, blocklisted, denied})
	if n != 4 {
		t.Fatalf("n=%d", n)
	}
	want := []string{"deny", "mozilla", allowlist.ListLabelP256CA, allowlist.ListLabelRSA2048CA}
	got := SourceNames(sources)
	if len(got) != len(want) {
		t.Fatalf("sources %v, want %v", sources, want)
	}
	for i := range want {
		if got[i] != want[i] || sources[i].Count != 1 {
			t.Fatalf("sources %v, want %v each with 1 hit", sources, want)
		}
	}
}

func TestWithRemoveReasonsUsesCertIdentity(t *testing.T) {
	blocked := mintAllowlistTestCA(t, "blocked.test", 10)
	blockedFP := certutil.GetHexSHA256Fingerprint(*blocked)
	// Subject contains the other removed certificate's fingerprint.
	extra := mintAllowlistTestCA(t, blockedFP, 11)
	cleanup := allowlist.AddBlocklistedForTest("mozilla", blockedFP)
	t.Cleanup(cleanup)

	al := allowlist.Allowlist{Fingerprints: []string{blockedFP}}
	details := []dryRunDetail{
		dryRunCertLine("remove "+formatCertLine(extra)+" from /tmp/ca.pem", extra),
		dryRunCertLine("remove "+formatCertLine(blocked), blocked),
	}
	got := withRemoveReasons(details, al)
	if len(got) != 2 {
		t.Fatalf("len=%d", len(got))
	}
	if !strings.Contains(got[0], formatCertLine(extra)) {
		t.Fatalf("extra line missing subject: %q", got[0])
	}
	if !strings.Contains(got[0], "not in allowlist") {
		t.Fatalf("extra line missing own reason: %q", got[0])
	}
	if strings.Contains(got[0], "blocklist:mozilla") {
		t.Fatalf("extra line took the other cert's reason: %q", got[0])
	}
	if !strings.Contains(got[1], "blocklist:mozilla") {
		t.Fatalf("blocked line missing reason: %q", got[1])
	}
	if strings.Contains(got[1], "not in allowlist") {
		t.Fatalf("blocked line labeled not in allowlist: %q", got[1])
	}
}

func enableDryRunCaptureAny(t *testing.T) *bytes.Buffer {
	t.Helper()
	buf := &bytes.Buffer{}
	SetDryRun(true)
	SetDryRunOutput(buf)
	t.Cleanup(func() {
		SetDryRun(false)
		SetDryRunOutput(nil)
	})
	return buf
}

func fileSHA256(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func dirSHA256(t *testing.T, dir string) string {
	t.Helper()
	h := sha256.New()
	err := filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		h.Write([]byte(rel))
		h.Write(b)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func TestJavaDryRun_RestoreLeavesStoreUnchanged(t *testing.T) {
	layouts := activeJavaLayouts()
	if len(layouts) == 0 {
		t.Skip("no java home layouts configured")
	}
	cacertsBytes := sharedTempCacertsBytes(t)
	layout := layouts[0]
	s, kpath := javaBackupTestEnvFor(t, layout, cacertsBytes)

	alternate := filepath.Join(t.TempDir(), "alternate-java.bck")
	if err := os.WriteFile(alternate, []byte("ALTERNATE-JAVA-DRY-RUN\n"), 0644); err != nil {
		t.Fatal(err)
	}
	before := fileSHA256(t, kpath)

	buf := enableDryRunCaptureAny(t)
	if err := s.Restore(alternate); err != nil {
		t.Fatalf("Restore dry-run: %v", err)
	}
	if fileSHA256(t, kpath) != before {
		t.Fatal("dry-run Restore mutated java keystore")
	}
	out := buf.String()
	if !strings.Contains(out, "dry-run: would restore java") {
		t.Fatalf("missing restore plan: %q", out)
	}
	if !strings.Contains(out, alternate) {
		t.Fatalf("plan missing source path: %q", out)
	}
}

func TestJavaDryRun_AddLeavesStoreUnchanged(t *testing.T) {
	layouts := activeJavaLayouts()
	if len(layouts) == 0 {
		t.Skip("no java home layouts configured")
	}
	cacertsBytes := sharedTempCacertsBytes(t)
	layout := layouts[0]
	s, kpath := javaBackupTestEnvFor(t, layout, cacertsBytes)
	before := fileSHA256(t, kpath)

	certs, err := certutil.FromFile(filepath.Join("..", "..", "testdata", "example.crt"))
	if err != nil || len(certs) == 0 {
		t.Fatalf("load example.crt: %v", err)
	}
	fp := certutil.GetHexSHA256Fingerprint(*certs[0])

	buf := enableDryRunCaptureAny(t)
	if err := s.Add(certs); err != nil {
		t.Fatalf("Add dry-run: %v", err)
	}
	if fileSHA256(t, kpath) != before {
		t.Fatal("dry-run Add mutated java keystore")
	}
	out := buf.String()
	if !strings.Contains(out, "dry-run: would add certificates to java") {
		t.Fatalf("missing add plan: %q", out)
	}
	if !strings.Contains(out, fp) {
		t.Fatalf("plan missing fingerprint %s: %q", fp, out)
	}
}

func TestJavaDryRun_RestoreWithoutFlagDoesMutate(t *testing.T) {
	layouts := activeJavaLayouts()
	if len(layouts) == 0 {
		t.Skip("no java home layouts configured")
	}
	cacertsBytes := sharedTempCacertsBytes(t)
	layout := layouts[0]
	s, kpath := javaBackupTestEnvFor(t, layout, cacertsBytes)

	alternate := filepath.Join(t.TempDir(), "alternate-java.bck")
	alt := []byte("ALTERNATE-JAVA-CONTROL\n")
	if err := os.WriteFile(alternate, alt, 0644); err != nil {
		t.Fatal(err)
	}
	before := fileSHA256(t, kpath)
	SetDryRun(false)
	if err := s.Restore(alternate); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	after := fileSHA256(t, kpath)
	if before == after {
		t.Fatal("Restore without dry-run did not change java keystore")
	}
	got, err := os.ReadFile(kpath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, alt) {
		t.Fatalf("got %q want %q", got, alt)
	}
}

func TestNSSDryRun_RestoreLeavesStoreUnchanged(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)

	nssdbDir := filepath.Join(t.TempDir(), "nssdb")
	if err := os.MkdirAll(nssdbDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nssdbDir, "cert9.db"), []byte("live-cert9\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nssdbDir, "key4.db"), []byte("live-key4\n"), 0644); err != nil {
		t.Fatal(err)
	}

	alternate := t.TempDir()
	for name, body := range map[string][]byte{
		"cert9.db":   []byte("alt-cert9\n"),
		"key4.db":    []byte("alt-key4\n"),
		"pkcs11.txt": []byte("alt-pkcs11\n"),
	} {
		if err := os.WriteFile(filepath.Join(alternate, name), body, 0644); err != nil {
			t.Fatal(err)
		}
	}

	before := dirSHA256(t, nssdbDir)
	s := NssStore("firefox-test", "0", nssdbDir)
	nssStampSource(t, alternate, nssdbDir)
	buf := enableDryRunCaptureAny(t)
	if err := s.Restore(alternate); err != nil {
		t.Fatalf("Restore dry-run: %v", err)
	}
	if dirSHA256(t, nssdbDir) != before {
		t.Fatal("dry-run Restore mutated NSS profile")
	}
	out := buf.String()
	if !strings.Contains(out, "dry-run: would restore firefox-test") {
		t.Fatalf("missing restore plan: %q", out)
	}
	if !strings.Contains(out, "cert9.db") || !strings.Contains(out, "key4.db") {
		t.Fatalf("plan missing profile files: %q", out)
	}
}

func TestNSSDryRun_BackupMakesNoWrites(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)

	nssdbDir := filepath.Join(t.TempDir(), "nssdb")
	if err := os.MkdirAll(nssdbDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nssdbDir, "cert9.db"), []byte("live-cert9\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nssdbDir, "key4.db"), []byte("live-key4\n"), 0644); err != nil {
		t.Fatal(err)
	}
	before := dirSHA256(t, nssdbDir)

	s := NssStore("firefox-test", "0", nssdbDir)
	buf := enableDryRunCaptureAny(t)
	if err := s.Backup(); err != nil {
		t.Fatalf("Backup dry-run: %v", err)
	}
	if dirSHA256(t, nssdbDir) != before {
		t.Fatal("dry-run Backup mutated NSS profile")
	}
	for _, name := range []string{".cert-manage", ".trustprune"} {
		cm := filepath.Join(home, name)
		if _, err := os.Stat(cm); !os.IsNotExist(err) {
			t.Fatalf("dry-run Backup must not create %s (err=%v)", cm, err)
		}
	}
	out := buf.String()
	if !strings.Contains(out, "dry-run: would backup firefox-test") {
		t.Fatalf("missing backup plan: %q", out)
	}
}

func TestNSSDryRun_RestoreWithoutFlagDoesMutate(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)

	nssdbDir := filepath.Join(t.TempDir(), "nssdb")
	if err := os.MkdirAll(nssdbDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nssdbDir, "cert9.db"), []byte("live-cert9\n"), 0644); err != nil {
		t.Fatal(err)
	}

	alternate := t.TempDir()
	want := []byte("alt-cert9-control\n")
	if err := os.WriteFile(filepath.Join(alternate, "cert9.db"), want, 0644); err != nil {
		t.Fatal(err)
	}

	before := fileSHA256(t, filepath.Join(nssdbDir, "cert9.db"))
	s := NssStore("firefox-test", "0", nssdbDir)
	nssStampSource(t, alternate, nssdbDir)
	SetDryRun(false)
	if err := s.Restore(alternate); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	after := fileSHA256(t, filepath.Join(nssdbDir, "cert9.db"))
	if before == after {
		t.Fatal("Restore without dry-run did not change NSS profile")
	}
	got, err := os.ReadFile(filepath.Join(nssdbDir, "cert9.db"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("got %q want %q", got, want)
	}
}

func TestFormatCertLine(t *testing.T) {
	certs, err := certutil.FromFile(filepath.Join("..", "..", "testdata", "example.crt"))
	if err != nil || len(certs) == 0 {
		t.Fatalf("load example.crt: %v", err)
	}
	line := formatCertLine(certs[0])
	fp := certutil.GetHexSHA256Fingerprint(*certs[0])
	if !strings.Contains(line, fp) {
		t.Fatalf("line missing fingerprint: %q", line)
	}
	if !strings.Contains(line, "SHA256") {
		t.Fatalf("line missing SHA256 label: %q", line)
	}
}

func TestUnmatchedAllowlistFingerprints(t *testing.T) {
	certs, err := certutil.FromFile(filepath.Join("..", "..", "testdata", "example.crt"))
	if err != nil || len(certs) == 0 || certs[0] == nil {
		t.Fatalf("load example.crt: %v", err)
	}
	fp := certutil.GetHexSHA256Fingerprint(*certs[0])
	stale := strings.Repeat("ab", 32)
	other := strings.Repeat("cd", 32)
	if stale == fp || other == fp {
		t.Fatal("fixture fingerprint collided with example.crt")
	}

	got := unmatchedAllowlistFingerprints([]string{fp, stale, stale, other}, []*x509.Certificate{nil, certs[0]})
	if strings.Join(got, "\n") != stale+"\n"+other {
		t.Fatalf("unmatched = %v", got)
	}

	// A fingerprint that equals a certificate is not stale, including when
	// that certificate is in the removed group.
	got = unmatchedAllowlistFingerprints([]string{fp, stale}, nil, []*x509.Certificate{certs[0]})
	if len(got) != 1 || got[0] != stale {
		t.Fatalf("removed-group fingerprint listed: %v", got)
	}
	if unmatchedAllowlistFingerprints(nil, []*x509.Certificate{certs[0]}) != nil {
		t.Fatal("empty fingerprint list should stay empty")
	}

	colon := colonSeparatedHex(fp)
	got = unmatchedAllowlistFingerprints([]string{strings.ToUpper(fp), colon, stale}, []*x509.Certificate{certs[0]})
	if len(got) != 1 || got[0] != stale {
		t.Fatalf("uppercase or colon fingerprint listed as unmatched: %v", got)
	}

	staleColon := colonSeparatedHex(stale)
	got = unmatchedAllowlistFingerprints([]string{strings.ToUpper(stale), staleColon, stale}, nil)
	if len(got) != 1 || got[0] != strings.ToUpper(stale) {
		t.Fatalf("duplicate spellings should list the first form: %v", got)
	}
}

func colonSeparatedHex(fp string) string {
	var b strings.Builder
	for i := 0; i < len(fp); i += 2 {
		if i > 0 {
			b.WriteByte(':')
		}
		b.WriteString(fp[i : i+2])
	}
	return b.String()
}

func TestFormatKeptTableSortsAndAligns(t *testing.T) {
	long := mintAllowlistTestCA(t, "ZZ Long Subject Name", 1)
	short := mintAllowlistTestCA(t, "aa short", 2)
	table := FormatKeptTable([]*x509.Certificate{long, short})
	lines := strings.Split(strings.TrimSuffix(table, "\n"), "\n")
	if len(lines) != 3 {
		t.Fatalf("table lines = %d, want 3\n%s", len(lines), table)
	}
	shaCol := strings.Index(lines[0], "SHA256")
	if !strings.HasPrefix(lines[0], "SUBJECT") || shaCol < 0 {
		t.Fatalf("header %q", lines[0])
	}
	shortSubj := certutil.StringifyPKIXName(short.Subject)
	longSubj := certutil.StringifyPKIXName(long.Subject)
	shortFP := certutil.GetHexSHA256Fingerprint(*short)
	longFP := certutil.GetHexSHA256Fingerprint(*long)
	if !strings.HasPrefix(lines[1], shortSubj) || !strings.HasSuffix(lines[1], shortFP) {
		t.Fatalf("first row should be the case-insensitive earlier subject:\n%s", table)
	}
	if !strings.HasPrefix(lines[2], longSubj) || !strings.HasSuffix(lines[2], longFP) {
		t.Fatalf("second row should be the later subject:\n%s", table)
	}
	if strings.Index(lines[1], shortFP) != shaCol || strings.Index(lines[2], longFP) != shaCol {
		t.Fatalf("SHA256 column unaligned:\n%s", table)
	}
}

func TestSortDryRunDetailsPutsCertsFirst(t *testing.T) {
	late := mintAllowlistTestCA(t, "zz late", 1)
	early := mintAllowlistTestCA(t, "aa early", 2)
	details := []dryRunDetail{
		dryRunText("keep unparsable PEM block (4 bytes)"),
		dryRunCertLine("remove "+formatCertLine(late), late),
		dryRunCertLine("remove "+formatCertLine(early), early),
	}
	got := sortDryRunDetails(details)
	if len(got) != 3 {
		t.Fatalf("len=%d", len(got))
	}
	if got[0].cert != early || got[1].cert != late || got[2].cert != nil {
		t.Fatalf("order: certs=%v nil=%v", []bool{got[0].cert == early, got[1].cert == late}, got[2].cert == nil)
	}
}

func TestReportAllowlistDryRunJSON(t *testing.T) {
	kept := mintAllowlistTestCA(t, "kept.test", 1)
	removed := mintAllowlistTestCA(t, "removed.test", 2)
	blocked := mintAllowlistTestCA(t, "blocked.test", 3)
	blockedFP := certutil.GetHexSHA256Fingerprint(*blocked)
	t.Cleanup(allowlist.AddBlocklistedForTest("mozilla", blockedFP))

	al := allowlist.Allowlist{Fingerprints: []string{
		certutil.GetHexSHA256Fingerprint(*kept),
		blockedFP,
	}}
	var buf bytes.Buffer
	SetDryRunOutput(&buf)
	SetDryRunVerbose(false)
	SetAllowlistFormat(AllowlistFormatJSON)
	t.Cleanup(func() {
		SetDryRunOutput(nil)
		SetDryRunVerbose(false)
		SetAllowlistFormat("")
	})

	details := reportDryRunCertDetails("remove", []*x509.Certificate{removed, blocked})
	reportAllowlistDryRun("certifi", "/tmp/ca.pem",
		[]*x509.Certificate{kept},
		[]*x509.Certificate{removed, blocked},
		[]string{"unparsable PEM block (8 bytes)"},
		[]string{"then run /bin/true"},
		details,
		[]string{"deadbeef"},
		1, []SourceHit{{"mozilla", 1}}, al,
	)
	out := buf.String()
	if strings.Contains(out, "Kept:") || strings.Contains(out, "dry-run: would remove") || strings.Contains(out, "no changes made") {
		t.Fatalf("JSON plan included text plan lines:\n%s", out)
	}
	var plan jsonAllowlistPlan
	if err := json.Unmarshal([]byte(out), &plan); err != nil {
		t.Fatalf("unmarshal: %v\n%s", err, out)
	}
	if plan.Store != "certifi" || plan.Path != "/tmp/ca.pem" || !plan.DryRun {
		t.Fatalf("header %+v", plan)
	}
	if len(plan.Kept) != 1 || plan.Kept[0].SHA256 != certutil.GetHexSHA256Fingerprint(*kept) {
		t.Fatalf("kept %+v", plan.Kept)
	}
	if plan.Kept[0].Reason != "" {
		t.Fatalf("kept should omit reason: %+v", plan.Kept[0])
	}
	if len(plan.Removed) != 2 {
		t.Fatalf("removed %+v", plan.Removed)
	}
	byFP := map[string]jsonAllowlistCert{}
	for _, row := range plan.Removed {
		byFP[row.SHA256] = row
	}
	if row, ok := byFP[certutil.GetHexSHA256Fingerprint(*removed)]; !ok || !strings.Contains(row.Reason, "not in allowlist") {
		t.Fatalf("removed cert missing not-in-allowlist reason: %+v", plan.Removed)
	}
	if row, ok := byFP[blockedFP]; !ok || !strings.Contains(row.Reason, "blocklist:mozilla") || len(row.Blocklists) != 1 || row.Blocklists[0] != "mozilla" {
		t.Fatalf("blocked cert %+v", plan.Removed)
	}
	if len(plan.Blocked) != 1 || plan.Blocked[0].SHA256 != blockedFP {
		t.Fatalf("blocked %+v", plan.Blocked)
	}
	if len(plan.Unmatched) != 1 || plan.Unmatched[0] != "deadbeef" {
		t.Fatalf("unmatched %v", plan.Unmatched)
	}
	if len(plan.UnparsableKept) != 1 || len(plan.Extras) != 1 || len(plan.BlockedSources) != 1 {
		t.Fatalf("optional fields %+v", plan)
	}

	// -v must not change JSON
	buf.Reset()
	SetDryRunVerbose(true)
	reportAllowlistDryRun("certifi", "/tmp/ca.pem",
		[]*x509.Certificate{kept},
		[]*x509.Certificate{removed, blocked},
		[]string{"unparsable PEM block (8 bytes)"},
		[]string{"then run /bin/true"},
		details,
		[]string{"deadbeef"},
		1, []SourceHit{{"mozilla", 1}}, al,
	)
	if buf.String() != out {
		t.Fatalf("verbose JSON differed\n%s\n---\n%s", out, buf.String())
	}
	if !strings.Contains(out, "\n  ") {
		t.Fatalf("JSON was not pretty-printed:\n%s", out)
	}
}

func TestReportAllowlistDryRunJSONStrictBlocked(t *testing.T) {
	p256 := mintAllowlistTestCA(t, "p256-strict.test", 40)
	p384 := mintAllowlistTestCACurve(t, "p384-kept.test", 41, elliptic.P384())
	p256FP := certutil.GetHexSHA256Fingerprint(*p256)
	p384FP := certutil.GetHexSHA256Fingerprint(*p384)
	al := allowlist.Allowlist{Fingerprints: []string{p256FP, p384FP}}.WithStrict(true)

	var buf bytes.Buffer
	SetDryRunOutput(&buf)
	SetDryRunVerbose(false)
	SetAllowlistFormat(AllowlistFormatJSON)
	t.Cleanup(func() {
		SetDryRunOutput(nil)
		SetDryRunVerbose(false)
		SetAllowlistFormat("")
	})

	details := reportDryRunCertDetails("remove", []*x509.Certificate{p256})
	reportAllowlistDryRun("certifi", "/tmp/ca.pem",
		[]*x509.Certificate{p384},
		[]*x509.Certificate{p256},
		nil, nil, details, nil,
		1, []SourceHit{{allowlist.ListLabelP256CA, 1}}, al,
	)
	out := buf.String()
	var plan jsonAllowlistPlan
	if err := json.Unmarshal([]byte(out), &plan); err != nil {
		t.Fatalf("unmarshal: %v\n%s", err, out)
	}
	if len(plan.Kept) != 1 || plan.Kept[0].SHA256 != p384FP {
		t.Fatalf("kept %+v, want P-384 %s", plan.Kept, p384FP)
	}
	if len(plan.Removed) != 1 || plan.Removed[0].SHA256 != p256FP {
		t.Fatalf("removed %+v, want P-256 %s", plan.Removed, p256FP)
	}
	if !strings.Contains(plan.Removed[0].Reason, allowlist.ListLabelP256CA) {
		t.Fatalf("removed reason %q, want %q", plan.Removed[0].Reason, allowlist.ListLabelP256CA)
	}
	if len(plan.Blocked) != 1 || plan.Blocked[0].SHA256 != p256FP {
		t.Fatalf("blocked %+v, want P-256 %s", plan.Blocked, p256FP)
	}
	if !strings.Contains(plan.Blocked[0].Reason, allowlist.ListLabelP256CA) {
		t.Fatalf("blocked reason %q, want %q", plan.Blocked[0].Reason, allowlist.ListLabelP256CA)
	}
	if len(plan.BlockedSources) != 1 || plan.BlockedSources[0] != allowlist.ListLabelP256CA {
		t.Fatalf("blocked_sources %v", plan.BlockedSources)
	}
}

func TestReportAllowlistDryRunJSONStrictKeysBlocked(t *testing.T) {
	rsa2048 := mintAllowlistTestRSACA(t, "rsa2048-strict-keys.test", 42, 2048)
	rsa3072 := mintAllowlistTestRSACA(t, "rsa3072-kept.test", 43, 3072)
	rsa2048FP := certutil.GetHexSHA256Fingerprint(*rsa2048)
	rsa3072FP := certutil.GetHexSHA256Fingerprint(*rsa3072)
	al := allowlist.Allowlist{Fingerprints: []string{rsa2048FP, rsa3072FP}}.WithStrictKeys(true)

	var buf bytes.Buffer
	SetDryRunOutput(&buf)
	SetDryRunVerbose(false)
	SetAllowlistFormat(AllowlistFormatJSON)
	t.Cleanup(func() {
		SetDryRunOutput(nil)
		SetDryRunVerbose(false)
		SetAllowlistFormat("")
	})

	details := reportDryRunCertDetails("remove", []*x509.Certificate{rsa2048})
	reportAllowlistDryRun("certifi", "/tmp/ca.pem",
		[]*x509.Certificate{rsa3072},
		[]*x509.Certificate{rsa2048},
		nil, nil, details, nil,
		1, []SourceHit{{allowlist.ListLabelRSA2048CA, 1}}, al,
	)
	out := buf.String()
	var plan jsonAllowlistPlan
	if err := json.Unmarshal([]byte(out), &plan); err != nil {
		t.Fatalf("unmarshal: %v\n%s", err, out)
	}
	if len(plan.Kept) != 1 || plan.Kept[0].SHA256 != rsa3072FP {
		t.Fatalf("kept %+v, want RSA-3072 %s", plan.Kept, rsa3072FP)
	}
	if len(plan.Removed) != 1 || plan.Removed[0].SHA256 != rsa2048FP {
		t.Fatalf("removed %+v, want RSA-2048 %s", plan.Removed, rsa2048FP)
	}
	if !strings.Contains(plan.Removed[0].Reason, allowlist.ListLabelRSA2048CA) {
		t.Fatalf("removed reason %q, want %q", plan.Removed[0].Reason, allowlist.ListLabelRSA2048CA)
	}
	if len(plan.Blocked) != 1 || plan.Blocked[0].SHA256 != rsa2048FP {
		t.Fatalf("blocked %+v, want RSA-2048 %s", plan.Blocked, rsa2048FP)
	}
	if !strings.Contains(plan.Blocked[0].Reason, allowlist.ListLabelRSA2048CA) {
		t.Fatalf("blocked reason %q, want %q", plan.Blocked[0].Reason, allowlist.ListLabelRSA2048CA)
	}
	if len(plan.BlockedSources) != 1 || plan.BlockedSources[0] != allowlist.ListLabelRSA2048CA {
		t.Fatalf("blocked_sources %v", plan.BlockedSources)
	}
}

func TestRemoveReasonsOmitKeyPoliciesWhenFlagsOff(t *testing.T) {
	rsa2048 := mintAllowlistTestRSACA(t, "rsa2048-no-strict-keys.test", 44, 2048)
	rsa3072 := mintAllowlistTestRSACA(t, "rsa3072-no-strict-keys.test", 45, 3072)
	p256 := mintAllowlistTestCA(t, "p256-no-strict.test", 46)
	// The allowlist names none of the certificates and enables neither
	// --drop-p256-ca nor --drop-rsa2048-ca.
	al := allowlist.Allowlist{}
	if al.Strict() || al.StrictKeys() {
		t.Fatal("key policies should be off")
	}
	for _, c := range []struct {
		name string
		cert *x509.Certificate
		key  string
	}{
		{"RSA-2048 CA", rsa2048, allowlist.ListLabelRSA2048CA},
		{"P-256 CA", p256, allowlist.ListLabelP256CA},
	} {
		got := RemoveReasons(c.cert, al)
		if slices.Contains(got, allowlist.ListLabelRSA2048CA) || slices.Contains(got, allowlist.ListLabelP256CA) {
			t.Errorf("%s remove reasons=%q with key policies off, should not name a key policy", c.name, got)
		}
		if !slices.Contains(got, "not in allowlist") {
			t.Errorf("%s remove reasons=%q, want %q", c.name, got, "not in allowlist")
		}
	}
	if got := RemoveReasons(rsa3072, al); slices.Contains(got, allowlist.ListLabelRSA2048CA) {
		t.Fatalf("RSA-3072 CA remove reasons=%q, should not include %q", got, allowlist.ListLabelRSA2048CA)
	}
}

func TestRemoveReasonsNameKeyPolicyWhenFlagOn(t *testing.T) {
	rsa2048 := mintAllowlistTestRSACA(t, "rsa2048-strict-keys.test", 47, 2048)
	p256 := mintAllowlistTestCA(t, "p256-strict.test", 48)

	keys := allowlist.Allowlist{}.WithStrictKeys(true)
	got := RemoveReasons(rsa2048, keys)
	if !slices.Contains(got, allowlist.ListLabelRSA2048CA) {
		t.Errorf("RSA-2048 CA remove reasons=%q with --drop-rsa2048-ca, want %q", got, allowlist.ListLabelRSA2048CA)
	}
	if slices.Contains(got, allowlist.ListLabelP256CA) {
		t.Errorf("RSA-2048 CA remove reasons=%q, should not include %q", got, allowlist.ListLabelP256CA)
	}
	// Enabling only the other policy does not add rsa2048-ca.
	if got := RemoveReasons(rsa2048, allowlist.Allowlist{}.WithStrict(true)); slices.Contains(got, allowlist.ListLabelRSA2048CA) {
		t.Errorf("RSA-2048 CA remove reasons=%q with only --drop-p256-ca, should not include %q", got, allowlist.ListLabelRSA2048CA)
	}

	strict := allowlist.Allowlist{}.WithStrict(true)
	got = RemoveReasons(p256, strict)
	if !slices.Contains(got, allowlist.ListLabelP256CA) {
		t.Errorf("P-256 CA remove reasons=%q with --drop-p256-ca, want %q", got, allowlist.ListLabelP256CA)
	}
}

func TestWriteAllowlistCountAndResultJSON(t *testing.T) {
	t.Cleanup(func() {
		ResetAllowlistStats()
		SetAllowlistFormat("")
	})
	recordAllowlistStats(2, 3, []string{"abcd"}, 1, []SourceHit{{"mozilla", 1}})

	var buf bytes.Buffer
	if err := WriteAllowlistCountJSON(&buf, 3); err != nil {
		t.Fatal(err)
	}
	var count jsonAllowlistCount
	if err := json.Unmarshal(buf.Bytes(), &count); err != nil {
		t.Fatal(err)
	}
	if count.Count != 3 {
		t.Fatalf("count=%d", count.Count)
	}

	buf.Reset()
	if err := WriteAllowlistResultJSON(&buf); err != nil {
		t.Fatal(err)
	}
	var result jsonAllowlistResult
	if err := json.Unmarshal(buf.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result.DryRun || result.Removed != 3 || result.Kept != 2 || result.Blocked != 1 {
		t.Fatalf("result %+v", result)
	}
	if len(result.Unmatched) != 1 || result.Unmatched[0] != "abcd" || len(result.BlockedSources) != 1 || result.BlockedCounts["mozilla"] != 1 {
		t.Fatalf("result extras %+v", result)
	}
}

func TestAllowlistedButBlockedCountsPerSource(t *testing.T) {
	// Two certs are blocked by mozilla; one of them is also a P-256 CA with
	// --strict. The total counts certificates once; each source counts the
	// certificates it blocked. A source with no hits is not returned.
	a := mintAllowlistTestCACurve(t, "count-a.test", 50, elliptic.P384())
	b := mintAllowlistTestCA(t, "count-b-p256.test", 51)
	c := mintAllowlistTestCACurve(t, "count-c-kept.test", 52, elliptic.P384())
	aFP := certutil.GetHexSHA256Fingerprint(*a)
	bFP := certutil.GetHexSHA256Fingerprint(*b)
	cFP := certutil.GetHexSHA256Fingerprint(*c)
	t.Cleanup(allowlist.AddBlocklistedForTest("mozilla", aFP))
	t.Cleanup(allowlist.AddBlocklistedForTest("mozilla", bFP))

	al := allowlist.Allowlist{Fingerprints: []string{aFP, bFP, cFP}}.WithStrict(true).WithStrictKeys(true)
	n, hits := AllowlistedButBlocked(al, []*x509.Certificate{a, b, c})
	if n != 2 {
		t.Fatalf("n=%d, want 2", n)
	}
	want := []SourceHit{{"mozilla", 2}, {allowlist.ListLabelP256CA, 1}}
	if len(hits) != len(want) || hits[0] != want[0] || hits[1] != want[1] {
		t.Fatalf("hits %v, want %v (rsa2048-ca has no hits and must be omitted)", hits, want)
	}
	if got := AllowlistSummaryLine(5, 1, 0, n, hits); !strings.HasSuffix(got, "2 allowlisted but blocked (mozilla=2, p256-ca=1)") {
		t.Fatalf("summary %q", got)
	}
}

func TestAllowlistDryRunJSONPoliciesAndCounts(t *testing.T) {
	p256 := mintAllowlistTestCA(t, "policies-p256.test", 53)
	rsa := mintAllowlistTestRSACA(t, "policies-rsa2048.test", 54, 2048)
	blocklisted := mintAllowlistTestCACurve(t, "policies-blocklisted.test", 55, elliptic.P384())
	p256FP := certutil.GetHexSHA256Fingerprint(*p256)
	rsaFP := certutil.GetHexSHA256Fingerprint(*rsa)
	blFP := certutil.GetHexSHA256Fingerprint(*blocklisted)
	t.Cleanup(allowlist.AddBlocklistedForTest("mozilla", blFP))

	al := allowlist.Allowlist{Fingerprints: []string{p256FP, rsaFP, blFP}}.WithStrict(true).WithStrictKeys(true)
	removed := []*x509.Certificate{p256, rsa, blocklisted}
	n, hits := AllowlistedButBlocked(al, removed)

	var buf bytes.Buffer
	SetDryRunOutput(&buf)
	SetDryRunVerbose(false)
	SetAllowlistFormat(AllowlistFormatJSON)
	t.Cleanup(func() {
		SetDryRunOutput(nil)
		SetDryRunVerbose(false)
		SetAllowlistFormat("")
	})
	details := reportDryRunCertDetails("remove", removed)
	reportAllowlistDryRun("certifi", "/tmp/ca.pem", nil, removed, nil, nil, details, nil, n, hits, al)

	var plan jsonAllowlistPlan
	if err := json.Unmarshal(buf.Bytes(), &plan); err != nil {
		t.Fatalf("unmarshal: %v\n%s", err, buf.String())
	}
	byFP := make(map[string]jsonAllowlistCert)
	for _, c := range plan.Removed {
		byFP[c.SHA256] = c
	}
	if got := byFP[p256FP].Policies; len(got) != 1 || got[0] != allowlist.ListLabelP256CA {
		t.Fatalf("P-256 policies %v", got)
	}
	if got := byFP[rsaFP].Policies; len(got) != 1 || got[0] != allowlist.ListLabelRSA2048CA {
		t.Fatalf("RSA-2048 policies %v", got)
	}
	if got := byFP[blFP]; len(got.Policies) != 0 || len(got.Blocklists) != 1 || got.Blocklists[0] != "mozilla" {
		t.Fatalf("blocklisted cert policies=%v blocklists=%v, want no policies and mozilla", got.Policies, got.Blocklists)
	}
	for _, c := range plan.Blocked {
		if c.SHA256 == blFP && len(c.Policies) != 0 {
			t.Fatalf("blocked blocklist cert has policies %v", c.Policies)
		}
	}
	wantCounts := map[string]int{"mozilla": 1, allowlist.ListLabelP256CA: 1, allowlist.ListLabelRSA2048CA: 1}
	if len(plan.BlockedCounts) != len(wantCounts) {
		t.Fatalf("blocked_counts %v, want %v", plan.BlockedCounts, wantCounts)
	}
	for k, v := range wantCounts {
		if plan.BlockedCounts[k] != v {
			t.Fatalf("blocked_counts %v, want %v", plan.BlockedCounts, wantCounts)
		}
	}
	if len(plan.BlockedSources) != 3 {
		t.Fatalf("blocked_sources %v", plan.BlockedSources)
	}
}

// A certificate that is in the store but neither kept nor removed (a macOS
// root that is already denied) still counts as present, so an allowlist
// fingerprint that names it is not reported as unmatched.
func TestFinishAllowlist_PresentCertsAreNotUnmatched(t *testing.T) {
	certs, err := certutil.FromFile(filepath.Join("..", "..", "testdata", "lots.crt"))
	if err != nil || len(certs) < 3 {
		t.Fatalf("lots.crt: %d %v", len(certs), err)
	}
	keptCert, removedCert, presentCert := certs[0], certs[1], certs[2]
	presentFP := certutil.GetHexSHA256Fingerprint(*presentCert)
	al := allowlist.Allowlist{Fingerprints: []string{certutil.GetHexSHA256Fingerprint(*keptCert), presentFP}}

	SetDryRun(true)
	t.Cleanup(func() {
		SetDryRun(false)
		ResetAllowlistStats()
	})
	finishAllowlist(al, "darwin", "/x", []*x509.Certificate{keptCert}, []*x509.Certificate{removedCert}, nil, nil, nil, []*x509.Certificate{presentCert})
	stats, ok := LastAllowlistStats()
	if !ok {
		t.Fatal("no stats")
	}
	if len(stats.Unmatched) != 0 {
		t.Fatalf("unmatched = %v, want none", stats.Unmatched)
	}
	if stats.Removed != 1 || stats.Kept != 1 {
		t.Fatalf("kept=%d removed=%d, want 1 and 1", stats.Kept, stats.Removed)
	}

	ResetAllowlistStats()
	finishAllowlist(al, "darwin", "/x", []*x509.Certificate{keptCert}, []*x509.Certificate{removedCert}, nil, nil, nil)
	stats, _ = LastAllowlistStats()
	if len(stats.Unmatched) != 1 {
		t.Fatalf("without the present list, unmatched = %v, want the present cert's fingerprint", stats.Unmatched)
	}
}
