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

package store

import (
	"bytes"
	"crypto/x509"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/adamdecaf/trustprune/pkg/allowlist"
	"github.com/adamdecaf/trustprune/pkg/certutil"
)

func certifiTestHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	return home
}

func refuseIfSystemCertifi(t *testing.T, path string) {
	t.Helper()
	clean := filepath.Clean(path)
	if strings.HasPrefix(clean, "/etc/") || strings.HasPrefix(clean, "/System/") ||
		strings.HasPrefix(clean, "/usr/") || strings.HasPrefix(clean, "/Library/") {
		t.Fatalf("refusing system path in tests: %s", path)
	}
}

func certifiFileEnv(t *testing.T) (certifiStore, string, []*x509.Certificate) {
	t.Helper()
	certifiTestHome(t)
	certs, err := certutil.FromFile(filepath.Join("..", "..", "testdata", "lots.crt"))
	if err != nil || len(certs) < 2 {
		t.Fatalf("load lots.crt: len=%d err=%v", len(certs), err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "cacert.pem")
	if err := certutil.ToFile(path, certs); err != nil {
		t.Fatal(err)
	}
	refuseIfSystemCertifi(t, path)
	return certifiStore{path: path}, path, certs
}

func TestCertifiStore_ListBackupRestoreRoundTrip(t *testing.T) {
	s, path, certs := certifiFileEnv(t)
	SetDryRun(false)

	got, err := s.List(nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(certs) {
		t.Fatalf("list len=%d want %d", len(got), len(certs))
	}

	if err := s.Backup(); err != nil {
		t.Fatal(err)
	}
	backup, err := s.GetLatestBackup()
	if err != nil || backup == "" {
		t.Fatalf("latest backup: %q err=%v", backup, err)
	}
	backupFile := filepath.Join(backup, certifiBackupFilename)
	if _, err := os.Stat(backupFile); err != nil {
		t.Fatal(err)
	}

	keptCert := firstAllowlistedCert(t, certs)
	keep := allowlist.FromCertificates([]*x509.Certificate{keptCert})
	if err := s.Remove(keep); err != nil {
		t.Fatal(err)
	}
	after, err := s.List(nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(after) != 1 {
		t.Fatalf("after remove len=%d want 1", len(after))
	}

	if err := s.Restore(""); err != nil {
		t.Fatal(err)
	}
	restored, err := s.List(nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(restored) != len(certs) {
		t.Fatalf("restored len=%d want %d", len(restored), len(certs))
	}
	live, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	backed, err := os.ReadFile(backupFile)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(live, backed) {
		t.Fatal("restored live PEM does not match backup")
	}
}

func TestCertifiStore_RestoreNoBackupRefusesBeforeWrite(t *testing.T) {
	for _, dry := range []bool{false, true} {
		t.Run(fmt.Sprintf("dry=%v", dry), func(t *testing.T) {
			s, live, _ := certifiFileEnv(t)
			home := os.Getenv("HOME")
			if dry {
				SetDryRun(true)
				defer SetDryRun(false)
			} else {
				SetDryRun(false)
			}

			before, err := os.ReadFile(live)
			if err != nil {
				t.Fatal(err)
			}
			entsBefore, err := os.ReadDir(filepath.Dir(live))
			if err != nil {
				t.Fatal(err)
			}

			err = s.Restore("")
			if err == nil {
				t.Fatal("expected error with no backup")
			}
			want := errNoBackupCmd("certifi", certifiBackupDir, "trustprune backup --app certifi").Error()
			if err.Error() != want {
				t.Fatalf("got %q, want %q", err.Error(), want)
			}

			after, err := os.ReadFile(live)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(before, after) {
				t.Fatal("restore with no backup mutated live PEM")
			}
			entsAfter, err := os.ReadDir(filepath.Dir(live))
			if err != nil {
				t.Fatal(err)
			}
			if len(entsAfter) != len(entsBefore) {
				t.Fatalf("live parent changed: before=%d after=%d", len(entsBefore), len(entsAfter))
			}
			for _, leftover := range []string{live + ".restore-tmp", live + ".restore-old"} {
				if _, err := os.Stat(leftover); !os.IsNotExist(err) {
					t.Fatalf("created %s: %v", leftover, err)
				}
			}
			parent := primaryBackupParent(home)
			if _, err := os.Stat(filepath.Join(parent, certifiBackupDir)); err == nil {
				t.Fatal("created certifi backup directory with no backup")
			}
		})
	}
}

func TestCertifiAllowlistDryRun_DefaultAndVerbose(t *testing.T) {
	s, path, _ := certifiFileEnv(t)
	parsed, err := certutil.FromFileResult(path)
	if err != nil || len(parsed.Certs) < 2 {
		t.Fatalf("bundle certs: %d %v", len(parsed.Certs), err)
	}
	keptCert := firstAllowlistedCert(t, parsed.Certs)
	keep := allowlist.FromCertificates([]*x509.Certificate{keptCert})

	var keptCerts []*x509.Certificate
	var details []dryRunDetail
	var removedCerts []*x509.Certificate
	for _, c := range parsed.Certs {
		if keep.Matches(c) {
			keptCerts = append(keptCerts, c)
			continue
		}
		details = append(details, dryRunCertLine("remove "+formatCertLine(c), c))
		removedCerts = append(removedCerts, c)
	}
	if len(keptCerts) == 0 || len(details) == 0 {
		t.Fatalf("need both kept (%d) and removed (%d) certificates", len(keptCerts), len(details))
	}
	removeLines := withRemoveReasons(sortDryRunDetails(details), keep)

	header := fmt.Sprintf("dry-run: would remove certificates from certifi at %s\nKept:\n", resolveCertifiCertPath(path))
	keptBlock := FormatKeptTable(keptCerts)
	blocked, sources := AllowlistedButBlocked(keep, removedCerts)
	closing := "dry-run: no changes made\n" + AllowlistDryRunSummaryLine(len(keptCerts), len(details), 0, blocked, sources) + "\n"
	defaultWant := header + keptBlock + closing
	var verboseBlock strings.Builder
	fmt.Fprintf(&verboseBlock, "dry-run: would remove certificates from certifi at %s\n", resolveCertifiCertPath(path))
	verboseBlock.WriteString(formatVerbosePlanTableForTest(keptCerts, removedCerts, keep))
	verboseBlock.WriteString(closing)
	verboseWant := verboseBlock.String()

	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	SetDryRun(true)
	SetDryRunVerbose(false)
	t.Cleanup(func() {
		SetDryRun(false)
		SetDryRunOutput(nil)
		SetDryRunVerbose(false)
		SetAllowlistFormat("")
	})

	var buf bytes.Buffer
	SetDryRunOutput(&buf)
	if err := s.Remove(keep); err != nil {
		t.Fatalf("default Remove dry-run: %v", err)
	}
	defaultOut := buf.String()
	if defaultOut != defaultWant {
		t.Fatalf("default plan:\n%s\nwant:\n%s", defaultOut, defaultWant)
	}
	for _, line := range removeLines {
		if strings.Contains(defaultOut, "\n  "+line+"\n") {
			t.Fatalf("default plan included remove detail %q:\n%s", line, defaultOut)
		}
	}

	buf.Reset()
	SetDryRunVerbose(true)
	if err := s.Remove(keep); err != nil {
		t.Fatalf("verbose Remove dry-run: %v", err)
	}
	verboseOut := buf.String()
	if verboseOut != verboseWant {
		t.Fatalf("verbose plan:\n%s\nwant:\n%s", verboseOut, verboseWant)
	}
	if !strings.HasSuffix(verboseOut, closing) || !strings.HasSuffix(defaultOut, closing) {
		t.Fatalf("plans do not share the closing summary\ndefault:\n%s\nverbose:\n%s", defaultOut, verboseOut)
	}

	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("dry-run Remove mutated the PEM")
	}
}

func TestCertifiStore_RemoveAllowlistAndDryRun(t *testing.T) {
	s, path, certs := certifiFileEnv(t)
	keptCert := firstAllowlistedCert(t, certs)
	keep := allowlist.FromCertificates([]*x509.Certificate{keptCert})
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	SetDryRun(true)
	if err := s.Remove(keep); err != nil {
		t.Fatal(err)
	}
	afterDry, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, afterDry) {
		t.Fatal("dry-run Remove mutated live PEM")
	}

	SetDryRun(false)
	if err := s.Backup(); err != nil {
		t.Fatal(err)
	}
	if err := s.Remove(keep); err != nil {
		t.Fatal(err)
	}
	got, err := s.List(nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("len=%d want 1", len(got))
	}
	for _, c := range got {
		if !bytes.Equal(c.Raw, keptCert.Raw) {
			t.Fatal("kept unexpected certificate")
		}
	}
}

func TestCertifiStore_RemoveRefusesEmptyBundle(t *testing.T) {
	s, _, _ := certifiFileEnv(t)
	SetDryRun(false)
	empty := allowlist.FromCertificates(nil)
	err := s.Remove(empty)
	if err == nil {
		t.Fatal("expected empty-bundle refusal")
	}
	if !strings.Contains(err.Error(), "refusing to write an empty bundle") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestCertifiStore_AddToPEMFile(t *testing.T) {
	s, _, certs := certifiFileEnv(t)
	extra := extraExampleCert(t)
	SetDryRun(false)
	if err := s.Add(extra); err != nil {
		t.Fatal(err)
	}
	got, err := s.List(nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(certs)+len(extra) {
		t.Fatalf("len=%d want %d", len(got), len(certs)+len(extra))
	}
}

func TestCertifiStore_AddSkipsAlreadyPresent(t *testing.T) {
	s, path, _ := certifiFileEnv(t)
	extra := extraExampleCert(t)
	SetDryRun(false)
	if err := s.Add(extra); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	SetDryRunOutput(&buf)
	defer SetDryRunOutput(nil)
	if err := s.Add(extra); err != nil {
		t.Fatalf("second add: %v", err)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("second add rewrote the bundle")
	}
	if !strings.Contains(buf.String(), "already present") {
		t.Fatalf("second add should say already present, got %q", buf.String())
	}
}

func TestCertifiStore_AddDryRunAlreadyPresent(t *testing.T) {
	s, path, _ := certifiFileEnv(t)
	extra := extraExampleCert(t)
	SetDryRun(false)
	if err := s.Add(extra); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	SetDryRunOutput(&buf)
	SetDryRun(true)
	defer func() {
		SetDryRun(false)
		SetDryRunOutput(nil)
	}()
	if err := s.Add(extra); err != nil {
		t.Fatalf("dry-run add: %v", err)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("dry-run add mutated the bundle")
	}
	out := buf.String()
	if strings.Contains(out, "would add") {
		t.Fatalf("dry-run of an already-present cert should not say would add: %q", out)
	}
	if !strings.Contains(out, "already present") {
		t.Fatalf("dry-run missing already present: %q", out)
	}
}

func TestCertifiStore_DryRunDoesNotWrite(t *testing.T) {
	s, path, certs := certifiFileEnv(t)
	home := os.Getenv("HOME")
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	SetDryRun(true)
	defer SetDryRun(false)

	if err := s.Backup(); err != nil {
		t.Fatal(err)
	}
	if err := s.Add(extraExampleCert(t)); err != nil {
		t.Fatal(err)
	}
	keptCert := firstAllowlistedCert(t, certs)
	keep := allowlist.FromCertificates([]*x509.Certificate{keptCert})
	if err := s.Remove(keep); err != nil {
		t.Fatal(err)
	}
	if err := s.Restore(""); err == nil {
		t.Fatal("dry-run Restore with no backup should error")
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("dry-run mutated live PEM")
	}
	parent := primaryBackupParent(home)
	if _, err := os.Stat(filepath.Join(parent, certifiBackupDir)); err == nil {
		t.Fatal("dry-run created certifi backup directory")
	}
}

func TestCertifiStore_RestoreHonorsWhere(t *testing.T) {
	s, path, certs := certifiFileEnv(t)
	SetDryRun(false)
	if err := s.Backup(); err != nil {
		t.Fatal(err)
	}
	keptCert := firstAllowlistedCert(t, certs)
	keep := allowlist.FromCertificates([]*x509.Certificate{keptCert})
	if err := s.Remove(keep); err != nil {
		t.Fatal(err)
	}

	altDir := t.TempDir()
	alt := filepath.Join(altDir, certifiBackupFilename)
	if err := certutil.ToFile(alt, certs); err != nil {
		t.Fatal(err)
	}
	if err := s.Restore(altDir); err != nil {
		t.Fatal(err)
	}
	got, err := s.List(nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(certs) {
		t.Fatalf("len=%d want %d", len(got), len(certs))
	}
	_ = path
}

func TestCertifiStore_RestoreRejectsGarbageWhere(t *testing.T) {
	s, _, _ := certifiFileEnv(t)
	SetDryRun(false)
	garbage := filepath.Join(t.TempDir(), "not-a-pem")
	if err := os.WriteFile(garbage, []byte("not pem\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := s.Restore(garbage); err == nil {
		t.Fatal("expected garbage restore to fail")
	}
}

func TestCertifiStore_RestoreRefusesLeftoverAside(t *testing.T) {
	s, path, certs := certifiFileEnv(t)
	SetDryRun(false)
	if err := s.Backup(); err != nil {
		t.Fatal(err)
	}
	aside := path + ".restore-old"
	if err := os.WriteFile(aside, []byte("leftover\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(t.TempDir(), certifiBackupFilename)
	if err := certutil.ToFile(src, certs); err != nil {
		t.Fatal(err)
	}
	err := s.Restore(src)
	if err == nil {
		t.Fatal("expected leftover aside refusal")
	}
	if !strings.Contains(err.Error(), ".restore-old") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestCertifiStore_CertPathResolvesSymlink(t *testing.T) {
	_, path, _ := certifiFileEnv(t)
	link := filepath.Join(t.TempDir(), "cacert-link.pem")
	if err := os.Symlink(path, link); err != nil {
		t.Skipf("symlink not supported: %v", err)
	}
	linked := certifiStore{path: link}
	got, err := linked.certPath()
	if err != nil {
		t.Fatal(err)
	}
	want := mustEvalSymlinks(t, path)
	if got != want {
		t.Fatalf("got %s want %s", got, want)
	}
}

func TestCertifiStore_GetInfo(t *testing.T) {
	s, path, _ := certifiFileEnv(t)
	info := s.GetInfo()
	if info.Name != "certifi" {
		t.Fatalf("name=%q", info.Name)
	}
	want := mustEvalSymlinks(t, path)
	if info.Path != want {
		t.Fatalf("path=%q want %q", info.Path, want)
	}
	if info.Version != "" {
		t.Fatalf("version=%q, want empty", info.Version)
	}
}

func TestCertifiStore_FindCertPathUsesPythonWhere(t *testing.T) {
	certifiTestHome(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "cacert.pem")
	if err := os.WriteFile(path, []byte("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	refuseIfSystemCertifi(t, path)

	origWhere := certifiPythonWhere
	origFallback := certifiFallbackPaths
	certifiPythonWhere = func() string { return path }
	certifiFallbackPaths = nil
	t.Cleanup(func() {
		certifiPythonWhere = origWhere
		certifiFallbackPaths = origFallback
	})

	got, err := certifiStore{}.findCertPath()
	if err != nil {
		t.Fatal(err)
	}
	if got != path {
		t.Fatalf("got %s want %s", got, path)
	}
}

func TestCertifiStore_FindCertPathFallsBack(t *testing.T) {
	certifiTestHome(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "site-packages", "certifi", "cacert.pem")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	refuseIfSystemCertifi(t, path)

	origWhere := certifiPythonWhere
	origFallback := certifiFallbackPaths
	certifiPythonWhere = func() string { return "" }
	certifiFallbackPaths = []string{filepath.Join(dir, "site-packages", "certifi", "cacert.pem")}
	t.Cleanup(func() {
		certifiPythonWhere = origWhere
		certifiFallbackPaths = origFallback
	})

	got, err := certifiStore{}.findCertPath()
	if err != nil {
		t.Fatal(err)
	}
	if got != path {
		t.Fatalf("got %s want %s", got, path)
	}
}

func TestCertifiStore_StoreAtIgnoresDiscovery(t *testing.T) {
	s, path, _ := certifiFileEnv(t)
	origWhere := certifiPythonWhere
	certifiPythonWhere = func() string { return filepath.Join(t.TempDir(), "other.pem") }
	t.Cleanup(func() { certifiPythonWhere = origWhere })

	got, err := s.certPath()
	if err != nil {
		t.Fatal(err)
	}
	want := mustEvalSymlinks(t, path)
	if got != want {
		t.Fatalf("storeAt should ignore discovery, got %s want %s", got, want)
	}
}

func TestCertifiStore_BackupUniqueDirsSameSecond(t *testing.T) {
	s, _, _ := certifiFileEnv(t)
	SetDryRun(false)
	if err := s.Backup(); err != nil {
		t.Fatal(err)
	}
	if err := s.Backup(); err != nil {
		t.Fatal(err)
	}
	parent := filepath.Join(primaryBackupParent(os.Getenv("HOME")), certifiBackupDir)
	ents, err := os.ReadDir(parent)
	if err != nil {
		t.Fatal(err)
	}
	if len(ents) < 2 {
		t.Fatalf("want >=2 backup dirs, got %d", len(ents))
	}
}

func TestForAppWithFile_Certifi(t *testing.T) {
	_, path, _ := certifiFileEnv(t)
	st, err := ForAppWithFile("certifi", path)
	if err != nil {
		t.Fatal(err)
	}
	info := st.GetInfo()
	want := mustEvalSymlinks(t, path)
	if info.Path != want {
		t.Fatalf("path=%q want %q", info.Path, want)
	}
}

func TestCertifiStore_PythonWhereIgnoresCwdModule(t *testing.T) {
	if len(certifiPythonBins()) == 0 {
		t.Skip("no python interpreter")
	}
	dir := t.TempDir()
	marker := filepath.Join(dir, "cwd-certifi-imported")
	shadow := filepath.Join(dir, "certifi.py")
	// Shadow module that writes a marker at import time so a successful
	// empty/fallback result cannot hide that the cwd module ran.
	src := fmt.Sprintf("open(%q, 'w').write('imported')\ndef where():\n    raise SystemExit('cwd certifi imported')\n", marker)
	if err := os.WriteFile(shadow, []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	old, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(old) })

	got := lookupCertifiWhere()
	if _, err := os.Stat(marker); err == nil {
		t.Fatalf("cwd certifi.py was imported (marker %s exists)", marker)
	} else if !os.IsNotExist(err) {
		t.Fatalf("stat marker: %v", err)
	}
	// Either empty (no system certifi) or a real path — never the raised exit.
	if got != "" && !fileExistsForTest(got) {
		t.Fatalf("lookupCertifiWhere returned non-file %q (cwd module may have been imported)", got)
	}
}

func fileExistsForTest(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func certifiTwoBundles(t *testing.T) (pathA, pathB string) {
	t.Helper()
	certifiTestHome(t)
	certsA, err := certutil.FromFile(filepath.Join("..", "..", "testdata", "lots.crt"))
	if err != nil || len(certsA) < 2 {
		t.Fatalf("load lots.crt: len=%d err=%v", len(certsA), err)
	}
	certsB := extraExampleCert(t)
	dir := t.TempDir()
	pathA = filepath.Join(dir, "a", "cacert.pem")
	pathB = filepath.Join(dir, "b", "cacert.pem")
	for _, p := range []string{pathA, pathB} {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		refuseIfSystemCertifi(t, p)
	}
	if err := certutil.ToFile(pathA, certsA); err != nil {
		t.Fatal(err)
	}
	if err := certutil.ToFile(pathB, certsB); err != nil {
		t.Fatal(err)
	}
	return pathA, pathB
}

func assertNoCertifiRestoreWrite(t *testing.T, path string, before []byte) {
	t.Helper()
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatalf("target %s bytes changed", path)
	}
	for _, leftover := range []string{path + ".restore-tmp", path + ".restore-old"} {
		if _, err := os.Stat(leftover); !os.IsNotExist(err) {
			t.Fatalf("created %s: %v", leftover, err)
		}
	}
}

func TestCertifiStore_BackupRecordsSource(t *testing.T) {
	pathA, _ := certifiTwoBundles(t)
	s := certifiStore{path: pathA}
	SetDryRun(false)
	if err := s.Backup(); err != nil {
		t.Fatal(err)
	}
	latest, err := s.GetLatestBackup()
	if err != nil || latest == "" {
		t.Fatalf("latest backup: %q err=%v", latest, err)
	}
	got, err := readCertifiBackupSource(latest)
	if err != nil {
		t.Fatal(err)
	}
	if got != certifiCanonicalPath(pathA) {
		t.Fatalf("recorded source %q want %q", got, certifiCanonicalPath(pathA))
	}
}

func TestCertifiStore_RestoreCrossPathRefuseForceAndSamePath(t *testing.T) {
	pathA, pathB := certifiTwoBundles(t)
	sA := certifiStore{path: pathA}
	sB := certifiStore{path: pathB}
	SetDryRun(false)
	SetForceRestore(false)
	t.Cleanup(func() {
		SetDryRun(false)
		SetForceRestore(false)
	})

	if err := sA.Backup(); err != nil {
		t.Fatal(err)
	}
	if err := sB.Backup(); err != nil {
		t.Fatal(err)
	}
	backupA, err := sA.GetLatestBackup()
	if err != nil || backupA == "" {
		t.Fatalf("latest A: %q err=%v", backupA, err)
	}
	backupB, err := sB.GetLatestBackup()
	if err != nil || backupB == "" {
		t.Fatalf("latest B: %q err=%v", backupB, err)
	}
	if backupA == backupB {
		t.Fatal("GetLatestBackup should return the backup recorded for each store path")
	}

	beforeB, err := os.ReadFile(pathB)
	if err != nil {
		t.Fatal(err)
	}

	for _, dry := range []bool{false, true} {
		t.Run(fmt.Sprintf("refuse dry=%v", dry), func(t *testing.T) {
			SetDryRun(dry)
			SetForceRestore(false)
			err := sB.Restore(backupA)
			if err == nil {
				t.Fatal("expected cross-path restore to refuse")
			}
			if !strings.Contains(err.Error(), "refusing restore") {
				t.Fatalf("expected refusing restore, got %v", err)
			}
			if !strings.Contains(err.Error(), "--force") {
				t.Fatalf("error should mention --force: %v", err)
			}
			assertNoCertifiRestoreWrite(t, pathB, beforeB)
		})
	}

	SetDryRun(false)
	SetForceRestore(false)

	originalA, err := os.ReadFile(filepath.Join(backupA, certifiBackupFilename))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pathA, []byte("MUTATED-CERTIFI\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := sA.Restore(""); err != nil {
		t.Fatalf("same-path restore: %v", err)
	}
	gotA, err := os.ReadFile(pathA)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotA, originalA) {
		t.Fatal("same-path restore did not restore backup bytes")
	}

	SetForceRestore(true)
	if err := sB.Restore(backupA); err != nil {
		t.Fatalf("forced restore: %v", err)
	}
	gotB, err := os.ReadFile(pathB)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotB, originalA) {
		t.Fatal("forced restore did not copy backup into the other path")
	}
}
