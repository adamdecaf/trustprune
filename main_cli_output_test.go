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
	"crypto/x509"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"github.com/adamdecaf/trustprune/pkg/allowlist"
	"github.com/adamdecaf/trustprune/pkg/certutil"
	"github.com/adamdecaf/trustprune/pkg/store"
)

func TestCLIOutputPolish(t *testing.T) {
	bin := cliBinary(t)
	home := t.TempDir()

	bundle := filepath.Join(t.TempDir(), "cacert.pem")
	src, err := os.ReadFile(filepath.Join("testdata", "lots.crt"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bundle, src, 0o644); err != nil {
		t.Fatal(err)
	}

	t.Run("help exits 0", func(t *testing.T) {
		for _, args := range [][]string{
			{"-h"},
			{"list", "-h"},
			{"list", "--help"},
			{"backup", "-help"},
			{"bad-arg", "-h"},
			{"help"},
		} {
			res := runCLI(t, bin, home, args...)
			if res.code != 0 {
				t.Fatalf("%v code=%d stdout=%s stderr=%s", args, res.code, res.stdout, res.stderr)
			}
		}
		bare := runCLI(t, bin, home)
		if bare.code != 2 || bare.stdout != "" || !strings.Contains(bare.stderr, "Usage: trustprune <command> [flags]") {
			t.Fatalf("bare code=%d stdout=%q stderr=%q", bare.code, bare.stdout, bare.stderr)
		}
		res := runCLI(t, bin, home, "bad-arg")
		if res.code == 0 {
			t.Fatalf("unknown command exited 0: stdout=%s stderr=%s", res.stdout, res.stderr)
		}
	})

	t.Run("list platform os name", func(t *testing.T) {
		// --store with the platform OS name is a usage error before any
		// certificate read, so this checks the runtime.GOOS alias without
		// listing the host store.
		storePath := filepath.Join(home, "nope")
		res := runCLI(t, bin, home, "list", "-app", runtime.GOOS, "-store", storePath)
		if res.code != 2 {
			t.Fatalf("code=%d stdout=%s stderr=%s", res.code, res.stdout, res.stderr)
		}
		want := "--store with --app " + runtime.GOOS + " is only supported for java (keystore override), certifi (cacert.pem override) and poppler (nss db override)"
		assertUsageError(t, res, want)
		if strings.Contains(res.stdout+res.stderr, "unknown app") {
			t.Fatalf("stdout=%q stderr=%q", res.stdout, res.stderr)
		}
		if _, err := os.Stat(storePath); !os.IsNotExist(err) {
			t.Fatalf("store path created: %v", err)
		}
	})

	t.Run("missing store has ERROR prefix", func(t *testing.T) {
		missing := filepath.Join(home, "missing.pem")
		res := runCLI(t, bin, home, "list", "-app", "certifi", "-store", missing, "-count")
		if res.code == 0 {
			t.Fatal("expected non-zero exit")
		}
		if res.stdout != "" {
			t.Fatalf("stdout=%q, want empty", res.stdout)
		}
		if !strings.HasPrefix(strings.TrimSpace(res.stderr), "ERROR:") || !strings.Contains(res.stderr, "not found") {
			t.Fatalf("stdout=%q stderr=%q", res.stdout, res.stderr)
		}
	})

	t.Run("backup and restore print paths", func(t *testing.T) {
		res := runCLI(t, bin, home, "backup", "-app", "certifi", "-store", bundle)
		if res.code != 0 {
			t.Fatalf("backup code=%d stdout=%s stderr=%s", res.code, res.stdout, res.stderr)
		}
		latest := soleCertifiBackup(t, home)
		if strings.TrimSpace(res.stdout) != latest {
			t.Fatalf("backup stdout %q", res.stdout)
		}

		if err := os.WriteFile(bundle, []byte("MUTATED\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		res = runCLI(t, bin, home, "restore", "-app", "certifi", "-store", bundle)
		if res.code != 0 {
			t.Fatalf("restore code=%d stdout=%s stderr=%s", res.code, res.stdout, res.stderr)
		}
		info := store.CertifiStoreAt(bundle).GetInfo()
		if info == nil || info.Path == "" {
			t.Fatalf("info %#v", info)
		}
		if res.stdout != "" {
			t.Fatalf("restore stdout %q", res.stdout)
		}

		res = runCLI(t, bin, home, "backup", "-app", "certifi", "-store", bundle, "-dry-run")
		if res.code != 0 || !strings.Contains(res.stdout, "dry-run: no changes made") || strings.Contains(res.stdout, "Backup completed successfully") {
			t.Fatalf("dry-run code=%d stdout=%s stderr=%s", res.code, res.stdout, res.stderr)
		}
	})
}

func TestCLIAllowlistDryRunDefaultAndVerbose(t *testing.T) {
	bin := cliBinary(t)
	home := t.TempDir()

	help := runCLI(t, bin, home, "allowlist", "--help")
	if help.code != 0 {
		t.Fatalf("help code=%d stdout=%s stderr=%s", help.code, help.stdout, help.stderr)
	}
	helpBody := help.stdout + help.stderr
	if !strings.Contains(helpBody, "--verbose") || !strings.Contains(helpBody, "per-certificate remove and keep details") {
		t.Fatalf("allowlist help missing -v/--verbose dry-run usage:\n%s", helpBody)
	}
	if !strings.Contains(helpBody, "unmatched") {
		t.Fatalf("allowlist help missing unmatched dry-run usage:\n%s", helpBody)
	}
	if !strings.Contains(helpBody, "--format") || !strings.Contains(helpBody, "json") {
		t.Fatalf("allowlist help missing --format json:\n%s", helpBody)
	}
	if !strings.Contains(helpBody, "--drop-p256-ca") || !strings.Contains(helpBody, "--strict") || !strings.Contains(helpBody, "ECDSA P-256") {
		t.Fatalf("allowlist help missing --drop-p256-ca / --strict:\n%s", helpBody)
	}
	if !strings.Contains(helpBody, "--drop-rsa2048-ca") || !strings.Contains(helpBody, "--strict-keys") || !strings.Contains(helpBody, "RSA-2048") || !strings.Contains(helpBody, "not a Chrome requirement") {
		t.Fatalf("allowlist help missing --drop-rsa2048-ca / --strict-keys:\n%s", helpBody)
	}

	bundle := filepath.Join(t.TempDir(), "cacert.pem")
	src, err := os.ReadFile(filepath.Join("testdata", "lots.crt"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bundle, src, 0o644); err != nil {
		t.Fatal(err)
	}
	backup := runCLI(t, bin, home, "backup", "-app", "certifi", "-store", bundle)
	if backup.code != 0 {
		t.Fatalf("backup code=%d stdout=%s stderr=%s", backup.code, backup.stdout, backup.stderr)
	}

	certs, err := certutil.FromFile(bundle)
	if err != nil || len(certs) < 2 {
		t.Fatalf("bundle certs: %d %v", len(certs), err)
	}
	keptCert := firstAllowlistedCert(t, certs)
	keep := allowlist.FromCertificates([]*x509.Certificate{keptCert})
	var keptN, removedN int
	var keptLine, removeDetail string
	var removedCerts []*x509.Certificate
	for _, c := range certs {
		line := fmt.Sprintf("%s (SHA256 %s)", certutil.StringifyPKIXName(c.Subject), certutil.GetHexSHA256Fingerprint(*c))
		if keep.Matches(c) {
			keptN++
			if keptLine == "" {
				keptLine = line
			}
			continue
		}
		removedN++
		removedCerts = append(removedCerts, c)
		if removeDetail == "" {
			removeDetail = "remove " + line + store.RemoveReasonSuffix(c, keep)
		}
	}
	if keptN == 0 || removedN == 0 || keptLine == "" || removeDetail == "" {
		t.Fatalf("kept=%d removed=%d", keptN, removedN)
	}
	alPath := filepath.Join(t.TempDir(), "allowlist.yaml")
	fp := certutil.GetHexSHA256Fingerprint(*keptCert)
	if err := os.WriteFile(alPath, []byte("fingerprints:\n  - \""+fp+"\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	blocked, sources := store.AllowlistedButBlocked(keep, removedCerts)
	closing := "dry-run: no changes made\n" + store.AllowlistDryRunSummaryLine(keptN, removedN, 0, blocked, sources) + "\n"

	before := readTestFile(t, bundle)
	def := runCLI(t, bin, home, "allowlist", "-app", "certifi", "-store", bundle, "-file", alPath, "-dry-run")
	if def.code != 0 {
		t.Fatalf("default dry-run code=%d stdout=%s stderr=%s", def.code, def.stdout, def.stderr)
	}
	if !strings.HasSuffix(def.stdout, closing) {
		t.Fatalf("default stdout does not end with %q\n%s", closing, def.stdout)
	}
	keptTable := store.FormatKeptTable([]*x509.Certificate{keptCert})
	if !strings.Contains(def.stdout, "dry-run: would remove certificates from certifi at ") || !strings.Contains(def.stdout, "Kept:\n"+keptTable) {
		t.Fatalf("default plan missing kept table:\n%s", def.stdout)
	}
	if strings.Contains(def.stdout, keptLine) {
		t.Fatalf("default plan still used unaligned kept lines:\n%s", def.stdout)
	}
	if strings.Contains(def.stdout, "\n  remove ") {
		t.Fatalf("default plan included remove details:\n%s", def.stdout)
	}
	if strings.Contains(def.stdout, "Allowlist completed successfully") {
		t.Fatalf("dry-run printed a success line:\n%s", def.stdout)
	}
	assertSameBytes(t, bundle, before)

	verb := runCLI(t, bin, home, "allowlist", "-app", "certifi", "-store", bundle, "-file", alPath, "-dry-run", "-v")
	if verb.code != 0 {
		t.Fatalf("verbose dry-run code=%d stdout=%s stderr=%s", verb.code, verb.stdout, verb.stderr)
	}
	if !strings.HasSuffix(verb.stdout, closing) {
		t.Fatalf("verbose stdout does not end with %q\n%s", closing, verb.stdout)
	}
	if !strings.Contains(verb.stdout, "ACTION  SUBJECT") || !strings.Contains(verb.stdout, "SHA256") || !strings.Contains(verb.stdout, "REASON") {
		t.Fatalf("verbose plan missing ACTION SUBJECT SHA256 REASON table:\n%s", verb.stdout)
	}
	if strings.Contains(verb.stdout, "Kept:\n") || strings.Contains(verb.stdout, "\n  remove ") {
		t.Fatalf("verbose plan still uses the separate Kept table or free-text remove lines:\n%s", verb.stdout)
	}
	if !hasActionRow(verb.stdout, "remove") || !hasActionRow(verb.stdout, "keep") {
		t.Fatalf("verbose plan should have keep and remove rows:\n%s", verb.stdout)
	}

	long := runCLI(t, bin, home, "allowlist", "-app", "certifi", "-store", bundle, "-file", alPath, "--dry-run", "--v")
	if long.code != 0 {
		t.Fatalf("--v code=%d stdout=%s stderr=%s", long.code, long.stdout, long.stderr)
	}
	if long.stdout != verb.stdout {
		t.Fatalf("-v and --v stdout differ\n-v:\n%s\n--v:\n%s", verb.stdout, long.stdout)
	}
	assertSameBytes(t, bundle, before)
}

func TestCLIAllowlistCountAndSummary(t *testing.T) {
	bin := cliBinary(t)
	home := t.TempDir()

	help := runCLI(t, bin, home, "allowlist", "--help")
	if help.code != 0 {
		t.Fatalf("help code=%d stdout=%s stderr=%s", help.code, help.stdout, help.stderr)
	}
	if !strings.Contains(help.stdout+help.stderr, "print only the number of certificates removed or untrusted") {
		t.Fatalf("allowlist help missing --count:\n%s%s", help.stdout, help.stderr)
	}

	bundle := filepath.Join(t.TempDir(), "cacert.pem")
	src, err := os.ReadFile(filepath.Join("testdata", "lots.crt"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bundle, src, 0o644); err != nil {
		t.Fatal(err)
	}
	certs, err := certutil.FromFile(bundle)
	if err != nil || len(certs) < 2 {
		t.Fatalf("bundle certs: %d %v", len(certs), err)
	}
	var keep *x509.Certificate
	for _, c := range certs {
		if c == nil {
			continue
		}
		fp := certutil.GetHexSHA256Fingerprint(*c)
		if (allowlist.Allowlist{Fingerprints: []string{fp}}).Matches(c) {
			keep = c
			break
		}
	}
	if keep == nil {
		t.Fatal("no certificate matches its own fingerprint")
	}
	keepFP := certutil.GetHexSHA256Fingerprint(*keep)
	stale1 := strings.Repeat("ab", 32)
	stale2 := strings.Repeat("cd", 32)
	al := allowlist.Allowlist{
		Fingerprints: []string{keepFP, stale1, stale1, stale2},
		Countries:    []string{"ZZ"},
	}
	keptN, removedN := 0, 0
	for _, c := range certs {
		if al.Matches(c) {
			keptN++
			continue
		}
		removedN++
	}
	if keptN == 0 || removedN == 0 {
		t.Fatalf("kept=%d removed=%d", keptN, removedN)
	}
	alPath := filepath.Join(t.TempDir(), "allowlist.yaml")
	if err := al.ToFile(alPath); err != nil {
		t.Fatal(err)
	}

	noBackup := runCLI(t, bin, home, "allowlist", "-app", "certifi", "-store", bundle, "-file", alPath, "--count")
	if noBackup.code != 1 || !strings.Contains(noBackup.stderr, "ERROR:") || strings.TrimSpace(noBackup.stdout) == fmt.Sprintf("%d", removedN) || strings.Contains(noBackup.stdout, "ERROR:") {
		t.Fatalf("count without backup code=%d stdout=%s stderr=%s", noBackup.code, noBackup.stdout, noBackup.stderr)
	}

	backup := runCLI(t, bin, home, "backup", "-app", "certifi", "-store", bundle)
	if backup.code != 0 {
		t.Fatalf("backup code=%d stdout=%s stderr=%s", backup.code, backup.stdout, backup.stderr)
	}
	before := readTestFile(t, bundle)

	dryCount := runCLI(t, bin, home, "allowlist", "-app", "certifi", "-store", bundle, "-file", alPath, "--dry-run", "--count", "-v")
	if dryCount.code != 0 || dryCount.stdout != fmt.Sprintf("%d\n", removedN) {
		t.Fatalf("dry-run count code=%d stdout=%q stderr=%s", dryCount.code, dryCount.stdout, dryCount.stderr)
	}
	assertSameBytes(t, bundle, before)

	dry := runCLI(t, bin, home, "allowlist", "-app", "certifi", "-store", bundle, "-file", alPath, "--dry-run")
	if dry.code != 0 {
		t.Fatalf("dry-run code=%d stdout=%s stderr=%s", dry.code, dry.stdout, dry.stderr)
	}
	unmatched := "Unmatched allowlist entries:\n  " + stale1 + "\n  " + stale2 + "\n"
	var removedCerts []*x509.Certificate
	for _, c := range certs {
		if c != nil && !al.Matches(c) {
			removedCerts = append(removedCerts, c)
		}
	}
	blocked, sources := store.AllowlistedButBlocked(al, removedCerts)
	closing := "dry-run: no changes made\n" + store.AllowlistDryRunSummaryLine(keptN, removedN, 2, blocked, sources) + "\n"
	if strings.Contains(dry.stdout, "Unmatched allowlist entries:") || !strings.HasSuffix(dry.stdout, closing) || strings.Contains(dry.stdout, "Allowlist completed successfully") {
		t.Fatalf("dry-run stdout:\n%s", dry.stdout)
	}
	assertSameBytes(t, bundle, before)

	verb := runCLI(t, bin, home, "allowlist", "-app", "certifi", "-store", bundle, "-file", alPath, "--dry-run", "-v")
	if verb.code != 0 {
		t.Fatalf("verbose dry-run code=%d stdout=%s stderr=%s", verb.code, verb.stdout, verb.stderr)
	}
	if strings.Count(verb.stdout, unmatched) != 1 || !strings.HasSuffix(verb.stdout, closing) {
		t.Fatalf("verbose dry-run stdout:\n%s", verb.stdout)
	}
	assertSameBytes(t, bundle, before)

	real := runCLI(t, bin, home, "allowlist", "-app", "certifi", "-store", bundle, "-file", alPath)
	want := store.AllowlistSummaryLine(removedN, keptN, 2, blocked, sources) + "\n"
	if real.code != 0 || real.stdout != want {
		t.Fatalf("real code=%d stdout:\n%s\nwant:\n%s\nstderr=%s", real.code, real.stdout, want, real.stderr)
	}
	if strings.Contains(real.stdout, "Unmatched allowlist entries:") {
		t.Fatalf("real run listed unmatched fingerprints without -v:\n%s", real.stdout)
	}

	countHome := t.TempDir()
	countBundle := filepath.Join(t.TempDir(), "cacert.pem")
	if err := os.WriteFile(countBundle, src, 0o644); err != nil {
		t.Fatal(err)
	}
	backup = runCLI(t, bin, countHome, "backup", "-app", "certifi", "-store", countBundle)
	if backup.code != 0 {
		t.Fatalf("backup code=%d stdout=%s stderr=%s", backup.code, backup.stdout, backup.stderr)
	}
	counted := runCLI(t, bin, countHome, "allowlist", "-app", "certifi", "-store", countBundle, "-file", alPath, "--count")
	if counted.code != 0 || counted.stdout != fmt.Sprintf("%d\n", removedN) {
		t.Fatalf("count code=%d stdout=%q stderr=%s", counted.code, counted.stdout, counted.stderr)
	}
	listed := runCLI(t, bin, countHome, "list", "-app", "certifi", "-store", countBundle, "--count")
	if listed.code != 0 || listed.stdout != fmt.Sprintf("%d\n", keptN) {
		t.Fatalf("list --count code=%d stdout=%q stderr=%s", listed.code, listed.stdout, listed.stderr)
	}
}

func soleCertifiBackup(t *testing.T, home string) string {
	t.Helper()
	root := filepath.Join(home, ".trustprune", "certifi")
	if runtime.GOOS == "darwin" {
		root = filepath.Join(home, "Library", "trustprune", "certifi")
	}
	ents, err := os.ReadDir(root)
	if err != nil {
		t.Fatalf("backup dir %s: %v", root, err)
	}
	var dirs []string
	for _, ent := range ents {
		if ent.IsDir() {
			dirs = append(dirs, filepath.Join(root, ent.Name()))
		}
	}
	if len(dirs) != 1 {
		t.Fatalf("certifi backups under %s: %v", root, dirs)
	}
	return dirs[0]
}

func TestCLIAllowlistFormatJSONAndUnknown(t *testing.T) {
	bin := cliBinary(t)
	home := t.TempDir()

	unknown := runCLI(t, bin, home, "allowlist", "--file", "allowlist.yaml", "--format", "nope")
	assertUsageError(t, unknown, `unknown format "nope" (formats: json, table)`)

	unknown = runCLI(t, bin, home, "allowlist", "--file", "allowlist.yaml", "--format", "text")
	assertUsageError(t, unknown, `unknown format "text" (formats: json, table)`)

	bundle := filepath.Join(t.TempDir(), "cacert.pem")
	src, err := os.ReadFile(filepath.Join("testdata", "lots.crt"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bundle, src, 0o644); err != nil {
		t.Fatal(err)
	}
	backup := runCLI(t, bin, home, "backup", "-app", "certifi", "-store", bundle)
	if backup.code != 0 {
		t.Fatalf("backup code=%d stdout=%s stderr=%s", backup.code, backup.stdout, backup.stderr)
	}
	certs, err := certutil.FromFile(bundle)
	if err != nil || len(certs) < 2 {
		t.Fatalf("bundle certs: %d %v", len(certs), err)
	}
	keptCert := firstAllowlistedCert(t, certs)
	fp := certutil.GetHexSHA256Fingerprint(*keptCert)
	alPath := filepath.Join(t.TempDir(), "allowlist.yaml")
	if err := os.WriteFile(alPath, []byte("fingerprints:\n  - \""+fp+"\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	dry := runCLI(t, bin, home, "allowlist", "-app", "certifi", "-store", bundle, "-file", alPath, "-dry-run", "--format", "JSON", "-v")
	if dry.code != 0 {
		t.Fatalf("dry-run json code=%d stdout=%s stderr=%s", dry.code, dry.stdout, dry.stderr)
	}
	if strings.Contains(dry.stdout, "Kept:") || strings.Contains(dry.stdout, "Allowlist completed successfully") {
		t.Fatalf("dry-run json included text plan:\n%s", dry.stdout)
	}
	var plan map[string]any
	if err := json.Unmarshal([]byte(dry.stdout), &plan); err != nil {
		t.Fatalf("dry-run json: %v\n%s", err, dry.stdout)
	}
	if plan["store"] != "certifi" || plan["dry_run"] != true {
		t.Fatalf("plan header %v", plan)
	}
	kept, ok := plan["kept"].([]any)
	removed, rok := plan["removed"].([]any)
	if !ok || !rok || len(kept) != 1 || len(removed) == 0 {
		t.Fatalf("kept/removed %v %v", plan["kept"], plan["removed"])
	}
	keptRow, _ := kept[0].(map[string]any)
	if keptRow["sha256"] != fp {
		t.Fatalf("kept row %v", keptRow)
	}
	before := readTestFile(t, bundle)
	counted := runCLI(t, bin, home, "allowlist", "-app", "certifi", "-store", bundle, "-file", alPath, "--dry-run", "--count", "--format", "json")
	if counted.code != 0 {
		t.Fatalf("count json code=%d stdout=%s stderr=%s", counted.code, counted.stdout, counted.stderr)
	}
	var count struct {
		Count int `json:"count"`
	}
	if err := json.Unmarshal([]byte(counted.stdout), &count); err != nil {
		t.Fatalf("count json: %v\n%s", err, counted.stdout)
	}
	if count.Count != len(removed) {
		t.Fatalf("count=%d want %d\n%s", count.Count, len(removed), counted.stdout)
	}
	assertSameBytes(t, bundle, before)
}

func TestCLIAllowlistRejectsMalformedFingerprints(t *testing.T) {
	bin := cliBinary(t)
	home := t.TempDir()
	bundle := filepath.Join(t.TempDir(), "cacert.pem")
	src, err := os.ReadFile(filepath.Join("testdata", "example.crt"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bundle, src, 0o644); err != nil {
		t.Fatal(err)
	}

	valid := "05a6db389391df92e0be93fdfa4db1e3cf53903918b8d9d85a9c396cb55df030"
	sha1 := strings.Repeat("ab", 20)

	t.Run("typo", func(t *testing.T) {
		alPath := filepath.Join(t.TempDir(), "al.yaml")
		body := "fingerprints:\n  - \"" + valid + "\"\n  - \"" + valid + "\"\n  - \"abc\"\n"
		if err := os.WriteFile(alPath, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		res := runCLI(t, bin, home, "allowlist", "--file", alPath, "--dry-run", "--app", "certifi", "--store", bundle)
		if res.code != 1 {
			t.Fatalf("code=%d stdout=%s stderr=%s", res.code, res.stdout, res.stderr)
		}
		want := "ERROR: " + alPath + `: fingerprints[2] "abc": want 64 hex digits (SHA-256)`
		if !strings.Contains(res.stdout, want) && !strings.Contains(res.stderr, want) {
			t.Fatalf("missing %q\nstdout=%s\nstderr=%s", want, res.stdout, res.stderr)
		}
		if strings.Contains(res.stdout+res.stderr, "unmatched") {
			t.Fatalf("malformed entry reported as unmatched:\n%s%s", res.stdout, res.stderr)
		}
	})

	t.Run("sha1", func(t *testing.T) {
		alPath := filepath.Join(t.TempDir(), "al.yaml")
		body := "fingerprints:\n  - " + sha1 + "\n"
		if err := os.WriteFile(alPath, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		res := runCLI(t, bin, home, "allowlist", "--file", alPath, "--dry-run", "--app", "certifi", "--store", bundle)
		if res.code != 1 {
			t.Fatalf("code=%d stdout=%s stderr=%s", res.code, res.stdout, res.stderr)
		}
		want := "ERROR: " + alPath + ": fingerprints[0] \"" + sha1 + "\": want 64 hex digits (SHA-256); looks like SHA-1"
		if !strings.Contains(res.stdout, want) && !strings.Contains(res.stderr, want) {
			t.Fatalf("missing %q\nstdout=%s\nstderr=%s", want, res.stdout, res.stderr)
		}
	})
}

// hasActionRow reports whether out has a table row whose first column is action.
func hasActionRow(out, action string) bool {
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, action+" ") || line == action {
			return true
		}
	}
	return false
}

// verbosePlanReason returns the REASON cell of the row in the verbose
// allowlist dry-run table (ACTION SUBJECT SHA256 REASON) whose ACTION starts
// with action and whose SUBJECT is subject. Columns are separated by two or
// more spaces, and the SUBJECT cap keeps a subject on one line without a
// run of two spaces. ok is false when there is no such row.
func verbosePlanReason(out, action, subject string) (reason string, ok bool) {
	sep := regexp.MustCompile(` {2,}`)
	for _, line := range strings.Split(out, "\n") {
		cells := sep.Split(strings.TrimRight(line, " "), -1)
		if len(cells) < 3 || cells[1] != subject {
			continue
		}
		if cells[0] != action && !strings.HasPrefix(cells[0], action+" ") {
			continue
		}
		if len(cells) >= 4 {
			return cells[3], true
		}
		return "", true
	}
	return "", false
}

// TestSuccessSentencesOnlyWithVerbose checks that on success backup prints
// only the backup path, restore prints nothing, and allowlist prints only
// its summary, while -v keeps the "completed successfully" sentences.
func TestSuccessSentencesOnlyWithVerbose(t *testing.T) {
	bin := cliBinary(t)
	home := t.TempDir()
	bundle := filepath.Join(t.TempDir(), "cacert.pem")
	src, err := os.ReadFile(filepath.Join("testdata", "lots.crt"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bundle, src, 0o644); err != nil {
		t.Fatal(err)
	}

	res := runCLI(t, bin, home, "backup", "--app", "certifi", "--store", bundle)
	latest := soleCertifiBackup(t, home)
	if res.code != 0 || res.stdout != latest+"\n" {
		t.Fatalf("backup code=%d stdout=%q want %q", res.code, res.stdout, latest+"\n")
	}
	res = runCLI(t, bin, home, "-v", "backup", "--app", "certifi", "--store", bundle)
	if res.code != 0 || !strings.HasPrefix(res.stdout, "Backup completed successfully: ") {
		t.Fatalf("backup -v code=%d stdout=%q", res.code, res.stdout)
	}

	if err := os.WriteFile(bundle, []byte("MUTATED\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	res = runCLI(t, bin, home, "restore", "--app", "certifi", "--store", bundle)
	if res.code != 0 || res.stdout != "" {
		t.Fatalf("restore code=%d stdout=%q want empty", res.code, res.stdout)
	}
	if err := os.WriteFile(bundle, []byte("MUTATED\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	res = runCLI(t, bin, home, "restore", "--app", "certifi", "--store", bundle, "-v")
	if res.code != 0 || !strings.HasPrefix(res.stdout, "Restore completed successfully") {
		t.Fatalf("restore -v code=%d stdout=%q", res.code, res.stdout)
	}

	certs, err := certutil.FromFile(bundle)
	if err != nil || len(certs) == 0 {
		t.Fatalf("read bundle: %v", err)
	}
	alPath := filepath.Join(t.TempDir(), "allowlist.yaml")
	var fps []string
	for _, c := range certs {
		fps = append(fps, certutil.GetHexSHA256Fingerprint(*c))
	}
	al := allowlist.Allowlist{Fingerprints: fps}
	if err := al.ToFile(alPath); err != nil {
		t.Fatal(err)
	}
	res = runCLI(t, bin, home, "allowlist", "--app", "certifi", "--store", bundle, "--file", alPath)
	if res.code != 0 || strings.Contains(res.stdout, "Allowlist completed successfully") || !strings.Contains(res.stdout, " kept") {
		t.Fatalf("allowlist code=%d stdout=%q stderr=%q", res.code, res.stdout, res.stderr)
	}
	if err := os.WriteFile(bundle, src, 0o644); err != nil {
		t.Fatal(err)
	}
	res = runCLI(t, bin, home, "allowlist", "--app", "certifi", "--store", bundle, "--file", alPath, "-v")
	if res.code != 0 || !strings.HasPrefix(res.stdout, "Allowlist completed successfully\n") {
		t.Fatalf("allowlist -v code=%d stdout=%q", res.code, res.stdout)
	}
}
