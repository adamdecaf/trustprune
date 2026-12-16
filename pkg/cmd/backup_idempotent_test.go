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
	"crypto/x509"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/adamdecaf/trustprune/pkg/allowlist"
	"github.com/adamdecaf/trustprune/pkg/certutil"
	"github.com/adamdecaf/trustprune/pkg/store"
)

// certifiBackupEnv points HOME at a temp dir and writes a certifi bundle.
// It returns the bundle and the certifi backup directory.
func certifiBackupEnv(t *testing.T) (bundle, backups string) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	store.SetDryRun(false)
	store.SetDryRunVerbose(false)
	store.SetAllowlistCountOnly(false)
	store.SetDryRunOutput(nil)
	SetAllowlistBackup(false)
	t.Cleanup(func() {
		store.SetDryRun(false)
		SetAllowlistBackup(false)
	})
	bundle = writeLotsBundle(t, filepath.Join(t.TempDir(), "cacert.pem"))
	return bundle, filepath.Join(store.BackupParentDir(home), "certifi")
}

// trustpruneBackups lists trustprune-backup-* directories under dir.
func trustpruneBackups(t *testing.T, dir string) []string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range ents {
		if e.IsDir() && strings.HasPrefix(e.Name(), store.BackupDirPrefix) {
			out = append(out, filepath.Join(dir, e.Name()))
		}
	}
	return out
}

func TestBackupIfChanged_RepeatedRunsLeaveOneBackup(t *testing.T) {
	bundle, backups := certifiBackupEnv(t)
	opts := BackupOptions{IfChanged: true}
	for i := 0; i < 10; i++ {
		out := captureStdout(t, func() error {
			return BackupForAppWithFileOpts("certifi", bundle, opts)
		})
		if i > 0 && !strings.Contains(out, "Backup skipped, certifi store unchanged since ") {
			t.Fatalf("run %d output %q", i+1, out)
		}
	}
	got := trustpruneBackups(t, backups)
	if len(got) != 1 {
		t.Fatalf("backups after 10 runs: %v", got)
	}
	m, err := store.ReadBackupManifest(got[0])
	if err != nil {
		t.Fatal(err)
	}
	if m.StoreType != "certifi" || m.StorePath != store.CanonicalStorePath(bundle) || m.CertCount == 0 || m.ToolVersion == "" {
		t.Fatalf("manifest %+v", m)
	}

	// Changing the store makes the next --if-changed run back up again.
	certs, err := certutil.FromFile(bundle)
	if err != nil || len(certs) < 2 {
		t.Fatalf("certs %d %v", len(certs), err)
	}
	if err := certutil.ToFile(bundle, certs[1:]); err != nil {
		t.Fatal(err)
	}
	captureStdout(t, func() error { return BackupForAppWithFileOpts("certifi", bundle, opts) })
	if got := trustpruneBackups(t, backups); len(got) != 2 {
		t.Fatalf("backups after a change: %v", got)
	}
}

func TestBackupIfChanged_LegacyBackupNeverMatches(t *testing.T) {
	bundle, backups := certifiBackupEnv(t)
	// A plain backup, then its manifest removed: it looks like an older
	// trustprune backup and must not satisfy --if-changed.
	captureStdout(t, func() error { return BackupForAppWithFile("certifi", bundle) })
	first := trustpruneBackups(t, backups)
	if len(first) != 1 {
		t.Fatalf("backups %v", first)
	}
	if err := os.Remove(filepath.Join(first[0], store.BackupManifestName)); err != nil {
		t.Fatal(err)
	}
	captureStdout(t, func() error {
		return BackupForAppWithFileOpts("certifi", bundle, BackupOptions{IfChanged: true})
	})
	if got := trustpruneBackups(t, backups); len(got) != 2 {
		t.Fatalf("backups %v", got)
	}
}

func TestBackupIfChanged_DryRun(t *testing.T) {
	bundle, backups := certifiBackupEnv(t)
	captureStdout(t, func() error { return BackupForAppWithFile("certifi", bundle) })
	store.SetDryRun(true)
	out := captureStdout(t, func() error {
		return BackupForAppWithFileOpts("certifi", bundle, BackupOptions{IfChanged: true})
	})
	if !strings.HasPrefix(out, "dry-run: backup skipped, certifi store unchanged since ") {
		t.Fatalf("output %q", out)
	}
	if got := trustpruneBackups(t, backups); len(got) != 1 {
		t.Fatalf("backups %v", got)
	}
}

func TestBackupKeep(t *testing.T) {
	bundle, backups := certifiBackupEnv(t)
	for i := 0; i < 4; i++ {
		captureStdout(t, func() error { return BackupForAppWithFile("certifi", bundle) })
	}
	foreign := filepath.Join(backups, "my-notes")
	if err := os.MkdirAll(foreign, 0o700); err != nil {
		t.Fatal(err)
	}
	all := trustpruneBackups(t, backups)
	if len(all) != 4 {
		t.Fatalf("backups %v", all)
	}
	// An older backup without a manifest is left alone.
	if err := os.Remove(filepath.Join(all[0], store.BackupManifestName)); err != nil {
		t.Fatal(err)
	}

	store.SetDryRun(true)
	out := captureStdout(t, func() error {
		return BackupForAppWithFileOpts("certifi", bundle, BackupOptions{Keep: 1})
	})
	store.SetDryRun(false)
	if strings.Count(out, "dry-run: would remove old backup ") != 2 {
		t.Fatalf("dry-run output %q", out)
	}
	if got := trustpruneBackups(t, backups); len(got) != 4 {
		t.Fatalf("dry-run removed backups: %v", got)
	}

	out = captureStdout(t, func() error {
		return BackupForAppWithFileOpts("certifi", bundle, BackupOptions{IfChanged: true, Keep: 1})
	})
	if !strings.Contains(out, "Backup skipped") || strings.Count(out, "Removed old backup ") != 2 {
		t.Fatalf("output %q", out)
	}
	got := trustpruneBackups(t, backups)
	if len(got) != 2 || got[0] != all[0] || got[1] != all[3] {
		t.Fatalf("after --keep 1: %v (had %v)", got, all)
	}
	if _, err := os.Stat(foreign); err != nil {
		t.Fatal("foreign directory removed")
	}
}

func keepAllAllowlist(t *testing.T, bundle string) string {
	t.Helper()
	certs, err := certutil.FromFile(bundle)
	if err != nil {
		t.Fatal(err)
	}
	al := allowlist.Allowlist{}
	for _, c := range certs {
		if c != nil {
			al.Fingerprints = append(al.Fingerprints, certutil.GetHexSHA256Fingerprint(*c))
		}
	}
	p := filepath.Join(t.TempDir(), "allowlist.yaml")
	if err := al.ToFile(p); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestAllowlistBackup_RepeatedRunsLeaveOneBackup(t *testing.T) {
	bundle, backups := certifiBackupEnv(t)
	// Keep the certificates the allowlist can keep, so the allowlist run
	// itself leaves the store unchanged.
	certs, err := certutil.FromFile(bundle)
	if err != nil {
		t.Fatal(err)
	}
	var keep []*x509.Certificate
	for _, c := range certs {
		if c != nil && (allowlist.Allowlist{Fingerprints: []string{certutil.GetHexSHA256Fingerprint(*c)}}).Matches(c) {
			keep = append(keep, c)
		}
	}
	if len(keep) == 0 {
		t.Fatal("no keepable certificates")
	}
	if err := certutil.ToFile(bundle, keep); err != nil {
		t.Fatal(err)
	}
	alPath := keepAllAllowlist(t, bundle)

	// Without --backup the existing rule stands: no backup, no change.
	if err := AllowlistForAppWithStore("certifi", bundle, alPath, allowlist.FetchOptions{}, nil); err == nil {
		t.Fatal("allowlist without a backup must refuse")
	}

	SetAllowlistBackup(true)
	for i := 0; i < 10; i++ {
		captureStdout(t, func() error {
			return AllowlistForAppWithStore("certifi", bundle, alPath, allowlist.FetchOptions{}, nil)
		})
	}
	if got := trustpruneBackups(t, backups); len(got) != 1 {
		t.Fatalf("backups after 10 allowlist --backup runs: %v", got)
	}
}

func TestAllowlistBackup_BacksUpBeforeChange(t *testing.T) {
	bundle, backups := certifiBackupEnv(t)
	before, err := os.ReadFile(bundle)
	if err != nil {
		t.Fatal(err)
	}
	certs, _ := certutil.FromFile(bundle)
	var keepFP string
	for _, c := range certs {
		if c != nil {
			fp := certutil.GetHexSHA256Fingerprint(*c)
			if (allowlist.Allowlist{Fingerprints: []string{fp}}).Matches(c) {
				keepFP = fp
				break
			}
		}
	}
	al := allowlist.Allowlist{Fingerprints: []string{keepFP}}
	alPath := filepath.Join(t.TempDir(), "allowlist.yaml")
	if err := al.ToFile(alPath); err != nil {
		t.Fatal(err)
	}

	SetAllowlistBackup(true)
	// Dry-run writes nothing, not even the backup.
	store.SetDryRun(true)
	captureStdout(t, func() error {
		return AllowlistForAppWithStore("certifi", bundle, alPath, allowlist.FetchOptions{}, nil)
	})
	store.SetDryRun(false)
	if got := trustpruneBackups(t, backups); len(got) != 0 {
		t.Fatalf("dry-run made a backup: %v", got)
	}

	captureStdout(t, func() error {
		return AllowlistForAppWithStore("certifi", bundle, alPath, allowlist.FetchOptions{}, nil)
	})
	got := trustpruneBackups(t, backups)
	if len(got) != 1 {
		t.Fatalf("backups %v", got)
	}
	saved, err := os.ReadFile(filepath.Join(got[0], "cacert.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if string(saved) != string(before) {
		t.Fatal("backup is not the store from before the allowlist")
	}
	// The allowlist changed the store, so the next run backs up that state
	// once and then stays put.
	for i := 0; i < 5; i++ {
		captureStdout(t, func() error {
			return AllowlistForAppWithStore("certifi", bundle, alPath, allowlist.FetchOptions{}, nil)
		})
	}
	if got := trustpruneBackups(t, backups); len(got) != 2 {
		t.Fatalf("backups after re-runs: %v", got)
	}
}
