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

package cmd

import (
	"crypto/x509"
	"io"
	"os"
	"path/filepath"
	"sort"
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
	var got0 string
	for i := 0; i < 10; i++ {
		out := captureStdout(t, func() error {
			return BackupForAppWithFileOpts("certifi", bundle, opts)
		})
		if i == 0 {
			if b := trustpruneBackups(t, backups); len(b) == 1 {
				got0 = b[0]
			}
		}
		// Without -v a skip prints only the newest backup path, like a
		// plain backup prints only the path it wrote.
		if i > 0 && out != got0+"\n" {
			t.Fatalf("run %d output %q, want the newest backup path %q", i+1, out, got0)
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
	if err := store.RemoveBackupManifest(first[0]); err != nil {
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
	if err := store.RemoveBackupManifest(all[0]); err != nil {
		t.Fatal(err)
	}

	removedPaths := func(out, prefix string) []string {
		var paths []string
		for _, line := range strings.Split(out, "\n") {
			if p, ok := strings.CutPrefix(line, prefix); ok {
				paths = append(paths, p)
			}
		}
		sort.Strings(paths)
		return paths
	}

	// Skip path: --if-changed --keep 1 on an unchanged store keeps the newest
	// backup, so the preview and the real run remove the same two.
	store.SetDryRun(true)
	out := captureStdout(t, func() error {
		return BackupForAppWithFileOpts("certifi", bundle, BackupOptions{IfChanged: true, Keep: 1})
	})
	store.SetDryRun(false)
	preview := removedPaths(out, "dry-run: would remove old backup ")
	if !strings.Contains(out, "backup skipped") || len(preview) != 2 {
		t.Fatalf("dry-run output %q", out)
	}
	if got := trustpruneBackups(t, backups); len(got) != 4 {
		t.Fatalf("dry-run removed backups: %v", got)
	}
	out = captureStdout(t, func() error {
		return BackupForAppWithFileOpts("certifi", bundle, BackupOptions{IfChanged: true, Keep: 1})
	})
	if out != all[3]+"\n" {
		t.Fatalf("output %q, want only the newest backup path %q", out, all[3])
	}
	got := trustpruneBackups(t, backups)
	if len(got) != 2 || got[0] != all[0] || got[1] != all[3] {
		t.Fatalf("after --keep 1: %v (had %v)", got, all)
	}

	// New-backup path: a plain backup --keep 1 creates a backup, so the
	// preview counts it as the newest and lists the current newest too, the
	// same one the real run removes.
	store.SetDryRun(true)
	out = captureStdout(t, func() error {
		return BackupForAppWithFileOpts("certifi", bundle, BackupOptions{Keep: 1})
	})
	store.SetDryRun(false)
	preview = removedPaths(out, "dry-run: would remove old backup ")
	if len(preview) != 1 || preview[0] != all[3] {
		t.Fatalf("new-backup preview %v, want [%s]\n%s", preview, all[3], out)
	}
	out = captureStdout(t, func() error {
		return BackupForAppWithFileOpts("certifi", bundle, BackupOptions{Keep: 1})
	})
	created := strings.TrimSpace(out)
	if created == "" || strings.Contains(out, "Removed old backup") || strings.Count(out, "\n") != 1 {
		t.Fatalf("real run %q, want only the new backup path", out)
	}
	if _, err := os.Stat(preview[0]); !os.IsNotExist(err) {
		t.Fatalf("previewed removal %s still exists (err %v)", preview[0], err)
	}
	got = trustpruneBackups(t, backups)
	if len(got) != 2 || got[0] != all[0] || got[1] != created {
		t.Fatalf("after new backup --keep 1: %v (had %v)", got, all)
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

// afterBackupStore runs after() once the real Backup has finished, to stand
// in for another process acting between the copy and the manifest.
type afterBackupStore struct {
	store.Store
	after func()
}

func (s afterBackupStore) Backup() error {
	if err := s.Store.Backup(); err != nil {
		return err
	}
	s.after()
	return nil
}

func TestBackup_ManifestGoesOnTheCreatedBackup(t *testing.T) {
	bundle, backups := certifiBackupEnv(t)
	inner, err := store.ForAppWithStore("certifi", bundle)
	if err != nil {
		t.Fatal(err)
	}
	// Another run (another profile of the same app, or a clock step) leaves
	// a backup that sorts newer before this run writes its manifest.
	intruder := filepath.Join(backups, store.BackupDirPrefix+"20991231T235959Z")
	s := afterBackupStore{Store: inner, after: func() {
		if err := os.MkdirAll(intruder, 0o700); err != nil {
			t.Fatal(err)
		}
	}}
	captureStdout(t, func() error { return RunBackup(s, "certifi", BackupOptions{}) })

	created := onlyBackupExcept(t, backups, intruder)
	if created == "" || created == intruder {
		t.Fatalf("created %q", created)
	}
	if _, err := store.ReadBackupManifest(created); err != nil {
		t.Fatalf("created backup has no manifest: %v", err)
	}
	if _, err := store.ReadBackupManifest(intruder); !os.IsNotExist(err) {
		t.Fatalf("manifest stamped on the newer backup: %v", err)
	}
}

func TestBackup_NoManifestWhenStoreChangesDuringCopy(t *testing.T) {
	bundle, backups := certifiBackupEnv(t)
	inner, err := store.ForAppWithStore("certifi", bundle)
	if err != nil {
		t.Fatal(err)
	}
	certs, err := certutil.FromFile(bundle)
	if err != nil || len(certs) < 2 {
		t.Fatalf("bundle: %d %v", len(certs), err)
	}
	s := afterBackupStore{Store: inner, after: func() {
		if err := certutil.ToFile(bundle, certs[1:]); err != nil {
			t.Fatal(err)
		}
	}}
	var stderr string
	captureStdout(t, func() error {
		var err error
		stderr = captureStderr(t, func() { err = RunBackup(s, "certifi", BackupOptions{}) })
		return err
	})
	created := onlyBackupExcept(t, backups, "")
	if created == "" {
		t.Fatal("no backup created")
	}
	if _, err := store.ReadBackupManifest(created); err == nil {
		t.Fatal("manifest written although the store changed during the copy")
	}
	if !strings.Contains(stderr, "changed while it was being backed up") {
		t.Fatalf("stderr %q", stderr)
	}
	// The next --if-changed run must not treat that copy as current.
	out := captureStdout(t, func() error {
		return BackupForAppWithFileOpts("certifi", bundle, BackupOptions{IfChanged: true})
	})
	if strings.Contains(out, "skipped") {
		t.Fatalf("--if-changed skipped after an unstamped backup: %q", out)
	}
}

func captureStderr(t *testing.T, fn func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	orig := os.Stderr
	os.Stderr = w
	done := make(chan string)
	go func() {
		b, _ := io.ReadAll(r)
		done <- string(b)
	}()
	fn()
	_ = w.Close()
	os.Stderr = orig
	out := <-done
	_ = r.Close()
	return out
}

// onlyBackupExcept returns the single trustprune backup under dir other than
// except.
func onlyBackupExcept(t *testing.T, dir, except string) string {
	t.Helper()
	var got []string
	for _, p := range trustpruneBackups(t, dir) {
		if p != except {
			got = append(got, p)
		}
	}
	if len(got) != 1 {
		t.Fatalf("backups under %s: %v", dir, got)
	}
	return got[0]
}

// The copy captured a state the live store no longer has (a change that was
// copied and then reverted): the live store reads the same before and after,
// but the saved backup differs, so it gets no manifest.
func TestBackup_NoManifestWhenSavedCopyDiffers(t *testing.T) {
	bundle, backups := certifiBackupEnv(t)
	certs, err := certutil.FromFile(bundle)
	if err != nil || len(certs) < 2 {
		t.Fatalf("bundle: %d %v", len(certs), err)
	}
	store.SetAfterBackupHook(func(created string) {
		if err := certutil.ToFile(filepath.Join(created, "cacert.pem"), certs[1:]); err != nil {
			t.Fatal(err)
		}
	})
	t.Cleanup(func() { store.SetAfterBackupHook(nil) })
	var stderr string
	captureStdout(t, func() error {
		var err error
		stderr = captureStderr(t, func() { err = BackupForAppWithFile("certifi", bundle) })
		return err
	})
	created := onlyBackupExcept(t, backups, "")
	if _, err := store.ReadBackupManifest(created); err == nil {
		t.Fatal("manifest written for a copy that differs from the store it names")
	}
	if !strings.Contains(stderr, "saved copy differs") {
		t.Fatalf("stderr %q", stderr)
	}
	store.SetAfterBackupHook(nil)
	out := captureStdout(t, func() error {
		return BackupForAppWithFileOpts("certifi", bundle, BackupOptions{IfChanged: true})
	})
	if strings.Contains(out, "skipped") {
		t.Fatalf("--if-changed reused the differing copy: %q", out)
	}
}

// TestBackupStatusSentencesOnlyWithVerbose checks that backup --if-changed
// and backup --keep print only the backup path by default, and print the
// skip and removal sentences with -v.
func TestBackupStatusSentencesOnlyWithVerbose(t *testing.T) {
	bundle, backups := certifiBackupEnv(t)
	for i := 0; i < 3; i++ {
		captureStdout(t, func() error { return BackupForAppWithFile("certifi", bundle) })
	}
	all := trustpruneBackups(t, backups)
	if len(all) != 3 {
		t.Fatalf("backups %v", all)
	}

	out := captureStdout(t, func() error {
		return BackupForAppWithFileOpts("certifi", bundle, BackupOptions{IfChanged: true, Keep: 1})
	})
	if out != all[2]+"\n" {
		t.Fatalf("skip --keep output %q, want only the newest backup path %q", out, all[2])
	}
	if got := trustpruneBackups(t, backups); len(got) != 1 || got[0] != all[2] {
		t.Fatalf("after --keep 1: %v", got)
	}

	store.SetVerbose(true)
	defer store.SetVerbose(false)
	out = captureStdout(t, func() error {
		return BackupForAppWithFileOpts("certifi", bundle, BackupOptions{IfChanged: true})
	})
	if !strings.HasPrefix(out, "Backup skipped, certifi store unchanged since "+all[2]) {
		t.Fatalf("-v skip output %q", out)
	}

	for i := 0; i < 2; i++ {
		captureStdout(t, func() error { return BackupForAppWithFile("certifi", bundle) })
	}
	out = captureStdout(t, func() error {
		return BackupForAppWithFileOpts("certifi", bundle, BackupOptions{Keep: 1})
	})
	if !strings.Contains(out, "Removed old backup ") {
		t.Fatalf("-v --keep output %q, want removal sentences", out)
	}
	if got := trustpruneBackups(t, backups); len(got) != 1 {
		t.Fatalf("after -v --keep 1: %v", got)
	}
}

// TestAllowlistBackupOutputOnlyPathByDefault checks that the backup taken
// before allowlist prints only the backup path by default, prints nothing
// when the existing backup is reused, and prints the sentences with -v.
func TestAllowlistBackupOutputOnlyPathByDefault(t *testing.T) {
	bundle, backups := certifiBackupEnv(t)
	store.SetVerbose(false)
	t.Cleanup(func() { store.SetVerbose(false) })
	s, err := store.ForAppWithFile("certifi", bundle)
	if err != nil {
		t.Fatal(err)
	}
	target, ok := s.(allowlistTarget)
	if !ok {
		t.Fatalf("certifi store %T is not an allowlist target", s)
	}
	snapshot := func() string {
		var buf strings.Builder
		if _, _, _, err := ensureBackupSnapshot(target, "certifi", &buf); err != nil {
			t.Fatal(err)
		}
		return buf.String()
	}

	out := snapshot()
	all := trustpruneBackups(t, backups)
	if len(all) != 1 || out != all[0]+"\n" {
		t.Fatalf("default write output %q, want only the backup path %v", out, all)
	}
	if out := snapshot(); out != "" {
		t.Fatalf("default reuse output %q, want nothing", out)
	}

	store.SetVerbose(true)
	if out := snapshot(); !strings.HasPrefix(out, "Backup up to date, certifi store unchanged since "+all[0]) {
		t.Fatalf("-v reuse output %q", out)
	}
	// Change the store so the next snapshot writes a new backup.
	certs, err := certutil.FromFile(bundle)
	if err != nil {
		t.Fatal(err)
	}
	if err := certutil.ToFile(bundle, certs[:1]); err != nil {
		t.Fatal(err)
	}
	out = snapshot()
	all = trustpruneBackups(t, backups)
	if len(all) != 2 || out != "Backup written to "+all[1]+"\n" {
		t.Fatalf("-v write output %q, backups %v", out, all)
	}
}
