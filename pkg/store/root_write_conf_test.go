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

package store

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/adamdecaf/trustprune/pkg/allowlist"
	"github.com/adamdecaf/trustprune/pkg/certutil"
)

// missingConfCases are configurations that enable no certificate under
// /usr/share/ca-certificates. write is nil when the file is missing.
var missingConfCases = []struct {
	name  string
	write []byte
}{
	{"missing", nil},
	{"empty", []byte{}},
	{"comments-only", []byte("# mozilla/Local.crt\n\n# mozilla/Example.crt\n")},
}

func setMissingConf(t *testing.T, root string, conf []byte) {
	t.Helper()
	p := filepath.Join(root, "etc", "ca-certificates.conf")
	if conf == nil {
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		return
	}
	writeRootFile(t, root, "etc/ca-certificates.conf", conf)
}

func keepLocalAllowlist(t *testing.T, local []byte) allowlist.Allowlist {
	t.Helper()
	certs, err := certutil.ParsePEM(local)
	if err != nil || len(certs) == 0 {
		t.Fatalf("parse local: %v", err)
	}
	return allowlist.Allowlist{Fingerprints: []string{certutil.GetHexSHA256Fingerprint(*certs[0])}}
}

func withLinuxRootErr(t *testing.T, root string, fn func(s Store) error) error {
	t.Helper()
	var err error
	withLinuxRoot(t, root, func(s Store) { err = fn(s) })
	return err
}

func TestOfflineRootWrite_MissingConfRefusesWrites(t *testing.T) {
	for _, tc := range missingConfCases {
		t.Run(tc.name, func(t *testing.T) {
			offlineHome(t)
			root, a, b := debianTestRoot(t)
			setMissingConf(t, root, tc.write)
			before := snapshotRootTree(t, root)
			al := keepLocalAllowlist(t, a)
			added, err := certutil.Decode(readTestdata(t, "lots.crt"))
			if err != nil || len(added) == 0 {
				t.Fatalf("lots.crt: %v", err)
			}

			ops := []struct {
				name string
				dry  bool
				run  func(s Store) error
			}{
				{"allowlist dry-run", true, func(s Store) error { return s.Remove(al) }},
				{"allowlist", false, func(s Store) error { return s.Remove(al) }},
				{"add dry-run", true, func(s Store) error { return s.Add(added[:1]) }},
				{"add", false, func(s Store) error { return s.Add(added[:1]) }},
			}
			for _, op := range ops {
				SetDryRun(op.dry)
				err := withLinuxRootErr(t, root, op.run)
				SetDryRun(false)
				if err == nil || !strings.Contains(err.Error(), "/etc/ca-certificates.conf") {
					t.Errorf("%s: err=%v, want refusal naming /etc/ca-certificates.conf", op.name, err)
				}
				if got := len(bundleCerts(t, root)); got != 2 {
					t.Errorf("%s: bundle has %d certs, want 2", op.name, got)
				}
			}
			after := snapshotRootTree(t, root)
			if len(after) != len(before) {
				t.Errorf("root entries changed: before %d after %d", len(before), len(after))
			}
			for p, v := range before {
				if after[p] != v {
					t.Errorf("%s changed after refused writes", p)
				}
			}
			_ = b
		})
	}
}

func TestOfflineRootWrite_MissingConfRestoreRefuses(t *testing.T) {
	for _, tc := range missingConfCases {
		t.Run(tc.name, func(t *testing.T) {
			offlineHome(t)
			root, a, _ := debianTestRoot(t)
			setMissingConf(t, root, tc.write)
			var backup string
			withLinuxRoot(t, root, func(s Store) {
				var err error
				backup, err = BackupWithPath(s)
				if err != nil {
					t.Fatal(err)
				}
			})
			// Wipe the bundle the way the old rebuild did, so restore is
			// asked to bring back a root whose bundle is already empty.
			writeRootFile(t, root, "etc/ssl/certs/ca-certificates.crt", nil)
			before := snapshotRootTree(t, root)
			for _, dry := range []bool{true, false} {
				SetDryRun(dry)
				err := withLinuxRootErr(t, root, func(s Store) error { return s.Restore(backup) })
				SetDryRun(false)
				if err == nil || !strings.Contains(err.Error(), "/etc/ca-certificates.conf") {
					t.Errorf("restore dry=%v: err=%v, want refusal naming /etc/ca-certificates.conf", dry, err)
				}
			}
			requireSameRootSnapshot(t, before, snapshotRootTree(t, root))
			_ = a
		})
	}
}

func TestOfflineRootWrite_MissingConfLocalOnlyBundleAllowed(t *testing.T) {
	offlineHome(t)
	root, a, _ := debianTestRoot(t)
	setMissingConf(t, root, nil)
	writeRootFile(t, root, "usr/local/share/ca-certificates/Local.crt", a)
	writeRootFile(t, root, "etc/ssl/certs/ca-certificates.crt", a)
	if err := withLinuxRootErr(t, root, func(s Store) error { return s.Remove(allowlist.Allowlist{}) }); err != nil {
		t.Fatalf("allowlist of a bundle holding only local certificates: %v", err)
	}
}

func TestOfflineRootWrite_MissingConfEmptyBundleAllowed(t *testing.T) {
	offlineHome(t)
	root, _, _ := debianTestRoot(t)
	setMissingConf(t, root, []byte{})
	writeRootFile(t, root, "etc/ssl/certs/ca-certificates.crt", nil)
	added, err := certutil.Decode(readTestdata(t, "lots.crt"))
	if err != nil || len(added) == 0 {
		t.Fatalf("lots.crt: %v", err)
	}
	if err := withLinuxRootErr(t, root, func(s Store) error { return s.Add(added[:1]) }); err != nil {
		t.Fatalf("add to an empty bundle with an empty conf: %v", err)
	}
	if got := len(bundleCerts(t, root)); got != 1 {
		t.Fatalf("bundle has %d certs after add, want 1", got)
	}
}

func TestOfflineRootWrite_ValidConfStillWorks(t *testing.T) {
	offlineHome(t)
	root, a, _ := debianTestRoot(t)
	al := keepLocalAllowlist(t, a)
	if err := withLinuxRootErr(t, root, func(s Store) error { return s.Remove(al) }); err != nil {
		t.Fatalf("allowlist with a valid conf: %v", err)
	}
	want, err := certutil.ParsePEM(a)
	if err != nil || len(want) == 0 {
		t.Fatalf("parse Local: %v", err)
	}
	got := bundleCerts(t, root)
	if len(got) != 1 || !bytes.Equal(got[0].Raw, want[0].Raw) {
		t.Fatalf("bundle after allowlist has %d certs, want only Local", len(got))
	}
}

func latestLinuxRootBackup(t *testing.T, root string) string {
	t.Helper()
	var backup string
	withLinuxRoot(t, root, func(s Store) {
		var err error
		backup, err = BackupWithPath(s)
		if err != nil {
			t.Fatal(err)
		}
	})
	return backup
}

func bundleCount(t *testing.T, root string) int {
	t.Helper()
	return len(bundleCerts(t, root))
}

func requireSymlinks(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("symlinks")
	}
}

// A configuration of only spaces and tabs is ignored by the rebuild, like
// an empty one.
func TestOfflineRootWrite_WhitespaceConfRefusesWrites(t *testing.T) {
	offlineHome(t)
	root, a, _ := debianTestRoot(t)
	setMissingConf(t, root, []byte("   \n\t\n \t\r\n"))
	al := keepLocalAllowlist(t, a)
	added, err := certutil.Decode(readTestdata(t, "lots.crt"))
	if err != nil || len(added) == 0 {
		t.Fatalf("lots.crt: %v", err)
	}
	for _, op := range []struct {
		name string
		run  func(s Store) error
	}{
		{"allowlist", func(s Store) error { return s.Remove(al) }},
		{"add", func(s Store) error { return s.Add(added[:1]) }},
	} {
		if err := withLinuxRootErr(t, root, op.run); err == nil || !strings.Contains(err.Error(), "/etc/ca-certificates.conf") {
			t.Errorf("%s: err=%v, want refusal naming /etc/ca-certificates.conf", op.name, err)
		}
		if got := bundleCount(t, root); got != 2 {
			t.Errorf("%s: bundle has %d certs, want 2", op.name, got)
		}
	}
}

// A configuration that lists only files that do not exist adds nothing in
// the rebuild, so the guards treat it like a configuration that enables
// nothing.
func TestOfflineRootWrite_ConfListingOnlyMissingFiles(t *testing.T) {
	offlineHome(t)
	root, a, _ := debianTestRoot(t)
	setMissingConf(t, root, []byte("mozilla/Gone.crt\nmozilla/AlsoGone.crt\n"))
	backup := latestLinuxRootBackup(t, root)
	al := keepLocalAllowlist(t, a)
	added, err := certutil.Decode(readTestdata(t, "lots.crt"))
	if err != nil || len(added) == 0 {
		t.Fatalf("lots.crt: %v", err)
	}
	for _, dry := range []bool{true, false} {
		for _, op := range []struct {
			name string
			run  func(s Store) error
		}{
			{"allowlist", func(s Store) error { return s.Remove(al) }},
			{"add", func(s Store) error { return s.Add(added[:1]) }},
			{"restore", func(s Store) error { return s.Restore(backup) }},
		} {
			SetDryRun(dry)
			err := withLinuxRootErr(t, root, op.run)
			SetDryRun(false)
			if err == nil || !strings.Contains(err.Error(), "/etc/ca-certificates.conf") {
				t.Errorf("%s dry=%v: err=%v, want refusal naming /etc/ca-certificates.conf", op.name, dry, err)
			}
			if got := bundleCount(t, root); got != 2 {
				t.Errorf("%s dry=%v: bundle has %d certs, want 2", op.name, dry, got)
			}
		}
	}

	// One listed file that exists is enough for the rebuild to keep it.
	setMissingConf(t, root, []byte("mozilla/Gone.crt\nmozilla/Local.crt\nmozilla/Example.crt\n"))
	if err := withLinuxRootErr(t, root, func(s Store) error { return s.Remove(al) }); err != nil {
		t.Fatalf("allowlist with a listed file that exists: %v", err)
	}
}

// A restore decides from the share tree in the backup, not the current
// one, which the restore replaces.
func TestOfflineRootWrite_ConfListingFileOnlyInBackup(t *testing.T) {
	offlineHome(t)
	root, _, _ := debianTestRoot(t)
	backup := latestLinuxRootBackup(t, root)
	for _, name := range []string{"Local.crt", "Example.crt"} {
		if err := os.Remove(filepath.Join(root, "usr/share/ca-certificates/mozilla", name)); err != nil {
			t.Fatal(err)
		}
	}
	if err := withLinuxRootErr(t, root, func(s Store) error { return s.Restore(backup) }); err != nil {
		t.Fatalf("restore of a backup whose listed files it restores: %v", err)
	}
	if got := bundleCount(t, root); got != 2 {
		t.Fatalf("bundle after restore has %d certs, want 2", got)
	}
}

// A backup whose share tree holds only symlinks to certificates elsewhere
// in the root still holds those certificates once restored.
func TestOfflineRootWrite_RestoreBackupShareSymlinks(t *testing.T) {
	requireSymlinks(t)
	offlineHome(t)
	root, a, b := debianTestRoot(t)
	writeRootFile(t, root, "opt/cas/Local.crt", a)
	writeRootFile(t, root, "opt/cas/Example.crt", b)
	for _, name := range []string{"Local.crt", "Example.crt"} {
		p := filepath.Join(root, "usr/share/ca-certificates/mozilla", name)
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("/opt/cas/"+name, p); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("/opt/cas/missing.crt", filepath.Join(root, "usr/share/ca-certificates/mozilla/Dangling.crt")); err != nil {
		t.Fatal(err)
	}
	setMissingConf(t, root, nil)
	backup := latestLinuxRootBackup(t, root)
	links, _ := filepath.Glob(filepath.Join(backup, "mozilla", "*.crt"))
	if len(links) != 3 {
		t.Fatalf("backup holds %d entries, want 3 symlinks", len(links))
	}
	// Empty the live share tree and bundle, so only the backup can show
	// that the restored links reach certificates.
	for _, name := range []string{"Local.crt", "Example.crt", "Dangling.crt"} {
		if err := os.Remove(filepath.Join(root, "usr/share/ca-certificates/mozilla", name)); err != nil {
			t.Fatal(err)
		}
	}
	writeRootFile(t, root, "etc/ssl/certs/ca-certificates.crt", nil)
	err := withLinuxRootErr(t, root, func(s Store) error { return s.Restore(backup) })
	if err == nil || !strings.Contains(err.Error(), "/etc/ca-certificates.conf") {
		t.Fatalf("restore: err=%v, want refusal naming /etc/ca-certificates.conf", err)
	}
}

func TestOfflineRootWrite_RestoreBackupDanglingShareSymlinkAllowed(t *testing.T) {
	requireSymlinks(t)
	offlineHome(t)
	root, _, _ := debianTestRoot(t)
	for _, name := range []string{"Local.crt", "Example.crt"} {
		if err := os.Remove(filepath.Join(root, "usr/share/ca-certificates/mozilla", name)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("/opt/cas/missing.crt", filepath.Join(root, "usr/share/ca-certificates/mozilla/Dangling.crt")); err != nil {
		t.Fatal(err)
	}
	lots := readTestdata(t, "lots.crt")
	writeRootFile(t, root, "usr/local/share/ca-certificates/lots.crt", lots)
	writeRootFile(t, root, "etc/ssl/certs/ca-certificates.crt", lots)
	setMissingConf(t, root, nil)
	backup := latestLinuxRootBackup(t, root)
	if err := withLinuxRootErr(t, root, func(s Store) error { return s.Restore(backup) }); err != nil {
		t.Fatalf("restore of a backup whose only share entry is a dangling symlink: %v", err)
	}
}

// A backup with an empty share tree, local certificates, and no
// configuration restores even when the current share tree holds a
// certificate, because the restore replaces that tree.
func TestOfflineRootWrite_RestoreIgnoresReplacedShareTree(t *testing.T) {
	offlineHome(t)
	root, a, _ := debianTestRoot(t)
	for _, name := range []string{"Local.crt", "Example.crt"} {
		if err := os.Remove(filepath.Join(root, "usr/share/ca-certificates/mozilla", name)); err != nil {
			t.Fatal(err)
		}
	}
	lots := readTestdata(t, "lots.crt")
	writeRootFile(t, root, "usr/local/share/ca-certificates/lots.crt", lots)
	writeRootFile(t, root, "etc/ssl/certs/ca-certificates.crt", lots)
	setMissingConf(t, root, nil)
	backup := latestLinuxRootBackup(t, root)
	writeRootFile(t, root, "usr/share/ca-certificates/mozilla/Local.crt", a)
	if err := withLinuxRootErr(t, root, func(s Store) error { return s.Restore(backup) }); err != nil {
		t.Fatalf("restore of a backup with an empty share tree: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "usr/share/ca-certificates/mozilla/Local.crt")); !os.IsNotExist(err) {
		t.Errorf("restore did not replace the share tree: %v", err)
	}
	want, _ := certutil.ParsePEM(lots)
	if got := bundleCount(t, root); got != len(want) {
		t.Errorf("bundle after restore has %d certs, want the %d local certificates", got, len(want))
	}
}

// symlinkRoot creates a symlink at guest inside root.
func symlinkRoot(t *testing.T, root, target, guest string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(guest))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, p); err != nil {
		t.Fatal(err)
	}
}

func removeShareCerts(t *testing.T, root string) {
	t.Helper()
	for _, name := range []string{"Local.crt", "Example.crt"} {
		if err := os.Remove(filepath.Join(root, "usr/share/ca-certificates/mozilla", name)); err != nil {
			t.Fatal(err)
		}
	}
}

func restoreErr(t *testing.T, root, backup string) error {
	t.Helper()
	return withLinuxRootErr(t, root, func(s Store) error { return s.Restore(backup) })
}

func refusedForConf(err error) bool {
	return err != nil && strings.Contains(err.Error(), "/etc/ca-certificates.conf")
}

// A link target with ".." after a directory symlink is resolved after the
// directory symlink is expanded, as the rebuild does: /opt/sources/../CA.crt
// with /opt/sources -> /opt/vendor/subdir names /opt/vendor/CA.crt.
func TestOfflineRootWrite_RestoreLinkDotDotAfterDirSymlink(t *testing.T) {
	requireSymlinks(t)
	for _, tc := range []struct {
		name   string
		target string
	}{
		{"absolute", "/opt/sources/../CA.crt"},
		{"relative", "../../../../opt/sources/../CA.crt"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// The real target exists and the lexical one does not: the
			// listed link selects a certificate, so restore proceeds.
			t.Run("real target exists", func(t *testing.T) {
				offlineHome(t)
				root, a, b := debianTestRoot(t)
				removeShareCerts(t, root)
				writeRootFile(t, root, "opt/vendor/CA.crt", a)
				writeRootFile(t, root, "usr/share/ca-certificates/mozilla/Example.crt", b)
				if err := os.MkdirAll(filepath.Join(root, "opt/vendor/subdir"), 0o755); err != nil {
					t.Fatal(err)
				}
				symlinkRoot(t, root, "/opt/vendor/subdir", "opt/sources")
				symlinkRoot(t, root, tc.target, "usr/share/ca-certificates/mozilla/Link.crt")
				setMissingConf(t, root, []byte("mozilla/Link.crt\n"))
				backup := latestLinuxRootBackup(t, root)
				if err := restoreErr(t, root, backup); err != nil {
					t.Fatalf("restore of a backup whose listed link reaches a certificate: %v", err)
				}
				want, _ := certutil.ParsePEM(a)
				if got := bundleCount(t, root); got != len(want) {
					t.Errorf("bundle after restore has %d certs, want %d", got, len(want))
				}
			})
			// The lexical target exists and the real one does not: the
			// listed link selects nothing, so restore refuses rather than
			// rebuild without the unlisted share certificate.
			t.Run("only lexical target exists", func(t *testing.T) {
				offlineHome(t)
				root, a, b := debianTestRoot(t)
				removeShareCerts(t, root)
				writeRootFile(t, root, "opt/CA.crt", a)
				writeRootFile(t, root, "usr/share/ca-certificates/mozilla/Example.crt", b)
				if err := os.MkdirAll(filepath.Join(root, "opt/vendor/subdir"), 0o755); err != nil {
					t.Fatal(err)
				}
				symlinkRoot(t, root, "/opt/vendor/subdir", "opt/sources")
				symlinkRoot(t, root, tc.target, "usr/share/ca-certificates/mozilla/Link.crt")
				setMissingConf(t, root, []byte("mozilla/Link.crt\n"))
				backup := latestLinuxRootBackup(t, root)
				before := snapshotRootTree(t, root)
				if err := restoreErr(t, root, backup); !refusedForConf(err) {
					t.Fatalf("restore: err=%v, want refusal naming /etc/ca-certificates.conf", err)
				}
				requireSameRootSnapshot(t, before, snapshotRootTree(t, root))
			})
		})
	}
}

// A backed-up directory symlink with an absolute target is followed inside
// the guest root, not on the host.
func TestOfflineRootWrite_RestoreListedDirSymlinkInRoot(t *testing.T) {
	requireSymlinks(t)
	offlineHome(t)
	root, a, b := debianTestRoot(t)
	if err := os.RemoveAll(filepath.Join(root, "usr/share/ca-certificates/mozilla")); err != nil {
		t.Fatal(err)
	}
	writeRootFile(t, root, "opt/cas/CA.crt", a)
	writeRootFile(t, root, "usr/share/ca-certificates/other/Example.crt", b)
	symlinkRoot(t, root, "/opt/cas", "usr/share/ca-certificates/mozilla")
	setMissingConf(t, root, []byte("mozilla/CA.crt\n"))
	backup := latestLinuxRootBackup(t, root)
	if target, err := os.Readlink(filepath.Join(backup, "mozilla")); err != nil || target != "/opt/cas" {
		t.Fatalf("backup mozilla link = %q, %v; want /opt/cas", target, err)
	}
	if err := restoreErr(t, root, backup); err != nil {
		t.Fatalf("restore of a backup whose listed path goes through a directory symlink: %v", err)
	}
	want, _ := certutil.ParsePEM(a)
	if got := bundleCount(t, root); got != len(want) {
		t.Errorf("bundle after restore has %d certs, want %d", got, len(want))
	}
}

// A link chain that leaves the share tree and returns to it through a live
// alias is resolved against the restored share tree.
func TestOfflineRootWrite_RestoreLinkChainReentersShareTree(t *testing.T) {
	requireSymlinks(t)
	offlineHome(t)
	root, a, _ := debianTestRoot(t)
	removeShareCerts(t, root)
	writeRootFile(t, root, "usr/share/ca-certificates/CA.crt", a)
	symlinkRoot(t, root, "/usr/share/ca-certificates/CA.crt", "opt/alias.crt")
	symlinkRoot(t, root, "/opt/alias.crt", "usr/share/ca-certificates/Link.crt")
	setMissingConf(t, root, []byte("Link.crt\n"))
	backup := latestLinuxRootBackup(t, root)
	// Remove CA.crt from the live share tree, so only the backup supplies it.
	if err := os.Remove(filepath.Join(root, "usr/share/ca-certificates/CA.crt")); err != nil {
		t.Fatal(err)
	}
	if err := restoreErr(t, root, backup); err != nil {
		t.Fatalf("restore of a backup whose listed link reaches a backed-up certificate through a live alias: %v", err)
	}
	want, _ := certutil.ParsePEM(a)
	if got := bundleCount(t, root); got != len(want) {
		t.Errorf("bundle after restore has %d certs, want %d", got, len(want))
	}
}

// Sidecar names are reserved only at the top level of a backup, so share
// certificates under a nested directory with a sidecar name are restored
// and count as certificates the backup holds.
func TestOfflineRootWrite_RestoreNestedSidecarNameHoldsCerts(t *testing.T) {
	offlineHome(t)
	root, a, _ := debianTestRoot(t)
	removeShareCerts(t, root)
	writeRootFile(t, root, "usr/share/ca-certificates/mozilla/"+debianBackupLocalName+"/Local.crt", a)
	setMissingConf(t, root, nil)
	backup := latestLinuxRootBackup(t, root)
	if err := restoreErr(t, root, backup); !refusedForConf(err) {
		t.Fatalf("restore: err=%v, want refusal naming /etc/ca-certificates.conf", err)
	}
}

// bundleHasCert reports whether the bundle of root holds the first
// certificate in pem.
func bundleHasCert(t *testing.T, root string, pem []byte) bool {
	t.Helper()
	want, err := certutil.ParsePEM(pem)
	if err != nil || len(want) == 0 {
		t.Fatalf("parse certificate: %v", err)
	}
	for _, c := range bundleCerts(t, root) {
		if bytes.Equal(c.Raw, want[0].Raw) {
			return true
		}
	}
	return false
}

// A backup that records the local directory as absent removes it through
// its resolved parent, so a listed link that reaches a live local
// certificate through a parent symlink such as /usr/local -> /opt/local
// selects nothing after the restore.
func TestOfflineRootWrite_RestoreAbsentLocalThroughParentSymlink(t *testing.T) {
	requireSymlinks(t)
	offlineHome(t)
	root, a, b := debianTestRoot(t)
	writeRootFile(t, root, "usr/share/ca-certificates/mozilla/Example.crt", b)
	symlinkRoot(t, root, "/usr/local/share/ca-certificates/CA.crt", "usr/share/ca-certificates/Link.crt")
	setMissingConf(t, root, []byte("Link.crt\n"))
	backup := latestLinuxRootBackup(t, root)
	if _, err := os.Lstat(filepath.Join(backup, debianBackupLocalAbsent)); err != nil {
		t.Fatalf("backup has no absent-local marker: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(root, "opt/local/share/ca-certificates"), 0o755); err != nil {
		t.Fatal(err)
	}
	symlinkRoot(t, root, "/opt/local", "usr/local")
	writeRootFile(t, root, "opt/local/share/ca-certificates/CA.crt", a)
	before := snapshotRootTree(t, root)
	if err := restoreErr(t, root, backup); !refusedForConf(err) {
		t.Errorf("restore: err=%v, want refusal naming /etc/ca-certificates.conf; bundle has %d certs", err, bundleCount(t, root))
	}
	requireSameRootSnapshot(t, before, snapshotRootTree(t, root))
}

// A live local directory symlink into the share tree makes the local
// sidecar replace the directory the symlink reaches, because restore
// applies the share entry first and then the local sidecar.
func TestOfflineRootWrite_RestoreLocalSymlinkIntoShareTree(t *testing.T) {
	requireSymlinks(t)
	t.Run("certificate in the local sidecar only", func(t *testing.T) {
		offlineHome(t)
		root, a, b := debianTestRoot(t)
		writeRootFile(t, root, "usr/local/share/ca-certificates/CA.crt", a)
		writeRootFile(t, root, "usr/share/ca-certificates/mozilla/Example.crt", b)
		symlinkRoot(t, root, "/usr/local/share/ca-certificates/CA.crt", "usr/share/ca-certificates/Link.crt")
		setMissingConf(t, root, []byte("Link.crt\n"))
		backup := latestLinuxRootBackup(t, root)
		if err := os.RemoveAll(filepath.Join(root, "usr/local/share/ca-certificates")); err != nil {
			t.Fatal(err)
		}
		symlinkRoot(t, root, "/usr/share/ca-certificates/mozilla", "usr/local/share/ca-certificates")
		if err := restoreErr(t, root, backup); err != nil {
			t.Fatalf("restore of a backup whose local sidecar supplies the listed certificate: %v", err)
		}
		if !bundleHasCert(t, root, a) {
			t.Errorf("bundle after restore does not hold the local certificate")
		}
	})
	t.Run("certificate in the backup share copy only", func(t *testing.T) {
		offlineHome(t)
		root, a, b := debianTestRoot(t)
		if err := os.MkdirAll(filepath.Join(root, "usr/local/share/ca-certificates"), 0o755); err != nil {
			t.Fatal(err)
		}
		writeRootFile(t, root, "usr/share/ca-certificates/mozilla/CA.crt", a)
		writeRootFile(t, root, "usr/share/ca-certificates/mozilla/Example.crt", b)
		symlinkRoot(t, root, "/usr/local/share/ca-certificates/CA.crt", "usr/share/ca-certificates/Link.crt")
		setMissingConf(t, root, []byte("Link.crt\n"))
		backup := latestLinuxRootBackup(t, root)
		if err := os.RemoveAll(filepath.Join(root, "usr/local/share/ca-certificates")); err != nil {
			t.Fatal(err)
		}
		symlinkRoot(t, root, "/usr/share/ca-certificates/mozilla", "usr/local/share/ca-certificates")
		before := snapshotRootTree(t, root)
		if err := restoreErr(t, root, backup); !refusedForConf(err) {
			t.Errorf("restore: err=%v, want refusal naming /etc/ca-certificates.conf; bundle has %d certs", err, bundleCount(t, root))
		}
		requireSameRootSnapshot(t, before, snapshotRootTree(t, root))
	})
}

// Restore creates missing parent directories of the local directory, so a
// listed link into it reaches the restored local certificate even when
// /usr/local is missing.
func TestOfflineRootWrite_RestoreMissingLocalParents(t *testing.T) {
	requireSymlinks(t)
	offlineHome(t)
	root, a, b := debianTestRoot(t)
	writeRootFile(t, root, "usr/local/share/ca-certificates/CA.crt", a)
	writeRootFile(t, root, "usr/share/ca-certificates/mozilla/Example.crt", b)
	symlinkRoot(t, root, "/usr/local/share/ca-certificates/CA.crt", "usr/share/ca-certificates/Link.crt")
	setMissingConf(t, root, []byte("Link.crt\n"))
	backup := latestLinuxRootBackup(t, root)
	if err := os.RemoveAll(filepath.Join(root, "usr/local")); err != nil {
		t.Fatal(err)
	}
	if err := restoreErr(t, root, backup); err != nil {
		t.Fatalf("restore of a backup whose local directory parents are missing: %v", err)
	}
	if !bundleHasCert(t, root, a) {
		t.Errorf("bundle after restore does not hold the local certificate")
	}
	if _, err := os.Stat(filepath.Join(root, "usr/local/share/ca-certificates/CA.crt")); err != nil {
		t.Errorf("restore did not recreate the local directory: %v", err)
	}
}

// The parent of a removed local directory is resolved after the share tree
// is restored, so a share-tree symlink on that path is followed to where
// the backup's share tree leads.
func TestOfflineRootWrite_RestoreAbsentLocalParentThroughRestoredShare(t *testing.T) {
	requireSymlinks(t)
	offlineHome(t)
	root, a, b := debianTestRoot(t)
	removeShareCerts(t, root)
	writeRootFile(t, root, "usr/share/ca-certificates/Other.crt", b)
	if err := os.MkdirAll(filepath.Join(root, "opt/b/share/ca-certificates"), 0o755); err != nil {
		t.Fatal(err)
	}
	symlinkRoot(t, root, "/opt/a", "usr/share/ca-certificates/alias")
	symlinkRoot(t, root, "/usr/share/ca-certificates/alias", "usr/local")
	symlinkRoot(t, root, "/usr/local/share/ca-certificates/CA.crt", "usr/share/ca-certificates/Link.crt")
	setMissingConf(t, root, []byte("Link.crt\n"))
	backup := latestLinuxRootBackup(t, root)
	if _, err := os.Lstat(filepath.Join(backup, debianBackupLocalAbsent)); err != nil {
		t.Fatalf("backup has no absent-local marker: %v", err)
	}
	// The backup's share tree sends the alias, and so the local path, to /opt/b.
	if err := os.Remove(filepath.Join(backup, "alias")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/opt/b", filepath.Join(backup, "alias")); err != nil {
		t.Fatal(err)
	}
	writeRootFile(t, root, "opt/b/share/ca-certificates/CA.crt", a)
	before := snapshotRootTree(t, root)
	if err := restoreErr(t, root, backup); !refusedForConf(err) {
		t.Errorf("restore: err=%v, want refusal naming /etc/ca-certificates.conf; bundle has %d certs", err, bundleCount(t, root))
	}
	requireSameRootSnapshot(t, before, snapshotRootTree(t, root))
}

// A live local directory symlink into the share tree stops leading there
// when the restored share tree has no such directory.
func TestOfflineRootWrite_RestoreLocalSymlinkTargetRemovedByShare(t *testing.T) {
	requireSymlinks(t)
	offlineHome(t)
	root, a, b := debianTestRoot(t)
	removeShareCerts(t, root)
	writeRootFile(t, root, "usr/share/ca-certificates/target/CA.pem", a)
	writeRootFile(t, root, "usr/share/ca-certificates/Other.crt", b)
	if err := os.MkdirAll(filepath.Join(root, "usr/local/share"), 0o755); err != nil {
		t.Fatal(err)
	}
	symlinkRoot(t, root, "/usr/share/ca-certificates/target", "usr/local/share/ca-certificates")
	setMissingConf(t, root, []byte("target/CA.pem\n"))
	backup := latestLinuxRootBackup(t, root)
	if err := os.RemoveAll(filepath.Join(backup, "target")); err != nil {
		t.Fatal(err)
	}
	before := snapshotRootTree(t, root)
	if err := restoreErr(t, root, backup); !refusedForConf(err) {
		t.Errorf("restore: err=%v, want refusal naming /etc/ca-certificates.conf", err)
	}
	requireSameRootSnapshot(t, before, snapshotRootTree(t, root))
}

// A backup directory named through a symlink is checked like the directory
// it names.
func TestOfflineRootWrite_RestoreSymlinkedBackupDir(t *testing.T) {
	requireSymlinks(t)
	offlineHome(t)
	root, _, _ := debianTestRoot(t)
	setMissingConf(t, root, nil)
	backup := latestLinuxRootBackup(t, root)
	link := backup + "-link"
	if err := os.Symlink(backup, link); err != nil {
		t.Fatal(err)
	}
	before := snapshotRootTree(t, root)
	if err := restoreErr(t, root, link); !refusedForConf(err) {
		t.Errorf("restore through a symlink to the backup: err=%v, want refusal naming /etc/ca-certificates.conf; bundle has %d certs", err, bundleCount(t, root))
	}
	requireSameRootSnapshot(t, before, snapshotRootTree(t, root))
}

// A share symlink to a regular file without certificate bytes is not a
// certificate the backup holds, so restoring local certificates is allowed.
func TestOfflineRootWrite_RestoreShareSymlinkToNonCertificate(t *testing.T) {
	requireSymlinks(t)
	offlineHome(t)
	root, a, _ := debianTestRoot(t)
	removeShareCerts(t, root)
	writeRootFile(t, root, "opt/notes.txt", []byte("no certificates here\n"))
	symlinkRoot(t, root, "/opt/notes.txt", "usr/share/ca-certificates/notes.crt")
	writeRootFile(t, root, "usr/local/share/ca-certificates/local.crt", a)
	// Start from an empty bundle, so only a restore that rebuilds it can
	// put the local certificate back.
	writeRootFile(t, root, "etc/ssl/certs/ca-certificates.crt", nil)
	setMissingConf(t, root, nil)
	backup := latestLinuxRootBackup(t, root)
	if err := restoreErr(t, root, backup); err != nil {
		t.Fatalf("restore of a backup whose only share entry links to a file without certificates: %v", err)
	}
	if !bundleHasCert(t, root, a) {
		t.Errorf("bundle after restore does not hold the local certificate")
	}
}

// requireSameRootSnapshot reports every path that differs between two root
// snapshots, including paths added to or removed from the root.
func requireSameRootSnapshot(t *testing.T, before, after map[string]string) {
	t.Helper()
	if len(after) != len(before) {
		t.Errorf("root entries changed: before %d after %d", len(before), len(after))
	}
	for p, v := range before {
		if got, ok := after[p]; !ok || got != v {
			t.Errorf("%s changed or was removed after refused restore", p)
		}
	}
	for p := range after {
		if _, ok := before[p]; !ok {
			t.Errorf("%s was added after refused restore", p)
		}
	}
}

// When a local alias leads into the share tree and share restoration
// replaces a live symlink there with a real directory, the guard reads the
// restored directory, not the stale live symlink.
func TestOfflineRootWrite_RestoreLocalAliasOfReplacedShareSymlink(t *testing.T) {
	requireSymlinks(t)
	offlineHome(t)
	root, a, b := debianTestRoot(t)
	removeShareCerts(t, root)
	if err := os.RemoveAll(filepath.Join(root, "usr/share/ca-certificates/mozilla")); err != nil {
		t.Fatal(err)
	}
	writeRootFile(t, root, "opt/old/CA.pem", a)
	symlinkRoot(t, root, "/opt/old", "usr/share/ca-certificates/mozilla")
	writeRootFile(t, root, "usr/share/ca-certificates/Other.crt", b)
	if err := os.MkdirAll(filepath.Join(root, "usr/local/share"), 0o755); err != nil {
		t.Fatal(err)
	}
	symlinkRoot(t, root, "/usr/share/ca-certificates/mozilla", "usr/local/share/ca-certificates")
	setMissingConf(t, root, []byte("mozilla/CA.pem\n"))
	backup := latestLinuxRootBackup(t, root)
	// The backup replaces mozilla with a real directory holding only README,
	// and its local sidecar holds only README.
	if err := os.Remove(filepath.Join(backup, "mozilla")); err != nil {
		t.Fatal(err)
	}
	writeRootFile(t, backup, "mozilla/README", []byte("readme\n"))
	if err := os.RemoveAll(filepath.Join(backup, debianBackupLocalName)); err != nil {
		t.Fatal(err)
	}
	writeRootFile(t, backup, debianBackupLocalName+"/README", []byte("readme\n"))
	before := snapshotRootTree(t, root)
	if err := restoreErr(t, root, backup); !refusedForConf(err) {
		t.Errorf("restore: err=%v, want refusal naming /etc/ca-certificates.conf; bundle has %d certs", err, bundleCount(t, root))
	}
	requireSameRootSnapshot(t, before, snapshotRootTree(t, root))
}

// A backup share symlink to a directory that holds certificates holds those
// certificates, so a restore that would not select them is refused.
func TestOfflineRootWrite_RestoreShareSymlinkToCertDir(t *testing.T) {
	requireSymlinks(t)
	for _, tc := range []struct {
		name   string
		setup  func(t *testing.T, root string, a []byte)
		refuse bool
	}{
		{"directory with certificates", func(t *testing.T, root string, a []byte) {
			writeRootFile(t, root, "opt/cas/CA.crt", a)
			symlinkRoot(t, root, "/opt/cas", "usr/share/ca-certificates/mozilla")
		}, true},
		{"directory reached through a symlink cycle", func(t *testing.T, root string, a []byte) {
			writeRootFile(t, root, "opt/cas/sub/CA.crt", a)
			symlinkRoot(t, root, "/opt/cas", "opt/cas/sub/loop")
			symlinkRoot(t, root, "/opt/cas", "usr/share/ca-certificates/mozilla")
		}, true},
		{"symlink cycle without certificates", func(t *testing.T, root string, a []byte) {
			writeRootFile(t, root, "opt/cas/sub/README", []byte("readme\n"))
			symlinkRoot(t, root, "/opt/cas", "opt/cas/sub/loop")
			symlinkRoot(t, root, "/opt/cas", "usr/share/ca-certificates/mozilla")
		}, false},
		{"dangling symlink", func(t *testing.T, root string, a []byte) {
			symlinkRoot(t, root, "/opt/missing", "usr/share/ca-certificates/mozilla")
		}, false},
		{"directory without certificates", func(t *testing.T, root string, a []byte) {
			writeRootFile(t, root, "opt/cas/README", []byte("readme\n"))
			symlinkRoot(t, root, "/opt/cas", "usr/share/ca-certificates/mozilla")
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			offlineHome(t)
			root, a, _ := debianTestRoot(t)
			removeShareCerts(t, root)
			if err := os.RemoveAll(filepath.Join(root, "usr/share/ca-certificates/mozilla")); err != nil {
				t.Fatal(err)
			}
			tc.setup(t, root, a)
			writeRootFile(t, root, "usr/local/share/ca-certificates/local.crt", a)
			writeRootFile(t, root, "etc/ssl/certs/ca-certificates.crt", a)
			setMissingConf(t, root, nil)
			backup := latestLinuxRootBackup(t, root)
			before := snapshotRootTree(t, root)
			err := restoreErr(t, root, backup)
			if tc.refuse {
				if !refusedForConf(err) {
					t.Errorf("restore: err=%v, want refusal naming /etc/ca-certificates.conf", err)
				}
				requireSameRootSnapshot(t, before, snapshotRootTree(t, root))
			} else if err != nil {
				t.Errorf("restore of a backup whose share symlink holds no certificates: %v", err)
			}
		})
	}
}

// A backup share symlink to the local directory itself is checked against
// the local sidecar, even when the live local directory is missing.
func TestOfflineRootWrite_RestoreShareSymlinkToMissingLocalDir(t *testing.T) {
	requireSymlinks(t)
	offlineHome(t)
	root, a, _ := debianTestRoot(t)
	removeShareCerts(t, root)
	if err := os.RemoveAll(filepath.Join(root, "usr/share/ca-certificates/mozilla")); err != nil {
		t.Fatal(err)
	}
	writeRootFile(t, root, "usr/local/share/ca-certificates/README", []byte("readme\n"))
	symlinkRoot(t, root, "/usr/local/share/ca-certificates", "usr/share/ca-certificates/mozilla")
	writeRootFile(t, root, "etc/ssl/certs/ca-certificates.crt", a)
	setMissingConf(t, root, nil)
	backup := latestLinuxRootBackup(t, root)
	if err := os.RemoveAll(filepath.Join(backup, debianBackupLocalName)); err != nil {
		t.Fatal(err)
	}
	writeRootFile(t, backup, debianBackupLocalName+"/README", []byte("readme\n"))
	if err := os.RemoveAll(filepath.Join(root, "usr/local/share/ca-certificates")); err != nil {
		t.Fatal(err)
	}
	if err := restoreErr(t, root, backup); err != nil {
		t.Fatalf("restore of a backup whose share symlink leads to the missing local directory: %v", err)
	}
}

// A backup share symlink to a missing parent of the local directory is
// checked through the parents that restore creates.
func TestOfflineRootWrite_RestoreShareSymlinkToMissingLocalParent(t *testing.T) {
	requireSymlinks(t)
	offlineHome(t)
	root, a, _ := debianTestRoot(t)
	removeShareCerts(t, root)
	if err := os.RemoveAll(filepath.Join(root, "usr/share/ca-certificates/mozilla")); err != nil {
		t.Fatal(err)
	}
	writeRootFile(t, root, "usr/local/share/ca-certificates/README", []byte("readme\n"))
	symlinkRoot(t, root, "/usr/local/share", "usr/share/ca-certificates/mozilla")
	writeRootFile(t, root, "etc/ssl/certs/ca-certificates.crt", a)
	setMissingConf(t, root, nil)
	backup := latestLinuxRootBackup(t, root)
	if err := os.RemoveAll(filepath.Join(backup, debianBackupLocalName)); err != nil {
		t.Fatal(err)
	}
	writeRootFile(t, backup, debianBackupLocalName+"/README", []byte("readme\n"))
	if err := os.RemoveAll(filepath.Join(root, "usr/local")); err != nil {
		t.Fatal(err)
	}
	if err := restoreErr(t, root, backup); err != nil {
		t.Fatalf("restore of a backup whose share symlink leads to the missing parent of the local directory: %v", err)
	}
}
