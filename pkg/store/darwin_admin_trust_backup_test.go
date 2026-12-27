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
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

// Fixture admin trust settings export with one denied certificate.
const darwinAdminTrustFixture = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>trustVersion</key>
	<integer>1</integer>
	<key>trustList</key>
	<dict>
		<key>0123456789ABCDEF0123456789ABCDEF01234567</key>
		<dict>
			<key>trustSettings</key>
			<array>
				<dict>
					<key>kSecTrustSettingsResult</key>
					<integer>3</integer>
				</dict>
			</array>
		</dict>
	</dict>
</dict>
</plist>
`

func TestSaveDarwinAdminTrustBackup_RecordsExport(t *testing.T) {
	dir := t.TempDir()
	var gotPath string
	export := func(path string) ([]byte, error) {
		gotPath = path
		return []byte("...Trust Settings exported successfully.\n"), os.WriteFile(path, []byte(darwinAdminTrustFixture), 0o600)
	}
	if err := saveDarwinAdminTrustBackup(dir, export); err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(dir, darwinAdminTrustBackupName); gotPath != want {
		t.Fatalf("export path = %s, want %s", gotPath, want)
	}
	data, err := os.ReadFile(filepath.Join(dir, darwinAdminTrustBackupName))
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != darwinAdminTrustFixture {
		t.Fatalf("saved export differs from fixture:\n%s", data)
	}
	if _, err := os.Lstat(filepath.Join(dir, darwinAdminTrustAbsentName)); !os.IsNotExist(err) {
		t.Fatalf("absent marker written for a recorded export: %v", err)
	}
	state, path, err := readDarwinAdminTrustBackup(dir)
	if err != nil {
		t.Fatal(err)
	}
	if state != darwinAdminTrustRecorded || path != filepath.Join(dir, darwinAdminTrustBackupName) {
		t.Fatalf("state=%d path=%q, want recorded export", state, path)
	}
}

func TestSaveDarwinAdminTrustBackup_NoSettingsIsAbsent(t *testing.T) {
	for _, partial := range []bool{false, true} {
		dir := t.TempDir()
		export := func(path string) ([]byte, error) {
			if partial {
				// security may leave a file behind before failing.
				if err := os.WriteFile(path, []byte("partial"), 0o600); err != nil {
					return nil, err
				}
			}
			return []byte("security: SecTrustSettingsCreateExternalRepresentation: No Trust Settings were found.\n"), errors.New("exit status 1")
		}
		if err := saveDarwinAdminTrustBackup(dir, export); err != nil {
			t.Fatalf("partial=%v: %v", partial, err)
		}
		if _, err := os.Lstat(filepath.Join(dir, darwinAdminTrustBackupName)); !os.IsNotExist(err) {
			t.Fatalf("partial=%v: export file left behind: %v", partial, err)
		}
		st, err := os.Lstat(filepath.Join(dir, darwinAdminTrustAbsentName))
		if err != nil {
			t.Fatalf("partial=%v: absent marker: %v", partial, err)
		}
		if st.Size() != 0 {
			t.Fatalf("partial=%v: absent marker has %d bytes", partial, st.Size())
		}
		state, path, err := readDarwinAdminTrustBackup(dir)
		if err != nil {
			t.Fatal(err)
		}
		if state != darwinAdminTrustAbsent || path != "" {
			t.Fatalf("partial=%v: state=%d path=%q, want absent", partial, state, path)
		}
	}
}

func TestSaveDarwinAdminTrustBackup_OtherFailureIsError(t *testing.T) {
	dir := t.TempDir()
	export := func(path string) ([]byte, error) {
		_ = os.WriteFile(path, []byte("partial"), 0o600)
		return []byte("security: could not write file\n"), errors.New("exit status 1")
	}
	if err := saveDarwinAdminTrustBackup(dir, export); err == nil {
		t.Fatal("expected an error")
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(ents) != 0 {
		t.Fatalf("failed export left %d files", len(ents))
	}
}

func TestSaveDarwinAdminTrustBackup_MissingOrEmptyExportIsError(t *testing.T) {
	for _, write := range []bool{false, true} {
		dir := t.TempDir()
		export := func(path string) ([]byte, error) {
			if write {
				return nil, os.WriteFile(path, nil, 0o600)
			}
			return nil, nil
		}
		if err := saveDarwinAdminTrustBackup(dir, export); err == nil {
			t.Fatalf("write=%v: expected an error", write)
		}
		if _, err := os.Lstat(filepath.Join(dir, darwinAdminTrustAbsentName)); !os.IsNotExist(err) {
			t.Fatalf("write=%v: absent marker written: %v", write, err)
		}
		ents, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		if len(ents) != 0 {
			t.Fatalf("write=%v: missing or empty export left %d files", write, len(ents))
		}
	}
}

// stubAdminTrustExport returns an export function that writes data to the
// export path, like security trust-settings-export -d does.
func stubAdminTrustExport(data string) func(string) ([]byte, error) {
	return func(path string) ([]byte, error) {
		return nil, os.WriteFile(path, []byte(data), 0o600)
	}
}

// stubAdminTrustAbsent returns an export function that reports no admin
// trust settings, like security does for an admin domain without settings.
func stubAdminTrustAbsent() func(string) ([]byte, error) {
	return func(string) ([]byte, error) {
		return []byte("SecTrustSettingsCopyCertificates: No Trust Settings were found.\n"), errors.New("exit status 1")
	}
}

func TestDarwinAdminTrustBackupReusable(t *testing.T) {
	write := func(t *testing.T, dir, name string, data string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// The same certificates, but with a different trust policy constraint.
	changed := darwinAdminTrustFixture + "<!-- policy constraint changed -->\n"
	cases := []struct {
		name   string
		setup  func(t *testing.T, dir string)
		export func(string) ([]byte, error)
		want   bool
	}{
		{"recorded export matching live", func(t *testing.T, dir string) { write(t, dir, darwinAdminTrustBackupName, darwinAdminTrustFixture) }, stubAdminTrustExport(darwinAdminTrustFixture), true},
		{"recorded export differing from live", func(t *testing.T, dir string) { write(t, dir, darwinAdminTrustBackupName, darwinAdminTrustFixture) }, stubAdminTrustExport(changed), false},
		{"absent marker and live absent", func(t *testing.T, dir string) { write(t, dir, darwinAdminTrustAbsentName, "") }, stubAdminTrustAbsent(), true},
		{"absent marker but live recorded", func(t *testing.T, dir string) { write(t, dir, darwinAdminTrustAbsentName, "") }, stubAdminTrustExport(darwinAdminTrustFixture), false},
		{"recorded export but live absent", func(t *testing.T, dir string) { write(t, dir, darwinAdminTrustBackupName, darwinAdminTrustFixture) }, stubAdminTrustAbsent(), false},
		{"live export failed", func(t *testing.T, dir string) { write(t, dir, darwinAdminTrustBackupName, darwinAdminTrustFixture) }, func(string) ([]byte, error) {
			return []byte("security: authorization failed\n"), errors.New("exit status 1")
		}, false},
		{"live export failed for absent marker", func(t *testing.T, dir string) { write(t, dir, darwinAdminTrustAbsentName, "") }, func(string) ([]byte, error) {
			return []byte("security: authorization failed\n"), errors.New("exit status 1")
		}, false},
		{"live export empty", func(t *testing.T, dir string) { write(t, dir, darwinAdminTrustBackupName, darwinAdminTrustFixture) }, stubAdminTrustExport(""), false},
		{"pre-upgrade backup without admin state", func(t *testing.T, dir string) {}, stubAdminTrustExport(darwinAdminTrustFixture), false},
		{"empty export", func(t *testing.T, dir string) { write(t, dir, darwinAdminTrustBackupName, "") }, stubAdminTrustExport(""), false},
		{"both files", func(t *testing.T, dir string) {
			write(t, dir, darwinAdminTrustBackupName, darwinAdminTrustFixture)
			write(t, dir, darwinAdminTrustAbsentName, "")
		}, stubAdminTrustExport(darwinAdminTrustFixture), false},
		{"export is a directory", func(t *testing.T, dir string) {
			if err := os.Mkdir(filepath.Join(dir, darwinAdminTrustBackupName), 0o700); err != nil {
				t.Fatal(err)
			}
		}, stubAdminTrustExport(darwinAdminTrustFixture), false},
	}
	cases = append(cases, struct {
		name   string
		setup  func(t *testing.T, dir string)
		export func(string) ([]byte, error)
		want   bool
	}{"unreadable export", func(t *testing.T, dir string) {
		if runtime.GOOS == "windows" {
			t.Skip("Windows does not make a file unreadable through mode 0000")
		}
		if os.Geteuid() == 0 {
			t.Skip("root can read a file with mode 0000")
		}
		write(t, dir, darwinAdminTrustBackupName, darwinAdminTrustFixture)
		if err := os.Chmod(filepath.Join(dir, darwinAdminTrustBackupName), 0o000); err != nil {
			t.Fatal(err)
		}
	}, stubAdminTrustExport(darwinAdminTrustFixture), false})
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			tc.setup(t, dir)
			if got := darwinAdminTrustBackupReusable(dir, tc.export); got != tc.want {
				t.Fatalf("reusable=%v, want %v", got, tc.want)
			}
		})
	}
}

// TestPublishDarwinBackupDir checks that publishing renames a completed
// staging directory to a timestamp backup name, records that path, skips a
// timestamp name that already exists, and that the hidden staging name is
// not picked as the latest backup while it is being written.
func TestPublishDarwinBackupDir(t *testing.T) {
	root := t.TempDir()
	older := filepath.Join(root, "trustprune-backup-20200101T000000Z")
	if err := os.Mkdir(older, 0o700); err != nil {
		t.Fatal(err)
	}
	staging, err := os.MkdirTemp(root, darwinBackupStagingPrefix+"*")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(staging, darwinAdminTrustAbsentName), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(staging, "login.keychain"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, ok := backupNameKey(filepath.Base(staging)); ok {
		t.Fatalf("staging name %s parses as a backup name", filepath.Base(staging))
	}
	latest, err := getLatestBackupAmong(root, "")
	if err != nil {
		t.Fatal(err)
	}
	if latest != older {
		t.Fatalf("latest backup while staging=%s, want %s", latest, older)
	}

	// Occupy the unsuffixed name for this second so publishing must pick
	// the next suffix.
	fixed := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	prev := backupNow
	backupNow = func() time.Time { return fixed }
	t.Cleanup(func() { backupNow = prev })
	taken := filepath.Join(root, backupDirName(fixed, 1))
	if err := os.Mkdir(taken, 0o700); err != nil {
		t.Fatal(err)
	}

	var recorded string
	published, err := publishRecordingPath(root, staging, &recorded)
	if err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(root, backupDirName(fixed, 2))
	if published != want {
		t.Fatalf("published=%s, want %s", published, want)
	}
	if recorded != want {
		t.Fatalf("recorded backup path=%s, want %s", recorded, want)
	}
	if _, err := os.Lstat(staging); !os.IsNotExist(err) {
		t.Fatalf("staging dir still exists after publish: %v", err)
	}
	for _, name := range []string{darwinAdminTrustAbsentName, "login.keychain"} {
		if _, err := os.Lstat(filepath.Join(published, name)); err != nil {
			t.Fatalf("published backup missing %s: %v", name, err)
		}
	}
	latest, err = getLatestBackupAmong(root, "")
	if err != nil {
		t.Fatal(err)
	}
	if latest != want {
		t.Fatalf("latest backup after publish=%s, want %s", latest, want)
	}
}

// publishRecordingPath publishes staging and reports the path recorded for
// BackupWithPath.
func publishRecordingPath(root, staging string, recorded *string) (string, error) {
	backupCall.mu.Lock()
	defer backupCall.mu.Unlock()
	backupCall.created = recorded
	defer func() { backupCall.created = nil }()
	return publishDarwinBackupDir(root, staging)
}

func TestReadDarwinAdminTrustBackup_OldBackupNotRecorded(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "login.keychain"), 0o700); err != nil {
		t.Fatal(err)
	}
	state, path, err := readDarwinAdminTrustBackup(dir)
	if err != nil {
		t.Fatal(err)
	}
	if state != darwinAdminTrustNotRecorded || path != "" {
		t.Fatalf("state=%d path=%q, want not recorded", state, path)
	}
}

func TestReadDarwinAdminTrustBackup_BothFilesIsError(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{darwinAdminTrustBackupName, darwinAdminTrustAbsentName} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(darwinAdminTrustFixture), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := readDarwinAdminTrustBackup(dir); err == nil {
		t.Fatal("expected an error for a backup with both files")
	}
}

// TestGetLatestStoreBackupIgnoresDarwinStagingDir checks that an interrupted
// darwin backup staging directory is never selected as the latest backup,
// even when it is the only entry in the backup directory and holds a
// login.keychain/ directory with a partial export.
func TestGetLatestStoreBackupIgnoresDarwinStagingDir(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	// Windows resolves the home directory from USERPROFILE, not HOME.
	t.Setenv("USERPROFILE", home)
	root, err := getBackupDir("darwin")
	if err != nil {
		t.Fatal(err)
	}
	staging, err := os.MkdirTemp(root, darwinBackupStagingPrefix+"*")
	if err != nil {
		t.Fatal(err)
	}
	login := filepath.Join(staging, "login.keychain")
	if err := os.Mkdir(login, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(login, "partial.crt"), []byte("partial"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(staging, darwinAdminTrustAbsentName), nil, 0o600); err != nil {
		t.Fatal(err)
	}

	latest, err := getLatestStoreBackup("darwin")
	if err != nil {
		t.Fatalf("latest backup with only a staging dir: err=%v, want nil", err)
	}
	if latest != "" {
		t.Fatalf("latest backup with only a staging dir=%q, want empty", latest)
	}
	paths, err := listStoreBackupPaths(root, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) != 0 {
		t.Fatalf("listed backups with only a staging dir=%v, want none", paths)
	}

	// A published backup next to the staging directory is still selected.
	published := filepath.Join(root, "trustprune-backup-20261226T000000Z")
	if err := os.MkdirAll(filepath.Join(published, "login.keychain"), 0o700); err != nil {
		t.Fatal(err)
	}
	latest, err = getLatestStoreBackup("darwin")
	if err != nil {
		t.Fatal(err)
	}
	if latest != published {
		t.Fatalf("latest backup=%q, want %q", latest, published)
	}
}
