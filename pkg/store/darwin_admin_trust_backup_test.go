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
	"strings"
	"testing"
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

func TestDarwinAdminTrustBackupReusable(t *testing.T) {
	write := func(t *testing.T, dir, name string, data string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cases := []struct {
		name  string
		setup func(t *testing.T, dir string)
		want  bool
	}{
		{"recorded export", func(t *testing.T, dir string) { write(t, dir, darwinAdminTrustBackupName, darwinAdminTrustFixture) }, true},
		{"absent marker", func(t *testing.T, dir string) { write(t, dir, darwinAdminTrustAbsentName, "") }, true},
		{"pre-upgrade backup without admin state", func(t *testing.T, dir string) {}, false},
		{"empty export", func(t *testing.T, dir string) { write(t, dir, darwinAdminTrustBackupName, "") }, false},
		{"both files", func(t *testing.T, dir string) {
			write(t, dir, darwinAdminTrustBackupName, darwinAdminTrustFixture)
			write(t, dir, darwinAdminTrustAbsentName, "")
		}, false},
		{"export is a directory", func(t *testing.T, dir string) {
			if err := os.Mkdir(filepath.Join(dir, darwinAdminTrustBackupName), 0o700); err != nil {
				t.Fatal(err)
			}
		}, false},
	}
	cases = append(cases, struct {
		name  string
		setup func(t *testing.T, dir string)
		want  bool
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
	}, false})
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			tc.setup(t, dir)
			if got := darwinAdminTrustBackupReusable(dir); got != tc.want {
				t.Fatalf("reusable=%v, want %v", got, tc.want)
			}
		})
	}
}

func TestRemoveEmptyDarwinBackupDir(t *testing.T) {
	cause := errors.New("export failed")

	empty := filepath.Join(t.TempDir(), "trustprune-backup-20261226T000000Z")
	if err := os.Mkdir(empty, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := removeEmptyDarwinBackupDir(empty, cause); !errors.Is(err, cause) {
		t.Fatalf("err=%v, want the cause", err)
	}
	if _, err := os.Lstat(empty); !os.IsNotExist(err) {
		t.Fatalf("empty backup dir still exists: %v", err)
	}

	// A directory that is not empty is kept, and the removal failure is
	// reported together with the original error.
	full := filepath.Join(t.TempDir(), "trustprune-backup-20261226T000001Z")
	if err := os.Mkdir(full, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(full, "keep"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := removeEmptyDarwinBackupDir(full, cause)
	if !errors.Is(err, cause) {
		t.Fatalf("err=%v, want the cause kept", err)
	}
	if !strings.Contains(err.Error(), "remove empty backup dir") {
		t.Fatalf("err=%v, want the removal failure reported", err)
	}
	if _, statErr := os.Lstat(filepath.Join(full, "keep")); statErr != nil {
		t.Fatalf("non-empty backup dir contents removed: %v", statErr)
	}

	missing := filepath.Join(t.TempDir(), "gone")
	if err := removeEmptyDarwinBackupDir(missing, cause); !errors.Is(err, cause) || strings.Contains(err.Error(), "remove empty backup dir") {
		t.Fatalf("missing dir: err=%v, want the cause", err)
	}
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
