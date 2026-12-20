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
	"os"
	"path/filepath"
	"sync"
	"testing"
)

// checkBackupWithPathReports is shared by the store cases below.
func checkBackupWithPathReports(t *testing.T, s Saver) {
	t.Helper()
	created, err := BackupWithPath(s)
	if err != nil {
		t.Fatalf("backup: %v", err)
	}
	if created == "" {
		t.Fatal("BackupWithPath did not report the created backup path")
	}
	if st, err := os.Stat(created); err != nil || !st.IsDir() {
		t.Fatalf("created %s: %v", created, err)
	}
	latest, err := s.GetLatestBackup()
	if err != nil || filepath.Clean(latest) != filepath.Clean(created) {
		t.Fatalf("latest %q, created %q, err=%v", latest, created, err)
	}
	id, err := BackupSnapshotID(created)
	if err != nil || id == nil {
		t.Fatalf("snapshot identity of %s: id=%v err=%v", created, id, err)
	}
}

// TestBackupWithPath_ReportsCreatedPath checks that the stores whose backups
// are directories report the directory they created, so a verification run
// pins and rolls back to exactly that backup.
func TestBackupWithPath_ReportsCreatedPath(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	SetDryRun(false)

	bundle := filepath.Join(t.TempDir(), "cacert.pem")
	if err := os.WriteFile(bundle, []byte("pem"), 0o600); err != nil {
		t.Fatal(err)
	}
	profile := t.TempDir()
	if err := os.WriteFile(filepath.Join(profile, "cert9.db"), []byte("db"), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := map[string]Saver{
		"certifi": certifiStore{path: bundle},
		"ssl":     sslStore{path: bundle},
		"openssl": opensslStoreAt(bundle),
		"nss":     nssStore{nssType: "firefox-test", foundCertdbLocation: profile, notify: &sync.Once{}},
	}
	for name, s := range cases {
		t.Run(name, func(t *testing.T) {
			checkBackupWithPathReports(t, s)
		})
	}
}
