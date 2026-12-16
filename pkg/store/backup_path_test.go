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
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

// recordingSaver is a Backup that records a path of its own, like a real store.
type recordingSaver struct {
	fakeSaver
	path   string
	record bool
}

func (r recordingSaver) Backup() error {
	if r.record {
		recordBackupPath(r.path)
	}
	return nil
}

func TestBackupWithPath_OverlappingCallsKeepTheirOwnPath(t *testing.T) {
	const n = 8
	got := make([]string, n)
	errs := make([]error, n)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			s := recordingSaver{path: fmt.Sprintf("/backups/%d", i), record: true}
			got[i], errs[i] = BackupWithPath(s)
		}(i)
	}
	close(start)
	wg.Wait()
	for i := 0; i < n; i++ {
		if errs[i] != nil || got[i] != fmt.Sprintf("/backups/%d", i) {
			t.Errorf("call %d: created %q err=%v", i, got[i], errs[i])
		}
	}
}

func TestBackupWithPath_ReportsNothingWhenNoBackupWasCreated(t *testing.T) {
	created, err := BackupWithPath(recordingSaver{path: "/backups/stale", record: true})
	if err != nil || created != "/backups/stale" {
		t.Fatalf("created %q err=%v", created, err)
	}
	// A later call that creates nothing (dry-run) must not report the
	// previous call's path.
	created, err = BackupWithPath(recordingSaver{record: false})
	if err != nil || created != "" {
		t.Fatalf("dry-run created %q err=%v, want empty", created, err)
	}
}

func TestBackupWithPath_RealStores(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	SetDryRun(false)
	bundle := filepath.Join(t.TempDir(), "cacert.pem")
	if err := os.WriteFile(bundle, []byte("pem"), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := ForAppWithStore("certifi", bundle)
	if err != nil {
		t.Fatal(err)
	}
	created, err := BackupWithPath(s)
	if err != nil || created == "" {
		t.Fatalf("created %q err=%v", created, err)
	}
	if _, err := os.Stat(created); err != nil {
		t.Fatalf("created path %s: %v", created, err)
	}
	latest, err := s.GetLatestBackup()
	if err != nil || filepath.Base(latest) != filepath.Base(created) {
		t.Fatalf("latest %q, created %q, err=%v", latest, created, err)
	}
	SetDryRun(true)
	t.Cleanup(func() { SetDryRun(false) })
	if created, err := BackupWithPath(s); err != nil || created != "" {
		t.Fatalf("dry-run created %q err=%v, want empty", created, err)
	}
}
