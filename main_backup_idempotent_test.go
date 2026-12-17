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
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLI_BackupIfChangedAndKeep(t *testing.T) {
	bin := cliBinary(t)
	home := t.TempDir()
	src, err := os.ReadFile(filepath.Join("testdata", "lots.crt"))
	if err != nil {
		t.Fatal(err)
	}
	bundle := filepath.Join(t.TempDir(), "cacert.pem")
	if err := os.WriteFile(bundle, src, 0o600); err != nil {
		t.Fatal(err)
	}

	for _, n := range []string{"0", "-1"} {
		res := runCLI(t, bin, home, "backup", "--app", "certifi", "--store", bundle, "--keep", n)
		assertUsageError(t, res, "--keep must be 1 or more")
	}

	for i := 0; i < 10; i++ {
		res := runCLI(t, bin, home, "backup", "--app", "certifi", "--store", bundle, "--if-changed")
		if res.code != 0 {
			t.Fatalf("run %d: code=%d stderr=%q", i+1, res.code, res.stderr)
		}
		if i > 0 && !strings.HasPrefix(res.stdout, "Backup skipped, certifi store unchanged since ") {
			t.Fatalf("run %d stdout %q", i+1, res.stdout)
		}
	}
	dir := filepath.Join(trustpruneBackupRoot(home), "certifi")
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var backups []string
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), "trustprune-backup-") {
			backups = append(backups, e.Name())
		}
	}
	if len(backups) != 1 {
		t.Fatalf("backups after 10 runs: %v", backups)
	}
	// The manifest sits beside the backup directory, not inside it.
	if _, err := os.Stat(filepath.Join(dir, "."+backups[0]+".trustprune-backup.json")); err != nil {
		t.Fatal(err)
	}

	res := runCLI(t, bin, home, "backup", "--app", "certifi", "--store", bundle, "--keep", "1", "--dry-run")
	if res.code != 0 {
		t.Fatalf("keep dry-run: code=%d stderr=%q", res.code, res.stderr)
	}
}
