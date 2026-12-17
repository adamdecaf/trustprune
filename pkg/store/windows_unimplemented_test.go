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
	"errors"
	"strings"
	"testing"

	"github.com/adamdecaf/trustprune/pkg/allowlist"
)

func TestWindowsStoreMutationsAreNotImplemented(t *testing.T) {
	t.Parallel()
	s := windowsStore{}

	check := func(name string, err error) {
		t.Helper()
		if !errors.Is(err, ErrWindowsNotImplemented) {
			t.Fatalf("%s: err=%v, want ErrWindowsNotImplemented", name, err)
		}
		if !strings.Contains(err.Error(), "not implemented") || !strings.Contains(err.Error(), "Windows platform store") {
			t.Fatalf("%s: error does not say the operation is not implemented: %v", name, err)
		}
	}

	check("Add", s.Add(nil))
	check("Remove", s.Remove(allowlist.Allowlist{}))
	check("Backup", s.Backup())
	check("Restore", s.Restore(""))
	check("Restore with path", s.Restore(`C:\backups\windows`))

	path, err := s.GetLatestBackup()
	check("GetLatestBackup", err)
	if !errors.Is(err, ErrNoBackupFound) {
		t.Fatalf("GetLatestBackup: err=%v, want ErrNoBackupFound as well", err)
	}
	if path != "" {
		t.Fatalf("GetLatestBackup path=%q", path)
	}
}

// --dry-run must not print a plan or return success for an unimplemented op.
func TestWindowsStoreDryRunIsNotImplemented(t *testing.T) {
	SetDryRun(true)
	t.Cleanup(func() { SetDryRun(false) })

	s := windowsStore{}
	if err := s.Add(nil); !errors.Is(err, ErrWindowsNotImplemented) {
		t.Fatalf("Add err=%v", err)
	}
	if err := s.Remove(allowlist.Allowlist{}); !errors.Is(err, ErrWindowsNotImplemented) {
		t.Fatalf("Remove err=%v", err)
	}
	if err := s.Backup(); !errors.Is(err, ErrWindowsNotImplemented) {
		t.Fatalf("Backup err=%v", err)
	}
	if err := s.Restore(""); !errors.Is(err, ErrWindowsNotImplemented) {
		t.Fatalf("Restore err=%v", err)
	}
	if err := s.Restore("backup"); !errors.Is(err, ErrWindowsNotImplemented) {
		t.Fatalf("Restore with path err=%v", err)
	}
}

func TestBackupUnsupported(t *testing.T) {
	if err := BackupUnsupported(windowsStore{}); !errors.Is(err, ErrWindowsNotImplemented) {
		t.Fatalf("windows platform store: err=%v, want ErrWindowsNotImplemented", err)
	}
	if err := BackupUnsupported(chromeRootStore{}); !errors.Is(err, ErrChromeRootStoreReadOnly) {
		t.Fatalf("chrome root store: err=%v, want ErrChromeRootStoreReadOnly", err)
	}
}
