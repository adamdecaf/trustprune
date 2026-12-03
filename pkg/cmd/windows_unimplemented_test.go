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
	"errors"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/adamdecaf/trustprune/pkg/allowlist"
	"github.com/adamdecaf/trustprune/pkg/store"
)

func TestWindowsPlatformCommandsAreNotImplemented(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows platform store")
	}

	home, _, alPath := allowlistNoBackupEnv(t)
	cert := filepath.Join("..", "..", "testdata", "example.crt")

	check := func(name string, err error) {
		t.Helper()
		if !errors.Is(err, store.ErrWindowsNotImplemented) {
			t.Fatalf("%s: err=%v, want ErrWindowsNotImplemented", name, err)
		}
	}

	for _, dry := range []bool{false, true} {
		store.SetDryRun(dry)
		t.Cleanup(func() { store.SetDryRun(false) })
		suffix := ""
		if dry {
			suffix = " dry-run"
		}
		check("backup"+suffix, BackupForPlatform())
		check("restore"+suffix, RestoreForPlatform(""))
		check("restore --backup"+suffix, RestoreForPlatform(filepath.Join(home, "backup")))
		check("add"+suffix, AddCertsFromFile(cert))
		check("allowlist"+suffix, AllowlistForPlatform(alPath, allowlist.FetchOptions{}, nil))
	}
}
