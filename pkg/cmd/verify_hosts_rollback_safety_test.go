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
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/adamdecaf/trustprune/pkg/allowlist"
	"github.com/adamdecaf/trustprune/pkg/store"
	"github.com/adamdecaf/trustprune/pkg/verify"
)

// duringVerification runs fn once, while allowlist is checking hosts, by
// calling it from the verification dialer before the dial.
func duringVerification(t *testing.T, e verifyEnv, fn func()) {
	t.Helper()
	done := false
	SetVerifyDialContext(verify.Options{DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		if !done {
			done = true
			fn()
		}
		return (&net.Dialer{}).DialContext(ctx, network, e.host)
	}})
}

func TestAllowlistVerify_RetentionKeepsRollbackSnapshot(t *testing.T) {
	e := newVerifyEnv(t)
	// An older backup, so retention has something to prune besides the
	// snapshot the verification run takes.
	captureStdout(t, func() error { return BackupForAppWithFile("certifi", e.bundle) })
	before := trustpruneBackups(t, e.backups)
	if len(before) != 1 {
		t.Fatalf("backups %v", before)
	}

	var snapshot string
	var pruneErr error
	duringVerification(t, e, func() {
		all := trustpruneBackups(t, e.backups)
		for _, b := range all {
			if b != before[0] {
				snapshot = b
			}
		}
		// A separate backup of the pruned store with --keep 1. It keeps
		// the newest copy, taken after the change, and would otherwise
		// remove the pre-change snapshot.
		captureStdout(t, func() error {
			pruneErr = BackupForAppWithFileOpts("certifi", e.bundle, BackupOptions{Keep: 1})
			return nil
		})
	})
	_, stderr, err := e.run(t, e.host, "", true)
	if pruneErr != nil {
		t.Fatalf("retention: %v", pruneErr)
	}
	if snapshot == "" {
		t.Fatal("verification run took no snapshot")
	}
	if !errors.Is(err, ErrVerifyRolledBack) {
		t.Fatalf("err=%v, want ErrVerifyRolledBack; stderr=%q", err, stderr)
	}
	if !bytes.Equal(e.contents(t), e.before) {
		t.Fatal("store is not byte-identical after rollback")
	}

	// Once the run is over, the snapshot is no longer protected.
	captureStdout(t, func() error { return BackupForAppWithFileOpts("certifi", e.bundle, BackupOptions{Keep: 1}) })
	for _, b := range trustpruneBackups(t, e.backups) {
		if b == snapshot {
			t.Fatalf("snapshot %s still kept after the run finished", snapshot)
		}
	}
}

// symlinkEnv points link at bundle a, and returns a second bundle b.
func symlinkEnv(t *testing.T, e verifyEnv) (link, other string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("creating symlinks needs extra privileges on Windows")
	}
	dir := t.TempDir()
	link = filepath.Join(dir, "cacert.pem")
	if err := os.Symlink(e.bundle, link); err != nil {
		t.Skipf("symlink: %v", err)
	}
	other = filepath.Join(dir, "other-cacert.pem")
	// A different bundle: the same roots without the last one.
	if err := os.WriteFile(other, e.before[:len(e.before)/2], 0o600); err != nil {
		t.Fatal(err)
	}
	return link, other
}

func TestAllowlistVerify_CertifiRollbackRefusesRetargetedSymlink(t *testing.T) {
	for _, force := range []bool{false, true} {
		t.Run(map[bool]string{false: "without --force", true: "with --force"}[force], func(t *testing.T) {
			e := newVerifyEnv(t)
			link, other := symlinkEnv(t, e)
			otherBefore, err := os.ReadFile(other)
			if err != nil {
				t.Fatal(err)
			}
			store.SetForceRestore(force)
			t.Cleanup(func() { store.SetForceRestore(false) })

			duringVerification(t, e, func() {
				if err := os.Remove(link); err != nil {
					t.Error(err)
				}
				if err := os.Symlink(other, link); err != nil {
					t.Error(err)
				}
			})

			SetAllowlistBackup(true)
			SetAllowlistVerify(e.host, "")
			if err := PrepareAllowlistVerify("certifi", true); err != nil {
				t.Fatal(err)
			}
			var runErr error
			stderr := captureStderr(t, func() {
				captureStdout(t, func() error {
					runErr = AllowlistForAppWithStore("certifi", link, e.alPath, allowlist.FetchOptions{}, io.Discard)
					return nil
				})
			})
			if runErr == nil || errors.Is(runErr, ErrVerifyRolledBack) {
				t.Fatalf("err=%v, want a refused rollback; stderr=%q", runErr, stderr)
			}
			if !strings.Contains(runErr.Error(), "rollback failed") {
				t.Fatalf("err=%v, want the rollback failure; stderr=%q", runErr, stderr)
			}
			if got, _ := os.ReadFile(other); !bytes.Equal(got, otherBefore) {
				t.Fatal("rollback wrote the snapshot into the other bundle")
			}
			if bytes.Equal(e.contents(t), e.before) {
				t.Fatal("original bundle was not pruned; the test did not reach verification")
			}
		})
	}
}

func TestEnsureBackupSnapshot_IdentityOnlyWhenVerifying(t *testing.T) {
	e := newVerifyEnv(t)
	s, err := store.ForAppWithStore("certifi", e.bundle)
	if err != nil {
		t.Fatal(err)
	}
	store.SetDryRun(false)

	SetAllowlistVerify("", "")
	snapshot, snapID, _, err := ensureBackupSnapshot(s, "certifi", io.Discard)
	if err != nil || snapshot == "" {
		t.Fatalf("backup without verification: snapshot %q err=%v", snapshot, err)
	}
	if snapID != nil {
		t.Fatal("snapshot identity captured although verification was not requested")
	}

	SetAllowlistVerify("example.com", "")
	snapshot, snapID, _, err = ensureBackupSnapshot(s, "certifi", io.Discard)
	if err != nil || snapshot == "" {
		t.Fatalf("backup with verification: snapshot %q err=%v", snapshot, err)
	}
	if snapID == nil {
		t.Fatal("no snapshot identity although verification was requested")
	}
}
