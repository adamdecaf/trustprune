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
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// javaSymlinkEnv makes k1 and k2 with different contents and a cacerts
// symlink that points at k1.
func javaSymlinkEnv(t *testing.T) (link, k1, k2, backup string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("creating symlinks needs extra privileges on Windows")
	}
	a, _ := javaSourceTestHome(t)
	dir := t.TempDir()
	k1 = a
	k2 = filepath.Join(dir, "cacerts-k2")
	if err := os.WriteFile(k2, []byte("K2"), 0o644); err != nil {
		t.Fatal(err)
	}
	link = filepath.Join(dir, "cacerts")
	if err := os.Symlink(k1, link); err != nil {
		t.Skipf("symlink: %v", err)
	}
	s := JavaStoreAt(link).(javaStore)
	if err := s.Backup(); err != nil {
		t.Fatal(err)
	}
	var err error
	backup, err = s.GetLatestBackup()
	if err != nil {
		t.Fatal(err)
	}
	return link, k1, k2, backup
}

func retarget(t *testing.T, link, to string) {
	t.Helper()
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(to, link); err != nil {
		t.Fatal(err)
	}
}

func TestJavaRollback_RefusesRetargetedSymlink(t *testing.T) {
	link, k1, k2, backup := javaSymlinkEnv(t)
	if got, _ := readJavaBackupTarget(backup); got != javaCanonicalPath(mustEval(t, k1)) {
		t.Fatalf("recorded target %q, want resolved %q", got, k1)
	}
	if got, _ := readJavaBackupSource(backup); got != javaCanonicalPath(link) {
		t.Fatalf("recorded source %q, want lexical %q", got, link)
	}
	retarget(t, link, k2)
	s := JavaStoreAt(link).(javaStore)
	if err := s.RestoreRollback(backup); err == nil || !strings.Contains(err.Error(), "refusing rollback") {
		t.Fatalf("RestoreRollback err=%v, want refusing rollback", err)
	}
	if got, _ := os.ReadFile(k2); !bytes.Equal(got, []byte("K2")) {
		t.Fatalf("rollback overwrote K2: %q", got)
	}
	// Not retargeted: rollback restores K1.
	retarget(t, link, k1)
	if err := os.WriteFile(k1, []byte("MUTATED"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := s.RestoreRollback(backup); err != nil {
		t.Fatalf("RestoreRollback to the original target: %v", err)
	}
	if got, _ := os.ReadFile(k1); !bytes.Equal(got, []byte("ORIG-"+k1)) {
		t.Fatalf("K1 not restored: %q", got)
	}
}

func TestJavaRollback_LegacySymlinkRecordRefused(t *testing.T) {
	link, _, _, backup := javaSymlinkEnv(t)
	// A backup from before .target sidecars.
	if err := os.Remove(backup + javaBackupTargetSuffix); err != nil {
		t.Fatal(err)
	}
	err := JavaStoreAt(link).(javaStore).RestoreRollback(backup)
	if err == nil || !strings.Contains(err.Error(), "refusing rollback") {
		t.Fatalf("RestoreRollback err=%v, want refusing rollback for a legacy symlink record", err)
	}
	// Explicit restore keeps its existing behavior for legacy records.
	if err := JavaStoreAt(link).Restore(backup); err != nil {
		t.Fatalf("explicit Restore of a legacy backup: %v", err)
	}
}

func mustEval(t *testing.T, p string) string {
	t.Helper()
	r, err := filepath.EvalSymlinks(p)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestJavaBackup_TargetWriteFailureRemovesSource(t *testing.T) {
	a, _ := javaSourceTestHome(t)
	dir := t.TempDir()
	name := filepath.Join(dir, "cacerts-1700000000.bck")
	// A directory at the .target path makes the target write fail.
	if err := os.Mkdir(name+javaBackupTargetSuffix, 0o700); err != nil {
		t.Fatal(err)
	}
	// A name whose .target exists counts as taken, so call the writer directly.
	if err := writeJavaBackupSource(name, a, javaResolvedPath(a)); err == nil {
		t.Fatal("source record written although the target record could not be written")
	}
	if _, err := os.Lstat(name + javaBackupSourceSuffix); !os.IsNotExist(err) {
		t.Fatalf(".source left behind after the target record failed: %v", err)
	}
}

func TestJavaBackup_RefusesRetargetDuringCopy(t *testing.T) {
	link, k1, k2, _ := javaSymlinkEnv(t)
	dir := t.TempDir()
	orig := javaBackupBeforePublish
	t.Cleanup(func() { javaBackupBeforePublish = orig })
	// After the copy and the records, retarget to k2 before publishing.
	javaBackupBeforePublish = func() error {
		if err := os.Remove(link); err != nil {
			return err
		}
		return os.Symlink(k2, link)
	}
	_, err := createJavaBackupFile(dir, "cacerts", 1700000000, link)
	if err == nil || !strings.Contains(err.Error(), "different file") {
		t.Fatalf("err=%v, want refusal after a retarget during the copy", err)
	}
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		if strings.HasSuffix(e.Name(), ".bck") {
			t.Fatalf("backup %s published after a retarget", e.Name())
		}
	}
	_ = k1
}

func TestJavaRollback_InstallsValidatedPath(t *testing.T) {
	link, k1, _, backup := javaSymlinkEnv(t)
	got, err := checkJavaRollbackTarget(backup, link)
	if err != nil {
		t.Fatal(err)
	}
	if got != mustEval(t, k1) {
		t.Fatalf("validated path %q, want %q", got, mustEval(t, k1))
	}
}

func TestJavaBackup_TargetRecordsCopiedKeystore(t *testing.T) {
	link, k1, k2, _ := javaSymlinkEnv(t)
	dir := t.TempDir()
	target := javaResolvedPath(link)
	if target != javaCanonicalPath(mustEval(t, k1)) {
		t.Fatalf("resolved %q, want %q", target, k1)
	}
	// The link points at another keystore while the records are written.
	// The .target record must still name the keystore whose bytes were
	// copied, not where the link points now.
	retarget(t, link, k2)
	name := filepath.Join(dir, "cacerts-1700000000.bck")
	if err := writeJavaBackupSource(name, link, target); err != nil {
		t.Fatal(err)
	}
	if got, err := readJavaBackupTarget(name); err != nil || got != target {
		t.Fatalf(".target = %q err=%v, want the copied keystore %q", got, err, target)
	}
	if got, _ := readJavaBackupSource(name); got != javaCanonicalPath(link) {
		t.Fatalf(".source = %q, want lexical %q", got, link)
	}
}

func TestJavaBackup_CapturesSnapshotIdentityBeforeReturn(t *testing.T) {
	a, _ := javaSourceTestHome(t)
	SetDryRun(false)
	s := JavaStoreAt(a)
	created, snap, snapErr, err := BackupWithPathAndSnapshot(s)
	if err != nil || snapErr != nil {
		t.Fatalf("backup: err=%v snapErr=%v", err, snapErr)
	}
	if created == "" || snap == nil {
		t.Fatalf("created %q snap=%v, want the backup and its captured identity", created, snap)
	}
	release, err := PinBackupSnapshotForRollback(created, snap)
	if err != nil {
		t.Fatalf("pin of the unchanged backup: %v", err)
	}
	release()

	// The backup is pruned and another backup takes its name after Backup
	// returned. The identity captured during publication still refuses it.
	successor := created + ".successor"
	if err := os.WriteFile(successor, []byte("successor"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(created); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(successor, created); err != nil {
		t.Fatal(err)
	}
	release, err = PinBackupSnapshotForRollback(created, snap)
	if err == nil {
		release()
		t.Fatal("pinned the successor, want refusal")
	}
	if !strings.Contains(err.Error(), "replaced") {
		t.Fatalf("err=%v, want refusal of the successor", err)
	}

	// A plain Backup does not record an identity for a later call.
	if _, snap, _, err := BackupWithPathAndSnapshot(recordingSaver{}); err != nil || snap != nil {
		t.Fatalf("store without capture: snap=%v err=%v", snap, err)
	}
}

func TestBackupWithPath_DoesNotCaptureSnapshotIdentity(t *testing.T) {
	a, _ := javaSourceTestHome(t)
	SetDryRun(false)
	s := JavaStoreAt(a)
	created, err := BackupWithPath(s)
	if err != nil || created == "" {
		t.Fatalf("backup: created %q err=%v", created, err)
	}
	if recordingBackupSnapshot() {
		t.Fatal("snapshot recording still active after BackupWithPath")
	}

	// Java records the identity only when the caller asked for it.
	var seen bool
	orig := javaBackupBeforePublish
	javaBackupBeforePublish = func() error {
		seen = recordingBackupSnapshot()
		return nil
	}
	t.Cleanup(func() { javaBackupBeforePublish = orig })
	if _, err := BackupWithPath(s); err != nil {
		t.Fatal(err)
	}
	if seen {
		t.Fatal("BackupWithPath asked Java to capture the snapshot identity")
	}
	seen = false
	created, snap, snapErr, err := BackupWithPathAndSnapshot(s)
	if err != nil || snapErr != nil || created == "" || snap == nil {
		t.Fatalf("BackupWithPathAndSnapshot: created %q snap=%v snapErr=%v err=%v", created, snap, snapErr, err)
	}
	if !seen {
		t.Fatal("BackupWithPathAndSnapshot did not ask Java to capture the snapshot identity")
	}
}
