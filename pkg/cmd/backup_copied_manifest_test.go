package cmd

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/adamdecaf/trustprune/pkg/store"
)

// A store directory can hold a file named trustprune-backup.json, which the
// backup copies. Stamping the backup must keep that copy, because it may
// hold certificates. The backup then gets no manifest of its own.
func TestBackup_KeepsCopiedManifestName(t *testing.T) {
	_, backups := certifiBackupEnv(t)
	pem, err := os.ReadFile(filepath.Join("..", "..", "testdata", "example.crt"))
	if err != nil {
		t.Fatal(err)
	}
	var copied string
	store.SetAfterBackupHook(func(created string) {
		copied = filepath.Join(created, store.BackupManifestName)
		if err := os.WriteFile(copied, pem, 0o644); err != nil {
			t.Error(err)
		}
	})
	t.Cleanup(func() { store.SetAfterBackupHook(nil) })

	bundle := writeLotsBundle(t, filepath.Join(t.TempDir(), "cacert.pem"))
	var stderr string
	captureStdout(t, func() error {
		stderr = captureStderr(t, func() {
			if err := BackupForAppWithFileOpts("certifi", bundle, BackupOptions{}); err != nil {
				t.Errorf("backup: %v", err)
			}
		})
		return nil
	})
	if copied == "" {
		t.Fatal("backup path was not reported")
	}
	got, err := os.ReadFile(copied)
	if err != nil {
		t.Fatalf("copied %s: %v", store.BackupManifestName, err)
	}
	if !bytes.Equal(got, pem) {
		t.Fatalf("copied %s was replaced or removed:\n%s", store.BackupManifestName, got)
	}
	if !strings.Contains(stderr, "which is kept") {
		t.Fatalf("stderr %q", stderr)
	}
	if n := len(trustpruneBackups(t, backups)); n != 1 {
		t.Fatalf("backups: %d", n)
	}
}
