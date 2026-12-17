package cmd

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/adamdecaf/trustprune/pkg/allowlist"
	"github.com/adamdecaf/trustprune/pkg/certutil"
	"github.com/adamdecaf/trustprune/pkg/store"
)

// allowlist --backup must not change the store when the backup it just took
// does not hold the state the store had before the copy.
func TestAllowlistBackup_RefusesWhenSavedCopyDiffers(t *testing.T) {
	bundle, _ := certifiBackupEnv(t)
	before, err := os.ReadFile(bundle)
	if err != nil {
		t.Fatal(err)
	}
	certs, err := certutil.FromFile(bundle)
	if err != nil || len(certs) < 2 {
		t.Fatalf("bundle: %d %v", len(certs), err)
	}
	// An allowlist that keeps only one certificate, so a run that goes
	// ahead would change the store.
	al := allowlist.Allowlist{Fingerprints: []string{certutil.GetHexSHA256Fingerprint(*certs[0])}}
	alPath := filepath.Join(t.TempDir(), "allowlist.yaml")
	if err := al.ToFile(alPath); err != nil {
		t.Fatal(err)
	}

	store.SetAfterBackupHook(func(created string) {
		if err := certutil.ToFile(filepath.Join(created, "cacert.pem"), certs[1:]); err != nil {
			t.Error(err)
		}
	})
	t.Cleanup(func() { store.SetAfterBackupHook(nil) })

	SetAllowlistBackup(true)
	var runErr error
	var stderr string
	captureStdout(t, func() error {
		stderr = captureStderr(t, func() {
			runErr = AllowlistForAppWithStore("certifi", bundle, alPath, allowlist.FetchOptions{}, nil)
		})
		return nil
	})
	if runErr == nil || !strings.Contains(runErr.Error(), "saved") {
		t.Fatalf("allowlist --backup err=%v, want refusal because the saved copy differs; stderr=%q", runErr, stderr)
	}
	after, err := os.ReadFile(bundle)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("allowlist changed the store after its backup was not a verified copy")
	}
}
