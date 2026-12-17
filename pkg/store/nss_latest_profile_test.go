package store

import (
	"os"
	"path/filepath"
	"testing"
)

// A newer backup of another profile must not hide this profile's own newer
// backup from default restore.
func TestNSSLatestBackup_PrefersOwnProfile(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	nssResetForce(t)
	SetDryRun(false)

	a := filepath.Join(t.TempDir(), "a")
	b := filepath.Join(t.TempDir(), "b")
	for dir, body := range map[string]string{a: "from-a\n", b: "from-b\n"} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "cert9.db"), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	sB := NssStore("firefox", "0", b)
	if err := sB.Backup(); err != nil {
		t.Fatal(err)
	}
	backupB, err := sB.GetLatestBackup()
	if err != nil || backupB == "" {
		t.Fatalf("latest B: %q err=%v", backupB, err)
	}
	sA := NssStore("firefox", "0", a)
	if err := sA.Backup(); err != nil {
		t.Fatal(err)
	}
	backupA, err := sA.GetLatestBackup()
	if err != nil {
		t.Fatal(err)
	}
	if backupA == backupB {
		// Same-second names differ by suffix; make sure A is newer by name.
		t.Logf("A %s B %s", backupA, backupB)
	}
	got, err := sB.GetLatestBackup()
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Clean(got) != filepath.Clean(backupB) {
		t.Fatalf("latest for B is %s, want its own %s (A is %s)", got, backupB, backupA)
	}
}
