package store

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Two Java backups of one keystore in the same second: the one with the
// higher collision counter is newer, as Java restore orders them. Reuse must
// decide on that one, not on the earlier copy.
func TestLatestBackupMatches_JavaSameSecondUsesCounter(t *testing.T) {
	parent := t.TempDir()
	id := NewBackupIdentity("java", "/jdk/lib/security/cacerts")
	mk := func(name, hash string) string {
		f := filepath.Join(parent, name)
		if err := os.WriteFile(f, []byte(hash), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f+nssBackupSourceSuffix, []byte(id.Path+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		m := NewBackupManifest(id, hash, 0)
		m.Created = time.Unix(1765000000, 0).UTC()
		if err := WriteBackupManifest(f, m); err != nil {
			t.Fatal(err)
		}
		return f
	}
	live := contentHash(id, nil)
	mk("cacerts-1765000000.bck", live)
	newer := mk("cacerts.1-1765000000.bck", contentHash(id, []backupTrustEntry{{fingerprint: "other", state: "trusted"}}))

	latest, match, err := LatestBackupMatches(fakeSaver{latest: newer}, id, live)
	if err != nil {
		t.Fatal(err)
	}
	if latest != newer || match {
		t.Fatalf("decided on %s match=%v, want the higher counter %s with no match", latest, match, newer)
	}
}
