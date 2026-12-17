//go:build linux

package store

import (
	"path/filepath"
	"testing"

	"github.com/adamdecaf/trustprune/pkg/allowlist"
)

// A missing or unreadable CA directory is an error for Remove (which
// --check and --dry-run run as a plan), not an empty plan. An empty but
// readable directory still plans nothing.
func TestLinuxRemove_MissingCADirIsAnError(t *testing.T) {
	s := linuxTestStore(t)
	al := allowlist.FromCertificates(nil)

	missing := s
	missing.ca.dir = filepath.Join(t.TempDir(), "does-not-exist")
	if err := missing.Remove(al); err == nil {
		t.Fatal("missing CA directory: want an error")
	}

	empty := s
	empty.ca.dir = t.TempDir()
	SetDryRun(true)
	t.Cleanup(func() { SetDryRun(false) })
	if err := empty.Remove(al); err != nil {
		t.Fatalf("empty readable CA directory: %v", err)
	}

	none := s
	none.ca.dir = ""
	if err := none.Remove(al); err == nil {
		t.Fatal("no CA directory: want an error")
	}
}
