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
	"os"
	"path/filepath"
	"testing"
)

// A distrust file restore would bring back is part of the hash even when the
// certificate it names is not in any trusted directory, and so is a file in
// a managed directory that certctl does not read but Backup copies.
func TestFreebsdBackupHashCoversUntrustedAndManagedFiles(t *testing.T) {
	e := newFreebsdEnv(t)
	s := e.store
	certs := freebsdTestCerts(t, 2)
	writeFreebsdPEM(t, filepath.Join(e.base, "trusted"), "a.pem", certs[0])
	id := NewBackupIdentity("freebsd", s.layout.certDest)

	hash := func() (string, int) {
		t.Helper()
		h, n, err := StoreContentHash(s, id)
		if err != nil {
			t.Fatal(err)
		}
		return h, n
	}
	before, n0 := hash()
	if n0 != 1 {
		t.Fatalf("count %d, want 1", n0)
	}

	// certs[1] is not trusted anywhere; distrusting it changes nothing List
	// shows, but a restore of the backup would remove this file.
	writeFreebsdPEM(t, s.layout.distrustDir, "b.pem", certs[1])
	listed, err := s.List(nil)
	if err != nil || len(listed) != 1 {
		t.Fatalf("List: %d %v", len(listed), err)
	}
	afterDistrust, _ := hash()
	if afterDistrust == before {
		t.Fatal("distrust entry for an untrusted certificate did not change the hash")
	}

	// 14.2 certctl reads only .pem/.crt/.cer names; Backup copies everything.
	if err := os.MkdirAll(s.layout.addDir, 0o755); err != nil { //nolint:gosec // test fixture
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.layout.addDir, "notes.txt"), []byte("x\n"), 0o644); err != nil { //nolint:gosec // test fixture
		t.Fatal(err)
	}
	afterNote, n := hash()
	if afterNote == afterDistrust {
		t.Fatal("file in a managed directory did not change the hash")
	}
	if n != 2 {
		t.Fatalf("count %d, want 2 (one trusted, one distrusted)", n)
	}
}
