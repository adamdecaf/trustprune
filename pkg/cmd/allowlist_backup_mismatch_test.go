// Copyright 2026 Adam Shannon
//
// SPDX-License-Identifier: GPL-3.0-only
//
// Licensed under the GNU General Public License v3.0 only (GPL-3.0-only).
// You may obtain a copy of the License at
//
//     https://www.gnu.org/licenses/gpl-3.0.html
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package cmd

import (
	"bytes"
	"errors"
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

// When the saved copy cannot be hashed, it is not a verified backup either:
// allowlist --backup stops before changing the store.
func TestAllowlistBackup_RefusesWhenSavedCopyCannotBeVerified(t *testing.T) {
	bundle, _ := certifiBackupEnv(t)
	before, err := os.ReadFile(bundle)
	if err != nil {
		t.Fatal(err)
	}
	certs, err := certutil.FromFile(bundle)
	if err != nil || len(certs) < 2 {
		t.Fatalf("bundle: %d %v", len(certs), err)
	}
	al := allowlist.Allowlist{Fingerprints: []string{certutil.GetHexSHA256Fingerprint(*certs[0])}}
	alPath := filepath.Join(t.TempDir(), "allowlist.yaml")
	if err := al.ToFile(alPath); err != nil {
		t.Fatal(err)
	}
	// The saved bundle becomes a directory, which cannot be hashed.
	store.SetAfterBackupHook(func(created string) {
		saved := filepath.Join(created, "cacert.pem")
		if err := os.Remove(saved); err != nil {
			t.Error(err)
		}
		if err := os.Mkdir(saved, 0o700); err != nil {
			t.Error(err)
		}
	})
	t.Cleanup(func() { store.SetAfterBackupHook(nil) })

	SetAllowlistBackup(true)
	var runErr error
	captureStdout(t, func() error {
		_ = captureStderr(t, func() {
			runErr = AllowlistForAppWithStore("certifi", bundle, alPath, allowlist.FetchOptions{}, nil)
		})
		return nil
	})
	if runErr == nil || !strings.Contains(runErr.Error(), "verif") {
		t.Fatalf("allowlist --backup err=%v, want refusal because the saved copy is unverified", runErr)
	}
	after, err := os.ReadFile(bundle)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("allowlist changed the store after its backup could not be verified")
	}
}

// allowlist --backup --check reports pending changes through its exit code
// even when it would first take a backup, and writes nothing.
func TestAllowlistBackupCheck_ReportsPendingChanges(t *testing.T) {
	bundle, backups := certifiBackupEnv(t)
	resetAllowlistCheckState(t)
	before, err := os.ReadFile(bundle)
	if err != nil {
		t.Fatal(err)
	}
	certs, err := certutil.FromFile(bundle)
	if err != nil || len(certs) < 2 {
		t.Fatalf("bundle: %d %v", len(certs), err)
	}
	// Keep one certificate the allowlist can keep, so the plan removes the
	// rest without emptying the bundle.
	var al allowlist.Allowlist
	for _, c := range certs {
		fp := certutil.GetHexSHA256Fingerprint(*c)
		if (allowlist.Allowlist{Fingerprints: []string{fp}}).Matches(c) {
			al.Fingerprints = []string{fp}
			break
		}
	}
	if len(al.Fingerprints) == 0 {
		t.Fatal("no keepable certificate")
	}
	alPath := filepath.Join(t.TempDir(), "allowlist.yaml")
	if err := al.ToFile(alPath); err != nil {
		t.Fatal(err)
	}

	SetAllowlistBackup(true)
	SetAllowlistCheck(true)
	store.SetDryRun(true)
	store.SetAllowlistCountOnly(true)
	var out bytes.Buffer
	var runErr error
	_ = captureStderr(t, func() {
		runErr = AllowlistForAppWithStore("certifi", bundle, alPath, allowlist.FetchOptions{}, &out)
	})
	if !errors.Is(runErr, ErrChangesPending) {
		t.Fatalf("err=%v, want ErrChangesPending; output %q", runErr, out.String())
	}
	after, err := os.ReadFile(bundle)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("--backup --check changed the store")
	}
	if got := trustpruneBackups(t, backups); len(got) != 0 {
		t.Fatalf("--backup --check made a backup: %v", got)
	}
}
