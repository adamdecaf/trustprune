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

package main

import (
	"crypto/x509"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/adamdecaf/trustprune/pkg/allowlist"
)

func TestCLI_BlocklistURL_LocalSignedFile(t *testing.T) {
	t.Setenv("TRUSTPRUNE_NONINTERACTIVE", "")
	dir := t.TempDir()
	path := filepath.Join(dir, "blocklist.json")
	cert, fp := blocklistTestCertificateForTest(t)
	pub := signBlocklistDataForTest(t, path, "2026-12-20T00:00:00Z", []string{fp}, nil)

	if allowlist.Blocklisted(cert) {
		t.Fatal("fresh certificate already blocklisted")
	}
	code, out, errOut := runOfflineCLI(t, "version", "-v", "--blocklist-url", path, "--blocklist-pubkey", pub)
	if code != 0 || errOut != "" {
		t.Fatalf("code=%d stderr=%q", code, errOut)
	}
	if !strings.Contains(out, "blocklist data: 2026-12-20 (external "+path+")") {
		t.Fatalf("stdout=%q", out)
	}
	// The next run, without --blocklist-url, starts from compiled-in data.
	_, out, errOut = runOfflineCLI(t, "version", "-v")
	if errOut != "" || !strings.Contains(out, "(compiled-in)") || allowlist.ActiveBlocklistData().External() {
		t.Fatalf("next run: stdout=%q stderr=%q", out, errOut)
	}

	// Explicit signature path.
	sig := filepath.Join(dir, "other.sig")
	if err := os.Rename(path+".minisig", sig); err != nil {
		t.Fatal(err)
	}
	code, out, errOut = runOfflineCLI(t, "version", "-v", "--blocklist-url", path, "--blocklist-signature", sig, "--blocklist-pubkey", pub)
	if code != 0 || errOut != "" || !strings.Contains(out, "(external ") {
		t.Fatalf("explicit signature: code=%d stdout=%q stderr=%q", code, out, errOut)
	}
}

func TestCLI_BlocklistURL_AppliesEntries(t *testing.T) {
	t.Setenv("TRUSTPRUNE_NONINTERACTIVE", "")
	dir := t.TempDir()
	path := filepath.Join(dir, "blocklist.json")
	blocked, fp := blocklistTestCertificateForTest(t)
	deniedCert, deniedFP := blocklistTestCertificateForTest(t)
	pub := signBlocklistDataForTest(t, path, "2026-12-20T00:00:00Z", []string{fp}, map[string]string{deniedFP: "CLI denied"})

	data, warnings := allowlist.LoadBlocklistData(allowlist.BlocklistDataOptions{Source: path, PubKey: pub})
	if len(warnings) != 0 {
		t.Fatal(warnings)
	}
	allowlist.SetActiveBlocklistData(data)
	defer allowlist.SetActiveBlocklistData(nil)

	if !allowlist.Blocklisted(blocked) {
		t.Error("external fingerprint not blocklisted")
	}
	names := allowlist.BlocklistNames(blocked)
	if len(names) != 1 || names[0] != allowlist.BlocklistExternal {
		t.Errorf("names = %q", names)
	}
	if ids := allowlist.BlocklistIDs(blocked); len(ids) != 1 || ids[0] != "external" {
		t.Errorf("ids = %q", ids)
	}
	if labels := allowlist.JoinLabels(allowlist.ListLabels(blocked, blocked.NotBefore)); !strings.Contains(labels, "blocklist:external") {
		t.Errorf("labels = %q", labels)
	}
	if ok, name := allowlist.Denied(deniedCert); !ok || name != "CLI denied" {
		t.Errorf("denied = %v %q", ok, name)
	}
	if allowlist.OmitFromShippedAllowlist(blocked) != true {
		t.Error("external entry not omitted")
	}
	// Both certificates are named, so Matches rejects them only because of
	// the external blocklist and denylist entries.
	al := allowlist.FromCertificates([]*x509.Certificate{blocked, deniedCert}).WithStrict(false)
	if !al.Named(blocked) || !al.Named(deniedCert) {
		t.Fatal("test certificates not named by the allowlist")
	}
	if al.Matches(blocked) || al.Matches(deniedCert) {
		t.Error("allowlist Matches kept an externally blocked or denied certificate")
	}
	allowlist.SetActiveBlocklistData(nil)
	if !al.Matches(blocked) || !al.Matches(deniedCert) {
		t.Error("named certificates not accepted after clearing external data")
	}
}

func TestCLI_BlocklistFlagsBeforeCommandKeepValues(t *testing.T) {
	t.Setenv("TRUSTPRUNE_NONINTERACTIVE", "")
	dir := t.TempDir()
	// Uppercase letters in the file name and key must survive normalization.
	path := filepath.Join(dir, "Blocklist.JSON")
	_, fp := blocklistTestCertificateForTest(t)
	pub := signBlocklistDataForTest(t, path, "2026-12-20T00:00:00Z", []string{fp}, nil)
	sig := filepath.Join(dir, "Blocklist.SIG")
	if err := os.Rename(path+".minisig", sig); err != nil {
		t.Fatal(err)
	}

	for _, args := range [][]string{
		{"--blocklist-url", path, "--blocklist-signature", sig, "--blocklist-pubkey", pub, "Version", "-v"},
		{"-blocklist-url", path, "-blocklist-pubkey", pub, "-blocklist-signature", sig, "version", "-v"},
		{"--blocklist-stale-days", "100000", "--blocklist-url", path, "--blocklist-pubkey", pub, "--blocklist-signature", sig, "VERSION", "-v"},
	} {
		code, out, errOut := runOfflineCLI(t, args...)
		if code != 0 || errOut != "" || !strings.Contains(out, "(external "+path+")") {
			t.Errorf("%v: code=%d stdout=%q stderr=%q", args, code, out, errOut)
		}
	}

	// A literal public key placed before the command is not lowercased.
	b, err := os.ReadFile(pub) // #nosec G304 -- test temp file
	if err != nil {
		t.Fatal(err)
	}
	var key string
	for _, line := range strings.Split(string(b), "\n") {
		if line != "" && !strings.HasPrefix(line, "untrusted comment:") {
			key = strings.TrimSpace(line)
		}
	}
	if key == "" || key == strings.ToLower(key) {
		t.Fatalf("public key %q has no uppercase letters", key)
	}
	code, out, errOut := runOfflineCLI(t, "--blocklist-pubkey", key, "--blocklist-url", path, "--blocklist-signature", sig, "version", "-v")
	if code != 0 || errOut != "" || !strings.Contains(out, "(external "+path+")") {
		t.Errorf("literal key: code=%d stdout=%q stderr=%q", code, out, errOut)
	}
}

func TestCLI_BlocklistURL_LoadErrors(t *testing.T) {
	t.Setenv("TRUSTPRUNE_NONINTERACTIVE", "")
	dir := t.TempDir()
	path := filepath.Join(dir, "blocklist.json")
	_, fp := blocklistTestCertificateForTest(t)
	pub := signBlocklistDataForTest(t, path, "2026-12-20T00:00:00Z", []string{fp}, nil)

	cases := []struct {
		name string
		args []string
	}{
		{"missing signature", []string{"--blocklist-url", filepath.Join(dir, "missing.json"), "--blocklist-pubkey", pub}},
		{"no pubkey", []string{"--blocklist-url", path}},
		{"tampered", nil},
	}
	tampered := filepath.Join(dir, "tampered.json")
	body, err := os.ReadFile(path) // #nosec G304 -- test temp file
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tampered, append(body, ' '), 0o644); err != nil {
		t.Fatal(err)
	}
	sig, err := os.ReadFile(path + ".minisig") // #nosec G304 -- test temp file
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tampered+".minisig", sig, 0o644); err != nil {
		t.Fatal(err)
	}
	cases[2].args = []string{"--blocklist-url", tampered, "--blocklist-pubkey", pub}

	unsigned := filepath.Join(dir, "unsigned.json")
	if err := os.WriteFile(unsigned, body, 0o644); err != nil {
		t.Fatal(err)
	}
	cases = append(cases, struct {
		name string
		args []string
	}{"unsigned", []string{"--blocklist-url", unsigned, "--blocklist-pubkey", pub}})

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			args := append([]string{"version", "-v"}, c.args...)
			code, out, errOut := runOfflineCLI(t, args...)
			wantCode := 1
			want := "failed to load blocklist data"
			switch c.name {
			case "no pubkey":
				wantCode = 2
				want = "--blocklist-url requires --blocklist-pubkey"
			case "tampered":
				want = "blocklist signature verification failed"
			}
			if code != wantCode {
				t.Fatalf("code=%d, want %d; stderr=%q", code, wantCode, errOut)
			}
			if !strings.Contains(errOut, "ERROR:") || !strings.Contains(errOut, want) {
				t.Fatalf("stderr=%q, want error containing %q", errOut, want)
			}
			if strings.Contains(errOut, "WARNING:") || strings.Contains(errOut, "allowlist signature") {
				t.Fatalf("unexpected warning or allowlist message: stderr=%q", errOut)
			}
			if allowlist.ActiveBlocklistData().External() || strings.Contains(out, "(external ") {
				t.Fatalf("unverified blocklist applied; stdout=%q", out)
			}
		})
	}
}

func TestCLI_BlocklistURL_UsageErrors(t *testing.T) {
	for _, args := range [][]string{
		{"version", "--blocklist-pubkey", "k.pub"},
		{"version", "--blocklist-signature", "s.minisig"},
		{"--non-interactive", "version", "--blocklist-stale-days", "0"},
	} {
		code, _, errOut := runOfflineCLI(t, args...)
		if code != 2 || !strings.Contains(errOut, "ERROR:") {
			t.Errorf("%v: code=%d stderr=%q", args, code, errOut)
		}
	}
}

func TestCLI_VersionVerbose_CompiledDate(t *testing.T) {
	t.Setenv("TRUSTPRUNE_NONINTERACTIVE", "")
	code, out, errOut := runOfflineCLI(t, "version", "-v")
	if code != 0 || errOut != "" {
		t.Fatalf("code=%d stderr=%q", code, errOut)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 2 || lines[1] != "blocklist data: 2026-10-21 (compiled-in)" {
		t.Fatalf("stdout=%q", out)
	}
	_, plain, _ := runOfflineCLI(t, "version")
	if strings.Contains(plain, "blocklist data") {
		t.Fatalf("plain version printed blocklist data: %q", plain)
	}
}

func TestCLI_NonInteractive_StaleWarning(t *testing.T) {
	t.Setenv("TRUSTPRUNE_NONINTERACTIVE", "")
	_, _, errOut := runOfflineCLI(t, "version")
	if strings.Contains(errOut, "older than") {
		t.Fatalf("interactive run warned: %q", errOut)
	}
	// A 1-day limit makes the compiled-in data stale regardless of today.
	code, _, errOut := runOfflineCLI(t, "--non-interactive", "version", "--blocklist-stale-days", "1")
	if code != 0 || !strings.Contains(errOut, "WARNING: blocklist data dated 2026-10-21") {
		t.Fatalf("code=%d stderr=%q", code, errOut)
	}
	_, _, errOut = runOfflineCLI(t, "version", "--non-interactive", "--blocklist-stale-days", "100000")
	if strings.Contains(errOut, "older than") {
		t.Fatalf("fresh data warned: %q", errOut)
	}
	t.Setenv("TRUSTPRUNE_NONINTERACTIVE", "1")
	_, _, errOut = runOfflineCLI(t, "version", "--blocklist-stale-days", "1")
	if !strings.Contains(errOut, "WARNING: blocklist data dated 2026-10-21") {
		t.Fatalf("env non-interactive: stderr=%q", errOut)
	}

	// A newer verified external file clears the staleness warning.
	dir := t.TempDir()
	path := filepath.Join(dir, "blocklist.json")
	pub := signBlocklistDataForTest(t, path, "2099-01-01T00:00:00Z", nil, nil)
	_, out, errOut := runOfflineCLI(t, "version", "-v", "--blocklist-stale-days", "1", "--blocklist-url", path, "--blocklist-pubkey", pub)
	if strings.Contains(errOut, "older than") || !strings.Contains(out, "blocklist data: 2099-01-01 (external ") {
		t.Fatalf("stdout=%q stderr=%q", out, errOut)
	}
}
