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
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLI_AllowlistKeys(t *testing.T) {
	local, err := os.ReadFile("testdata/localcert.pem")
	if err != nil {
		t.Fatal(err)
	}
	example, err := os.ReadFile("testdata/example.crt")
	if err != nil {
		t.Fatal(err)
	}
	fp1 := fingerprintOfPEM(t, local)
	fp2 := fingerprintOfPEM(t, example)
	original := append(append([]byte{}, local...), example...)

	cases := []struct {
		name    string
		body    string
		unknown bool
		kept    int
	}{
		{name: "yaml", body: "fingerprints: [" + fp1 + "]\n", kept: 1},
		{name: "legacy yaml", body: "Fingerprints: [" + fp1 + ", " + fp2 + "]\n", kept: 2},
		{name: "legacy json", body: fmt.Sprintf("{\"Fingerprints\":[%q,%q]}", fp1, fp2), kept: 2},
		{name: "unknown yaml", body: "fingerprints: [" + fp1 + "]\nfingerprint: [" + fp2 + "]\n", unknown: true},
		{name: "only unknown yaml", body: "fingerprint: [" + fp2 + "]\n", unknown: true},
		{name: "unknown json", body: fmt.Sprintf("{\"fingerprints\":[%q],\"fingerprint\":[%q]}", fp1, fp2), unknown: true},
	}
	for _, tc := range cases {
		for _, mode := range []string{"allowlist", "dry-run", "check", "create"} {
			t.Run(tc.name+"/"+mode, func(t *testing.T) {
				home := t.TempDir()
				t.Setenv("HOME", home)
				t.Setenv("USERPROFILE", home)
				t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
				dir := t.TempDir()
				bundle := filepath.Join(dir, "bundle.pem")
				al := filepath.Join(dir, "allow.yaml")
				output := filepath.Join(dir, "created.pem")
				if err := os.WriteFile(bundle, original, 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(al, []byte(tc.body), 0o600); err != nil {
					t.Fatal(err)
				}
				args := []string{"allowlist", "--app", "openssl", "--bundle", bundle, "--file", al, "--backup", "-v"}
				switch mode {
				case "dry-run":
					args = append(args, "--dry-run")
				case "check":
					args = append(args, "--check")
				case "create":
					args = []string{"create", "--app", "openssl", "--bundle", bundle, "--file", al, "--out", output}
				}
				code, out, errOut := runOfflineCLI(t, args...)
				got, err := os.ReadFile(bundle) // #nosec G304 -- test temp file
				if err != nil {
					t.Fatal(err)
				}
				if tc.unknown {
					if code != 1 || !strings.Contains(errOut, al+": unknown key \"fingerprint\"") {
						t.Fatalf("code=%d stdout=%q stderr=%q", code, out, errOut)
					}
					if !bytes.Equal(got, original) {
						t.Error("bundle changed")
					}
					entries, err := os.ReadDir(home)
					if err != nil {
						t.Fatal(err)
					}
					if len(entries) != 0 {
						t.Errorf("backup or other home files written: %v", entries)
					}
					if _, err := os.Stat(output); !os.IsNotExist(err) {
						t.Errorf("create output exists or cannot be checked: %v", err)
					}
					return
				}
				if mode == "check" {
					want := 0
					if tc.kept == 1 {
						want = 3
					}
					if code != want {
						t.Fatalf("code=%d, want %d; stdout=%q stderr=%q", code, want, out, errOut)
					}
					return
				}
				if code != 0 {
					t.Fatalf("code=%d stdout=%q stderr=%q", code, out, errOut)
				}
				begin := []byte("-----BEGIN CERTIFICATE-----")
				switch mode {
				case "allowlist":
					if n := bytes.Count(got, begin); n != tc.kept {
						t.Errorf("bundle has %d certificates, want %d", n, tc.kept)
					}
				case "create":
					created, err := os.ReadFile(output) // #nosec G304 -- test temp file
					if err != nil {
						t.Fatal(err)
					}
					if n := bytes.Count(created, begin); n != tc.kept {
						t.Errorf("created bundle has %d certificates, want %d", n, tc.kept)
					}
				}
			})
		}
	}
}
