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
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/adamdecaf/trustprune/pkg/allowlist"
)

func TestCLI_ExternalBlocklistFailsBeforeWrites(t *testing.T) {
	t.Setenv("TRUSTPRUNE_NONINTERACTIVE", "")
	read := func(t *testing.T, path string) []byte {
		t.Helper()
		b, err := os.ReadFile(path) // #nosec G304 -- test file
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	local := read(t, "testdata/localcert.pem")
	example := read(t, "testdata/example.crt")
	original := append(append([]byte{}, local...), example...)

	cases := []struct {
		name   string
		before bool
		code   int
		want   string
	}{
		{name: "no external blocklist"},
		{name: "valid", want: "(external "},
		{name: "missing file", code: 1, want: "failed to load blocklist data"},
		{name: "missing file before command", before: true, code: 1, want: "failed to load blocklist data"},
		{name: "directory", code: 1, want: "failed to load blocklist data"},
		{name: "missing signature", code: 1, want: "blocklist signature"},
		{name: "missing custom signature", code: 1, want: "custom.minisig"},
		{name: "malformed signature", code: 1, want: "blocklist signature is not a minisign signature"},
		{name: "tampered", code: 1, want: "blocklist signature verification failed"},
		{name: "invalid public key", code: 1, want: "blocklist public key is not a minisign public key"},
		{name: "http URL", code: 1, want: "blocklist data URLs must be https"},
		{name: "missing public key", code: 2, want: "--blocklist-url requires --blocklist-pubkey"},
		{name: "missing public key before command", before: true, code: 2, want: "--blocklist-url requires --blocklist-pubkey"},
		{name: "empty URL", code: 2, want: "--blocklist-url requires a non-empty path"},
		{name: "empty URL before command", before: true, code: 2, want: "--blocklist-url requires a non-empty path"},
	}
	for _, tc := range cases {
		for _, nonInteractive := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/noninteractive=%v", tc.name, nonInteractive), func(t *testing.T) {
				home := t.TempDir()
				t.Setenv("HOME", home)
				t.Setenv("USERPROFILE", home)
				t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
				dir := t.TempDir()
				write := func(path string, b []byte) {
					t.Helper()
					if err := os.WriteFile(path, b, 0o600); err != nil {
						t.Fatal(err)
					}
				}
				remove := func(path string) {
					t.Helper()
					if err := os.Remove(path); err != nil {
						t.Fatal(err)
					}
				}
				bundle := filepath.Join(dir, "bundle.pem")
				write(bundle, original)
				al := filepath.Join(dir, "allow.yaml")
				write(al, []byte("fingerprints:\n  - "+fingerprintOfPEM(t, local)+"\n"))
				path := filepath.Join(dir, "blocklist.json")
				pub := signBlocklistDataForTest(t, path, "2099-01-01T00:00:00Z", nil, nil)

				flags := []string{"--blocklist-url", path, "--blocklist-pubkey", pub}
				switch tc.name {
				case "no external blocklist":
					flags = nil
				case "missing file", "missing file before command":
					remove(path)
				case "directory":
					remove(path)
					if err := os.Mkdir(path, 0o700); err != nil {
						t.Fatal(err)
					}
				case "missing signature":
					remove(path + ".minisig")
				case "missing custom signature":
					flags = append(flags, "--blocklist-signature", filepath.Join(dir, "custom.minisig"))
				case "malformed signature":
					write(path+".minisig", []byte("invalid"))
				case "tampered":
					write(path, append(read(t, path), ' '))
				case "invalid public key":
					write(pub, []byte("invalid"))
				case "http URL":
					flags[1] = "http://example.invalid/blocklist.json"
				case "missing public key", "missing public key before command":
					flags = flags[:2]
				case "empty URL", "empty URL before command":
					flags[1] = ""
				}

				var args []string
				if nonInteractive {
					args = append(args, "--non-interactive")
				}
				if tc.before {
					args = append(args, flags...)
				}
				command := []string{"allowlist", "--app", "openssl", "--bundle", bundle, "--file", al, "--backup"}
				args = append(args, command...)
				if !tc.before {
					args = append(args, flags...)
				}

				code, out, errOut := runOfflineCLI(t, args...)
				if code != tc.code {
					t.Fatalf("%v: code=%d, want %d; stdout=%q stderr=%q", args, code, tc.code, out, errOut)
				}
				got := read(t, bundle)
				var homeFiles []string
				if err := filepath.WalkDir(home, func(p string, d fs.DirEntry, err error) error {
					if err != nil {
						return err
					}
					if !d.IsDir() {
						homeFiles = append(homeFiles, p)
					}
					return nil
				}); err != nil {
					t.Fatal(err)
				}
				if tc.code != 0 {
					if !bytes.Equal(got, original) {
						t.Errorf("bundle changed after blocklist failure")
					}
					if len(homeFiles) != 0 {
						t.Errorf("files written after blocklist failure: %v", homeFiles)
					}
					if !strings.Contains(errOut, "ERROR:") || !strings.Contains(errOut, tc.want) {
						t.Errorf("stderr=%q, want error containing %q", errOut, tc.want)
					}
					code, out, errOut = runOfflineCLI(t, append([]string{"list", "--app", "openssl", "--bundle", bundle, "--count"}, flags...)...)
					if code != tc.code || !strings.Contains(errOut, tc.want) || strings.TrimSpace(out) != "" {
						t.Errorf("list: code=%d stdout=%q stderr=%q", code, out, errOut)
					}
					return
				}
				if bytes.Count(got, []byte("-----BEGIN CERTIFICATE-----")) != 1 || fingerprintOfPEM(t, got) != fingerprintOfPEM(t, local) {
					t.Errorf("bundle was not pruned to the allowed certificate")
				}
				if len(homeFiles) == 0 {
					t.Error("no backup was written")
				}
				external := allowlist.ActiveBlocklistData().External()
				if external != (tc.name == "valid") {
					t.Errorf("external blocklist active=%v", external)
				}
			})
		}
	}
}
