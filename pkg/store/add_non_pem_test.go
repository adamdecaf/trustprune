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

package store

import (
	"bytes"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/adamdecaf/trustprune/pkg/certutil"
)

func TestAddRefusesNonPEMBundles(t *testing.T) {
	offlineHome(t)
	prev := DryRun()
	SetDryRunOutput(io.Discard)
	t.Cleanup(func() {
		SetDryRun(prev)
		SetDryRunOutput(nil)
	})

	readFixture := func(name string) []byte {
		t.Helper()
		data, err := os.ReadFile(filepath.Join("..", "..", "testdata", name))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	first, _ := pem.Decode(readFixture("lots.crt"))
	if first == nil {
		t.Fatal("missing fixture certificate")
	}
	normal := pem.EncodeToMemory(first)
	aux, err := asn1.Marshal(struct {
		Trust  []asn1.ObjectIdentifier
		Reject []asn1.ObjectIdentifier
		Alias  string
	}{Alias: "test"})
	if err != nil {
		t.Fatal(err)
	}
	trusted := pem.EncodeToMemory(&pem.Block{Type: "TRUSTED CERTIFICATE", Bytes: append(append([]byte(nil), first.Bytes...), aux...)})
	addCerts, err := certutil.ParsePEM(readFixture("example.crt"))
	if err != nil || len(addCerts) != 1 {
		t.Fatalf("read certificate to add: %v", err)
	}

	join := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
	cases := []struct {
		name    string
		content []byte
		missing bool
		refuse  bool
		trusted bool
	}{
		{name: "DER", content: first.Bytes, refuse: true},
		{name: "random bytes", content: []byte{0, 1, 2, 255, 128}, refuse: true},
		{name: "text", content: []byte("not a certificate\n"), refuse: true},
		{name: "private key", content: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{1, 2, 3}}), refuse: true},
		{name: "invalid certificate", content: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{1, 2, 3}}), refuse: true},
		{name: "invalid trusted certificate", content: pem.EncodeToMemory(&pem.Block{Type: "TRUSTED CERTIFICATE", Bytes: []byte{1, 2, 3}}), refuse: true},
		{name: "truncated certificate", content: []byte("-----BEGIN CERTIFICATE-----\nAAAA\n"), refuse: true},
		{name: "missing", missing: true},
		{name: "empty"},
		{name: "commented bundle", content: join([]byte("# Issuer: Example\r\nCertificate:\r\n    Data:\r\n"), normal, []byte("# trailing comment\n"))},
		{name: "mixed invalid and valid", content: join(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{1, 2, 3}}), normal)},
		{name: "trusted only", content: trusted, trusted: true},
		{name: "mixed trusted", content: join(normal, trusted), trusted: true},
	}
	for _, kind := range []string{"openssl", "certifi", "openssl root"} {
		for _, dry := range []bool{false, true} {
			for _, tc := range cases {
				t.Run(fmt.Sprintf("%s/dry=%t/%s", kind, dry, tc.name), func(t *testing.T) {
					SetDryRun(dry)
					dir := t.TempDir()
					path := filepath.Join(dir, "bundle.pem")
					var st Store
					var err error
					switch kind {
					case "openssl":
						st = opensslStoreAt(path)
					case "certifi":
						st = CertifiStoreAt(path)
					case "openssl root":
						path = filepath.Join(dir, "etc", "ssl", "certs", "ca-certificates.crt")
						if !tc.missing {
							writeFileInRoot(t, dir, "/etc/ssl/certs/ca-certificates.crt", tc.content)
						}
					}
					if kind != "openssl root" && !tc.missing {
						if err := os.WriteFile(path, tc.content, 0o600); err != nil {
							t.Fatal(err)
						}
					}
					if kind == "openssl root" {
						st, err = ForAppInRoot("openssl", dir)
						closeOfflineAfter(t, st)
						if err != nil {
							if tc.missing {
								return
							}
							t.Fatal(err)
						}
					} else if kind == "openssl" && !tc.missing {
						st, err = OpenSSLBundleAt(path)
						if err != nil {
							t.Fatal(err)
						}
					}

					err = st.(Modifier).Add(addCerts)
					after, readErr := os.ReadFile(path)
					if tc.missing {
						if err == nil || !os.IsNotExist(readErr) {
							t.Fatalf("missing target: add error=%v, read error=%v", err, readErr)
						}
						return
					}
					if readErr != nil {
						t.Fatal(readErr)
					}
					if tc.refuse {
						if err == nil || !strings.Contains(err.Error(), "not a PEM certificate bundle") {
							t.Fatalf("want refusal, got %v", err)
						}
						if !bytes.Equal(after, tc.content) {
							t.Fatal("refused target changed")
						}
						return
					}
					if err != nil {
						t.Fatalf("add: %v", err)
					}
					if dry {
						if !bytes.Equal(after, tc.content) {
							t.Fatal("dry-run changed target")
						}
						return
					}
					got, err := certutil.ParsePEM(after)
					if err != nil {
						t.Fatal(err)
					}
					found := false
					for _, c := range got {
						if bytes.Equal(c.Raw, addCerts[0].Raw) {
							found = true
						}
					}
					if !found {
						t.Fatal("added certificate missing")
					}
					if tc.trusted && !bytes.Contains(after, bytes.TrimSpace(trusted)) {
						t.Fatal("TRUSTED CERTIFICATE block was not preserved")
					}
				})
			}
		}
	}
}
