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

package allowlist

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/adamdecaf/trustprune/pkg/certutil"
)

// SignBlocklistDataForTest writes a blocklist data file at path, signed
// with a fresh minisign key, and returns the public key file path. It is
// for CLI tests. entries maps certificate SHA-256 fingerprints into the
// file's fingerprints list; denied maps denylist fingerprints to names.
func SignBlocklistDataForTest(t *testing.T, path, date string, fingerprints []string, denied map[string]string) string {
	t.Helper()
	kp, err := generateMinisignKey()
	if err != nil {
		t.Fatal(err)
	}
	f := blocklistFile{Version: 1, Date: date, Fingerprints: fingerprints}
	for fp, name := range denied {
		f.Denied = append(f.Denied, BlocklistDenied{Name: name, Fingerprint: fp})
	}
	body, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".minisig", []byte(kp.signHashed(body, "timestamp:1")), 0o600); err != nil {
		t.Fatal(err)
	}
	pub := filepath.Join(filepath.Dir(path), "blocklist-test.pub")
	if err := os.WriteFile(pub, []byte(kp.publicFile()), 0o600); err != nil {
		t.Fatal(err)
	}
	return pub
}

// BlocklistTestCertificateForTest returns a fresh self-signed certificate
// and its SHA-256 fingerprint, for CLI tests.
func BlocklistTestCertificateForTest(t *testing.T) (*x509.Certificate, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(7),
		Subject:               pkix.Name{CommonName: "blocklist cli test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, certutil.GetHexSHA256Fingerprint(*cert)
}
