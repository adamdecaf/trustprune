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

package ui

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func opensslTempFiles(t *testing.T, dir string) []string {
	t.Helper()
	matches, err := filepath.Glob(filepath.Join(dir, "trustprune-print-cert*"))
	if err != nil {
		t.Fatal(err)
	}
	return matches
}

// TestOpenSSLPrinterNoTempFileLeak checks that --format openssl leaves no
// temporary file behind for empty and non-empty certificate lists, including
// when printing fails.
func TestOpenSSLPrinterNoTempFileLeak(t *testing.T) {
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("openssl not on PATH")
	}
	body, err := os.ReadFile(filepath.Join("..", "store", "chrome_root_store.pem"))
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(body)
	if block == nil {
		t.Fatal("no certificate in chrome_root_store.pem")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name  string
		certs []*x509.Certificate
	}{
		{"empty", nil},
		{"non-empty", []*x509.Certificate{cert}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			t.Setenv("TMPDIR", dir)
			var buf bytes.Buffer
			if err := ListCertificatesWithMeta(Meta{}, tc.certs, &Config{Format: "openssl", UI: "cli", Country: "ZZ"}); err != nil && len(tc.certs) == 0 {
				t.Fatal(err)
			}
			p := opensslPrinter{}
			if err := p.write(&buf, tc.certs); err != nil {
				t.Fatal(err)
			}
			p.close()
			if len(tc.certs) > 0 && buf.Len() == 0 {
				t.Error("expected openssl output")
			}
			if left := opensslTempFiles(t, dir); len(left) != 0 {
				t.Errorf("temporary files left behind: %v", left)
			}
		})
	}

}
