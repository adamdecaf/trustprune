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
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestKeystoreCodec_RejectsDuplicateAliases(t *testing.T) {
	local := codecCert(t, "localcert.pem")
	example := codecCert(t, "example.crt")
	for _, format := range []string{"JKS", "PKCS12"} {
		t.Run(format, func(t *testing.T) {
			f := keystoreJKS
			if format == "PKCS12" {
				f = keystorePKCS12
			}
			// Two new entries with the same alias, differing only in case.
			k := &parsedKeystore{format: f, version: 2}
			k.entries = append(k.entries,
				keystoreEntry{alias: "same", cert: local, when: time.Now()},
				keystoreEntry{alias: "SAME", cert: example, when: time.Now()})
			if f == keystoreJKS {
				k.order = []jksSlot{{idx: 0}, {idx: 1}}
			}
			if _, err := k.encode("changeit"); err == nil || !strings.Contains(err.Error(), "already used") {
				t.Fatalf("two new entries with the same alias: err %v", err)
			}

			// Distinct aliases still succeed.
			k.entries[1].alias = "other"
			out, err := k.encode("changeit")
			if err != nil {
				t.Fatalf("distinct aliases: %v", err)
			}
			if k2, err := parseKeystore(out, "changeit"); err != nil || len(k2.entries) != 2 {
				t.Fatalf("distinct aliases reparse: %v", err)
			}

			// A new trusted entry whose alias collides with a preserved
			// private-key entry, differing only in case.
			if _, err := exec.LookPath("keytool"); err != nil {
				return
			}
			p := filepath.Join(t.TempDir(), "ks")
			if out, err := runKeytool(t, "-genkeypair", "-alias", "dup", "-keystore", p, "-storetype", format, "-storepass", "changeit", "-keypass", "changeit", "-dname", "CN=k", "-keyalg", "RSA", "-validity", "30"); err != nil {
				t.Fatalf("keytool genkeypair: %v: %s", err, out)
			}
			keytoolImport(t, p, "", "changeit", "local", local)
			data, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			k, err = parseKeystore(data, "changeit")
			if err != nil {
				t.Fatal(err)
			}
			// Unchanged rewrite of a keystore with a private key and a
			// trusted entry succeeds: the key's chain certificate bag
			// carries the key's alias but is not a separate entry.
			if _, err := k.encode("changeit"); err != nil {
				t.Fatalf("unchanged rewrite: %v", err)
			}
			k.entries = append(k.entries, keystoreEntry{alias: "DUP", cert: example, when: time.Now()})
			if _, err := k.encode("changeit"); err == nil || !strings.Contains(err.Error(), "already used") {
				t.Fatalf("new entry colliding with private-key alias: err %v", err)
			}
			// Colliding with an existing trusted entry also fails.
			k.entries[len(k.entries)-1].alias = "Local"
			if _, err := k.encode("changeit"); err == nil || !strings.Contains(err.Error(), "already used") {
				t.Fatalf("new entry colliding with trusted alias: err %v", err)
			}
			// After removing the trusted entry, its alias can be reused.
			for i := range k.entries {
				if k.entries[i].alias == "local" {
					k.entries[i].cert = nil
				}
			}
			k.entries[len(k.entries)-1].alias = "LOCAL"
			out, err = k.encode("changeit")
			if err != nil {
				t.Fatalf("reuse alias of removed entry: %v", err)
			}
			dst := codecWrite(t, "ks", out)
			list, err := runKeytool(t, "-list", "-keystore", dst, "-storepass", "changeit")
			if err != nil || !strings.Contains(list, "PrivateKeyEntry") || !strings.Contains(strings.ToLower(list), "local,") {
				t.Fatalf("keytool -list: %v:\n%s", err, list)
			}
			// A distinct alias still succeeds alongside the private key.
			k.entries[len(k.entries)-1].alias = "fresh"
			if _, err := k.encode("changeit"); err != nil {
				t.Fatalf("distinct alias alongside private key: %v", err)
			}
		})
	}
}
