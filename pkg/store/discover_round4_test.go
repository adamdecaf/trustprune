// Copyright 2026 Adam Shannon
//
// SPDX-License-Identifier: GPL-3.0-only
//
// Licensed under the GNU General Public License v3.0 only (GPL-3.0-only).
// You may obtain a copy of the License at
//
//	https://www.gnu.org/licenses/gpl-3.0.html
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
package store

import (
	"encoding/asn1"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDiscoverSavedAliasKeptAcrossRemap(t *testing.T) {
	root := t.TempDir()
	discoverWrite(t, root, "m/cacert.pem", discoverRead(t, "lots.crt"))
	discoverSymlink(t, "z", filepath.Join(root, "a"))
	discoverSymlink(t, "../m", filepath.Join(root, "z", "b"))
	got, err := DiscoverStores(DiscoverOptions{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Path != "/m/cacert.pem" {
		t.Fatalf("got %+v, want /m/cacert.pem", got)
	}
	want := map[string]bool{"/a/b/cacert.pem": false, "/z/b/cacert.pem": false}
	for _, a := range got[0].Aliases {
		if _, ok := want[a]; ok {
			want[a] = true
		}
	}
	for a, seen := range want {
		if !seen {
			t.Errorf("alias %s missing from %v", a, got[0].Aliases)
		}
	}
}

func TestDiscoverRemapKeepsFileSymlinkStatus(t *testing.T) {
	root := t.TempDir()
	discoverWrite(t, root, "z/cacert.pem", discoverRead(t, "lots.crt"))
	discoverSymlink(t, "b", filepath.Join(root, "a"))
	if err := os.MkdirAll(filepath.Join(root, "b"), 0o755); err != nil {
		t.Fatal(err)
	}
	discoverSymlink(t, "../z/cacert.pem", filepath.Join(root, "b", "cert.pem"))
	got, err := DiscoverStores(DiscoverOptions{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Path != "/z/cacert.pem" {
		t.Fatalf("got %+v, want /z/cacert.pem as the direct path", got)
	}
}

func TestDiscoverMappedAliasKeepsMetadata(t *testing.T) {
	root := t.TempDir()
	discoverWrite(t, root, "a/contents.bin", discoverRead(t, "lots.crt"))
	discoverSymlink(t, "a", filepath.Join(root, "b"))
	if err := os.MkdirAll(filepath.Join(root, "z"), 0o755); err != nil {
		t.Fatal(err)
	}
	discoverSymlink(t, "../a/contents.bin", filepath.Join(root, "z", "cert.pem"))
	got, err := DiscoverStores(DiscoverOptions{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("got %+v, want one store", got)
	}
	if got[0].Path != "/z/cert.pem" || got[0].Kind != DiscoverKindPEM || discoverCount(got[0]) != 5 {
		t.Fatalf("got %+v, want /z/cert.pem pem count 5", got[0])
	}
	joined := strings.Join(got[0].Aliases, " ")
	if !strings.Contains(joined, "/b/contents.bin") || !strings.Contains(joined, "/a/contents.bin") {
		t.Fatalf("aliases = %v", got[0].Aliases)
	}
}

func TestDiscoverTrustedCertificateWithAux(t *testing.T) {
	var ders [][]byte
	rest := discoverRead(t, "lots.crt")
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		if b.Type == "CERTIFICATE" {
			ders = append(ders, b.Bytes)
		}
	}
	aux, err := asn1.Marshal(struct {
		Trust  []asn1.ObjectIdentifier
		Reject []asn1.ObjectIdentifier
		Alias  string
	}{Alias: "test"})
	if err != nil {
		t.Fatal(err)
	}
	var out []byte
	for _, der := range ders {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "TRUSTED CERTIFICATE", Bytes: append(append([]byte(nil), der...), aux...)})...)
	}
	n, ok := countDiscoverPEM(out)
	if !ok || n != len(ders) || n != 5 {
		t.Fatalf("trusted certificates with aux: n=%d ok=%v, want 5", n, ok)
	}
}
