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
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/adamdecaf/trustprune/pkg/certutil"
)

func blocklistTestCert(t *testing.T, cn string, serial int64) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: cn},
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
	return cert
}

func blocklistTestPEM(t *testing.T, name string) *x509.Certificate {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		t.Fatalf("%s: no PEM block", name)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

type blocklistFixture struct {
	dir  string
	kp   minisignKeyPair
	pub  string
	path string
}

func newBlocklistFixture(t *testing.T) *blocklistFixture {
	t.Helper()
	kp, err := generateMinisignKey()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	pub := filepath.Join(dir, "blocklist.pub")
	if err := os.WriteFile(pub, []byte(kp.publicFile()), 0o644); err != nil {
		t.Fatal(err)
	}
	return &blocklistFixture{dir: dir, kp: kp, pub: pub, path: filepath.Join(dir, "blocklist.json")}
}

// write stores body and, when sign is true, a valid detached signature.
func (f *blocklistFixture) write(t *testing.T, body []byte, sign bool) {
	t.Helper()
	if err := os.WriteFile(f.path, body, 0o644); err != nil {
		t.Fatal(err)
	}
	if sign {
		sig := f.kp.signHashed(body, "timestamp:1 file:blocklist.json")
		if err := os.WriteFile(f.path+".minisig", []byte(sig), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func blocklistJSON(t *testing.T, f blocklistFile) []byte {
	t.Helper()
	b, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func wantCompiledFallback(t *testing.T, d *BlocklistData, warnings []string, reason string) {
	t.Helper()
	if d == nil || d.External() {
		t.Fatalf("external data applied; want compiled-in fallback")
	}
	if !d.Date().Equal(CompiledBlocklistDataDate()) || d.Source() != "" {
		t.Fatalf("fallback date %v source %q", d.Date(), d.Source())
	}
	if len(warnings) != 1 {
		t.Fatalf("warnings = %q, want exactly one", warnings)
	}
	if !strings.HasPrefix(warnings[0], "WARNING: ") || !strings.Contains(warnings[0], "using compiled-in blocklist data") {
		t.Fatalf("warning = %q", warnings[0])
	}
	if reason != "" && !strings.Contains(warnings[0], reason) {
		t.Fatalf("warning = %q, want reason containing %q", warnings[0], reason)
	}
}

func TestCompiledBlocklistDataDate(t *testing.T) {
	sources := CompiledBlocklistSourceDates()
	if len(sources) != 7 {
		t.Fatalf("sources = %d", len(sources))
	}
	want := time.Date(2026, 10, 21, 17, 46, 56, 0, time.UTC)
	if got := CompiledBlocklistDataDate(); !got.Equal(want) {
		t.Fatalf("compiled date = %v, want %v (oldest source, Chromium)", got, want)
	}
	for _, s := range sources {
		if s.Date.IsZero() {
			t.Fatalf("%s has no date", s.Name)
		}
		if s.Date.Before(want) {
			t.Fatalf("%s date %v is before the compiled date", s.Name, s.Date)
		}
	}
	c := CompiledBlocklistData()
	if c.External() || !c.Date().Equal(want) {
		t.Fatalf("compiled data external=%v date=%v", c.External(), c.Date())
	}
	var nilData *BlocklistData
	if !nilData.Date().Equal(want) || nilData.External() || nilData.Source() != "" {
		t.Fatal("nil data should behave as compiled-in data")
	}
}

func TestBlocklistStale(t *testing.T) {
	date := time.Date(2026, 10, 21, 0, 0, 0, 0, time.UTC)
	cases := []struct {
		name string
		now  time.Time
		days int
		want bool
	}{
		{"fresh", date.Add(10 * 24 * time.Hour), 90, false},
		{"exactly limit", date.Add(90 * 24 * time.Hour), 90, false},
		{"just over", date.Add(90*24*time.Hour + time.Second), 90, true},
		{"default limit fresh", date.Add(89 * 24 * time.Hour), 0, false},
		{"default limit stale", date.Add(91 * 24 * time.Hour), 0, true},
		{"negative uses default", date.Add(91 * 24 * time.Hour), -5, true},
		{"custom short limit", date.Add(8 * 24 * time.Hour), 7, true},
		{"future date", date.Add(-24 * time.Hour), 90, false},
		{"large limit just below overflow", date.Add(1000 * 24 * time.Hour), 106751, false},
		{"limit at overflow", date.Add(1000 * 24 * time.Hour), 106752, false},
		{"limit past overflow", date.Add(1000 * 24 * time.Hour), 1000000, false},
	}
	for _, c := range cases {
		if got := BlocklistStale(date, c.now, c.days); got != c.want {
			t.Errorf("%s: stale = %v, want %v", c.name, got, c.want)
		}
		w := BlocklistStaleWarning(date, c.now, c.days)
		if (w != "") != c.want {
			t.Errorf("%s: warning = %q, stale want %v", c.name, w, c.want)
		}
		if w != "" && !strings.HasPrefix(w, "WARNING: ") {
			t.Errorf("%s: warning = %q lacks WARNING prefix", c.name, w)
		}
	}
	if !BlocklistStale(time.Time{}, date, 90) {
		t.Error("zero date should be stale")
	}
	w := BlocklistStaleWarning(CompiledBlocklistDataDate(), time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC), 90)
	if !strings.Contains(w, "2026-10-21") || !strings.Contains(w, "older than 90 days") {
		t.Fatalf("warning = %q", w)
	}
	if w := BlocklistStaleWarning(time.Time{}, date, 30); !strings.Contains(w, "no date") {
		t.Fatalf("zero-date warning = %q", w)
	}
}

func TestBlocklistStale_VeryOldDate(t *testing.T) {
	// More than 292 years before now, beyond the range of time.Duration.
	old := time.Date(1700, 1, 1, 0, 0, 0, 0, time.UTC)
	now := time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC)
	for _, days := range []int{90, 106751, 106752, 119423} {
		if !BlocklistStale(old, now, days) {
			t.Errorf("limit %d: 1700 data not stale", days)
		}
	}
	if BlocklistStale(old, now, 119424) {
		t.Error("limit 119424: data exactly 119424 days old is stale")
	}
	if BlocklistStale(old, now, 1000000) {
		t.Error("limit 1000000: 1700 data reported stale")
	}
	w := BlocklistStaleWarning(old, now, 106752)
	if !strings.Contains(w, "dated 1700-01-01 is 119424 days old (older than 106752 days)") {
		t.Fatalf("warning = %q", w)
	}
}

func TestLoadBlocklistData_EmptySourceUsesCompiled(t *testing.T) {
	d, w := LoadBlocklistData(BlocklistDataOptions{})
	if d.External() || len(w) != 0 {
		t.Fatalf("external=%v warnings=%q", d.External(), w)
	}
}

func TestLoadBlocklistData_LocalSignedFile(t *testing.T) {
	fpCert := blocklistTestCert(t, "fp", 1)
	spkiCert := blocklistTestCert(t, "spki", 2)
	denyCert := blocklistTestCert(t, "deny", 3)
	denyKeyCert := blocklistTestCert(t, "denykey", 4)
	isCert := blocklistTestCert(t, "issuer-serial", 5)
	ssCert := blocklistTestCert(t, "subject-spki", 6)
	other := blocklistTestCert(t, "other", 7)

	serial, ok := tbsSerialOctets(isCert.RawTBSCertificate)
	if !ok {
		t.Fatal("serial")
	}
	body := blocklistJSON(t, blocklistFile{
		Version:      1,
		Date:         "2026-12-20T00:00:00Z",
		Fingerprints: []string{strings.ToUpper(certutil.GetHexSHA256Fingerprint(*fpCert))},
		SPKIs:        []string{spkiSHA256(spkiCert)},
		Denied: []BlocklistDenied{
			{Name: "Example denied", Fingerprint: certutil.GetHexSHA256Fingerprint(*denyCert)},
			{SPKI: spkiSHA256(denyKeyCert)},
		},
		IssuerSerials: []BlocklistIssuerSerial{{Issuer: hex.EncodeToString(isCert.RawIssuer), Serial: hex.EncodeToString(serial)}},
		SubjectSPKIs:  []BlocklistSubjectSPKI{{Subject: hex.EncodeToString(ssCert.RawSubject), SPKI: spkiSHA256(ssCert)}},
	})
	f := newBlocklistFixture(t)
	f.write(t, body, true)

	// Offline: a local file and its local .minisig, no network.
	d, w := LoadBlocklistData(BlocklistDataOptions{Source: f.path, PubKey: f.pub})
	if len(w) != 0 {
		t.Fatalf("warnings = %q", w)
	}
	if !d.External() || d.Source() != f.path {
		t.Fatalf("external=%v source=%q", d.External(), d.Source())
	}
	if want := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC); !d.Date().Equal(want) {
		t.Fatalf("date = %v, want %v", d.Date(), want)
	}
	for name, c := range map[string]*x509.Certificate{"fingerprint": fpCert, "spki": spkiCert, "issuer-serial": isCert, "subject-spki": ssCert} {
		if !d.Blocked(c) {
			t.Errorf("%s entry not blocked", name)
		}
		if Blocklisted(c) {
			t.Errorf("%s unexpectedly on a compiled-in blocklist", name)
		}
	}
	if d.Blocked(other) {
		t.Error("unlisted certificate blocked")
	}
	if denied, name := d.Denied(denyCert); !denied || name != "Example denied" {
		t.Errorf("denied = %v %q", denied, name)
	}
	if denied, name := d.Denied(denyKeyCert); !denied || name != "external denylist" {
		t.Errorf("denied by spki = %v %q", denied, name)
	}
	if denied, _ := d.Denied(other); denied {
		t.Error("unlisted certificate denied")
	}
	// An issuer+serial entry needs both halves.
	sameIssuerOtherSerial := blocklistTestCert(t, "issuer-serial", 99)
	if hex.EncodeToString(sameIssuerOtherSerial.RawIssuer) == hex.EncodeToString(isCert.RawIssuer) && d.Blocked(sameIssuerOtherSerial) {
		t.Error("issuer match alone blocked a different serial")
	}

	// Compiled-in entries stay blocked and denied.
	superfish := blocklistTestPEM(t, "superfish.pem")
	if !d.Blocked(superfish) && !func() bool { b, _ := d.Denied(superfish); return b }() {
		t.Error("compiled-in entry lost after loading external data")
	}
	if denied, _ := d.Denied(superfish); !denied {
		if !d.Blocked(superfish) {
			t.Error("superfish neither denied nor blocked")
		}
	}

	// Literal public key text works like a key file.
	if d2, w2 := LoadBlocklistData(BlocklistDataOptions{Source: f.path, PubKey: f.kp.publicFile()}); d2.External() != true || len(w2) != 0 {
		t.Fatalf("literal key: external=%v warnings=%q", d2.External(), w2)
	}

	// Active data can be installed and restored.
	prev := SetActiveBlocklistData(d)
	if ActiveBlocklistData() != d {
		t.Fatal("active data not installed")
	}
	SetActiveBlocklistData(prev)
	if ActiveBlocklistData().External() {
		t.Fatal("active data not restored")
	}
	SetActiveBlocklistData(nil)
	if ActiveBlocklistData().External() {
		t.Fatal("nil should restore compiled-in data")
	}
}

func TestLoadBlocklistData_OlderExternalDateKeepsCompiledDate(t *testing.T) {
	f := newBlocklistFixture(t)
	f.write(t, blocklistJSON(t, blocklistFile{Version: 1, Date: "2026-01-01T00:00:00Z"}), true)
	d, w := LoadBlocklistData(BlocklistDataOptions{Source: f.path, PubKey: f.pub})
	if !d.External() || len(w) != 0 {
		t.Fatalf("external=%v warnings=%q", d.External(), w)
	}
	if !d.Date().Equal(CompiledBlocklistDataDate()) {
		t.Fatalf("date = %v", d.Date())
	}
}

func TestLoadBlocklistData_Fallbacks(t *testing.T) {
	cert := blocklistTestCert(t, "fallback", 11)
	good := blocklistJSON(t, blocklistFile{Version: 1, Date: "2026-12-20T00:00:00Z", Fingerprints: []string{certutil.GetHexSHA256Fingerprint(*cert)}})

	t.Run("missing signature", func(t *testing.T) {
		f := newBlocklistFixture(t)
		f.write(t, good, false)
		d, w := LoadBlocklistData(BlocklistDataOptions{Source: f.path, PubKey: f.pub})
		wantCompiledFallback(t, d, w, "blocklist signature")
		if d.Blocked(cert) {
			t.Fatal("unsigned data applied")
		}
	})
	t.Run("missing data file", func(t *testing.T) {
		f := newBlocklistFixture(t)
		d, w := LoadBlocklistData(BlocklistDataOptions{Source: f.path, PubKey: f.pub})
		wantCompiledFallback(t, d, w, "blocklist data")
	})
	t.Run("tampered data", func(t *testing.T) {
		f := newBlocklistFixture(t)
		f.write(t, good, true)
		if err := os.WriteFile(f.path, append(append([]byte{}, good...), ' '), 0o644); err != nil {
			t.Fatal(err)
		}
		d, w := LoadBlocklistData(BlocklistDataOptions{Source: f.path, PubKey: f.pub})
		wantCompiledFallback(t, d, w, "verification failed")
		if d.Blocked(cert) {
			t.Fatal("tampered data applied")
		}
	})
	t.Run("wrong key", func(t *testing.T) {
		f := newBlocklistFixture(t)
		f.write(t, good, true)
		other, err := generateMinisignKey()
		if err != nil {
			t.Fatal(err)
		}
		d, w := LoadBlocklistData(BlocklistDataOptions{Source: f.path, PubKey: other.publicFile()})
		wantCompiledFallback(t, d, w, "")
		if d.Blocked(cert) {
			t.Fatal("data signed by another key applied")
		}
	})
	t.Run("malformed signature", func(t *testing.T) {
		f := newBlocklistFixture(t)
		f.write(t, good, true)
		if err := os.WriteFile(f.path+".minisig", []byte("not a signature\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		d, w := LoadBlocklistData(BlocklistDataOptions{Source: f.path, PubKey: f.pub})
		wantCompiledFallback(t, d, w, "not a minisign signature")
	})
	t.Run("no public key", func(t *testing.T) {
		f := newBlocklistFixture(t)
		f.write(t, good, true)
		d, w := LoadBlocklistData(BlocklistDataOptions{Source: f.path})
		wantCompiledFallback(t, d, w, "no minisign public key")
	})
	t.Run("public key URL refused", func(t *testing.T) {
		f := newBlocklistFixture(t)
		f.write(t, good, true)
		d, w := LoadBlocklistData(BlocklistDataOptions{Source: f.path, PubKey: "https://example.invalid/k.pub"})
		wantCompiledFallback(t, d, w, "not a URL")
	})
	t.Run("missing public key file", func(t *testing.T) {
		f := newBlocklistFixture(t)
		f.write(t, good, true)
		d, w := LoadBlocklistData(BlocklistDataOptions{Source: f.path, PubKey: filepath.Join(f.dir, "missing.pub")})
		wantCompiledFallback(t, d, w, "public key")
	})
	t.Run("explicit signature path", func(t *testing.T) {
		f := newBlocklistFixture(t)
		f.write(t, good, true)
		sig := filepath.Join(f.dir, "elsewhere.sig")
		if err := os.Rename(f.path+".minisig", sig); err != nil {
			t.Fatal(err)
		}
		d, w := LoadBlocklistData(BlocklistDataOptions{Source: f.path, Signature: sig, PubKey: f.pub})
		if !d.External() || len(w) != 0 || !d.Blocked(cert) {
			t.Fatalf("external=%v warnings=%q", d.External(), w)
		}
	})
	t.Run("non-https URL", func(t *testing.T) {
		f := newBlocklistFixture(t)
		d, w := LoadBlocklistData(BlocklistDataOptions{Source: "http://example.invalid/blocklist.json", PubKey: f.pub})
		wantCompiledFallback(t, d, w, "must be https")
	})
	t.Run("too large", func(t *testing.T) {
		f := newBlocklistFixture(t)
		f.write(t, good, true)
		d, w := LoadBlocklistData(BlocklistDataOptions{Source: f.path, PubKey: f.pub, MaxSize: 8})
		wantCompiledFallback(t, d, w, "exceeds 8 byte limit")
	})

	bad := map[string][]byte{
		"not json":          []byte("{"),
		"unknown field":     []byte(`{"version":1,"date":"2026-12-20T00:00:00Z","extra":[]}`),
		"trailing data":     append(append([]byte{}, good...), []byte("{}")...),
		"wrong version":     blocklistJSON(t, blocklistFile{Version: 2, Date: "2026-12-20T00:00:00Z"}),
		"missing date":      blocklistJSON(t, blocklistFile{Version: 1}),
		"bad date":          blocklistJSON(t, blocklistFile{Version: 1, Date: "yesterday"}),
		"short fingerprint": blocklistJSON(t, blocklistFile{Version: 1, Date: "2026-12-20T00:00:00Z", Fingerprints: []string{"abcd"}}),
		"bad spki":          blocklistJSON(t, blocklistFile{Version: 1, Date: "2026-12-20T00:00:00Z", SPKIs: []string{"zz"}}),
		"empty denied":      blocklistJSON(t, blocklistFile{Version: 1, Date: "2026-12-20T00:00:00Z", Denied: []BlocklistDenied{{Name: "x"}}}),
		"bad denied fp":     blocklistJSON(t, blocklistFile{Version: 1, Date: "2026-12-20T00:00:00Z", Denied: []BlocklistDenied{{Fingerprint: "12"}}}),
		"bad denied spki":   blocklistJSON(t, blocklistFile{Version: 1, Date: "2026-12-20T00:00:00Z", Denied: []BlocklistDenied{{SPKI: "12"}}}),
		"bad issuer serial": blocklistJSON(t, blocklistFile{Version: 1, Date: "2026-12-20T00:00:00Z", IssuerSerials: []BlocklistIssuerSerial{{Issuer: "abc", Serial: "01"}}}),
		"bad subject":       blocklistJSON(t, blocklistFile{Version: 1, Date: "2026-12-20T00:00:00Z", SubjectSPKIs: []BlocklistSubjectSPKI{{Subject: "", SPKI: strings.Repeat("a", 64)}}}),
		"bad subject spki":  blocklistJSON(t, blocklistFile{Version: 1, Date: "2026-12-20T00:00:00Z", SubjectSPKIs: []BlocklistSubjectSPKI{{Subject: "3000", SPKI: "00"}}}),
	}
	for name, body := range bad {
		t.Run("signed but "+name, func(t *testing.T) {
			f := newBlocklistFixture(t)
			f.write(t, body, true)
			d, w := LoadBlocklistData(BlocklistDataOptions{Source: f.path, PubKey: f.pub})
			wantCompiledFallback(t, d, w, "")
		})
	}
}

func TestLoadBlocklistData_HTTPS(t *testing.T) {
	cert := blocklistTestCert(t, "https", 21)
	good := blocklistJSON(t, blocklistFile{Version: 1, Date: "2026-12-20T00:00:00Z", Fingerprints: []string{certutil.GetHexSHA256Fingerprint(*cert)}})
	f := newBlocklistFixture(t)
	sig := f.kp.signHashed(good, "timestamp:1")

	var mode string
	srv := tlsAllowlistServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/blocklist.json":
			if mode == "missing-data" {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write(good)
		case "/blocklist.json.minisig":
			switch mode {
			case "missing-sig":
				http.NotFound(w, r)
			case "bad-sig":
				_, _ = w.Write([]byte(f.kp.signHashed([]byte("other"), "timestamp:1")))
			default:
				_, _ = w.Write([]byte(sig))
			}
		default:
			http.NotFound(w, r)
		}
	})

	for _, m := range []string{"ok", "missing-sig", "bad-sig", "missing-data"} {
		mode = m
		d, w := LoadBlocklistData(BlocklistDataOptions{Source: srv.URL + "/blocklist.json?token=secret", PubKey: f.pub, Client: srv.Client()})
		if m == "ok" {
			if !d.External() || len(w) != 0 || !d.Blocked(cert) {
				t.Fatalf("%s: external=%v warnings=%q", m, d.External(), w)
			}
			if strings.Contains(d.Source(), "secret") {
				t.Fatalf("source %q leaks query", d.Source())
			}
			continue
		}
		wantCompiledFallback(t, d, w, "")
		if d.Blocked(cert) {
			t.Fatalf("%s: unverified data applied", m)
		}
		if strings.Contains(w[0], "secret") {
			t.Fatalf("%s: warning %q leaks query", m, w[0])
		}
	}

	// Fetch failure: server closed.
	srv.Close()
	d, w := LoadBlocklistData(BlocklistDataOptions{Source: srv.URL + "/blocklist.json", PubKey: f.pub, Client: srv.Client()})
	wantCompiledFallback(t, d, w, "")
}

func TestDefaultBlocklistSignatureRef(t *testing.T) {
	cases := map[string]string{
		"/tmp/b.json":                        "/tmp/b.json.minisig",
		"blocklist.json":                     "blocklist.json.minisig",
		`C:\data\b.json`:                     `C:\data\b.json.minisig`,
		"https://example.com/blocklist.json": "https://example.com/blocklist.json.minisig",
		"https://example.com":                "https://example.com/.minisig",
		"https://example.com:8443":           "https://example.com:8443/.minisig",
		"https://example.com?v=1":            "https://example.com/.minisig?v=1",
		"https://example.com:8443?v=1":       "https://example.com:8443/.minisig?v=1",
		"https://example.com/data.json?v=1":  "https://example.com/data.json.minisig?v=1",
		"https://example.com/dir/":           "https://example.com/dir/.minisig",
		"https://example.com/":               "https://example.com/.minisig",
		"https://example.com/b.json#frag":    "https://example.com/b.json.minisig#frag",
		"https://user@example.com/b.json":    "https://user@example.com/b.json.minisig",
		"https://example.com/a%20b.json":     "https://example.com/a%20b.json.minisig",
	}
	for in, want := range cases {
		if got := defaultBlocklistSignatureRef(in); got != want {
			t.Errorf("%q: got %q want %q", in, got, want)
		}
	}
}

func TestBlocklistData_NilAndCompiledMatching(t *testing.T) {
	var nilData *BlocklistData
	c := blocklistTestCert(t, "nil", 31)
	if nilData.Blocked(c) || nilData.Blocked(nil) {
		t.Fatal("nil data blocked a fresh certificate")
	}
	if denied, _ := nilData.Denied(c); denied {
		t.Fatal("nil data denied a fresh certificate")
	}
	superfish := blocklistTestPEM(t, "superfish.pem")
	compiled := CompiledBlocklistData()
	b1, n1 := Denied(superfish)
	b2, n2 := compiled.Denied(superfish)
	if b1 != b2 || n1 != n2 || compiled.Blocked(superfish) != Blocklisted(superfish) {
		t.Fatal("compiled data does not match Denied/Blocklisted")
	}
	if compiled.Blocked(nil) {
		t.Fatal("nil cert blocked")
	}
	if d, _ := compiled.Denied(nil); d {
		t.Fatal("nil cert denied")
	}
}

func TestDerHex(t *testing.T) {
	if got, ok := derHex("30:00"); !ok || got != "3000" {
		t.Fatalf("%q %v", got, ok)
	}
	for _, s := range []string{"", "abc", "zz", "3"} {
		if _, ok := derHex(s); ok {
			t.Errorf("%q accepted", s)
		}
	}
}

func TestBlocklistDataReceiverIgnoresActiveExternalData(t *testing.T) {
	certA := blocklistTestCert(t, "receiver-a", 21)
	denyA := blocklistTestCert(t, "receiver-deny-a", 22)
	certB := blocklistTestCert(t, "active-b", 23)
	denyB := blocklistTestCert(t, "active-deny-b", 24)

	load := func(fingerprints []string, denied map[string]string) *BlocklistData {
		f := newBlocklistFixture(t)
		file := blocklistFile{Version: 1, Date: "2026-12-20T00:00:00Z", Fingerprints: fingerprints}
		for fp, name := range denied {
			file.Denied = append(file.Denied, BlocklistDenied{Name: name, Fingerprint: fp})
		}
		f.write(t, blocklistJSON(t, file), true)
		d, w := LoadBlocklistData(BlocklistDataOptions{Source: f.path, PubKey: f.pub})
		if !d.External() || len(w) != 0 {
			t.Fatalf("external=%v warnings=%q", d.External(), w)
		}
		return d
	}
	a := load([]string{certutil.GetHexSHA256Fingerprint(*certA)}, map[string]string{certutil.GetHexSHA256Fingerprint(*denyA): "denied by A"})
	b := load([]string{certutil.GetHexSHA256Fingerprint(*certB)}, map[string]string{
		certutil.GetHexSHA256Fingerprint(*denyB): "denied by B",
		certutil.GetHexSHA256Fingerprint(*denyA): "denied by B",
	})

	prev := SetActiveBlocklistData(b)
	defer SetActiveBlocklistData(prev)

	// Package-level checks see the active data B.
	if !Blocklisted(certB) {
		t.Error("active external blocklist entry not blocklisted")
	}
	if denied, name := Denied(denyB); !denied || name != "denied by B" {
		t.Errorf("active external denylist entry: %v %q", denied, name)
	}

	// Receiver A decides only from compiled-in data and its own entries.
	if a.Blocked(certB) {
		t.Error("receiver A blocked a certificate found only in active data B")
	}
	if !a.Blocked(certA) {
		t.Error("receiver A lost its own blocklist entry")
	}
	if denied, _ := a.Denied(denyB); denied {
		t.Error("receiver A denied a certificate found only in active data B")
	}
	if denied, name := a.Denied(denyA); !denied || name != "denied by A" {
		t.Errorf("receiver A denial = %v %q, want its own label", denied, name)
	}
	if CompiledBlocklistData().Blocked(certB) {
		t.Error("compiled-in receiver blocked an active external entry")
	}
	if denied, _ := CompiledBlocklistData().Denied(denyB); denied {
		t.Error("compiled-in receiver denied an active external entry")
	}
}

func TestLoadRequiredBlocklistData(t *testing.T) {
	f := newBlocklistFixture(t)
	good := blocklistJSON(t, blocklistFile{Version: 1, Date: "2026-12-20T00:00:00Z"})
	f.write(t, good, true)
	opts := BlocklistDataOptions{Source: f.path, PubKey: f.pub}
	d, err := LoadRequiredBlocklistData(opts)
	if err != nil || d == nil || !d.External() {
		t.Fatalf("valid blocklist: data=%v err=%v", d, err)
	}

	for _, body := range []string{"not json", string(blocklistJSON(t, blocklistFile{Version: 99, Date: "2026-12-20T00:00:00Z"}))} {
		f.write(t, []byte(body), true)
		if d, err := LoadRequiredBlocklistData(opts); err == nil || d != nil {
			t.Fatalf("signed malformed content %q: data=%v err=%v", body, d, err)
		}
	}

	f.write(t, good, true)
	f.write(t, append(append([]byte{}, good...), ' '), false)
	if d, err := LoadRequiredBlocklistData(opts); d != nil || !errors.Is(err, errMinisignVerify) {
		t.Fatalf("tampered content: data=%v err=%v", d, err)
	} else if !strings.Contains(err.Error(), "blocklist signature verification failed") {
		t.Fatalf("unexpected error: %v", err)
	}

	goodSig := f.kp.signHashed(good, "timestamp:1")
	srv := tlsAllowlistServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/good.json":
			_, _ = w.Write(good)
		case "/good.json.minisig", "/missing.json.minisig":
			_, _ = w.Write([]byte(goodSig))
		default:
			http.NotFound(w, r)
		}
	})
	remote := BlocklistDataOptions{Source: srv.URL + "/good.json?token=secret", PubKey: f.pub, Client: srv.Client()}
	if d, err := LoadRequiredBlocklistData(remote); err != nil || d == nil || !d.External() {
		t.Fatalf("valid remote blocklist: data=%v err=%v", d, err)
	}
	remote.Source = srv.URL + "/missing.json?token=secret"
	if d, err := LoadRequiredBlocklistData(remote); err == nil || d != nil {
		t.Fatalf("missing remote blocklist: data=%v err=%v", d, err)
	} else if strings.Contains(err.Error(), "secret") {
		t.Fatalf("error leaks URL query: %v", err)
	}

	if d, err := LoadRequiredBlocklistData(BlocklistDataOptions{}); err == nil || d != nil {
		t.Fatalf("empty source: data=%v err=%v", d, err)
	}
}
