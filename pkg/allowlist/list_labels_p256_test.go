// Copyright 2026 Adam Shannon
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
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
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/csv"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/adamdecaf/trustprune/pkg/certutil"
)

func TestListLabelsP256CA(t *testing.T) {
	t.Parallel()
	now := time.Now()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := mintP256TestCert(t, &caKey.PublicKey, caKey, "generated-p256-ca", true, now, nil)
	got := ListLabels(ca, now)
	if !slices.Contains(got, ListLabelP256CA) {
		t.Fatalf("generated P-256 CA labels=%q, want %q", got, ListLabelP256CA)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := mintP256TestCert(t, &leafKey.PublicKey, caKey, "generated-p256-leaf", false, now, ca)
	if slices.Contains(ListLabels(leaf, now), ListLabelP256CA) {
		t.Fatalf("P-256 leaf was labeled: %q", ListLabels(leaf, now))
	}

	p384Key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p384 := mintP256TestCert(t, &p384Key.PublicKey, p384Key, "generated-p384-ca", true, now, nil)
	if slices.Contains(ListLabels(p384, now), ListLabelP256CA) {
		t.Fatalf("P-384 CA was labeled: %q", ListLabels(p384, now))
	}

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaCA := mintP256TestCert(t, &rsaKey.PublicKey, rsaKey, "generated-rsa-ca", true, now, nil)
	if slices.Contains(ListLabels(rsaCA, now), ListLabelP256CA) {
		t.Fatalf("RSA CA was labeled p-256: %q", ListLabels(rsaCA, now))
	}
	if !slices.Contains(ListLabels(rsaCA, now), ListLabelRSA2048CA) {
		t.Fatalf("RSA-2048 CA labels=%q, want %q", ListLabels(rsaCA, now), ListLabelRSA2048CA)
	}
}

func TestListLabelsRSA2048CA(t *testing.T) {
	t.Parallel()
	now := time.Now()

	key2048, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ca := mintP256TestCert(t, &key2048.PublicKey, key2048, "generated-rsa2048-ca", true, now, nil)
	got := ListLabels(ca, now)
	if !slices.Contains(got, ListLabelRSA2048CA) {
		t.Fatalf("RSA-2048 CA labels=%q, want %q", got, ListLabelRSA2048CA)
	}

	leafKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	leaf := mintP256TestCert(t, &leafKey.PublicKey, key2048, "generated-rsa2048-leaf", false, now, ca)
	if slices.Contains(ListLabels(leaf, now), ListLabelRSA2048CA) {
		t.Fatalf("RSA-2048 leaf was labeled: %q", ListLabels(leaf, now))
	}

	key3072, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatal(err)
	}
	rsa3072 := mintP256TestCert(t, &key3072.PublicKey, key3072, "generated-rsa3072-ca", true, now, nil)
	if slices.Contains(ListLabels(rsa3072, now), ListLabelRSA2048CA) {
		t.Fatalf("RSA-3072 CA was labeled: %q", ListLabels(rsa3072, now))
	}
}

func TestShippedP256RootsMatchCSV(t *testing.T) {
	t.Parallel()
	rootFPs := p256CSVRootFingerprints(t)
	if len(rootFPs) != 3 {
		t.Fatalf("CSV roots=%d, want 3", len(rootFPs))
	}

	chromePEM, err := os.ReadFile(filepath.Join("..", "..", "pkg", "store", "chrome_root_store.pem"))
	if err != nil {
		t.Fatal(err)
	}
	chrome := certutil.ParsePEMResult(chromePEM)
	if chrome.Skipped != 0 {
		t.Fatalf("chrome pem skipped %d", chrome.Skipped)
	}

	moz, err := FromFile(filepath.Join("..", "..", "docs", "downloads", "allowlists", "mozilla-included.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	mozSet := map[string]bool{}
	for _, fp := range moz.Fingerprints {
		mozSet[strings.ToLower(strings.ReplaceAll(fp, ":", ""))] = true
	}

	found := 0
	now := time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)
	for _, cert := range chrome.Certs {
		fp := strings.ToLower(certutil.GetHexSHA256Fingerprint(*cert))
		if !rootFPs[fp] {
			continue
		}
		found++
		if !certutil.HasECDSAP256CAKey(cert) {
			t.Fatalf("%s is a CSV P-256 root but HasECDSAP256CAKey is false", cert.Subject.CommonName)
		}
		if !slices.Contains(ListLabels(cert, now), ListLabelP256CA) {
			t.Fatalf("%s labels=%q, missing %q", cert.Subject.CommonName, ListLabels(cert, now), ListLabelP256CA)
		}
		if !mozSet[fp] {
			t.Fatalf("%s (%s) is not in the Mozilla included-root baseline", cert.Subject.CommonName, fp)
		}
	}
	if found != 3 {
		t.Fatalf("found %d CSV P-256 roots in the Chrome Root Store snapshot, want 3", found)
	}
}

func p256CSVRootFingerprints(t *testing.T) map[string]bool {
	t.Helper()
	f, err := os.Open(filepath.Join("..", "..", "testdata", "p256-cas.csv"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := f.Close(); err != nil {
			t.Error(err)
		}
	}()
	r := csv.NewReader(f)
	rows, err := r.ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) < 2 {
		t.Fatal("empty CSV")
	}
	header := rows[0]
	typeIdx, fpIdx := -1, -1
	for i, h := range header {
		switch h {
		case "Record Type":
			typeIdx = i
		case "Certificate SHA-256":
			fpIdx = i
		}
	}
	if typeIdx < 0 || fpIdx < 0 {
		t.Fatalf("CSV columns: %q", header)
	}
	roots := map[string]bool{}
	intermediates := 0
	for _, row := range rows[1:] {
		if len(row) <= typeIdx || len(row) <= fpIdx {
			t.Fatalf("short CSV row: %q", row)
		}
		fp := strings.ToLower(strings.TrimSpace(row[fpIdx]))
		switch row[typeIdx] {
		case "Root":
			roots[fp] = true
		case "Intermediate":
			intermediates++
		default:
			t.Fatalf("unexpected record type %q", row[typeIdx])
		}
	}
	if len(rows)-1 != 332 || intermediates != 329 {
		t.Fatalf("CSV rows=%d roots=%d intermediates=%d, want 332 / 3 / 329", len(rows)-1, len(roots), intermediates)
	}
	return roots
}

func mintP256TestCert(t *testing.T, pub, signer any, cn string, isCA bool, now time.Time, parent *x509.Certificate) *x509.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		IsCA:                  isCA,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
	}
	if isCA {
		tmpl.KeyUsage |= x509.KeyUsageCertSign
	}
	issuer := parent
	if issuer == nil {
		issuer = tmpl
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, issuer, pub, signer)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func TestJoinLabels(t *testing.T) {
	t.Parallel()
	if got := JoinLabels(nil); got != "" {
		t.Fatalf("nil=%q", got)
	}
	if got := JoinLabels([]string{ListLabelP256CA}); got != ListLabelP256CA {
		t.Fatalf("one=%q", got)
	}
	got := JoinLabels([]string{ListBlocklistPrefix + "ccadb", ListLabelP256CA})
	want := "blocklist:ccadb,p256-ca"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	if strings.Contains(got, ", ") || strings.Contains(got, " ") {
		t.Fatalf("joined labels should have no spaces: %q", got)
	}
}
