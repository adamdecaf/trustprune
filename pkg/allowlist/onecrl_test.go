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
	"bytes"
	"compress/gzip"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/adamdecaf/trustprune/pkg/certutil"
)

func TestParseOneCRLRecordsEmpty(t *testing.T) {
	if _, err := ParseOneCRLRecords("empty.json", []byte(`{"data":[]}`)); err == nil {
		t.Fatal("expected error for empty records")
	}
	if _, err := ParseOneCRLRecords("empty.json", []byte{}); err == nil {
		t.Fatal("expected error for empty body")
	}
}

func TestParseOneCRLRecordsRejectsBadKey(t *testing.T) {
	body := []byte(`{"data":[{"id":"bad-key","subject":"QQ==","pubKeyHash":"AAAA"}]}`)
	if _, err := ParseOneCRLRecords("bad.json", body); err == nil {
		t.Fatal("expected error for short pubKeyHash")
	}
}

func TestParseOneCRLRecordsRejectsIncompleteIssuerSerial(t *testing.T) {
	body := []byte(`{"data":[{"id":"partial","issuerName":"MAo="}]}`)
	if _, err := ParseOneCRLRecords("bad.json", body); err == nil {
		t.Fatal("expected error for issuer without serial")
	}
}

func TestOneCRLIssuerSerialMatches(t *testing.T) {
	now := time.Now().UTC()
	cert, _ := mintOneCRLTestCA(t, "OneCRL Serial Root", big.NewInt(0x80), now.Add(10*365*24*time.Hour))
	serial, ok := tbsSerialOctets(cert.RawTBSCertificate)
	if !ok {
		t.Fatal("could not read serial octets")
	}
	if len(serial) < 2 || serial[0] != 0x00 || serial[1] != 0x80 {
		t.Fatalf("expected DER leading 00 for high-bit serial, got %x", serial)
	}
	t.Cleanup(AddOneCRLIssuerSerialForTest(cert))

	if !Blocklisted(cert) {
		t.Fatal("Blocklisted did not match a OneCRL issuer+serial")
	}
	names := BlocklistNames(cert)
	if len(names) != 1 || names[0] != BlocklistOneCRL {
		t.Fatalf("BlocklistNames = %v", names)
	}
	if got := BlocklistIDs(cert); len(got) != 1 || got[0] != "onecrl" {
		t.Fatalf("BlocklistIDs = %v", got)
	}
	al := Allowlist{Fingerprints: []string{certutil.GetHexSHA256Fingerprint(*cert)}}
	if al.Matches(cert) {
		t.Fatal("Matches allowed a certificate revoked by OneCRL issuer+serial")
	}

	other, _ := mintOneCRLTestCA(t, "OneCRL Serial Root", big.NewInt(0x81), now.Add(10*365*24*time.Hour))
	// Same issuer name, different serial (and a different key, so a different RawIssuer?
	// Self-signed: issuer DER is the subject of this other cert, not the first cert.
	// Use a cert with the same subject/issuer as cert but different serial by re-signing?
	// mintOneCRLTestCA is self-signed so issuer DER follows the subject+key of that cert.
	// Instead, confirm a different self-signed cert is not blocked.
	if Blocklisted(other) {
		t.Fatal("Blocklisted matched a different issuer+serial")
	}
}

func TestOneCRLIssuerSerialSameIssuerDifferentSerial(t *testing.T) {
	now := time.Now().UTC()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	blocked := mintOneCRLCAWithKey(t, "Shared Issuer", big.NewInt(1001), now.Add(10*365*24*time.Hour), key)
	other := mintOneCRLCAWithKey(t, "Shared Issuer", big.NewInt(1002), now.Add(10*365*24*time.Hour), key)
	if !bytes.Equal(blocked.RawIssuer, other.RawIssuer) {
		t.Fatal("expected identical issuer DER")
	}
	t.Cleanup(AddOneCRLIssuerSerialForTest(blocked))
	if !Blocklisted(blocked) {
		t.Fatal("blocked serial was not matched")
	}
	if Blocklisted(other) {
		t.Fatal("sibling serial under the same issuer was blocked")
	}
}

func TestOneCRLSubjectSPKIMatches(t *testing.T) {
	now := time.Now().UTC()
	cert, key := mintOneCRLTestCA(t, "OneCRL SPKI Root", big.NewInt(7), now.Add(10*365*24*time.Hour))
	t.Cleanup(AddOneCRLSubjectSPKIForTest(cert))

	if !Blocklisted(cert) {
		t.Fatal("Blocklisted did not match a OneCRL subject+pubKeyHash pair")
	}
	names := BlocklistNames(cert)
	if len(names) != 1 || names[0] != BlocklistOneCRL {
		t.Fatalf("BlocklistNames = %v", names)
	}
	al := Allowlist{Fingerprints: []string{certutil.GetHexSHA256Fingerprint(*cert)}}
	if al.Matches(cert) {
		t.Fatal("Matches allowed a certificate with a matching OneCRL subject and SPKI")
	}

	// Same key, different subject must not match.
	otherSubject := mintOneCRLCAWithKey(t, "Other Subject", big.NewInt(8), now.Add(10*365*24*time.Hour), key)
	if spkiSHA256(otherSubject) != spkiSHA256(cert) {
		t.Fatal("expected the reused key to have the same SPKI hash")
	}
	if bytes.Equal(otherSubject.RawSubject, cert.RawSubject) {
		t.Fatal("expected a different subject DER")
	}
	if Blocklisted(otherSubject) {
		t.Fatal("Blocklisted matched a certificate with the same key but a different subject")
	}
	alOther := Allowlist{Fingerprints: []string{certutil.GetHexSHA256Fingerprint(*otherSubject)}}
	if !alOther.Matches(otherSubject) {
		t.Fatal("Matches rejected a certificate that only shares a OneCRL key, not the subject")
	}

	otherKey, _ := mintOneCRLTestCA(t, "OneCRL SPKI Root", big.NewInt(9), now.Add(10*365*24*time.Hour))
	if Blocklisted(otherKey) {
		t.Fatal("Blocklisted matched a certificate with a different key")
	}
}

func TestParseOneCRLRecordsRoundTrip(t *testing.T) {
	now := time.Now().UTC()
	cert, key := mintOneCRLTestCA(t, "Fixture Intermediate", big.NewInt(0x80), now.Add(10*365*24*time.Hour))
	serial, ok := tbsSerialOctets(cert.RawTBSCertificate)
	if !ok {
		t.Fatal("could not read serial octets")
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(pubDER)
	rec := map[string]any{
		"data": []map[string]any{
			{
				"id":           "is-1",
				"enabled":      false,
				"issuerName":   base64.StdEncoding.EncodeToString(cert.RawIssuer),
				"serialNumber": base64.StdEncoding.EncodeToString(serial),
				"details":      map[string]string{"name": "Fixture Intermediate", "bug": "https://bugzilla.mozilla.org/show_bug.cgi?id=1"},
			},
			{
				"id":         "spki-1",
				"enabled":    true,
				"subject":    base64.StdEncoding.EncodeToString(cert.RawSubject),
				"pubKeyHash": base64.StdEncoding.EncodeToString(sum[:]),
			},
		},
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	var gz bytes.Buffer
	w := gzip.NewWriter(&gz)
	if _, err := w.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseOneCRLRecords("fixture.json.gz", gz.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Records != 2 || parsed.Enabled != 1 || parsed.Disabled != 1 {
		t.Fatalf("counts %+v", parsed)
	}
	if len(parsed.IssuerSerials) != 1 || parsed.IssuerSerials[0].Issuer != hex.EncodeToString(cert.RawIssuer) || parsed.IssuerSerials[0].Serial != hex.EncodeToString(serial) {
		t.Fatalf("issuer+serial %+v", parsed.IssuerSerials)
	}
	if len(parsed.SubjectSPKIs) != 1 || parsed.SubjectSPKIs[0].SHA256 != hex.EncodeToString(sum[:]) || parsed.SubjectSPKIs[0].Subject != hex.EncodeToString(cert.RawSubject) {
		t.Fatalf("subject+spki %+v", parsed.SubjectSPKIs)
	}
}

func TestParseOneCRLTestdataMatchesGenerated(t *testing.T) {
	path := filepath.Join("testdata", "onecrl-records.json.gz")
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseOneCRLRecords(path, body)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Records != 920 || parsed.Enabled != 404 || parsed.Disabled != 516 || parsed.Duplicates != 1 {
		t.Fatalf("testdata counts %+v", parsed)
	}
	if len(parsed.IssuerSerials) != 910 || len(parsed.SubjectSPKIs) != 9 {
		t.Fatalf("unique entries IS=%d subject+spki=%d", len(parsed.IssuerSerials), len(parsed.SubjectSPKIs))
	}
	if len(onecrlIssuerSerials) != len(parsed.IssuerSerials) {
		t.Fatalf("generated issuer+serial %d, testdata %d", len(onecrlIssuerSerials), len(parsed.IssuerSerials))
	}
	for i, it := range parsed.IssuerSerials {
		got := onecrlIssuerSerials[i]
		if got.issuer != it.Issuer || got.serial != it.Serial {
			t.Fatalf("issuer+serial %d: generated (%s %s) testdata (%s %s)", i, got.issuer, got.serial, it.Issuer, it.Serial)
		}
	}
	if len(onecrlSubjectSPKIs) != len(parsed.SubjectSPKIs) {
		t.Fatalf("generated subject+spki %d, testdata %d", len(onecrlSubjectSPKIs), len(parsed.SubjectSPKIs))
	}
	for i, it := range parsed.SubjectSPKIs {
		got := onecrlSubjectSPKIs[i]
		if got.subject != it.Subject || got.spki != it.SHA256 {
			t.Fatalf("subject+spki %d: generated (%s %s) testdata (%s %s)", i, got.subject, got.spki, it.Subject, it.SHA256)
		}
	}
	// DigiNotar Root CA key is in OneCRL and the built-in denylist.
	diginotar := "a903af8c07bb91b0d9e3f3a30c6d53339fc5bd47e5d6bdb476598860c068a024"
	found := false
	for _, it := range onecrlSubjectSPKIs {
		if it.spki == diginotar {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("expected DigiNotar OneCRL SPKI in the generated list")
	}
	chromeN, denyN, bothN, eitherN := OneCRLSubjectSPKIOverlap(parsed.SubjectSPKIs)
	if chromeN != 0 || denyN != 7 || bothN != 0 || eitherN != 7 {
		t.Fatalf("pair SPKI overlap Chromium=%d denylist=%d both=%d either=%d", chromeN, denyN, bothN, eitherN)
	}
}

func mintOneCRLTestCA(t *testing.T, cn string, serial *big.Int, notAfter time.Time) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return mintOneCRLCAWithKey(t, cn, serial, notAfter, key), key
}

func mintOneCRLCAWithKey(t *testing.T, cn string, serial *big.Int, notAfter time.Time, key *ecdsa.PrivateKey) *x509.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn, Country: []string{"US"}},
		NotBefore:             time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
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
