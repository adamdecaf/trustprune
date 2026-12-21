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

package store

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func parsePEMCerts(t *testing.T, data []byte) []*x509.Certificate {
	t.Helper()
	var out []*x509.Certificate
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			return out
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, c)
	}
}

func TestSubjectHash_KnownValues(t *testing.T) {
	// Values printed by openssl x509 -subject_hash (OpenSSL 3).
	for file, want := range map[string]uint32{
		"localcert.pem": 0x17306e7d,
		"example.crt":   0xce100da1,
	} {
		certs := parsePEMCerts(t, readTestdata(t, file))
		got, err := subjectHash(certs[0].RawSubject)
		if err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		if got != want {
			t.Errorf("%s: subject hash %08x, want %08x", file, got, want)
		}
	}
	lots := parsePEMCerts(t, readTestdata(t, "lots.crt"))
	wants := []uint32{0xaee5f10d, 0x02265526, 0x106f3e4d, 0x6b99d060, 0x128805a3}
	if len(lots) != len(wants) {
		t.Fatalf("lots.crt has %d certs, want %d", len(lots), len(wants))
	}
	for i, c := range lots {
		got, err := subjectHash(c.RawSubject)
		if err != nil {
			t.Fatal(err)
		}
		if got != wants[i] {
			t.Errorf("lots.crt[%d]: subject hash %08x, want %08x", i, got, wants[i])
		}
	}
}

// TestSubjectHash_MatchesOpenSSL compares against openssl x509
// -subject_hash for every certificate in the host CA bundle, when both are
// present.
func TestSubjectHash_MatchesOpenSSL(t *testing.T) {
	openssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("openssl not installed")
	}
	var certs []*x509.Certificate
	for _, bundle := range []string{"/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt"} {
		if data, err := os.ReadFile(bundle); err == nil { //nolint:gosec // host bundle read for comparison only
			certs = parsePEMCerts(t, data)
			break
		}
	}
	if len(certs) == 0 {
		t.Skip("no host CA bundle")
	}
	dir := t.TempDir()
	checked := 0
	for i, c := range certs {
		p := filepath.Join(dir, fmt.Sprintf("%d.pem", i))
		if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}), 0o644); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command(openssl, "x509", "-in", p, "-noout", "-subject_hash").Output() //nolint:gosec // test reference tool
		if err != nil {
			continue
		}
		want := strings.TrimSpace(string(out))
		got, err := subjectHash(c.RawSubject)
		if err != nil {
			t.Errorf("%s: %v", c.Subject, err)
			continue
		}
		if g := fmt.Sprintf("%08x", got); g != want {
			t.Errorf("%s: subject hash %s, openssl %s", c.Subject, g, want)
		}
		checked++
	}
	if checked == 0 {
		t.Skip("openssl printed no subject hashes")
	}
	t.Logf("compared %d certificates", checked)
}

func TestCanonicalName_NormalizesStrings(t *testing.T) {
	// SEQUENCE { SET { SEQUENCE { OID commonName, PrintableString "  Acme   CO " } } }
	atv := derEncode(0x30, append([]byte{0x06, 0x03, 0x55, 0x04, 0x03}, derEncode(0x13, []byte("  Acme   CO "))...))
	name := derEncode(0x30, derEncode(0x31, atv))
	got, err := canonicalName(name)
	if err != nil {
		t.Fatal(err)
	}
	wantATV := derEncode(0x30, append([]byte{0x06, 0x03, 0x55, 0x04, 0x03}, derEncode(0x0c, []byte("acme co"))...))
	want := derEncode(0x31, wantATV)
	if string(got) != string(want) {
		t.Errorf("canonical name %x, want %x", got, want)
	}

	// A non-string value (here an OID-like other type) is copied unchanged.
	other := derEncode(0x30, append([]byte{0x06, 0x03, 0x55, 0x04, 0x03}, derEncode(0x18, []byte("Keep  ME"))...))
	got, err = canonicalName(derEncode(0x30, derEncode(0x31, other)))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(derEncode(0x31, other)) {
		t.Errorf("non-string value changed: %x", got)
	}
}

func TestCanonicalName_RejectsMalformedDER(t *testing.T) {
	for _, in := range [][]byte{
		nil,
		{0x30},
		{0x30, 0x05, 0x31, 0x00},
		{0x31, 0x00},
		{0x30, 0x84, 0xff, 0xff, 0xff, 0xff},
		derEncode(0x30, derEncode(0x31, []byte{0x30, 0x02, 0x06, 0x01})),
	} {
		if _, err := subjectHash(in); err == nil {
			t.Errorf("subjectHash(%x) succeeded, want error", in)
		}
	}
}

func TestStringToUTF8_Encodings(t *testing.T) {
	bmp := []byte{0x00, 'A', 0x00, 0xe9}
	if got, ok := stringToUTF8(0x1e, bmp); !ok || string(got) != "Aé" {
		t.Errorf("BMPString = %q, %v", got, ok)
	}
	uni := []byte{0x00, 0x00, 0x00, 'B'}
	if got, ok := stringToUTF8(0x1c, uni); !ok || string(got) != "B" {
		t.Errorf("UniversalString = %q, %v", got, ok)
	}
	if got, ok := stringToUTF8(0x14, []byte{0xe9}); !ok || string(got) != "é" {
		t.Errorf("T61String = %q, %v", got, ok)
	}
	if _, ok := stringToUTF8(0x1e, []byte{0x00}); ok {
		t.Errorf("odd-length BMPString accepted")
	}
	if _, ok := stringToUTF8(0x04, []byte{1}); ok {
		t.Errorf("OCTET STRING treated as a canonicalized string")
	}
}
