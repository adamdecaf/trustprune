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

package mobileconfig

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"
)

func TestEncodeParseRoundTrip(t *testing.T) {
	t.Parallel()
	a := mintTestCA(t, "Keep Root", 1)
	b := mintTestCA(t, "Other Root", 2)
	body, err := Encode([]*x509.Certificate{a, b}, EncodeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(body, []byte("com.apple.security.root")) {
		t.Fatalf("missing root payload type:\n%s", body)
	}
	if bytes.Contains(body, []byte("PayloadRemovalDisallowed")) {
		t.Fatal("must not set PayloadRemovalDisallowed")
	}
	if !LooksLike(body) {
		t.Fatal("encoded profile should look like a mobileconfig")
	}
	got, err := ParseBytes(body)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d certs, want 2", len(got))
	}
	if !bytes.Equal(got[0].Raw, a.Raw) || !bytes.Equal(got[1].Raw, b.Raw) {
		t.Fatalf("round-trip mismatch: %s then %s", got[0].Subject.CommonName, got[1].Subject.CommonName)
	}
}

func TestEncodeStableUUIDsAndEscaping(t *testing.T) {
	t.Parallel()
	cert := mintTestCA(t, `Root & "CA" <test>`, 3)
	first, err := Encode([]*x509.Certificate{cert}, EncodeOptions{DisplayName: `Allow & list`})
	if err != nil {
		t.Fatal(err)
	}
	second, err := Encode([]*x509.Certificate{cert}, EncodeOptions{DisplayName: `Allow & list`})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, second) {
		t.Fatal("Encode should be deterministic for the same certificates")
	}
	if bytes.Contains(first, []byte(`Root & "CA"`)) {
		t.Fatal("common name should be XML-escaped")
	}
	if !bytes.Contains(first, []byte("Root &amp;")) || !bytes.Contains(first, []byte("&lt;test&gt;")) {
		t.Fatalf("expected escaped CN:\n%s", first)
	}
	got, err := ParseBytes(first)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Subject.CommonName != cert.Subject.CommonName {
		t.Fatalf("escaped CN did not round-trip: %+v", got[0].Subject)
	}
}

func TestParseSkipsPKCS12AndAcceptsAliases(t *testing.T) {
	t.Parallel()
	root := mintTestCA(t, "Root CA", 4)
	pkcs1 := mintTestCA(t, "PKCS1 CA", 5)
	pem := mintTestCA(t, "PEM CA", 6)
	body := wrapPayloads([]payload{{
		typ:  "com.apple.security.pkcs12",
		der:  []byte("not-a-pkcs12"),
		name: "identity",
	}, {
		typ:  payloadTypeRoot,
		der:  root.Raw,
		name: "Root CA",
	}, {
		typ:  payloadTypePKCS1,
		der:  pkcs1.Raw,
		name: "PKCS1 CA",
	}, {
		typ:  payloadTypePEM,
		der:  pem.Raw,
		name: "PEM CA",
	}})
	got, err := ParseBytes(body)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Fatalf("got %d certs, want 3 (PKCS#12 skipped)", len(got))
	}
	if !bytes.Equal(got[0].Raw, root.Raw) || !bytes.Equal(got[1].Raw, pkcs1.Raw) || !bytes.Equal(got[2].Raw, pem.Raw) {
		t.Fatal("unexpected certificate order or content")
	}
}

func TestParsePEMPayloadContent(t *testing.T) {
	t.Parallel()
	root := mintTestCA(t, "DER Root", 31)
	pemA := mintTestCA(t, "PEM Root A", 32)
	pemB := mintTestCA(t, "PEM Root B", 33)
	pkcs1 := mintTestCA(t, "PKCS1 Root", 34)

	body := wrapPayloads([]payload{{
		typ:  payloadTypeRoot,
		der:  root.Raw,
		name: "DER Root",
	}, {
		typ:  payloadTypePEM,
		der:  pemBytes(pemA, pemB),
		name: "PEM Roots",
	}, {
		typ:  payloadTypePKCS1,
		der:  pkcs1.Raw,
		name: "PKCS1 Root",
	}})
	got, err := ParseBytes(body)
	if err != nil {
		t.Fatal(err)
	}
	want := []*x509.Certificate{root, pemA, pemB, pkcs1}
	if len(got) != len(want) {
		t.Fatalf("got %d certs, want %d", len(got), len(want))
	}
	for i := range want {
		if !bytes.Equal(got[i].Raw, want[i].Raw) {
			t.Fatalf("cert %d = %s, want %s", i, got[i].Subject.CommonName, want[i].Subject.CommonName)
		}
	}
}

func TestParsePEMPayloadErrors(t *testing.T) {
	t.Parallel()
	cert := mintTestCA(t, "PEM Root", 35)
	onlyKey := wrapPayloads([]payload{{
		typ:  payloadTypePEM,
		der:  pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("not-a-key")}),
		name: "key",
	}})
	if _, err := ParseBytes(onlyKey); err == nil || !strings.Contains(err.Error(), "not a certificate") {
		t.Fatalf("private key PEM: %v", err)
	}
	badBlock := []byte("-----BEGIN CERTIFICATE-----\nnot-base64\n-----END CERTIFICATE-----\n")
	leading := wrapPayloads([]payload{{
		typ:  payloadTypePEM,
		der:  append(append([]byte{}, badBlock...), pemBytes(cert)...),
		name: "leading",
	}})
	if _, err := ParseBytes(leading); err == nil || !strings.Contains(err.Error(), "malformed PEM") {
		t.Fatalf("leading malformed PEM: %v", err)
	}
	other := mintTestCA(t, "PEM Root 2", 36)
	middle := wrapPayloads([]payload{{
		typ:  payloadTypePEM,
		der:  append(append(pemBytes(cert), badBlock...), pemBytes(other)...),
		name: "middle",
	}})
	if _, err := ParseBytes(middle); err == nil || !strings.Contains(err.Error(), "malformed PEM") {
		t.Fatalf("middle malformed PEM: %v", err)
	}
	malformed := wrapPayloads([]payload{{
		typ:  payloadTypePEM,
		der:  append(pemBytes(cert), []byte("\n-----BEGIN CERTIFICATE-----\nnot-base64\n")...),
		name: "bad",
	}})
	if _, err := ParseBytes(malformed); err == nil || !strings.Contains(err.Error(), "malformed PEM") {
		t.Fatalf("trailing malformed PEM: %v", err)
	}
	notPemOrDER := wrapPayloads([]payload{{
		typ:  payloadTypePEM,
		der:  []byte("this is not a certificate"),
		name: "garbage",
	}})
	if _, err := ParseBytes(notPemOrDER); err == nil {
		t.Fatal("expected error for non-PEM, non-DER content")
	}
}

func pemBytes(certs ...*x509.Certificate) []byte {
	var b []byte
	for _, c := range certs {
		b = append(b, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
	}
	return b
}

func TestParseErrors(t *testing.T) {
	t.Parallel()
	if _, err := ParseBytes(nil); err == nil || !strings.Contains(err.Error(), "empty profile") {
		t.Fatalf("empty: %v", err)
	}
	if _, err := ParseBytes([]byte("bplist00....")); !errors.Is(err, ErrBinaryPlist) {
		t.Fatalf("binary: %v", err)
	}
	if !LooksLike([]byte("bplist00")) {
		t.Fatal("bplist should look like a profile")
	}
	if LooksLike([]byte("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n")) {
		t.Fatal("PEM should not look like a profile")
	}
	if _, err := ParseBytes([]byte("not xml")); err == nil || !strings.Contains(err.Error(), "not an XML") {
		t.Fatalf("garbage: %v", err)
	}
	empty := wrapPayloads(nil)
	if _, err := ParseBytes(empty); !errors.Is(err, ErrNoCertificates) {
		t.Fatalf("no payloads: %v", err)
	}
	onlyP12 := wrapPayloads([]payload{{
		typ:  "com.apple.security.pkcs12",
		der:  []byte("secret"),
		name: "identity",
	}})
	if _, err := ParseBytes(onlyP12); !errors.Is(err, ErrNoCertificates) {
		t.Fatalf("pkcs12 only: %v", err)
	}
	if _, err := Encode(nil, EncodeOptions{}); err == nil || !strings.Contains(err.Error(), "no certificates") {
		t.Fatalf("encode empty: %v", err)
	}
}

func TestParseRespectsSizeLimit(t *testing.T) {
	t.Parallel()
	body := bytes.Repeat([]byte("a"), MaxProfileBytes+1)
	if _, err := ParseBytes(body); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Fatalf("size: %v", err)
	}
	err := func() error {
		_, err := Parse(bytes.NewReader(body))
		return err
	}()
	if err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Fatalf("Parse size: %v", err)
	}
}

func TestLooksLikeRequiresProfileMarkers(t *testing.T) {
	t.Parallel()
	xmlOnly := []byte(`<?xml version="1.0"?><plist version="1.0"><dict></dict></plist>`)
	if LooksLike(xmlOnly) {
		t.Fatal("bare plist without PayloadType should not look like a profile")
	}
	withType := []byte(`<?xml version="1.0"?><plist version="1.0"><dict><key>PayloadType</key><string>Configuration</string></dict></plist>`)
	if !LooksLike(withType) {
		t.Fatal("plist with PayloadType should look like a profile")
	}
}

func mintTestCA(t *testing.T, cn string, serial int64) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: cn, Organization: []string{"trustprune test"}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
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

type payload struct {
	typ, name string
	der       []byte
}

func wrapPayloads(payloads []payload) []byte {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n")
	b.WriteString(`<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">` + "\n")
	b.WriteString(`<plist version="1.0"><dict>` + "\n")
	b.WriteString("<key>PayloadContent</key><array>\n")
	for _, p := range payloads {
		b.WriteString("<dict>\n")
		b.WriteString("<key>PayloadContent</key><data>")
		b.WriteString(base64.StdEncoding.EncodeToString(p.der))
		b.WriteString("</data>\n")
		b.WriteString("<key>PayloadDisplayName</key><string>")
		b.WriteString(p.name)
		b.WriteString("</string>\n")
		b.WriteString("<key>PayloadType</key><string>")
		b.WriteString(p.typ)
		b.WriteString("</string>\n")
		b.WriteString("<key>PayloadVersion</key><integer>1</integer>\n")
		b.WriteString("</dict>\n")
	}
	b.WriteString("</array>\n")
	b.WriteString("<key>PayloadType</key><string>Configuration</string>\n")
	b.WriteString("<key>PayloadVersion</key><integer>1</integer>\n")
	b.WriteString("</dict></plist>\n")
	return []byte(b.String())
}

func TestParseSignedCMSProfile(t *testing.T) {
	t.Parallel()
	cert := mintTestCA(t, "Signed Root", 20)
	plist, err := Encode([]*x509.Certificate{cert}, EncodeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	der := wrapTestCMS(t, plist)
	if !LooksLike(der) {
		t.Fatal("signed DER profile should look like a mobileconfig")
	}
	// The wrapper still contains the inner <plist, which used to be
	// misread as XML and fail with invalid UTF-8.
	if !bytes.Contains(der, []byte("<plist")) {
		t.Fatal("fixture must embed the inner plist, like a real signed profile")
	}
	got, err := ParseBytes(der)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || !bytes.Equal(got[0].Raw, cert.Raw) {
		t.Fatalf("signed parse got %d certs, err=%v", len(got), err)
	}

	pemBody := pem.EncodeToMemory(&pem.Block{Type: "PKCS7", Bytes: der})
	if !LooksLike(pemBody) {
		t.Fatal("PEM PKCS7 profile should look like a mobileconfig")
	}
	got, err = ParseBytes(pemBody)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || !bytes.Equal(got[0].Raw, cert.Raw) {
		t.Fatalf("PEM PKCS7 parse got %d certs", len(got))
	}
}

func TestParseSignedCMSProfileUnwrapError(t *testing.T) {
	t.Parallel()
	// DER SEQUENCE that still contains <plist, but is not a parseable
	// SignedData wrapper — the previous XML path failed with invalid UTF-8.
	junk := []byte{0x30, 0x0c, 0xff, 0xfe}
	junk = append(junk, []byte("<plist version=\"1.0\">")...)
	if !LooksLike(junk) {
		t.Fatal("DER wrapper with an embedded plist should look like a mobileconfig")
	}
	_, err := ParseBytes(junk)
	assertPublicSignedProfileError(t, err)
	if strings.Contains(err.Error(), "invalid UTF-8") {
		t.Fatalf("should not fall through to the XML parser: %v", err)
	}
}

func TestParseSignedCMSProfileHidesASN1Dump(t *testing.T) {
	t.Parallel()
	// Valid ContentInfo / SignedData OID whose [0] payload is an
	// OCTET STRING, not a SignedData structure. encapsulatedContent
	// then returns a verbose encoding/asn1 dump; ParseBytes must not
	// surface that dump.
	payload, err := asn1.Marshal(bytes.Repeat([]byte{0xaa}, 64))
	if err != nil {
		t.Fatal(err)
	}
	der, err := asn1.Marshal(cmsContentInfo{
		ContentType: oidSignedData,
		Content:     asn1.RawValue{Class: 2, Tag: 0, IsCompound: true, Bytes: payload},
	})
	if err != nil {
		t.Fatal(err)
	}
	var ci cmsContentInfo
	if _, err := asn1.Unmarshal(der, &ci); err != nil {
		t.Fatal(err)
	}
	_, parseErr := encapsulatedContent(ci)
	if parseErr == nil {
		t.Fatal("fixture must fail to parse as SignedData")
	}
	if !strings.Contains(parseErr.Error(), "asn1:") && !strings.Contains(parseErr.Error(), "defaultValue") {
		t.Fatalf("fixture must produce an asn1 parse dump, got %v", parseErr)
	}

	_, err = ParseBytes(der)
	assertPublicSignedProfileError(t, err)
}

func assertPublicSignedProfileError(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("expected error")
	}
	if !errors.Is(err, ErrSignedProfile) {
		t.Fatalf("got %v, want ErrSignedProfile", err)
	}
	if err.Error() != ErrSignedProfile.Error() {
		t.Fatalf("error %q should be exactly %q", err.Error(), ErrSignedProfile.Error())
	}
	if strings.Contains(err.Error(), "defaultValue") || strings.Contains(err.Error(), "RawContent") || strings.Contains(err.Error(), "asn1:") {
		t.Fatalf("error leaked parser internals: %v", err)
	}
	if !strings.Contains(err.Error(), "openssl smime -verify -noverify -inform DER") {
		t.Fatalf("missing openssl hint: %v", err)
	}
}

// wrapTestCMS builds a minimal CMS SignedData around inner. The
// signature is empty; Parse unwraps encapsulated content and does not
// verify signers.
func wrapTestCMS(t *testing.T, inner []byte) []byte {
	t.Helper()
	eci, err := asn1.Marshal(cmsEncapsulatedContent{
		EContentType: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1},
		EContent:     asn1.RawValue{Class: 2, Tag: 0, IsCompound: true, Bytes: octetString(t, inner)},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Re-marshal through the typed struct so tags match the parser.
	var encap cmsEncapsulatedContent
	if _, err := asn1.Unmarshal(eci, &encap); err != nil {
		t.Fatal(err)
	}
	sd, err := asn1.Marshal(cmsSignedData{
		Version:          1,
		DigestAlgorithms: asn1.RawValue{FullBytes: []byte{0x31, 0x00}},
		EncapContentInfo: encap,
	})
	if err != nil {
		t.Fatal(err)
	}
	ci, err := asn1.Marshal(cmsContentInfo{
		ContentType: oidSignedData,
		Content:     asn1.RawValue{Class: 2, Tag: 0, IsCompound: true, Bytes: sd},
	})
	if err != nil {
		t.Fatal(err)
	}
	return ci
}

func octetString(t *testing.T, b []byte) []byte {
	t.Helper()
	der, err := asn1.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	return der
}
