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

// Package mobileconfig reads and writes Apple configuration profiles
// that carry root certificate payloads.
//
// Parse accepts unsigned XML profiles and signed CMS/PKCS#7 profiles
// (the usual form of a downloaded iOS profile). A signed wrapper is
// unwrapped and the inner plist is parsed; the signature is not
// verified. Encode writes unsigned XML only.
//
// Profiles add certificates. They do not remove Apple's preinstalled
// iOS Root Store. PKCS#12 identity payloads are not unpacked, and
// binary plists are rejected. See docs/research/ios.md.
package mobileconfig

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode"
)

const (
	// MaxProfileBytes is the largest profile Parse will read.
	MaxProfileBytes = 32 << 20

	payloadTypeConfiguration = "Configuration"
	payloadTypeRoot          = "com.apple.security.root"
	payloadTypePKCS1         = "com.apple.security.pkcs1"
	payloadTypePEM           = "com.apple.security.pem"

	// payloadIdentifierRoot is the DNS-style prefix for generated
	// payload identifiers. It is not a network address.
	payloadIdentifierRoot = "io.github.adamdecaf.trustprune.allowlist"
)

// ErrBinaryPlist is returned when the input is a binary property list.
var ErrBinaryPlist = errors.New("mobileconfig: binary plist is not supported; convert with plutil -convert xml1")

// ErrNoCertificates is returned when an XML profile contains no usable
// root or PEM certificate payloads.
var ErrNoCertificates = errors.New("mobileconfig: no certificate payloads")

// LooksLike reports whether body looks like an Apple configuration
// profile (unsigned XML, binary plist, or a signed CMS/PKCS#7 wrapper).
// PEM and DER certificates return false.
func LooksLike(body []byte) bool {
	b := bytes.TrimSpace(trimBOM(body))
	if len(b) == 0 {
		return false
	}
	if looksLikeCMS(b) {
		return true
	}
	if bytes.HasPrefix(b, []byte("bplist")) {
		return true
	}
	if !looksLikeXMLPlist(b) {
		return false
	}
	s := string(b)
	return strings.Contains(s, "PayloadType") ||
		strings.Contains(s, "com.apple.security.")
}

// Parse reads a configuration profile from r and returns the
// certificates in com.apple.security.root, com.apple.security.pkcs1,
// and com.apple.security.pem payloads, in profile order. A signed
// CMS/PKCS#7 wrapper is unwrapped first; the signature is not
// verified. PKCS#12 identity payloads are skipped. A binary plist
// is an error.
func Parse(r io.Reader) ([]*x509.Certificate, error) {
	body, err := io.ReadAll(io.LimitReader(r, MaxProfileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("mobileconfig: reading profile: %w", err)
	}
	if len(body) > MaxProfileBytes {
		return nil, fmt.Errorf("mobileconfig: profile is larger than %d bytes", MaxProfileBytes)
	}
	return ParseBytes(body)
}

// ParseBytes is Parse for a buffer already in memory.
func ParseBytes(body []byte) ([]*x509.Certificate, error) {
	if len(body) > MaxProfileBytes {
		return nil, fmt.Errorf("mobileconfig: profile is larger than %d bytes", MaxProfileBytes)
	}
	b := bytes.TrimSpace(trimBOM(body))
	if len(b) == 0 {
		return nil, fmt.Errorf("mobileconfig: empty profile")
	}
	for i := 0; i < 3; i++ {
		inner, ok, err := unwrapCMS(b)
		if !ok {
			break
		}
		if err != nil {
			return nil, err
		}
		b = bytes.TrimSpace(trimBOM(inner))
		if len(b) == 0 {
			return nil, signedProfileError(fmt.Errorf("empty encapsulated content"))
		}
	}
	if looksLikeCMS(b) {
		return nil, ErrSignedProfile
	}
	if bytes.HasPrefix(b, []byte("bplist")) {
		return nil, ErrBinaryPlist
	}
	if !looksLikeXMLPlist(b) {
		return nil, fmt.Errorf("mobileconfig: not an XML configuration profile")
	}
	root, err := parseXMLPlist(b)
	if err != nil {
		return nil, fmt.Errorf("mobileconfig: %w", err)
	}
	dicts := certificatePayloads(root)
	if len(dicts) == 0 {
		return nil, ErrNoCertificates
	}
	var certs []*x509.Certificate
	for i, d := range dicts {
		raw, err := payloadCertificateBytes(d)
		if err != nil {
			return nil, fmt.Errorf("mobileconfig: payload %d: %w", i+1, err)
		}
		got, err := certsFromPayloadContent(raw)
		if err != nil {
			return nil, fmt.Errorf("mobileconfig: payload %d: %w", i+1, err)
		}
		certs = append(certs, got...)
	}
	if len(certs) == 0 {
		return nil, ErrNoCertificates
	}
	return certs, nil
}

// EncodeOptions controls Encode. Zero values get defaults.
type EncodeOptions struct {
	// DisplayName is the profile PayloadDisplayName.
	// The default is "trustprune allowlist".
	DisplayName string
	// Identifier is the profile PayloadIdentifier.
	// The default is payloadIdentifierRoot.
	Identifier string
	// Description is the profile PayloadDescription.
	Description string
}

// Encode writes an unsigned XML configuration profile with one
// com.apple.security.root payload per certificate. It does not sign
// the profile, does not include private keys, and does not remove or
// replace preinstalled roots. Payload UUIDs are stable for a given
// certificate fingerprint. An empty cert list is an error.
func Encode(certs []*x509.Certificate, opts EncodeOptions) ([]byte, error) {
	var kept []*x509.Certificate
	for _, c := range certs {
		if c != nil && len(c.Raw) > 0 {
			kept = append(kept, c)
		}
	}
	if len(kept) == 0 {
		return nil, fmt.Errorf("mobileconfig: no certificates to encode")
	}
	display := strings.TrimSpace(opts.DisplayName)
	if display == "" {
		display = "trustprune allowlist"
	}
	ident := strings.TrimSpace(opts.Identifier)
	if ident == "" {
		ident = payloadIdentifierRoot
	}
	desc := strings.TrimSpace(opts.Description)
	if desc == "" {
		desc = "Adds root certificates from a trustprune allowlist. This profile does not remove Apple's preinstalled roots. After a manual install, enable SSL/TLS trust in Settings > General > About > Certificate Trust Settings."
	}

	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n")
	b.WriteString(`<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">` + "\n")
	b.WriteString("<plist version=\"1.0\">\n<dict>\n")
	writeKey(&b, "PayloadContent")
	b.WriteString("\t<array>\n")
	for _, c := range kept {
		writeRootPayload(&b, c)
	}
	b.WriteString("\t</array>\n")
	writeString(&b, "PayloadDescription", desc)
	writeString(&b, "PayloadDisplayName", display)
	writeString(&b, "PayloadIdentifier", ident)
	writeString(&b, "PayloadType", payloadTypeConfiguration)
	writeString(&b, "PayloadUUID", uuidV5(ident))
	writeInteger(&b, "PayloadVersion", 1)
	b.WriteString("</dict>\n</plist>\n")
	return []byte(b.String()), nil
}

func writeRootPayload(b *strings.Builder, cert *x509.Certificate) {
	fp := fingerprintHex(cert)
	name := payloadName(cert)
	b.WriteString("\t\t<dict>\n")
	writeIndentedString(b, 3, "PayloadCertificateFileName", name+".cer")
	writeData(b, 3, "PayloadContent", cert.Raw)
	writeIndentedString(b, 3, "PayloadDescription", "Adds a root certificate")
	writeIndentedString(b, 3, "PayloadDisplayName", name)
	writeIndentedString(b, 3, "PayloadIdentifier", payloadIdentifierRoot+".root."+fp)
	writeIndentedString(b, 3, "PayloadType", payloadTypeRoot)
	writeIndentedString(b, 3, "PayloadUUID", uuidV5(payloadIdentifierRoot+".root."+fp))
	writeIndentedInteger(b, 3, "PayloadVersion", 1)
	b.WriteString("\t\t</dict>\n")
}

func payloadName(cert *x509.Certificate) string {
	cn := strings.TrimSpace(cert.Subject.CommonName)
	if cn == "" {
		return "root-certificate"
	}
	// File-name safe, no path separators.
	var b strings.Builder
	for _, r := range cn {
		switch {
		case r == '/' || r == '\\' || r == 0:
			b.WriteByte('-')
		case unicode.IsControl(r):
			continue
		default:
			b.WriteRune(r)
		}
	}
	s := strings.TrimSpace(b.String())
	if s == "" {
		return "root-certificate"
	}
	return s
}

func fingerprintHex(cert *x509.Certificate) string {
	sum := sha256Sum(cert.Raw)
	return fmt.Sprintf("%x", sum)
}

func looksLikeXMLPlist(b []byte) bool {
	s := string(bytes.TrimSpace(b))
	return strings.Contains(s, "<plist") || strings.HasPrefix(s, "<?xml")
}

func trimBOM(b []byte) []byte {
	return bytes.TrimPrefix(b, []byte{0xEF, 0xBB, 0xBF})
}

func isCertPayloadType(t string) bool {
	switch strings.TrimSpace(t) {
	case payloadTypeRoot, payloadTypePKCS1, payloadTypePEM:
		return true
	default:
		return false
	}
}

func certificatePayloads(root map[string]any) []map[string]any {
	var out []map[string]any
	walkPayloads(root, func(d map[string]any) {
		t, _ := d["PayloadType"].(string)
		if isCertPayloadType(t) {
			out = append(out, d)
		}
	})
	return out
}

func walkPayloads(v any, fn func(map[string]any)) {
	switch x := v.(type) {
	case map[string]any:
		if _, ok := x["PayloadType"].(string); ok {
			fn(x)
		}
		if c, ok := x["PayloadContent"]; ok {
			walkPayloads(c, fn)
		}
	case []any:
		for i := range x {
			walkPayloads(x[i], fn)
		}
	}
}

func payloadCertificateBytes(d map[string]any) ([]byte, error) {
	raw, ok := d["PayloadContent"]
	if !ok {
		return nil, fmt.Errorf("missing PayloadContent")
	}
	switch t := raw.(type) {
	case []byte:
		if len(t) == 0 {
			return nil, fmt.Errorf("empty PayloadContent")
		}
		return t, nil
	default:
		return nil, fmt.Errorf("PayloadContent is not data")
	}
}

// certsFromPayloadContent parses PayloadContent bytes. com.apple.security.root
// and com.apple.security.pkcs1 carry DER. com.apple.security.pem carries a
// PEM-encoded certificate (possibly more than one) as the data bytes.
func certsFromPayloadContent(raw []byte) ([]*x509.Certificate, error) {
	trimmed := bytes.TrimSpace(raw)
	if bytes.HasPrefix(trimmed, []byte("-----BEGIN ")) {
		return certsFromPEM(trimmed)
	}
	cert, err := x509.ParseCertificate(raw)
	if err != nil {
		return nil, err
	}
	return []*x509.Certificate{cert}, nil
}

func certsFromPEM(raw []byte) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	rest := raw
	for {
		block, next := pem.Decode(rest)
		if block == nil {
			break
		}
		// pem.Decode skips blocks with invalid base64 and keeps scanning.
		// next is a suffix of rest; anything before the decoded block
		// other than whitespace is a skipped/malformed block.
		if !bytes.HasSuffix(rest, next) {
			return nil, fmt.Errorf("malformed PEM data")
		}
		consumed := rest[:len(rest)-len(next)]
		begin := []byte("-----BEGIN " + block.Type + "-----")
		idx := bytes.LastIndex(consumed, begin)
		if idx < 0 || len(bytes.TrimSpace(consumed[:idx])) != 0 {
			return nil, fmt.Errorf("malformed PEM data")
		}
		rest = next
		if block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("PEM block type %q is not a certificate", block.Type)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		certs = append(certs, cert)
	}
	if len(certs) == 0 {
		return nil, fmt.Errorf("PayloadContent is PEM but contains no certificates")
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, fmt.Errorf("malformed PEM data")
	}
	return certs, nil
}
