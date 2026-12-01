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
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
)

// oidSignedData is id-signedData (1.2.840.113549.1.7.2).
var oidSignedData = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}

// unwrapHint is the command included in ErrSignedProfile so a user can
// extract the inner plist when the CMS/PKCS#7 wrapper cannot be parsed.
const unwrapHint = "openssl smime -verify -noverify -inform DER -in profile.mobileconfig -out profile.plist"

// ErrSignedProfile is returned when a CMS/PKCS#7 wrapper is detected but
// the embedded plist cannot be extracted. The error text includes an
// openssl smime command. Signature verification is not attempted.
var ErrSignedProfile = errors.New("mobileconfig: signed profile could not be unwrapped; extract the plist with: " + unwrapHint)

type cmsContentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     asn1.RawValue `asn1:"explicit,optional,tag:0"`
}

type cmsSignedData struct {
	Version          int
	DigestAlgorithms asn1.RawValue
	EncapContentInfo cmsEncapsulatedContent
	Rest             asn1.RawContent
}

type cmsEncapsulatedContent struct {
	EContentType asn1.ObjectIdentifier
	EContent     asn1.RawValue `asn1:"explicit,optional,tag:0"`
}

func signedProfileError(err error) error {
	if err == nil {
		return ErrSignedProfile
	}
	return fmt.Errorf("%w: %w", ErrSignedProfile, err)
}

func pemCMSBytes(b []byte) (der []byte, isPEM bool) {
	block, _ := pem.Decode(b)
	if block == nil {
		return nil, false
	}
	switch strings.ToUpper(strings.TrimSpace(block.Type)) {
	case "PKCS7", "CMS", "SIGNED MESSAGE":
		return block.Bytes, true
	default:
		return nil, false
	}
}

// looksLikeCMS reports whether body is a CMS/PKCS#7 SignedData wrapper
// (DER or PEM). A signed profile often still contains the inner <plist
// bytes, which is not enough on its own to treat the file as XML.
func looksLikeCMS(b []byte) bool {
	b = bytes.TrimSpace(trimBOM(b))
	if der, ok := pemCMSBytes(b); ok {
		b = der
	}
	if signedDataContent(b) != nil {
		return true
	}
	// BER or a CMS parse failure: still treat a DER wrapper that
	// embeds a plist as a signed profile, so we do not hand it to
	// the XML parser (which would fail with invalid UTF-8).
	return len(b) > 0 && b[0] == 0x30 && containsPlistMarker(b)
}

func containsPlistMarker(b []byte) bool {
	return bytes.Contains(b, []byte("<plist")) ||
		bytes.Contains(b, []byte("<?xml")) ||
		bytes.Contains(b, []byte("bplist"))
}

func signedDataContent(der []byte) *cmsContentInfo {
	if len(der) == 0 || der[0] != 0x30 {
		return nil
	}
	var ci cmsContentInfo
	if _, err := asn1.Unmarshal(der, &ci); err != nil {
		return nil
	}
	if !ci.ContentType.Equal(oidSignedData) {
		return nil
	}
	return &ci
}

// unwrapCMS extracts the encapsulated content from a CMS/PKCS#7
// SignedData wrapper. The signature is not verified. ok is true when
// the input looks like SignedData, even if extraction fails.
func unwrapCMS(body []byte) (inner []byte, ok bool, err error) {
	b := bytes.TrimSpace(trimBOM(body))
	if der, isPEM := pemCMSBytes(b); isPEM {
		if len(der) == 0 {
			return nil, true, signedProfileError(fmt.Errorf("empty PEM block"))
		}
		b = der
	}
	ci := signedDataContent(b)
	if ci == nil {
		if len(b) > 0 && b[0] == 0x30 && containsPlistMarker(b) {
			return nil, true, signedProfileError(fmt.Errorf("CMS structure could not be parsed"))
		}
		return nil, false, nil
	}
	inner, err = encapsulatedContent(*ci)
	if err != nil {
		return nil, true, signedProfileError(err)
	}
	if len(bytes.TrimSpace(trimBOM(inner))) == 0 {
		return nil, true, signedProfileError(fmt.Errorf("empty encapsulated content"))
	}
	return inner, true, nil
}

func encapsulatedContent(ci cmsContentInfo) ([]byte, error) {
	payload := ci.Content.Bytes
	if len(payload) == 0 {
		return nil, fmt.Errorf("missing signedData content")
	}
	var sd cmsSignedData
	if _, err := asn1.Unmarshal(payload, &sd); err != nil {
		return nil, fmt.Errorf("parsing signedData: %w", err)
	}
	return unwrapOctetString(sd.EncapContentInfo.EContent)
}

func unwrapOctetString(v asn1.RawValue) ([]byte, error) {
	if len(v.Bytes) == 0 && len(v.FullBytes) == 0 {
		return nil, fmt.Errorf("missing encapsulated content")
	}
	// EXPLICIT [0] OCTET STRING: encoding/asn1 usually leaves the
	// inner tag in Bytes. Accept a bare OCTET STRING or the raw
	// content octets when the tag was already stripped.
	raw := v.Bytes
	if len(raw) == 0 {
		raw = v.FullBytes
	}
	if len(raw) > 0 && raw[0] == 0x04 {
		var out []byte
		if rest, err := asn1.Unmarshal(raw, &out); err == nil {
			if len(bytes.TrimSpace(out)) > 0 {
				return out, nil
			}
			_ = rest
		}
	}
	var out []byte
	if _, err := asn1.Unmarshal(raw, &out); err == nil && len(out) > 0 {
		return out, nil
	}
	if v.Tag == 4 && len(v.Bytes) > 0 {
		return v.Bytes, nil
	}
	// Some profiles store the plist as the already-unwrapped bytes.
	if containsPlistMarker(raw) {
		return raw, nil
	}
	return nil, fmt.Errorf("encapsulated content is not an OCTET STRING")
}
