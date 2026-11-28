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
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"

	"golang.org/x/crypto/cryptobyte"
	cryptobyte_asn1 "golang.org/x/crypto/cryptobyte/asn1"
)

const maxOneCRLBytes = 32 << 20

// OneCRL records come from Firefox Remote Settings:
// https://firefox.settings.services.mozilla.com/v1/buckets/security-state/collections/onecrl/records

// onecrlIssuerSerial is one OneCRL issuer+serial revocation. Issuer is the
// lowercase hex of the certificate issuer DER (cert.RawIssuer). Serial is the
// lowercase hex of the TBSCertificate serialNumber INTEGER content octets,
// including a leading 00 when DER requires one, matching Firefox's comparison.
type onecrlIssuerSerial struct {
	issuer string
	serial string
}

// onecrlSubjectSPKI is one OneCRL subject+pubKeyHash revocation. Subject
// is the lowercase hex of the certificate subject DER (cert.RawSubject).
// SPKI is the lowercase hex SHA-256 of the SubjectPublicKeyInfo. Firefox
// matches the pair, not the key hash alone.
type onecrlSubjectSPKI struct {
	subject string
	spki    string
}

// OneCRLItem is one parsed OneCRL revocation used when generating the
// embedded list. Issuer and Serial are lowercase hex for issuer+serial
// entries. Subject is the lowercase hex of the subject DER, and SHA256
// is the lowercase hex SHA-256 of the SubjectPublicKeyInfo, for
// subject+pubKeyHash entries.
type OneCRLItem struct {
	Kind    string // "issuer-serial" or "subject-spki"
	Issuer  string
	Serial  string
	Subject string
	SHA256  string
	Comment string
}

// OneCRLList is the unique issuer+serial and subject+pubKeyHash entries
// in a OneCRL records snapshot.
type OneCRLList struct {
	IssuerSerials []OneCRLItem
	SubjectSPKIs  []OneCRLItem
	Records       int
	Enabled       int
	Disabled      int
	Duplicates    int
}

type oneCRLRecordsFile struct {
	Data []oneCRLRecord `json:"data"`
}

type oneCRLRecord struct {
	ID           string        `json:"id"`
	IssuerName   string        `json:"issuerName"`
	SerialNumber string        `json:"serialNumber"`
	Subject      string        `json:"subject"`
	PubKeyHash   string        `json:"pubKeyHash"`
	Enabled      bool          `json:"enabled"`
	Details      oneCRLDetails `json:"details"`
}

type oneCRLDetails struct {
	Bug  string `json:"bug"`
	Name string `json:"name"`
	Why  string `json:"why"`
}

// ParseOneCRLRecords parses a Firefox Remote Settings OneCRL records JSON
// document, or a gzip of one. It includes every published record, including
// those with enabled set to false: Firefox applies the published collection
// without filtering on that field (CCADB-to-OneCRL additions are often
// published with enabled false and still appear in Firefox profiles).
// Hashes and issuer/serial values come from the record bytes, never invented.
// Duplicate issuer+serial or subject+pubKeyHash pairs keep the first comment.
// An empty result is an error.
func ParseOneCRLRecords(name string, body []byte) (OneCRLList, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		name = "onecrl records"
	}
	plain, err := decompressOneCRL(name, body)
	if err != nil {
		return OneCRLList{}, err
	}
	records, err := decodeOneCRLRecords(name, plain)
	if err != nil {
		return OneCRLList{}, err
	}
	if len(records) == 0 {
		return OneCRLList{}, fmt.Errorf("%s: no OneCRL records", name)
	}

	var out OneCRLList
	out.Records = len(records)
	seenIS := make(map[string]struct{})
	seenPair := make(map[string]struct{})
	for i, rec := range records {
		if rec.Enabled {
			out.Enabled++
		} else {
			out.Disabled++
		}
		item, err := parseOneCRLRecord(name, i, rec)
		if err != nil {
			return OneCRLList{}, err
		}
		switch item.Kind {
		case "issuer-serial":
			key := item.Issuer + "\n" + item.Serial
			if _, ok := seenIS[key]; ok {
				out.Duplicates++
				continue
			}
			seenIS[key] = struct{}{}
			out.IssuerSerials = append(out.IssuerSerials, item)
		case "subject-spki":
			key := item.Subject + "\n" + item.SHA256
			if _, ok := seenPair[key]; ok {
				out.Duplicates++
				continue
			}
			seenPair[key] = struct{}{}
			out.SubjectSPKIs = append(out.SubjectSPKIs, item)
		default:
			return OneCRLList{}, fmt.Errorf("%s: record %d: unknown OneCRL entry kind", name, i)
		}
	}
	if len(out.IssuerSerials) == 0 && len(out.SubjectSPKIs) == 0 {
		return OneCRLList{}, fmt.Errorf("%s: no OneCRL entries", name)
	}
	sort.Slice(out.IssuerSerials, func(i, j int) bool {
		a, b := out.IssuerSerials[i], out.IssuerSerials[j]
		if a.Issuer != b.Issuer {
			return a.Issuer < b.Issuer
		}
		return a.Serial < b.Serial
	})
	sort.Slice(out.SubjectSPKIs, func(i, j int) bool {
		a, b := out.SubjectSPKIs[i], out.SubjectSPKIs[j]
		if a.Subject != b.Subject {
			return a.Subject < b.Subject
		}
		return a.SHA256 < b.SHA256
	})
	return out, nil
}

func decompressOneCRL(name string, body []byte) ([]byte, error) {
	if int64(len(body)) > maxOneCRLBytes {
		return nil, fmt.Errorf("%s: size exceeds %d byte limit", name, maxOneCRLBytes)
	}
	if len(body) >= 2 && body[0] == 0x1f && body[1] == 0x8b {
		gr, err := gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			return nil, fmt.Errorf("gzip %s: %w", name, err)
		}
		defer func() { _ = gr.Close() }()
		plain, err := io.ReadAll(io.LimitReader(gr, maxOneCRLBytes+1))
		if err != nil {
			return nil, fmt.Errorf("gzip %s: %w", name, err)
		}
		if int64(len(plain)) > maxOneCRLBytes {
			return nil, fmt.Errorf("gzip %s: decompressed size exceeds %d byte limit", name, maxOneCRLBytes)
		}
		return plain, nil
	}
	return body, nil
}

func decodeOneCRLRecords(name string, plain []byte) ([]oneCRLRecord, error) {
	if int64(len(plain)) > maxOneCRLBytes {
		return nil, fmt.Errorf("%s: size exceeds %d byte limit", name, maxOneCRLBytes)
	}
	plain = bytes.TrimSpace(plain)
	if len(plain) == 0 {
		return nil, fmt.Errorf("%s: empty OneCRL records", name)
	}
	if plain[0] == '[' {
		var records []oneCRLRecord
		if err := json.Unmarshal(plain, &records); err != nil {
			return nil, fmt.Errorf("%s: invalid OneCRL JSON: %w", name, err)
		}
		return records, nil
	}
	var file oneCRLRecordsFile
	if err := json.Unmarshal(plain, &file); err != nil {
		return nil, fmt.Errorf("%s: invalid OneCRL JSON: %w", name, err)
	}
	return file.Data, nil
}

func parseOneCRLRecord(name string, i int, rec oneCRLRecord) (OneCRLItem, error) {
	label := oneCRLRecordLabel(name, i, rec.ID)
	hasIS := rec.IssuerName != "" || rec.SerialNumber != ""
	hasSK := rec.Subject != "" || rec.PubKeyHash != ""
	switch {
	case hasIS && hasSK:
		return OneCRLItem{}, fmt.Errorf("%s: has both issuer+serial and subject+pubKeyHash", label)
	case hasIS:
		if rec.IssuerName == "" || rec.SerialNumber == "" {
			return OneCRLItem{}, fmt.Errorf("%s: issuerName and serialNumber must both be set", label)
		}
		issuer, err := decodeOneCRLBase64(label, "issuerName", rec.IssuerName)
		if err != nil {
			return OneCRLItem{}, err
		}
		if len(issuer) == 0 {
			return OneCRLItem{}, fmt.Errorf("%s: issuerName is empty", label)
		}
		serial, err := decodeOneCRLBase64(label, "serialNumber", rec.SerialNumber)
		if err != nil {
			return OneCRLItem{}, err
		}
		if len(serial) == 0 {
			return OneCRLItem{}, fmt.Errorf("%s: serialNumber is empty", label)
		}
		comment := oneCRLComment(rec, commentDN(issuer), "")
		return OneCRLItem{
			Kind:    "issuer-serial",
			Issuer:  hex.EncodeToString(issuer),
			Serial:  hex.EncodeToString(serial),
			Comment: comment,
		}, nil
	case hasSK:
		if rec.Subject == "" || rec.PubKeyHash == "" {
			return OneCRLItem{}, fmt.Errorf("%s: subject and pubKeyHash must both be set", label)
		}
		subject, err := decodeOneCRLBase64(label, "subject", rec.Subject)
		if err != nil {
			return OneCRLItem{}, err
		}
		hash, err := decodeOneCRLBase64(label, "pubKeyHash", rec.PubKeyHash)
		if err != nil {
			return OneCRLItem{}, err
		}
		if len(subject) == 0 {
			return OneCRLItem{}, fmt.Errorf("%s: subject is empty", label)
		}
		if len(hash) != 32 {
			return OneCRLItem{}, fmt.Errorf("%s: pubKeyHash must be 32 bytes, got %d", label, len(hash))
		}
		comment := oneCRLComment(rec, commentDN(subject), "")
		return OneCRLItem{
			Kind:    "subject-spki",
			Subject: hex.EncodeToString(subject),
			SHA256:  hex.EncodeToString(hash),
			Comment: comment,
		}, nil
	default:
		return OneCRLItem{}, fmt.Errorf("%s: missing issuer+serial or subject+pubKeyHash", label)
	}
}

func decodeOneCRLBase64(label, field, v string) ([]byte, error) {
	v = strings.TrimSpace(v)
	b, err := base64.StdEncoding.DecodeString(v)
	if err != nil {
		return nil, fmt.Errorf("%s: invalid %s base64: %w", label, field, err)
	}
	return b, nil
}

func oneCRLRecordLabel(name string, i int, id string) string {
	id = strings.TrimSpace(id)
	if id != "" {
		return fmt.Sprintf("%s: record %d (%s)", name, i, oneCRLLine(id))
	}
	return fmt.Sprintf("%s: record %d", name, i)
}

func oneCRLLine(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return strings.TrimSpace(strings.Join(strings.Fields(s), " "))
}

func oneCRLComment(rec oneCRLRecord, dn, fallback string) string {
	var parts []string
	if name := oneCRLLine(rec.Details.Name); name != "" {
		parts = append(parts, name)
	} else if dn != "" {
		parts = append(parts, dn)
	} else if fallback != "" {
		parts = append(parts, fallback)
	}
	if why := oneCRLLine(rec.Details.Why); why != "" && why != "." {
		parts = append(parts, why)
	}
	if bug := oneCRLLine(rec.Details.Bug); bug != "" {
		parts = append(parts, bug)
	}
	if rec.ID != "" && len(parts) == 0 {
		parts = append(parts, oneCRLLine(rec.ID))
	}
	return oneCRLLine(strings.Join(parts, "; "))
}

func commentDN(der []byte) string {
	if len(der) == 0 {
		return ""
	}
	var rdn pkix.RDNSequence
	rest, err := asn1.Unmarshal(der, &rdn)
	if err != nil || len(rest) != 0 {
		return ""
	}
	var name pkix.Name
	name.FillFromRDNSequence(&rdn)
	return oneCRLLine(name.String())
}

// onecrlBlocked reports whether cert is revoked in the embedded OneCRL
// snapshot, by issuer+serial or by a subject+pubKeyHash pair. A
// subject+pubKeyHash entry matches only when cert.RawSubject equals the
// stored subject DER and the SHA-256 of the SubjectPublicKeyInfo matches,
// the same comparison Firefox uses.
func onecrlBlocked(cert *x509.Certificate) bool {
	if cert == nil || len(cert.Raw) == 0 {
		return false
	}
	if len(cert.RawSubject) > 0 {
		subject := hex.EncodeToString(cert.RawSubject)
		spki := spkiSHA256(cert)
		for i := range onecrlSubjectSPKIs {
			if onecrlSubjectSPKIs[i].subject == subject && onecrlSubjectSPKIs[i].spki == spki {
				return true
			}
		}
	}
	if len(cert.RawIssuer) == 0 {
		return false
	}
	serial, ok := tbsSerialOctets(cert.RawTBSCertificate)
	if !ok {
		return false
	}
	issuer := hex.EncodeToString(cert.RawIssuer)
	serialHex := hex.EncodeToString(serial)
	for i := range onecrlIssuerSerials {
		if onecrlIssuerSerials[i].issuer == issuer && onecrlIssuerSerials[i].serial == serialHex {
			return true
		}
	}
	return false
}

// tbsSerialOctets returns the content octets of the TBSCertificate
// serialNumber INTEGER, the same bytes Firefox compares to OneCRL
// serialNumber values. It does not re-encode cert.SerialNumber, so a
// leading 00 or a non-canonical encoding in the certificate is preserved.
func tbsSerialOctets(rawTBS []byte) ([]byte, bool) {
	if len(rawTBS) == 0 {
		return nil, false
	}
	input := cryptobyte.String(rawTBS)
	var tbs cryptobyte.String
	if !input.ReadASN1(&tbs, cryptobyte_asn1.SEQUENCE) {
		return nil, false
	}
	if !tbs.SkipOptionalASN1(cryptobyte_asn1.Tag(0).Constructed().ContextSpecific()) {
		return nil, false
	}
	var serial cryptobyte.String
	if !tbs.ReadASN1(&serial, cryptobyte_asn1.INTEGER) {
		return nil, false
	}
	if len(serial) == 0 {
		return nil, false
	}
	return []byte(serial), true
}

// OneCRLSubjectSPKIOverlap counts how many of the given subject+pubKeyHash
// pairs have an SPKI hash that also appears on the Chromium standalone-key
// list or the built-in denylist. The denylist still matches that key on
// any subject; OneCRL matching requires the subject as well. Those entries
// are kept so BlocklistNames can still report OneCRL.
func OneCRLSubjectSPKIOverlap(items []OneCRLItem) (chromium, denylist, both, either int) {
	chrome := make(map[string]struct{}, len(blocklistedSPKIs))
	for _, s := range blocklistedSPKIs {
		chrome[s] = struct{}{}
	}
	deny := make(map[string]struct{})
	for _, e := range deniedCerts {
		if e.spki != "" {
			deny[e.spki] = struct{}{}
		}
	}
	seen := make(map[string]struct{})
	for _, it := range items {
		key := it.Subject + "\n" + it.SHA256
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		_, c := chrome[it.SHA256]
		_, d := deny[it.SHA256]
		if c {
			chromium++
		}
		if d {
			denylist++
		}
		if c && d {
			both++
		}
		if c || d {
			either++
		}
	}
	return chromium, denylist, both, either
}

// AddOneCRLIssuerSerialForTest appends the certificate's issuer DER and
// serialNumber INTEGER content to the embedded OneCRL list until the
// returned function runs. It is for tests. Do not call it from parallel
// tests.
func AddOneCRLIssuerSerialForTest(cert *x509.Certificate) func() {
	prev := onecrlIssuerSerials
	if cert == nil {
		return func() { onecrlIssuerSerials = prev }
	}
	serial, ok := tbsSerialOctets(cert.RawTBSCertificate)
	if !ok || len(cert.RawIssuer) == 0 {
		return func() { onecrlIssuerSerials = prev }
	}
	onecrlIssuerSerials = append(append([]onecrlIssuerSerial{}, prev...), onecrlIssuerSerial{
		issuer: hex.EncodeToString(cert.RawIssuer),
		serial: hex.EncodeToString(serial),
	})
	return func() { onecrlIssuerSerials = prev }
}

// AddOneCRLSubjectSPKIForTest appends the certificate's subject DER and
// SubjectPublicKeyInfo SHA-256 to the embedded OneCRL list until the
// returned function runs. It is for tests. Do not call it from parallel
// tests.
func AddOneCRLSubjectSPKIForTest(cert *x509.Certificate) func() {
	prev := onecrlSubjectSPKIs
	if cert == nil || len(cert.RawSubject) == 0 {
		return func() { onecrlSubjectSPKIs = prev }
	}
	spki := spkiSHA256(cert)
	if spki == "" {
		return func() { onecrlSubjectSPKIs = prev }
	}
	onecrlSubjectSPKIs = append(append([]onecrlSubjectSPKI{}, prev...), onecrlSubjectSPKI{
		subject: hex.EncodeToString(cert.RawSubject),
		spki:    spki,
	})
	return func() { onecrlSubjectSPKIs = prev }
}
