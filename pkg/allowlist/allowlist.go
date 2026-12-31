// Copyright 2018 Adam Shannon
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
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/adamdecaf/trustprune/pkg/ccadb"
	"github.com/adamdecaf/trustprune/pkg/certutil"
	"github.com/adamdecaf/trustprune/pkg/file"
	"gopkg.in/yaml.v3"
)

// Allowlist is the structure holding various `item` types that match against
// x509 certificates
type Allowlist struct {
	// SHA256 fingerprints. YAML and JSON files use the key "fingerprints".
	Fingerprints []string `json:"fingerprints,omitempty" yaml:"fingerprints,omitempty"`

	// ISO 3166-1 two-letter country codes used to match
	// RFC 2253 Distinguished Names in certificates
	Countries []string `json:"Countries,omitempty" yaml:"countries,omitempty"`

	// CountrySource selects which country Countries is matched against:
	// CountrySourceSubject (the default, also when omitted or empty) matches
	// the certificate Subject C, and CountrySourceCCADB matches the countries
	// named in the root's CCADB Geographic Focus.
	CountrySource string `json:"country-source,omitempty" yaml:"country-source,omitempty"`

	// strict, when true, causes Matches to reject a CA certificate that
	// uses an ECDSA P-256 key, even when this allowlist names it.
	// It is a runtime option and is not read from or written to files.
	strict bool `json:"-" yaml:"-"`

	// strictKeys, when true, causes Matches to reject a CA certificate
	// that uses an RSA-2048 key, even when this allowlist names it.
	// It is a runtime option and is not read from or written to files.
	// This is a fire drill only; Chrome has not scheduled distrust of
	// RSA-2048 CA keys.
	strictKeys bool `json:"-" yaml:"-"`
}

// WithStrict returns a copy of a with strict-mode matching enabled or
// disabled. Files are unchanged; only Matches is affected.
func (a Allowlist) WithStrict(strict bool) Allowlist {
	a.strict = strict
	return a
}

// Strict reports whether Matches rejects CA certificates that use an
// ECDSA P-256 key.
func (a Allowlist) Strict() bool {
	return a.strict
}

// WithStrictKeys returns a copy of a with RSA-2048 CA key matching
// enabled or disabled. Files are unchanged; only Matches is affected.
func (a Allowlist) WithStrictKeys(strictKeys bool) Allowlist {
	a.strictKeys = strictKeys
	return a
}

// StrictKeys reports whether Matches rejects CA certificates that use
// an RSA-2048 key.
func (a Allowlist) StrictKeys() bool {
	return a.strictKeys
}

// Matches checks a given x509 certificate against the criteria and
// returns if it's matched by an item in the allowlist.
//
// A denylisted certificate never matches, even when this allowlist names
// its fingerprint or country. The denylist matches the certificate SHA-256
// and the SubjectPublicKeyInfo SHA-256. Chromium, Mozilla, Apple, and
// CCADB Removed CA Certificate Report blocklist fingerprints never match
// either. A certificate whose SubjectPublicKeyInfo SHA-256 is on the
// Chromium standalone-key list never matches. A certificate whose
// subject DER and SubjectPublicKeyInfo SHA-256 match a OneCRL
// subject+pubKeyHash pair never matches, and a certificate whose issuer
// DER and serial INTEGER content match a OneCRL issuer+serial entry
// never matches. When this allowlist is in strict mode, a CA certificate
// that uses an ECDSA P-256 key never matches, even if it is named.
// A leaf (subscriber) certificate with a P-256 key is not rejected
// for that reason. When strict-keys mode is on, a CA certificate that
// uses an RSA-2048 key never matches, even if it is named. A leaf with
// an RSA-2048 key is not rejected for that reason. strict-keys is a
// fire drill only; Chrome has not scheduled distrust of RSA-2048 CA keys.
func (a Allowlist) Matches(inc *x509.Certificate) bool {
	if inc == nil {
		return false
	}
	if a.strict && certutil.HasECDSAP256CAKey(inc) {
		return false
	}
	if a.strictKeys && certutil.HasRSA2048CAKey(inc) {
		return false
	}
	if denied, _ := Denied(inc); denied {
		return false
	}
	if Blocklisted(inc) {
		return false
	}
	return a.Named(inc)
}

// Named reports whether cert is listed by this allowlist's fingerprints
// or countries, ignoring the denylist, blocklists, and strict modes.
// Matches is false for a named certificate that is denylisted,
// blocklisted, a P-256 CA in strict mode, or an RSA-2048 CA in
// strict-keys mode.
func (a Allowlist) Named(cert *x509.Certificate) bool {
	if cert == nil {
		return false
	}
	fp := certutil.GetHexSHA256Fingerprint(*cert)

	// Comparison ignores case, colons, and spaces (same as Denied).
	for i := range a.Fingerprints {
		if sameHex(a.Fingerprints[i], fp) {
			return true
		}
	}

	// check Country (ASCII ISO codes only; EqualFold would otherwise
	// treat Uſ as matching US). country-source ccadb uses the countries
	// named in the CCADB Geographic Focus; otherwise Subject C.
	countries := cert.Subject.Country
	if a.usesCCADBCountry() {
		countries = nil
		if info, ok := ccadb.LookupCert(cert); ok {
			countries = info.Countries
		}
	}
	for i := range countries {
		for j := range a.Countries {
			if isASCIICountryCode(countries[i]) &&
				isASCIICountryCode(a.Countries[j]) &&
				strings.EqualFold(countries[i], a.Countries[j]) {
				return true
			}
		}
	}
	return false
}

// Country source values for Allowlist.CountrySource.
const (
	// CountrySourceSubject matches Countries against the certificate
	// Subject C. It is the default when country-source is omitted or empty.
	CountrySourceSubject = "subject"
	// CountrySourceCCADB matches Countries against the countries named in
	// the root's CCADB Geographic Focus (ISO 3166-1 alpha-2). A certificate
	// that is not in the CCADB included-roots table, or whose focus names no
	// country (such as "Global"), has no CCADB country and is not matched by
	// countries; it can still be named by fingerprint. A focus that names
	// several countries matches any of them.
	CountrySourceCCADB = "ccadb"
)

// usesCCADBCountry reports whether Countries is matched against CCADB.
// Callers that parse files have already rejected unknown values.
func (a Allowlist) usesCCADBCountry() bool {
	return strings.EqualFold(strings.TrimSpace(a.CountrySource), CountrySourceCCADB)
}

// validateCountrySource accepts an omitted or empty country-source, or
// "subject" or "ccadb" in any case with surrounding spaces ignored.
func validateCountrySource(source string) error {
	switch strings.ToLower(strings.TrimSpace(source)) {
	case "", CountrySourceSubject, CountrySourceCCADB:
		return nil
	}
	return fmt.Errorf("country-source %q: want %q or %q", source, CountrySourceCCADB, CountrySourceSubject)
}

func fingerprintBlocked(list []string, fp string) bool {
	for i := range list {
		if list[i] == fp {
			return true
		}
	}
	return false
}

// Blocklisted reports whether cert is on the embedded Chromium blocklist,
// the embedded Mozilla certdata.txt blocklist, the embedded Mozilla OneCRL
// list, the embedded Apple blocklist, the embedded CCADB Mozilla
// Removed CA Certificate Report list, or the embedded Microsoft Disabled
// list from the CCADB Microsoft Included CA Certificate Report. The match
// is the certificate SHA-256, the same comparison Matches uses. Chromium
// also matches SubjectPublicKeyInfo SHA-256 hashes. OneCRL matches issuer
// DER plus serial INTEGER content octets, and subject+pubKeyHash pairs
// (subject DER and SubjectPublicKeyInfo SHA-256). It does not use OCSP,
// CRLs, or the network.
func Blocklisted(cert *x509.Certificate) bool {
	return len(BlocklistNames(cert)) > 0
}

// OmitFromShippedAllowlist reports whether a published baseline allowlist
// should leave cert out because a built-in denylist or blocklist would
// still reject it.
func OmitFromShippedAllowlist(cert *x509.Certificate) bool {
	if cert == nil {
		return true
	}
	if denied, _ := Denied(cert); denied {
		return true
	}
	return Blocklisted(cert)
}

// Names for BlocklistNames, in the order a hit is reported.
const (
	BlocklistChromium  = "Chromium blocklist"
	BlocklistMozilla   = "Mozilla blocklist"
	BlocklistOneCRL    = "Mozilla OneCRL"
	BlocklistApple     = "Apple blocklist"
	BlocklistCCADB     = "CCADB removed"
	BlocklistMicrosoft = "Microsoft disabled"
	// BlocklistExternal is a verified entry from an external signed
	// blocklist data file loaded with --blocklist-url.
	BlocklistExternal = "External blocklist data"
)

// BlocklistNames reports which embedded blocklists contain cert, in a
// stable order: Chromium, Mozilla, Mozilla OneCRL, Apple, CCADB
// removed, then Microsoft disabled. It does not include the built-in
// denylist; use Denied for that. The match is the certificate SHA-256,
// the same comparison Matches uses; Chromium also matches SPKI hashes,
// and OneCRL matches issuer+serial entries and subject+pubKeyHash pairs.
func BlocklistNames(cert *x509.Certificate) []string {
	if cert == nil || len(cert.Raw) == 0 {
		return nil
	}
	fp := certutil.GetHexSHA256Fingerprint(*cert)
	var names []string
	if fingerprintBlocked(blocklistedFingerprints, fp) || fingerprintBlocked(blocklistedSPKIs, spkiSHA256(cert)) {
		names = append(names, BlocklistChromium)
	}
	if fingerprintBlocked(mozillaBlocklistedFingerprints, fp) {
		names = append(names, BlocklistMozilla)
	}
	if onecrlBlocked(cert) {
		names = append(names, BlocklistOneCRL)
	}
	if fingerprintBlocked(appleBlocklistedFingerprints, fp) {
		names = append(names, BlocklistApple)
	}
	if fingerprintBlocked(ccadbRemovedBlocklistedFingerprints, fp) {
		names = append(names, BlocklistCCADB)
	}
	if fingerprintBlocked(microsoftDisabledBlocklistedFingerprints, fp) {
		names = append(names, BlocklistMicrosoft)
	}
	if ExternalBlocklisted(cert) {
		names = append(names, BlocklistExternal)
	}
	return names
}

// MozillaDistrustAfter returns the embedded Mozilla
// CKA_NSS_SERVER_DISTRUST_AFTER instant for cert, or zero when the
// certificate has no recorded date. Dates come from the generated
// mozilla blocklist, not from a live certdata download.
func MozillaDistrustAfter(cert *x509.Certificate) time.Time {
	if cert == nil || len(cert.Raw) == 0 {
		return time.Time{}
	}
	s, ok := mozillaServerDistrustAfter[certutil.GetHexSHA256Fingerprint(*cert)]
	if !ok {
		return time.Time{}
	}
	tm, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}
	}
	return tm.UTC()
}

// List label values for table LABELS. JSON blocklists uses the same
// names without the "blocklist:" prefix.
const (
	ListLabelDeny       = "deny"
	ListLabelDistrusted = "distrusted"
	ListLabelP256CA     = "p256-ca"
	// ListLabelRSA2048CA labels a CA certificate with an RSA-2048 key
	// in list, chain, and connect, and is the allowlist --strict-keys
	// remove reason and blocked-source name. A leaf is not labeled.
	ListLabelRSA2048CA  = "rsa2048-ca"
	ListBlocklistPrefix = "blocklist:"
)

var listBlocklistIDs = []struct {
	name string
	id   string
}{
	{BlocklistChromium, "chromium"},
	{BlocklistMozilla, "mozilla"},
	{BlocklistOneCRL, "onecrl"},
	{BlocklistApple, "apple"},
	{BlocklistCCADB, "ccadb"},
	{BlocklistMicrosoft, "microsoft"},
	{BlocklistExternal, "external"},
}

// BlocklistIDs returns the short names of embedded blocklists that contain
// cert, in the same order as BlocklistNames: chromium, mozilla, onecrl,
// apple, ccadb, then microsoft. It does not include the built-in denylist.
func BlocklistIDs(cert *x509.Certificate) []string {
	names := BlocklistNames(cert)
	if len(names) == 0 {
		return nil
	}
	var ids []string
	for _, n := range names {
		for _, item := range listBlocklistIDs {
			if n == item.name {
				ids = append(ids, item.id)
				break
			}
		}
	}
	return ids
}

// ListLabels returns the labels for list table output, in a stable order:
// deny (built-in denylist), distrusted (a recorded Mozilla
// CKA_NSS_SERVER_DISTRUST_AFTER instant that is not after now),
// blocklist:<id> for each BlocklistIDs entry, then p256-ca when the
// certificate is a CA with an ECDSA P-256 key, then rsa2048-ca when
// the certificate is a CA with an RSA-2048 key. A leaf is not labeled
// for either key policy. now is time.Now when zero.
func ListLabels(cert *x509.Certificate, now time.Time) []string {
	if cert == nil {
		return nil
	}
	if now.IsZero() {
		now = time.Now()
	}
	now = now.UTC()
	var labels []string
	if denied, _ := Denied(cert); denied {
		labels = append(labels, ListLabelDeny)
	}
	if after := MozillaDistrustAfter(cert); !after.IsZero() && !after.After(now) {
		labels = append(labels, ListLabelDistrusted)
	}
	for _, id := range BlocklistIDs(cert) {
		labels = append(labels, ListBlocklistPrefix+id)
	}
	if certutil.HasECDSAP256CAKey(cert) {
		labels = append(labels, ListLabelP256CA)
	}
	if certutil.HasRSA2048CAKey(cert) {
		labels = append(labels, ListLabelRSA2048CA)
	}
	return labels
}

// JoinLabels joins label tokens with a comma and no spaces, so the
// table LABELS column and JSON reason strings match and are easy to split.
func JoinLabels(labels []string) string {
	return strings.Join(labels, ",")
}

// AddBlocklistedForTest appends fingerprint to the named embedded blocklist
// until the returned function runs. list is "chromium", "mozilla", "apple",
// "ccadb", or "microsoft". It is for tests. Do not call it from parallel tests.
func AddBlocklistedForTest(list, fingerprint string) func() {
	fp := strings.ToLower(strings.TrimSpace(fingerprint))
	switch strings.ToLower(strings.TrimSpace(list)) {
	case "chromium":
		prev := blocklistedFingerprints
		blocklistedFingerprints = append(append([]string{}, prev...), fp)
		return func() { blocklistedFingerprints = prev }
	case "mozilla":
		prev := mozillaBlocklistedFingerprints
		mozillaBlocklistedFingerprints = append(append([]string{}, prev...), fp)
		return func() { mozillaBlocklistedFingerprints = prev }
	case "apple":
		prev := appleBlocklistedFingerprints
		appleBlocklistedFingerprints = append(append([]string{}, prev...), fp)
		return func() { appleBlocklistedFingerprints = prev }
	case "ccadb":
		prev := ccadbRemovedBlocklistedFingerprints
		ccadbRemovedBlocklistedFingerprints = append(append([]string{}, prev...), fp)
		return func() { ccadbRemovedBlocklistedFingerprints = prev }
	case "microsoft":
		prev := microsoftDisabledBlocklistedFingerprints
		microsoftDisabledBlocklistedFingerprints = append(append([]string{}, prev...), fp)
		return func() { microsoftDisabledBlocklistedFingerprints = prev }
	default:
		panic("allowlist.AddBlocklistedForTest: unknown blocklist " + list)
	}
}

// MatchesAll checks if a given list of certificates all match against an allowlist
func (a Allowlist) MatchesAll(cs []*x509.Certificate) bool {
	for i := range cs {
		if !a.Matches(cs[i]) {
			return false
		}
	}
	return true
}

// FromCertificates returns an Allowlist with only the fingerprints of the passed
// certificates included.
func FromCertificates(certs []*x509.Certificate) Allowlist {
	al := Allowlist{}
	for i := range certs {
		if certs[i] == nil {
			continue
		}
		fp := certutil.GetHexSHA256Fingerprint(*certs[i])
		al.Fingerprints = append(al.Fingerprints, fp)
	}
	return al
}

func isASCIICountryCode(s string) bool {
	if len(s) != 2 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') {
			return false
		}
	}
	return true
}

// UnmarshalJSON accepts "fingerprints" and the older "Fingerprints" key.
// "fingerprints" wins when both are present, including an empty array.
// "Countries" is unchanged.
func (a *Allowlist) UnmarshalJSON(data []byte) error {
	type allowlistJSON Allowlist
	var raw struct {
		allowlistJSON
		LegacyFingerprints []string `json:"Fingerprints"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	parsed := Allowlist(raw.allowlistJSON)

	// The alias fills Fingerprints only from "fingerprints". A missing
	// lowercase key leaves that field empty, so the older key is used
	// only when "fingerprints" itself is absent.
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(data, &keys); err != nil {
		return err
	}
	if _, ok := keys["fingerprints"]; !ok {
		if _, ok := keys["Fingerprints"]; ok {
			parsed.Fingerprints = raw.LegacyFingerprints
		}
	}
	*a = parsed
	return nil
}

// FromFile reads a local allowlist file and parses it into items.
// JSON is tried first, then YAML.
func FromFile(path string) (Allowlist, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return Allowlist{}, err
	}
	al, err := FromBytes(b)
	if err != nil {
		return Allowlist{}, fmt.Errorf("%s: %w", path, err)
	}
	return al, nil
}

// FromBytes parses allowlist bytes with the same JSON-then-YAML rules as FromFile.
// Each fingerprints entry must be 64 hex digits after colons, spaces, and
// case are ignored. Other values, including 40-digit SHA-1 hex, are an error.
func FromBytes(b []byte) (Allowlist, error) {
	al := Allowlist{}
	isJSON := json.Valid(b)
	if isJSON {
		if err := validateJSONAllowlistKeys(b); err != nil {
			return Allowlist{}, err
		}
	}

	// try reading as json
	if err := json.Unmarshal(b, &al); err == nil {
		if err := validateFingerprints(al.Fingerprints); err != nil {
			return Allowlist{}, err
		}
		if err := validateCountrySource(al.CountrySource); err != nil {
			return Allowlist{}, err
		}
		return al, nil
	}

	// try reading as yaml. A failed JSON unmarshal may have filled al;
	// yaml replaces the fields it reads, matching FromFile.
	doc, err := prepareYAMLAllowlist(b)
	if err != nil {
		return Allowlist{}, err
	}
	if doc != nil {
		err = doc.Decode(&al)
	} else {
		err = yaml.Unmarshal(b, &al)
	}
	if err != nil {
		return al, fmt.Errorf("unable to read allowlist: %w", err)
	}
	if err := validateFingerprints(al.Fingerprints); err != nil {
		return Allowlist{}, err
	}
	if err := validateCountrySource(al.CountrySource); err != nil {
		return Allowlist{}, err
	}
	return al, nil
}

func validateFingerprints(fps []string) error {
	for i, raw := range fps {
		compact, ok := compactHex(raw)
		if ok && len(compact) == 64 {
			continue
		}
		msg := fmt.Sprintf("fingerprints[%d] %q: want 64 hex digits (SHA-256)", i, raw)
		if ok && len(compact) == 40 {
			msg += "; looks like SHA-1"
		}
		return errors.New(msg)
	}
	return nil
}

// ToFile encodes an Allowlist and writes it to path. The format follows the
// file extension: .json writes JSON; .yaml and .yml write YAML. Other
// extensions default to YAML for compatibility with existing callers.
func (a Allowlist) ToFile(path string) error {
	var (
		out []byte
		err error
	)
	switch strings.ToLower(filepath.Ext(path)) {
	case ".json":
		out, err = json.MarshalIndent(a, "", "  ")
		if err == nil {
			out = append(out, '\n')
		}
	default:
		out, err = yaml.Marshal(&a)
	}
	if err != nil {
		return err
	}
	return os.WriteFile(path, out, file.TempFilePermissions)
}
