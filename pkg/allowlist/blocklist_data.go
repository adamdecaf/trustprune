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
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/adamdecaf/trustprune/pkg/certutil"
)

// Updatable blocklist data (issue #638).
//
// The blocklists and the denylist are compiled in. A signed blocklist data
// file can add entries without a new release. The file is JSON with a
// detached minisign signature, checked with the same minisign code and key
// format that allowlist --signature/--pubkey use.
//
// An external file only adds entries. The compiled-in data is always part
// of the active set, so a signed file can never remove a compiled-in
// distrust. Entries from other external files are not kept: each load
// builds fresh external state, and SetActiveBlocklistData replaces the
// active value.
// Unsigned, unverified, unreadable, or malformed data is never applied.
// LoadRequiredBlocklistData, used by the CLI, returns an error, while
// LoadBlocklistData keeps the compiled-in data and returns a WARNING.

// BlocklistDataMaxBytes is the largest blocklist data file accepted, from a
// URL or a local file, and the largest detached signature accepted.
const BlocklistDataMaxBytes int64 = 8 << 20

// DefaultBlocklistStaleDays is the age, in days, after which compiled-in
// blocklist data counts as stale when the caller does not pick a limit.
const DefaultBlocklistStaleDays = 90

// compiledBlocklistSources lists each compiled-in list with the date of the
// data it was generated from, taken from the comments in the generated
// files. The denylist has no source date; denylistDate is the date of its
// last change.
var compiledBlocklistSources = []struct {
	name string
	date string
}{
	{"chromium", "2026-10-21T17:46:56Z"},  // Chromium list date
	{"mozilla", "2026-11-27T20:06:43Z"},   // generated on
	{"onecrl", "2026-11-19T19:29:19Z"},    // OneCRL snapshot date
	{"apple", "2026-11-26T07:35:13Z"},     // generated on
	{"ccadb", "2026-11-26T13:16:27Z"},     // generated on
	{"microsoft", "2026-11-28T00:00:00Z"}, // snapshot as of
	{"denylist", "2026-12-21T00:00:00Z"},
}

// BlocklistSourceDate is the data date of one compiled-in list.
type BlocklistSourceDate struct {
	Name string
	Date time.Time
}

// CompiledBlocklistSourceDates returns the data date of each compiled-in
// list: chromium, mozilla, onecrl, apple, ccadb, microsoft, and denylist.
func CompiledBlocklistSourceDates() []BlocklistSourceDate {
	out := make([]BlocklistSourceDate, 0, len(compiledBlocklistSources))
	for _, s := range compiledBlocklistSources {
		d, err := time.Parse(time.RFC3339, s.date)
		if err != nil {
			// A malformed constant is a build mistake; report the zero date
			// so the staleness check treats the data as stale.
			d = time.Time{}
		}
		out = append(out, BlocklistSourceDate{Name: s.name, Date: d.UTC()})
	}
	return out
}

// CompiledBlocklistDataDate returns the compiled-in blocklist data date:
// the oldest data date among the compiled-in lists. It is the date
// version -v can show when no external data is loaded.
func CompiledBlocklistDataDate() time.Time {
	var oldest time.Time
	for _, s := range CompiledBlocklistSourceDates() {
		if oldest.IsZero() || s.Date.Before(oldest) {
			oldest = s.Date
		}
	}
	return oldest
}

// BlocklistStale reports whether data dated date is older than maxAgeDays
// before now. maxAgeDays <= 0 uses DefaultBlocklistStaleDays. A zero date
// is stale. Data dated in the future is not stale.
func BlocklistStale(date, now time.Time, maxAgeDays int) bool {
	if maxAgeDays <= 0 {
		maxAgeDays = DefaultBlocklistStaleDays
	}
	if date.IsZero() {
		return true
	}
	// Compare whole days and the remainder so neither a large maxAgeDays
	// (such as 106752) nor a very old date (time.Duration saturates at
	// about 292 years) can overflow the comparison.
	days, rem := blocklistAgeDays(date, now)
	if days != int64(maxAgeDays) {
		return days > int64(maxAgeDays)
	}
	return rem > 0
}

// blocklistAgeDays returns the whole days from date to now, and the
// remaining nanoseconds (0 <= rem < one day). It uses Unix
// seconds, so it does not saturate the way time.Duration does.
func blocklistAgeDays(date, now time.Time) (days int64, rem int64) {
	const daySeconds = 24 * 60 * 60
	sec := now.Unix() - date.Unix()
	nsec := int64(now.Nanosecond() - date.Nanosecond())
	if nsec < 0 {
		sec--
		nsec += int64(time.Second)
	}
	days = sec / daySeconds
	rem = (sec%daySeconds)*int64(time.Second) + nsec
	if rem < 0 {
		// Truncating division rounds toward zero; move to a floor day count.
		days--
		rem += daySeconds * int64(time.Second)
	}
	return days, rem
}

// BlocklistStaleWarning returns a WARNING line when date is older than
// maxAgeDays before now, or "" when the data is not stale. maxAgeDays <= 0
// uses DefaultBlocklistStaleDays. Callers under --non-interactive can print
// the line to stderr.
func BlocklistStaleWarning(date, now time.Time, maxAgeDays int) string {
	if !BlocklistStale(date, now, maxAgeDays) {
		return ""
	}
	if maxAgeDays <= 0 {
		maxAgeDays = DefaultBlocklistStaleDays
	}
	if date.IsZero() {
		return fmt.Sprintf("WARNING: blocklist data has no date; it is treated as older than %d days", maxAgeDays)
	}
	days, _ := blocklistAgeDays(date, now)
	return fmt.Sprintf("WARNING: blocklist data dated %s is %d days old (older than %d days)",
		date.UTC().Format("2006-01-02"), days, maxAgeDays)
}

// BlocklistDenied is one denylist entry in a blocklist data file. Name is a
// short label. Fingerprint is the certificate SHA-256 and SPKI is the
// SHA-256 of the SubjectPublicKeyInfo, both hex. Either hash may be empty.
type BlocklistDenied struct {
	Name        string `json:"name,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
	SPKI        string `json:"spki,omitempty"`
}

// BlocklistIssuerSerial is one OneCRL-style issuer+serial entry. Issuer is
// the hex issuer DER and Serial is the hex serial INTEGER content octets.
type BlocklistIssuerSerial struct {
	Issuer string `json:"issuer"`
	Serial string `json:"serial"`
}

// BlocklistSubjectSPKI is one OneCRL-style subject+pubKeyHash entry.
// Subject is the hex subject DER and SPKI is the hex SHA-256 of the
// SubjectPublicKeyInfo.
type BlocklistSubjectSPKI struct {
	Subject string `json:"subject"`
	SPKI    string `json:"spki"`
}

// blocklistFile is the JSON document of a blocklist data file.
type blocklistFile struct {
	Version       int                     `json:"version"`
	Date          string                  `json:"date"`
	Fingerprints  []string                `json:"fingerprints,omitempty"`
	SPKIs         []string                `json:"spkis,omitempty"`
	Denied        []BlocklistDenied       `json:"denied,omitempty"`
	IssuerSerials []BlocklistIssuerSerial `json:"issuer_serials,omitempty"`
	SubjectSPKIs  []BlocklistSubjectSPKI  `json:"subject_spkis,omitempty"`
}

// blocklistFileVersion is the only supported blocklist data file version.
const blocklistFileVersion = 1

// BlocklistData is the active blocklist data: the compiled-in lists plus
// any verified external entries. The zero value, and CompiledBlocklistData,
// hold only the compiled-in data.
type BlocklistData struct {
	date     time.Time
	external bool
	source   string

	fingerprints map[string]struct{}
	spkis        map[string]struct{}
	denied       []deniedCert
	issuerSerial map[string]struct{}
	subjectSPKI  map[string]struct{}
}

// Date returns the data date. For compiled-in data it is
// CompiledBlocklistDataDate. When verified external data was loaded it is
// the newer of that date and the external file's date.
func (d *BlocklistData) Date() time.Time {
	if d == nil || (d.date.IsZero() && !d.external) {
		return CompiledBlocklistDataDate()
	}
	return d.date
}

// External reports whether verified external data was loaded.
func (d *BlocklistData) External() bool {
	return d != nil && d.external
}

// Source returns the redacted external source that was loaded, or "" when
// only compiled-in data is active.
func (d *BlocklistData) Source() string {
	if d == nil {
		return ""
	}
	return d.source
}

// CompiledBlocklistData returns the compiled-in blocklist data.
func CompiledBlocklistData() *BlocklistData {
	return &BlocklistData{date: CompiledBlocklistDataDate()}
}

func addSet(m *map[string]struct{}, v string) {
	if *m == nil {
		*m = make(map[string]struct{})
	}
	(*m)[v] = struct{}{}
}

func inSet(m map[string]struct{}, v string) bool {
	if m == nil || v == "" {
		return false
	}
	_, ok := m[v]
	return ok
}

// Blocked reports whether cert is blocked by the compiled-in blocklists or
// by verified external entries in d. It does not consult the active
// external data, so a snapshot decides only from its own entries.
func (d *BlocklistData) Blocked(cert *x509.Certificate) bool {
	if compiledBlocklisted(cert) {
		return true
	}
	return d.externalMatch(cert)
}

// compiledBlocklisted reports whether cert is on a compiled-in blocklist.
// Unlike Blocklisted, it does not consult the active external data.
func compiledBlocklisted(cert *x509.Certificate) bool {
	for _, name := range BlocklistNames(cert) {
		if name != BlocklistExternal {
			return true
		}
	}
	return false
}

// externalMatch reports whether cert matches a verified external blocklist
// entry in d: certificate SHA-256, SubjectPublicKeyInfo SHA-256,
// issuer+serial, or subject+SPKI. It does not consult compiled-in lists.
func (d *BlocklistData) externalMatch(cert *x509.Certificate) bool {
	if d == nil || !d.external || cert == nil || len(cert.Raw) == 0 {
		return false
	}
	fp := certutil.GetHexSHA256Fingerprint(*cert)
	if inSet(d.fingerprints, normHex(fp)) || inSet(d.spkis, spkiSHA256(cert)) {
		return true
	}
	if len(cert.RawSubject) > 0 && inSet(d.subjectSPKI, hex.EncodeToString(cert.RawSubject)+"/"+spkiSHA256(cert)) {
		return true
	}
	if len(d.issuerSerial) > 0 && len(cert.RawIssuer) > 0 {
		if serial, ok := tbsSerialOctets(cert.RawTBSCertificate); ok {
			if inSet(d.issuerSerial, hex.EncodeToString(cert.RawIssuer)+"/"+hex.EncodeToString(serial)) {
				return true
			}
		}
	}
	return false
}

// ExternalBlocklisted reports whether cert matches a verified external
// blocklist entry in the active blocklist data.
func ExternalBlocklisted(cert *x509.Certificate) bool {
	return ActiveBlocklistData().externalMatch(cert)
}

// externalDeniedOnly reports whether cert matches a verified external
// denylist entry in d. name is the entry label.
func (d *BlocklistData) externalDeniedOnly(cert *x509.Certificate) (bool, string) {
	if d == nil || !d.external || cert == nil {
		return false, ""
	}
	spkiFP := spkiSHA256(cert)
	fp := certutil.GetHexSHA256Fingerprint(*cert)
	for i := range d.denied {
		e := &d.denied[i]
		if sameHex(e.fingerprint, fp) || sameHex(e.spki, spkiFP) {
			return true, e.name
		}
	}
	return false, ""
}

// Denied reports whether cert is on the built-in denylist or on a verified
// external denylist entry in d. name is the matching entry's label. It does
// not consult the active external data, so a snapshot decides only from its
// own entries.
func (d *BlocklistData) Denied(cert *x509.Certificate) (bool, string) {
	if denied, name := compiledDenied(cert); denied {
		return true, name
	}
	return d.externalDeniedOnly(cert)
}

var (
	activeMu        sync.RWMutex
	activeBlocklist *BlocklistData
)

// ActiveBlocklistData returns the blocklist data in use. It is the
// compiled-in data until SetActiveBlocklistData installs loaded data.
func ActiveBlocklistData() *BlocklistData {
	activeMu.RLock()
	defer activeMu.RUnlock()
	if activeBlocklist == nil {
		return CompiledBlocklistData()
	}
	return activeBlocklist
}

// SetActiveBlocklistData installs d as the active blocklist data and
// returns the previous value. A nil d restores the compiled-in data.
// It is not safe to call while other goroutines match certificates.
func SetActiveBlocklistData(d *BlocklistData) *BlocklistData {
	activeMu.Lock()
	defer activeMu.Unlock()
	prev := activeBlocklist
	if prev == nil {
		prev = CompiledBlocklistData()
	}
	activeBlocklist = d
	return prev
}

// BlocklistDataOptions controls LoadBlocklistData.
//
// Source is the blocklist data file: a local path or an https URL. Empty
// means no external data; the compiled-in data is returned with no warning.
// Signature is the detached minisign signature, a local path or an https
// URL. Empty means Source + ".minisig" (a ".minisig" suffix is added to the
// URL path, before any query).
// PubKey is the minisign public key: a local file or the key itself, never
// a URL, the same as allowlist --pubkey.
// Client and MaxSize work as in FetchOptions. MaxSize zero uses
// BlocklistDataMaxBytes.
type BlocklistDataOptions struct {
	Source    string
	Signature string
	PubKey    string
	Client    *http.Client
	MaxSize   int64
}

// LoadBlocklistData loads and verifies an external blocklist data file.
// It never returns an error and never applies unverified data: on any
// failure (fetch or read failure, missing or invalid signature, missing or
// wrong public key, or a malformed file) it returns the compiled-in data
// and one warning that starts with "WARNING:". With an empty Source it
// returns the compiled-in data and no warnings.
func LoadBlocklistData(opts BlocklistDataOptions) (*BlocklistData, []string) {
	src := strings.TrimSpace(opts.Source)
	if src == "" {
		return CompiledBlocklistData(), nil
	}
	data, err := loadExternalBlocklist(src, opts)
	if err != nil {
		return CompiledBlocklistData(), []string{fmt.Sprintf(
			"WARNING: blocklist data %s was not applied: %s; using compiled-in blocklist data",
			diagnosticRef(src), err)}
	}
	return data, nil
}

// LoadRequiredBlocklistData loads and verifies an external blocklist data
// file. Unlike LoadBlocklistData, it returns an error instead of the
// compiled-in data when the external file cannot be loaded or verified.
func LoadRequiredBlocklistData(opts BlocklistDataOptions) (*BlocklistData, error) {
	src := strings.TrimSpace(opts.Source)
	if src == "" {
		return nil, errors.New("blocklist data source is empty")
	}
	data, err := loadExternalBlocklist(src, opts)
	if err != nil {
		ref := diagnosticRef(src)
		if _, parseErr := url.Parse(src); parseErr != nil && looksLikeURL(src) {
			ref = "invalid blocklist URL"
		}
		return nil, fmt.Errorf("failed to load blocklist data %s: %w", ref, err)
	}
	return data, nil
}

// blocklistDiagnosticError rewords shared signature errors for blocklists
// while preserving the original error for errors.Is.
type blocklistDiagnosticError struct {
	err error
}

func (e blocklistDiagnosticError) Error() string {
	return strings.Replace(e.err.Error(), "allowlist", "blocklist", 1)
}

func (e blocklistDiagnosticError) Unwrap() error { return e.err }

func blocklistMaxBytes(opts BlocklistDataOptions) int64 {
	if opts.MaxSize > 0 {
		return opts.MaxSize
	}
	return BlocklistDataMaxBytes
}

func loadExternalBlocklist(src string, opts BlocklistDataOptions) (data *BlocklistData, err error) {
	defer func() {
		switch {
		case errors.Is(err, errMinisignPublicKey),
			errors.Is(err, errMinisignSignature),
			errors.Is(err, errMinisignKeyID),
			errors.Is(err, errMinisignVerify),
			errors.Is(err, errMinisignPubKeyURL),
			errors.Is(err, errInvalidAllowlistURL):
			if strings.HasPrefix(err.Error(), "allowlist ") || strings.HasPrefix(err.Error(), "invalid allowlist ") {
				err = blocklistDiagnosticError{err: err}
			}
		}
	}()
	pub := strings.TrimSpace(opts.PubKey)
	if pub == "" {
		return nil, errors.New("no minisign public key was provided")
	}
	max := blocklistMaxBytes(opts)
	fo := FetchOptions{Client: opts.Client, MaxSize: max}

	body, err := readBlocklistRef(src, "blocklist data", max, fo)
	if err != nil {
		return nil, err
	}
	sigRef := strings.TrimSpace(opts.Signature)
	if sigRef == "" {
		sigRef = defaultBlocklistSignatureRef(src)
	}
	sigData, err := readBlocklistRef(sigRef, "blocklist signature", max, fo)
	if err != nil {
		return nil, err
	}

	pkData, err := readPubKey(pub, fo)
	if err != nil {
		return nil, err
	}
	pk, err := parseMinisignPublicKey(pkData)
	if err != nil {
		return nil, err
	}
	sig, err := parseMinisignSignature(sigData)
	if err != nil {
		return nil, err
	}
	if err := verifyMinisign(body, sig, pk); err != nil {
		return nil, err
	}
	// Only verified bytes are parsed.
	return parseBlocklistData(body, diagnosticRef(src))
}

func readBlocklistRef(ref, kind string, max int64, fo FetchOptions) ([]byte, error) {
	remote, err := refKindIsURL(ref, kind)
	if err != nil {
		return nil, err
	}
	if remote {
		return fetchURL(ref, kind, fo)
	}
	f, err := os.Open(ref) // #nosec G304 -- caller-selected blocklist data path
	if err != nil {
		return nil, fmt.Errorf("%s %s: %w", kind, ref, err)
	}
	defer func() { _ = f.Close() }()
	body, err := readLimited(f, max)
	if err != nil {
		if errors.Is(err, errBodyTooLarge) {
			return nil, fmt.Errorf("%s %s exceeds %d byte limit", kind, ref, max)
		}
		return nil, fmt.Errorf("%s %s: %w", kind, ref, err)
	}
	return body, nil
}

// defaultBlocklistSignatureRef is ref + ".minisig". For a URL the suffix is
// added to the parsed URL path, so the host, port, and query are kept. An
// empty path is treated as "/", and a trailing "/" is kept.
func defaultBlocklistSignatureRef(ref string) string {
	if remote, err := refKindIsURL(ref, "blocklist data"); err == nil && remote {
		if u, err := url.Parse(ref); err == nil {
			if u.Path == "" {
				u.Path = "/"
			}
			u.Path += ".minisig"
			if u.RawPath != "" {
				u.RawPath += ".minisig"
			}
			return u.String()
		}
	}
	return ref + ".minisig"
}

func parseBlocklistData(body []byte, source string) (*BlocklistData, error) {
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.DisallowUnknownFields()
	var f blocklistFile
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("malformed blocklist data: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("malformed blocklist data: trailing data after the JSON document")
	}
	if f.Version != blocklistFileVersion {
		return nil, fmt.Errorf("unsupported blocklist data version %d (want %d)", f.Version, blocklistFileVersion)
	}
	date, err := time.Parse(time.RFC3339, strings.TrimSpace(f.Date))
	if err != nil {
		return nil, errors.New("blocklist data date is missing or not UTC RFC 3339")
	}

	d := &BlocklistData{external: true, source: source, date: date.UTC()}
	if c := CompiledBlocklistDataDate(); c.After(d.date) {
		d.date = c
	}
	hash := func(field, v string) (string, error) {
		n := normHex(v)
		if n == "" {
			return "", fmt.Errorf("blocklist data %s %q: want 64 hex digits (SHA-256)", field, v)
		}
		return n, nil
	}
	for _, v := range f.Fingerprints {
		n, err := hash("fingerprint", v)
		if err != nil {
			return nil, err
		}
		addSet(&d.fingerprints, n)
	}
	for _, v := range f.SPKIs {
		n, err := hash("spki", v)
		if err != nil {
			return nil, err
		}
		addSet(&d.spkis, n)
	}
	for i, e := range f.Denied {
		if strings.TrimSpace(e.Fingerprint) == "" && strings.TrimSpace(e.SPKI) == "" {
			return nil, fmt.Errorf("blocklist data denied[%d]: needs a fingerprint or an spki", i)
		}
		var out deniedCert
		out.name = e.Name
		if out.name == "" {
			out.name = "external denylist"
		}
		if strings.TrimSpace(e.Fingerprint) != "" {
			if out.fingerprint, err = hash("denied fingerprint", e.Fingerprint); err != nil {
				return nil, err
			}
		}
		if strings.TrimSpace(e.SPKI) != "" {
			if out.spki, err = hash("denied spki", e.SPKI); err != nil {
				return nil, err
			}
		}
		d.denied = append(d.denied, out)
	}
	for i, e := range f.IssuerSerials {
		iss, ok1 := derHex(e.Issuer)
		ser, ok2 := derHex(e.Serial)
		if !ok1 || !ok2 {
			return nil, fmt.Errorf("blocklist data issuer_serials[%d]: issuer and serial must be non-empty hex", i)
		}
		addSet(&d.issuerSerial, iss+"/"+ser)
	}
	for i, e := range f.SubjectSPKIs {
		sub, ok := derHex(e.Subject)
		if !ok {
			return nil, fmt.Errorf("blocklist data subject_spkis[%d]: subject must be non-empty hex", i)
		}
		spki, err := hash("subject_spkis spki", e.SPKI)
		if err != nil {
			return nil, err
		}
		addSet(&d.subjectSPKI, sub+"/"+spki)
	}
	return d, nil
}

// derHex normalizes hex DER bytes: lowercase, no separators, even length.
func derHex(s string) (string, bool) {
	out, ok := compactHex(s)
	if !ok || out == "" || len(out)%2 != 0 {
		return "", false
	}
	if _, err := hex.DecodeString(out); err != nil {
		return "", false
	}
	return out, true
}
