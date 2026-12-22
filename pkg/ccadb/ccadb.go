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

// Package ccadb looks up CCADB included-root metadata: the CA owner and the
// Geographic Focus that the CA reported, keyed by the root certificate's
// SHA-256 fingerprint.
//
// The data comes from the Common CA Database (CCADB) Mozilla Included CA
// Certificate Report and is embedded in zz_generated_roots.go, which
// "make ccadb-roots" regenerates from the checked-in CSV snapshot in
// testdata, and "make update-ccadb" downloads the current report first.
// This is separate from the certificate Subject C field, which can differ from the owner country (for example, a root whose Subject says
// C=BM while CCADB lists the owner focus as "USA, Global").
//
// Geographic Focus is free text. Some values name several countries
// ("USA, UK, Global"), a region ("Europe"), or only "Global". RootInfo keeps
// the text as reported and also lists the countries it names as ISO 3166-1
// alpha-2 codes.
package ccadb

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"sort"
	"strings"
	"time"
)

// RootInfo is the CCADB metadata for one included root.
type RootInfo struct {
	// SHA256 is the certificate SHA-256 fingerprint, lowercase hex with no
	// separators.
	SHA256 string
	// Owner is the CCADB "Owner" column, the CA that operates the root.
	Owner string
	// Name is the CCADB "Common Name or Certificate Name" column.
	Name string
	// GeographicFocus is the CCADB "Geographic Focus" column, as reported.
	GeographicFocus string
	// Countries lists the countries named in GeographicFocus as uppercase
	// ISO 3166-1 alpha-2 codes, in the order they appear, without duplicates.
	// Regions such as "Global", "Europe", and "European Union" are not
	// countries and are left out, so a focus of "Global" gives an empty list.
	// Sub-national areas map to their country: "Hong Kong (SAR), China" is
	// HK, and "Basque Country, Spain" is ES.
	Countries []string
}

// Country returns the single country code when GeographicFocus names exactly
// one country, and "" when it names none or more than one.
func (r RootInfo) Country() string {
	if len(r.Countries) == 1 {
		return r.Countries[0]
	}
	return ""
}

// GeneratedAt returns when the embedded table was generated, in UTC.
func GeneratedAt() time.Time {
	t, err := time.Parse(time.RFC3339, generatedAt)
	if err != nil {
		return time.Time{}
	}
	return t.UTC()
}

// SnapshotFetchedAt returns when the CSV snapshot behind the embedded table
// was downloaded from CCADB, in UTC. Unlike GeneratedAt, regenerating the
// table offline from the checked-in snapshot does not change it; only
// "make update-ccadb" (generator -fetch) does.
func SnapshotFetchedAt() time.Time {
	t, err := time.Parse(time.RFC3339, snapshotFetchedAt)
	if err != nil {
		return time.Time{}
	}
	return t.UTC()
}

// SourceURL returns the CCADB report URL the embedded table was generated from.
func SourceURL() string {
	return generatedSourceURL
}

// Len returns the number of roots in the embedded table.
func Len() int {
	return len(generatedRoots)
}

// Roots returns every root in the embedded table, sorted by SHA-256.
func Roots() []RootInfo {
	out := make([]RootInfo, 0, len(generatedRoots))
	for fp, e := range generatedRoots {
		out = append(out, rootInfo(fp, e))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].SHA256 < out[j].SHA256 })
	return out
}

func rootInfo(fp string, e generatedRoot) RootInfo {
	return RootInfo{
		SHA256:          fp,
		Owner:           e.Owner,
		Name:            e.Name,
		GeographicFocus: e.GeographicFocus,
		Countries:       CountriesInFocus(e.GeographicFocus),
	}
}

// NormalizeSHA256 returns fingerprint as lowercase hex without separators.
// It accepts uppercase or lowercase hex and ignores colons, spaces, hyphens,
// and a leading "sha256:" prefix. It returns "" when the result is not
// exactly 64 hex characters.
func NormalizeSHA256(fingerprint string) string {
	s := strings.TrimSpace(fingerprint)
	if len(s) >= 7 && strings.EqualFold(s[:7], "sha256:") {
		s = s[7:]
	}
	var b strings.Builder
	for _, c := range s {
		switch {
		case c == ':' || c == ' ' || c == '-':
			continue
		case c >= '0' && c <= '9', c >= 'a' && c <= 'f':
			b.WriteRune(c)
		case c >= 'A' && c <= 'F':
			b.WriteRune(c + ('a' - 'A'))
		default:
			return ""
		}
	}
	if b.Len() != sha256.Size*2 {
		return ""
	}
	return b.String()
}

// Lookup returns the CCADB metadata for the root with the given SHA-256
// fingerprint. The fingerprint may be uppercase or lowercase and may use
// colon separators. ok is false when the fingerprint is malformed or the
// root is not in the table.
func Lookup(sha256Hex string) (RootInfo, bool) {
	fp := NormalizeSHA256(sha256Hex)
	if fp == "" {
		return RootInfo{}, false
	}
	e, ok := generatedRoots[fp]
	if !ok {
		return RootInfo{}, false
	}
	return rootInfo(fp, e), true
}

// LookupCert returns the CCADB metadata for cert, keyed by the SHA-256 of
// its DER encoding. ok is false when cert is nil or not in the table.
func LookupCert(cert *x509.Certificate) (RootInfo, bool) {
	if cert == nil || len(cert.Raw) == 0 {
		return RootInfo{}, false
	}
	sum := sha256.Sum256(cert.Raw)
	return Lookup(hex.EncodeToString(sum[:]))
}
