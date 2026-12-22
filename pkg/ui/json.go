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

package ui

import (
	"crypto/x509"
	"encoding/json"
	"io"
	"time"

	"github.com/adamdecaf/trustprune/pkg/allowlist"
	"github.com/adamdecaf/trustprune/pkg/certutil"
)

const jsonFormat = "json"

type jsonCert struct {
	SHA256        string   `json:"sha256"`
	Subject       string   `json:"subject"`
	Issuer        string   `json:"issuer"`
	Serial        string   `json:"serial"`
	NotBefore     string   `json:"not_before"`
	NotAfter      string   `json:"not_after"`
	Days          int      `json:"days"`
	Expired       bool     `json:"expired"`
	KeyType       string   `json:"key_type"`
	KeyBits       int      `json:"key_bits"`
	IsCA          bool     `json:"is_ca"`
	Store         string   `json:"store"`
	Path          string   `json:"path"`
	Blocklists    []string `json:"blocklists,omitempty"`
	DistrustAfter string   `json:"distrust_after,omitempty"`
	Labels        []string `json:"labels,omitempty"`

	// SubjectCountry is the certificate Subject C, joined with "," when
	// there are several. Empty when the subject has no C.
	SubjectCountry string `json:"subject_country"`
	// CCADBOwner is the CA owner from the CCADB included-roots report.
	// Empty when the certificate is not in CCADB.
	CCADBOwner string `json:"ccadb_owner"`
	// CCADBGeographicFocus is the CCADB Geographic Focus, as reported.
	// Empty when the certificate is not in CCADB.
	CCADBGeographicFocus string `json:"ccadb_geographic_focus"`
	// CCADBCountries lists the countries named in the CCADB Geographic
	// Focus as ISO 3166-1 alpha-2 codes. Empty when the certificate is not
	// in CCADB or the focus names no country, such as "Global".
	CCADBCountries []string `json:"ccadb_countries"`
}

type jsonPrinter struct {
	meta Meta
	cfg  *Config
	now  time.Time // zero means time.Now()
}

func (jsonPrinter) close() {}

func (p jsonPrinter) write(w io.Writer, certs []*x509.Certificate) error {
	out := make([]jsonCert, 0, len(certs))
	store := p.meta.Name
	path := ""
	if p.cfg != nil {
		path = p.cfg.SourcePath
	}
	if path == "" {
		path = p.meta.Path
	}
	now := p.now
	if now.IsZero() {
		now = time.Now()
	}
	for _, c := range certs {
		if c == nil {
			continue
		}
		algo, bits := certutil.PublicKeyInfo(c)
		days := certutil.DaysUntilExpiry(c, now)
		row := jsonCert{
			SHA256:     certutil.GetHexSHA256Fingerprint(*c),
			Subject:    certutil.StringifyPKIXName(c.Subject),
			Issuer:     certutil.StringifyPKIXName(c.Issuer),
			Serial:     c.SerialNumber.String(),
			NotBefore:  c.NotBefore.UTC().Format(time.RFC3339),
			NotAfter:   c.NotAfter.UTC().Format(time.RFC3339),
			Days:       days,
			Expired:    days < 0,
			KeyType:    algo,
			KeyBits:    bits,
			IsCA:       c.IsCA,
			Store:      store,
			Path:       path,
			Blocklists: allowlist.BlocklistIDs(c),
			Labels:     allowlist.ListLabels(c, now),
		}
		m := lookupCCADB(c)
		row.SubjectCountry = subjectCountry(c)
		row.CCADBOwner = m.owner
		row.CCADBGeographicFocus = m.focus
		row.CCADBCountries = m.countries
		if row.CCADBCountries == nil {
			row.CCADBCountries = []string{}
		}
		if after := allowlist.MozillaDistrustAfter(c); !after.IsZero() {
			row.DistrustAfter = after.Format(time.RFC3339)
		}
		out = append(out, row)
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if err := enc.Encode(out); err != nil {
		return err
	}
	return nil
}

// jsonCount is the document written by list --count --format json.
type jsonCount struct {
	Count int `json:"count"`
}

// writeCountJSON uses the same encoder settings as jsonPrinter.write.
func writeCountJSON(w io.Writer, n int) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if err := enc.Encode(jsonCount{Count: n}); err != nil {
		return err
	}
	return nil
}
