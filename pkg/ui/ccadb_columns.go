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

package ui

import (
	"crypto/x509"
	"strings"

	"github.com/adamdecaf/trustprune/pkg/ccadb"
)

// ccadbMeta is the CCADB owner and country metadata shown for one
// certificate in list -v and list --format json.
type ccadbMeta struct {
	// found is true when the certificate is in the CCADB included-roots table.
	found bool
	// owner is the CCADB CA owner.
	owner string
	// focus is the CCADB Geographic Focus, as reported.
	focus string
	// countries are the countries named in focus, ISO 3166-1 alpha-2.
	countries []string
}

func lookupCCADB(cert *x509.Certificate) ccadbMeta {
	info, ok := ccadb.LookupCert(cert)
	if !ok {
		return ccadbMeta{}
	}
	return ccadbMeta{found: true, owner: info.Owner, focus: info.GeographicFocus, countries: info.Countries}
}

// dash returns s, or "-" when s is empty.
func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// subjectCountry joins the certificate Subject C values with ",".
func subjectCountry(cert *x509.Certificate) string {
	return strings.Join(cert.Subject.Country, ",")
}

// ccadbCountry joins the CCADB countries with ",".
func (m ccadbMeta) ccadbCountry() string {
	return strings.Join(m.countries, ",")
}

// verboseCCADBCells returns the SUBJECT-C, COUNTRY, and OWNER cells for
// verbose table and tsv output. SUBJECT-C is the certificate Subject C.
// COUNTRY lists the countries in the CCADB Geographic Focus, and OWNER is
// the CCADB owner. A certificate that is not in CCADB shows "-" for COUNTRY
// and OWNER.
func verboseCCADBCells(cert *x509.Certificate) []string {
	m := lookupCCADB(cert)
	return []string{dash(subjectCountry(cert)), dash(m.ccadbCountry()), dash(m.owner)}
}
