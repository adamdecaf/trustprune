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

// IsCountryCode reports whether code is two ASCII letters, the form of an
// ISO 3166-1 alpha-2 country code. Surrounding spaces are not allowed.
func IsCountryCode(code string) bool {
	if len(code) != 2 {
		return false
	}
	for i := 0; i < len(code); i++ {
		c := code[i]
		if (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') {
			return false
		}
	}
	return true
}

// MatchesCountry reports whether cert belongs to the ISO 3166-1 alpha-2
// country code, ignoring case. A certificate matches when code is its
// Subject C or one of the countries named in its CCADB Geographic Focus,
// so both sources shown by list -v are used. A CCADB focus that names
// several countries matches any of them. A certificate that is not in
// CCADB, or whose focus names no country (such as "Global"), matches only
// by its Subject C. A code that is not two ASCII letters matches nothing.
func MatchesCountry(cert *x509.Certificate, code string) bool {
	if cert == nil || !IsCountryCode(code) {
		return false
	}
	for _, c := range cert.Subject.Country {
		if IsCountryCode(c) && strings.EqualFold(c, code) {
			return true
		}
	}
	if info, ok := ccadb.LookupCert(cert); ok {
		for _, c := range info.Countries {
			if strings.EqualFold(c, code) {
				return true
			}
		}
	}
	return false
}

// FilterByCountry returns the certificates in certs that MatchesCountry
// accepts for code, in the same order, without changing certs. An empty
// code returns certs unchanged.
func FilterByCountry(certs []*x509.Certificate, code string) []*x509.Certificate {
	if code == "" {
		return certs
	}
	out := make([]*x509.Certificate, 0, len(certs))
	for _, c := range certs {
		if MatchesCountry(c, code) {
			out = append(out, c)
		}
	}
	return out
}
