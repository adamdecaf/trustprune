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

package ccadb

import (
	"sort"
	"strings"
)

// focusTerm maps one phrase that appears in CCADB Geographic Focus text to a
// country code. An empty code marks a region or qualifier that is not a
// country.
type focusTerm struct {
	phrase string
	code   string
}

// focusTerms lists every phrase seen in the CCADB Geographic Focus column.
// Matching is case-insensitive and prefers the longest phrase at each
// position, so "Hong Kong (SAR), China" is HK rather than CN, and
// "South Korea" is not split. ParseIncludedRoots fails on a Geographic Focus
// that contains text none of these phrases cover, so a new CCADB value is
// reviewed and added here instead of being dropped silently.
var focusTerms = []focusTerm{
	{"hong kong (sar), china", "HK"},
	{"basque country", "ES"},
	{"valencia region of spain", "ES"},
	{"slovak republic", "SK"},
	{"south africa", "ZA"},
	{"south korea", "KR"},
	{"belgium", "BE"},
	{"china", "CN"},
	{"denmark", "DK"},
	{"estonia", "EE"},
	{"finland", "FI"},
	{"france", "FR"},
	{"germany", "DE"},
	{"hungary", "HU"},
	{"india", "IN"},
	{"italy", "IT"},
	{"japan", "JP"},
	{"lithuania", "LT"},
	{"netherlands", "NL"},
	{"norway", "NO"},
	{"poland", "PL"},
	{"portugal", "PT"},
	{"romania", "RO"},
	{"spain", "ES"},
	{"sweden", "SE"},
	{"switzerland", "CH"},
	{"taiwan", "TW"},
	{"tunisia", "TN"},
	{"turkey", "TR"},
	{"usa", "US"},
	{"uk", "GB"},

	// Regions and qualifiers, not countries.
	{"global", ""},
	{"worldwide", ""},
	{"europe", ""},
	{"european union", ""},
	{"mainly", ""},
	{"mostly", ""},
	{"and", ""},
	// SwissSign describes its focus in a sentence that starts with Switzerland.
	{"certificate services are offered worldwide, but due to the swisssign’s geographical location the focus is on europe, specifically switzerland and german, french and italian-speaking countries.", ""},
}

// focusSeparators are characters allowed between phrases.
const focusSeparators = " ,;.-/()"

// CountriesInFocus returns the countries named in a CCADB Geographic Focus
// value as uppercase ISO 3166-1 alpha-2 codes, in order of appearance and
// without duplicates. Regions such as "Global" and "Europe" are not
// included. Text that no known phrase covers is ignored; use
// UnknownFocusText to detect it.
func CountriesInFocus(focus string) []string {
	codes, _ := scanFocus(focus)
	return codes
}

// UnknownFocusText returns the parts of a CCADB Geographic Focus value that
// no known phrase covers, or "" when the whole value is understood.
func UnknownFocusText(focus string) string {
	_, unknown := scanFocus(focus)
	return unknown
}

func scanFocus(focus string) (codes []string, unknown string) {
	s := strings.ToLower(strings.TrimSpace(focus))
	terms := make([]focusTerm, len(focusTerms))
	copy(terms, focusTerms)
	sort.SliceStable(terms, func(i, j int) bool { return len(terms[i].phrase) > len(terms[j].phrase) })

	seen := map[string]bool{}
	var unk strings.Builder
	flushUnknown := func() {
		if u := strings.Trim(unk.String(), focusSeparators); u != "" {
			if unknown != "" {
				unknown += "; "
			}
			unknown += u
		}
		unk.Reset()
	}
	for i := 0; i < len(s); {
		if strings.ContainsRune(focusSeparators, rune(s[i])) && s[i] < 0x80 {
			if unk.Len() > 0 {
				unk.WriteByte(s[i])
			}
			i++
			continue
		}
		matched := false
		// Whole words only: a phrase must also start at a word boundary, so
		// "NotItaly" does not match "italy".
		leadingBoundary := i == 0 || !isFocusWordByte(s[i-1])
		for _, t := range terms {
			if !leadingBoundary || !strings.HasPrefix(s[i:], t.phrase) {
				continue
			}
			end := i + len(t.phrase)
			// Whole words only: "uk" must not match inside "ukraine".
			if end < len(s) && isFocusWordByte(s[end]) {
				continue
			}
			flushUnknown()
			if t.code != "" && !seen[t.code] {
				seen[t.code] = true
				codes = append(codes, t.code)
			}
			i = end
			matched = true
			break
		}
		if !matched {
			unk.WriteByte(s[i])
			i++
		}
	}
	flushUnknown()
	return codes, unknown
}

func isFocusWordByte(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || b == '_' || b >= 0x80
}
