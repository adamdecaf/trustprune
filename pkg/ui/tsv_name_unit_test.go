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
	"crypto/x509/pkix"
	"encoding/asn1"
	"testing"
)

func TestTSVNameOrganizationAndUnit(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   pkix.Name
		want string
	}{
		{"unit only", pkix.Name{OrganizationalUnit: []string{"Research"}}, "Research"},
		{"empty organization value", pkix.Name{Organization: []string{""}, OrganizationalUnit: []string{"Research"}}, "Research"},
		{"unit with tab", pkix.Name{OrganizationalUnit: []string{"Research" + string(rune(9)) + "Team"}}, "Research" + string(rune(9)) + "Team"},
		{"organization only", pkix.Name{Organization: []string{"Example"}}, "Example"},
		{"both", pkix.Name{Organization: []string{"Example", "Corp"}, OrganizationalUnit: []string{"Research", "Other"}}, "Example Corp, Research"},
		{"common name", pkix.Name{OrganizationalUnit: []string{"Research"}, Names: []pkix.AttributeTypeAndValue{{Type: asn1.ObjectIdentifier{2, 5, 4, 3}, Value: "Common"}}}, "Common"},
		{"empty", pkix.Name{}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tsvName(tc.in); got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}
