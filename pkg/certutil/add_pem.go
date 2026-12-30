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

package certutil

import (
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
)

// ParseAddPEMResult accepts an empty file or a file containing at least one
// CERTIFICATE or TRUSTED CERTIFICATE block that parses as a certificate.
// Text around those blocks, such as distribution and certifi comments, is
// allowed. TRUSTED CERTIFICATE blocks are retained unchanged, including their
// trust restrictions.
func ParseAddPEMResult(path string, data []byte) (PEMResult, error) {
	if len(data) == 0 {
		return PEMResult{}, nil
	}
	out := parsePEMResult(data, true)
	if len(out.Certs) > 0 {
		return out, nil
	}
	for _, e := range out.Entries {
		block, _ := pem.Decode(e.Raw)
		if block == nil || block.Type != "TRUSTED CERTIFICATE" {
			continue
		}
		var raw asn1.RawValue
		if _, err := asn1.Unmarshal(block.Bytes, &raw); err != nil {
			continue
		}
		if _, err := ParseCertificate(raw.FullBytes); err == nil {
			return out, nil
		}
	}
	return PEMResult{}, fmt.Errorf("%s: %w", path, ErrNotPEMBundle)
}

// ErrNotPEMBundle means an existing non-empty add target contains no PEM certificates.
var ErrNotPEMBundle = errors.New("not a PEM certificate bundle")
