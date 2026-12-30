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

package certutil

import (
	"crypto/x509"
	"fmt"
	"io"
	"os"

	"github.com/adamdecaf/trustprune/pkg/file"
)

// FromFile reads a series of PEM encoded blocks from the given file.
// Unparsable CERTIFICATE blocks are skipped (see ParsePEM).
func FromFile(path string) ([]*x509.Certificate, error) {
	parsed, err := FromFileResult(path)
	if err != nil {
		return nil, err
	}
	return parsed.Certs, nil
}

// FromFileResult is FromFile plus ordered entries (parseable certs and raw
// unparsable CERTIFICATE blocks) for rewrite callers.
func FromFileResult(path string) (PEMResult, error) {
	body, err := readPEMFile(path)
	if err != nil {
		return PEMResult{}, err
	}
	return ParsePEMResult(body), nil
}

// FromFileForAdd reads a bundle that add will write to and refuses a
// non-empty file that is not a PEM certificate bundle.
func FromFileForAdd(path string) (PEMResult, error) {
	body, err := readPEMFile(path)
	if err != nil {
		return PEMResult{}, err
	}
	return ParseAddPEMResult(path, body)
}

func readPEMFile(path string) ([]byte, error) {
	if !file.Exists(path) {
		return nil, fmt.Errorf("%s does not exist", path)
	}

	r, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("error opening file, err=%w", err)
	}
	defer func() {
		e := r.Close()
		if e != nil {
			fmt.Printf("error closing test pem file - %s\n", e)
		}
	}()

	body, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("error reading file, err=%w", err)
	}
	return body, nil
}
