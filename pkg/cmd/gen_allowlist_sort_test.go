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

package cmd

import (
	"crypto/x509"
	"errors"
	"net/http/httptest"
	"testing"

	"github.com/adamdecaf/trustprune/pkg/allowlist/gen"
)

func TestSortCAsByDNSNameCountDescending(t *testing.T) {
	t.Parallel()
	cas := []*gen.CA{
		{DNSNames: []string{"a.example"}},
		{DNSNames: []string{"b.example", "c.example", "d.example"}},
		{DNSNames: []string{"e.example", "f.example"}},
	}
	sortCAs(cas)
	if len(cas[0].DNSNames) != 3 || len(cas[1].DNSNames) != 2 || len(cas[2].DNSNames) != 1 {
		t.Fatalf("order by DNSNames len: %#v %#v %#v", cas[0].DNSNames, cas[1].DNSNames, cas[2].DNSNames)
	}
}

func TestAddCertsToPool(t *testing.T) {
	t.Parallel()
	ts := httptest.NewTLSServer(nil)
	t.Cleanup(ts.Close)
	cert, err := x509.ParseCertificate(ts.TLS.Certificates[0].Certificate[0])
	if err != nil {
		t.Fatal(err)
	}

	pool := x509.NewCertPool()
	addCertsToPool(pool, func() ([]*x509.Certificate, error) {
		return []*x509.Certificate{cert}, errors.New("skip")
	})
	if !pool.Equal(x509.NewCertPool()) {
		t.Fatal("error loader must not add certificates to the pool")
	}
	addCertsToPool(pool, func() ([]*x509.Certificate, error) {
		return nil, nil
	})
}
