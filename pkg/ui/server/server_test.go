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

package server

import (
	"strings"
	"testing"
)

func TestUIServer__getPort(t *testing.T) {
	n := getPort()
	if n < 1024 && n > 2<<15 {
		t.Errorf("%d is an invalid port", n)
	}
}

func TestDoneTitleUsesTrustprune(t *testing.T) {
	if !strings.Contains(doneTpl, "<title>trustprune</title>") {
		t.Fatalf("done page title missing trustprune:\n%s", doneTpl)
	}
	if strings.Contains(doneTpl, "cert-manage") || strings.Contains(doneTpl, "cert-mange") {
		t.Fatalf("legacy/typo title still present:\n%s", doneTpl)
	}
}
