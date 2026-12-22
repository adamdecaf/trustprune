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

package test

import (
	"testing"
)

func TestAlpine__suite(t *testing.T) {
	t.Parallel()

	img := Dockerfile("envs/alpine")
	linuxSuite(t, img)
}

func TestAlpine__java(t *testing.T) {
	t.Parallel()

	img := Dockerfile("envs/alpine")
	javaSuite(t, img)
}

func TestAlpine__certifi(t *testing.T) {
	t.Parallel()

	img := Dockerfile("envs/alpine")
	certifiSuite(t, img)
}

