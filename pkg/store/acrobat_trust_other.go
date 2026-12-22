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

//go:build !windows && !darwin

package store

// platformAcrobatTrustRead skips the registry and the plist on Linux and
// other systems. A current Acrobat build for those systems is unverified
// and is not probed. Nil means no registry key and no plist.
func platformAcrobatTrustRead() ([]acrobatTrustProduct, error) {
	return nil, nil
}
