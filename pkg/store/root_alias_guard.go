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

package store

import (
	"path/filepath"
)

// OfflineRootPaths returns the host path of the offline root behind s as it
// was given, and the same root with host symlinks resolved. ok is false when
// s is not an offline store. Callers that compare host paths with the paths
// returned by OfflineStoreEntries and OfflineSourceDirs, which keep the given
// spelling, can use both to match a root reached through a symlink alias.
func OfflineRootPaths(s any) (given, resolved string, ok bool) {
	var o *offlineRoot
	switch st := s.(type) {
	case offlineLinuxStore:
		o = st.root
	case offlineOpenSSLStore:
		o = st.root
	case offlineFileStore:
		o = st.root
	case offlineJavaStore:
		o = st.root
	}
	if o == nil {
		return "", "", false
	}
	resolved = o.path
	if r, err := filepath.EvalSymlinks(o.path); err == nil && r != "" {
		resolved = filepath.Clean(r)
	}
	return o.path, resolved, true
}
