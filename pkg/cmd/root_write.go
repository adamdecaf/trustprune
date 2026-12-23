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

package cmd

import (
	"io"

	"github.com/adamdecaf/trustprune/pkg/allowlist"
	"github.com/adamdecaf/trustprune/pkg/store"
)

// AllowlistInRoot applies the allowlist at path to app's store (or the Linux
// platform store when app is empty) inside an offline root filesystem.
func AllowlistInRoot(app, root, keystore string, path string, opts allowlist.FetchOptions, stdout io.Writer) error {
	s, err := store.ForAppInRootStore(app, root, keystore)
	if err != nil {
		return err
	}
	defer func() { _ = store.CloseOfflineRoot(s) }()
	return allowlistStore(s, app, path, opts, stdout)
}

// AddCertsInRoot adds the certificates in file to app's store (or the Linux
// platform store when app is empty) inside an offline root filesystem.
func AddCertsInRoot(app, root, keystore string, file string) error {
	s, err := store.ForAppInRootStore(app, root, keystore)
	if err != nil {
		return err
	}
	defer func() { _ = store.CloseOfflineRoot(s) }()
	return addCerts(s, file)
}

// RestoreInRoot restores app's store (or the Linux platform store when app
// is empty) inside an offline root filesystem from backup, or from the
// newest offline backup of that root when backup is empty.
func RestoreInRoot(app, root, keystore string, backup string) error {
	s, err := store.ForAppInRootStore(app, root, keystore)
	if err != nil {
		return err
	}
	defer func() { _ = store.CloseOfflineRoot(s) }()
	return restoreStore(s, backup)
}

// CreateInRoot reads app's store (or the Linux platform store when app is
// empty) inside an offline root filesystem and writes the trusted
// certificates that match the allowlist. The store is not modified.
func CreateInRoot(app, root string, opts CreateOptions) error {
	return CreateInRootStore(app, root, "", opts)
}

// CreateInRootStore is CreateInRoot with a keystore override for --app java,
// as described for ForAppInRootStore.
func CreateInRootStore(app, root, keystore string, opts CreateOptions) error {
	s, err := store.ForAppInRootStore(app, root, keystore)
	if err != nil {
		return err
	}
	defer func() { _ = store.CloseOfflineRoot(s) }()
	return CreateFromStore(s, opts)
}
