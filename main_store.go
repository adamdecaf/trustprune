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

package main

import (
	"strings"

	"github.com/adamdecaf/trustprune/pkg/store"
	"github.com/urfave/cli/v3"
)

func storePath(c *cli.Command) string {
	return preservedStorePath(c.String("store"))
}

// preservedStorePath keeps surrounding whitespace on a nonblank path so the
// selected store and a later add hint name the same file. A whitespace-only
// value is treated as unset.
func preservedStorePath(s string) string {
	if strings.TrimSpace(s) == "" {
		return ""
	}
	return s
}

// rejectIncompatibleStore rejects --store unless --app supports a trust-store
// path override. The allowed apps come from store.SupportsStoreOverride
// (java, certifi, and poppler), not a second list here.
//
// No --app, and a recognized app that does not support --store (for example
// firefox, or the platform OS name), are usage errors. An unknown app keeps
// the error ForApp returns, but it is returned from Before so the action
// does not open TRACE.
func rejectIncompatibleStore(c *cli.Command) error {
	usage, err := store.CheckStoreOverride(flagString(c, "app"), storePath(c))
	if err == nil {
		return nil
	}
	if !usage {
		return err
	}
	return usageExit(c, err.Error())
}
