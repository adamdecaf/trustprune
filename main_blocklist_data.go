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
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/adamdecaf/trustprune/pkg/allowlist"
	"github.com/adamdecaf/trustprune/pkg/file"
	"github.com/urfave/cli/v3"
)

// Updatable blocklist data on the command line (issue #638). The flags are
// global, so every command that checks the denylist or blocklists, and
// version -v, sees the same data.

func flagBlocklistURL() *cli.StringFlag {
	return &cli.StringFlag{
		Name:      "blocklist-url",
		Usage:     "signed blocklist data file that adds entries to the compiled-in denylist and blocklists (local path or https URL); requires --blocklist-pubkey",
		TakesFile: true,
	}
}

func flagBlocklistSignature() *cli.StringFlag {
	return &cli.StringFlag{
		Name:      "blocklist-signature",
		Usage:     "detached minisign signature of the --blocklist-url file (local path or https URL); default <blocklist-url>.minisig",
		TakesFile: true,
	}
}

func flagBlocklistPubKey() *cli.StringFlag {
	return &cli.StringFlag{
		Name:      "blocklist-pubkey",
		Usage:     "minisign public key for --blocklist-url (local file or the key itself; not a URL)",
		TakesFile: true,
	}
}

func flagBlocklistStaleDays() *cli.IntFlag {
	return &cli.IntFlag{
		Name:        "blocklist-stale-days",
		Usage:       "with --non-interactive, warn when the active blocklist data is older than this many days (default 90)",
		HideDefault: true,
	}
}

// blocklistCompanionWithoutURL returns a companion flag given without
// --blocklist-url, or "".
func blocklistCompanionWithoutURL(c *cli.Command) string {
	if strings.TrimSpace(c.String("blocklist-url")) != "" {
		return ""
	}
	for _, name := range []string{"blocklist-signature", "blocklist-pubkey"} {
		if strings.TrimSpace(c.String(name)) != "" {
			return name
		}
	}
	return ""
}

// setupBlocklistData loads --blocklist-url when set and, under
// --non-interactive, prints a staleness warning to stderr. A configured
// external blocklist that cannot be loaded is an error.
// A companion flag without --blocklist-url, or the reverse, is a usage error.
func setupBlocklistData(c *cli.Command, stderr io.Writer) error {
	src := strings.TrimSpace(c.String("blocklist-url"))
	set := c.IsSet("blocklist-url") || (c.Root() != nil && c.Root().IsSet("blocklist-url"))
	if src == "" && set {
		return usageExit(c, "--blocklist-url requires a non-empty path or https URL")
	}
	if name := blocklistCompanionWithoutURL(c); name != "" {
		return usageExit(c, "--"+name+" requires --blocklist-url")
	}
	if c.IsSet("blocklist-stale-days") && c.Int("blocklist-stale-days") < 1 {
		return usageExit(c, "--blocklist-stale-days must be at least 1")
	}
	if src != "" {
		if strings.TrimSpace(c.String("blocklist-pubkey")) == "" {
			return usageExit(c, "--blocklist-url requires --blocklist-pubkey")
		}
		data, err := allowlist.LoadRequiredBlocklistData(allowlist.BlocklistDataOptions{
			Source:    src,
			Signature: c.String("blocklist-signature"),
			PubKey:    c.String("blocklist-pubkey"),
		})
		if err != nil {
			return err
		}
		allowlist.SetActiveBlocklistData(data)
	}
	if file.NonInteractive() {
		w := allowlist.BlocklistStaleWarning(allowlist.ActiveBlocklistData().Date(), time.Now(), c.Int("blocklist-stale-days"))
		if w != "" {
			fmt.Fprintln(stderr, w)
		}
	}
	return nil
}

// printVersionVerbose prints the version and the active blocklist data
// date and source.
func printVersionVerbose(w io.Writer) {
	printVersion(w)
	d := allowlist.ActiveBlocklistData()
	source := "compiled-in"
	if d.External() {
		source = "external " + d.Source()
	}
	fmt.Fprintf(w, "blocklist data: %s (%s)\n", d.Date().UTC().Format("2006-01-02"), source)
}
