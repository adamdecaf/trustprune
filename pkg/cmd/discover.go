// Copyright 2026 Adam Shannon
//
// SPDX-License-Identifier: GPL-3.0-only
//
// Licensed under the GNU General Public License v3.0 only (GPL-3.0-only).
// You may obtain a copy of the License at
//
//	https://www.gnu.org/licenses/gpl-3.0.html
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
package cmd

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/adamdecaf/trustprune/pkg/store"
)

// DiscoverFormats lists the --format values discover accepts, besides the
// empty default (table output).
const DiscoverFormats = "json, table"

// KnownDiscoverFormat reports whether format is accepted by discover.
func KnownDiscoverFormat(format string) bool {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "", "table", "json":
		return true
	}
	return false
}

// UnknownDiscoverFormatError reports that format is not a discover output
// format and lists the valid values.
func UnknownDiscoverFormatError(format string) error {
	return fmt.Errorf("unknown format %q (formats: %s)", format, DiscoverFormats)
}

// Discover walks path (the current directory when empty) and prints every
// CA bundle and truststore found. root, when set, is an offline root
// filesystem directory, and path is then a path inside it (default /).
// Discovery is read-only.
func Discover(root, path, format string) error {
	if !KnownDiscoverFormat(format) {
		return UnknownDiscoverFormatError(format)
	}
	found, err := store.DiscoverStores(store.DiscoverOptions{Root: root, Path: path})
	if err != nil {
		return err
	}
	return PrintDiscovered(os.Stdout, found, format)
}

// PrintDiscovered writes found stores to w as a table or as JSON.
func PrintDiscovered(w io.Writer, found []store.DiscoveredStore, format string) error {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "", "table":
		return printDiscoveredTable(w, found)
	case "json":
		return printDiscoveredJSON(w, found)
	default:
		return UnknownDiscoverFormatError(format)
	}
}

func discoverCountText(n *int) string {
	if n == nil {
		return "?"
	}
	return strconv.Itoa(*n)
}

// discoverTableCell replaces ASCII control characters, such as newlines,
// carriage returns, and escape, and DEL in a table cell, so a file name
// from the scanned tree cannot change the terminal output. JSON output is
// escaped by encoding/json.
func discoverTableCell(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return '?'
		}
		return r
	}, s)
}

func printDiscoveredTable(w io.Writer, found []store.DiscoveredStore) error {
	header := []string{"PATH", "OWNER", "KIND", "CERTIFICATES"}
	rows := make([][]string, 0, len(found))
	for _, s := range found {
		rows = append(rows, []string{discoverTableCell(s.Path), discoverTableCell(s.Owner), s.Kind, discoverCountText(s.Certificates)})
	}
	widths := make([]int, len(header))
	for i, h := range header {
		widths[i] = len(h)
	}
	for _, r := range rows {
		for i := 0; i < len(header)-1; i++ {
			if len(r[i]) > widths[i] {
				widths[i] = len(r[i])
			}
		}
	}
	writeRow := func(r []string) error {
		var b strings.Builder
		for i, cell := range r {
			if i > 0 {
				b.WriteString("  ")
			}
			if i < len(r)-1 {
				b.WriteString(cell)
				b.WriteString(strings.Repeat(" ", widths[i]-len(cell)))
			} else {
				b.WriteString(cell)
			}
		}
		b.WriteString(string(rune(10)))
		_, err := io.WriteString(w, b.String())
		return err
	}
	if err := writeRow(header); err != nil {
		return fmt.Errorf("writing discover output failed: %w; retry or use --format json", err)
	}
	for _, r := range rows {
		if err := writeRow(r); err != nil {
			return fmt.Errorf("writing discover output failed: %w; retry or use --format json", err)
		}
	}
	return nil
}

func printDiscoveredJSON(w io.Writer, found []store.DiscoveredStore) error {
	if found == nil {
		found = []store.DiscoveredStore{}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if err := enc.Encode(found); err != nil {
		return fmt.Errorf("encoding discover results as JSON failed: %w; try the default table output instead", err)
	}
	return nil
}
