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
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/adamdecaf/trustprune/pkg/store"
)

// rollbackFailedError marks a verification failure whose changes could not
// be restored, preserving the original error and its message.
type rollbackFailedError struct {
	err error
}

func (e *rollbackFailedError) Error() string { return e.err.Error() }
func (e *rollbackFailedError) Unwrap() error { return e.err }

// verifyAndPrintAllowlistOutcome waits for requested verification of a real
// run before printing the result. The summary still precedes any "verified"
// lines.
func verifyAndPrintAllowlistOutcome(s allowlistTarget, snapshot string, stdout io.Writer) error {
	if !verifyRequested() || store.DryRun() {
		printErr := printAllowlistOutcome(stdout)
		return verifyThenPrintError(verifyAfterAllowlist(s, snapshot, false, stdout), printErr)
	}
	out := stdout
	if out == nil {
		out = os.Stdout
	}
	var verified bytes.Buffer
	verifyErr := verifyAfterAllowlist(s, snapshot, false, &verified)

	var printErr error
	var failed *rollbackFailedError
	switch {
	case errors.Is(verifyErr, ErrVerifyRolledBack):
		printErr = printAllowlistRollback(out, s, false)
	case errors.As(verifyErr, &failed):
		printErr = printAllowlistRollback(out, s, true)
	default:
		printErr = printAllowlistOutcome(stdout)
	}
	if verified.Len() > 0 {
		_, err := out.Write(verified.Bytes())
		if printErr == nil {
			printErr = err
		}
	}
	return verifyThenPrintError(verifyErr, printErr)
}

type allowlistRollbackJSON struct {
	DryRun         bool     `json:"dry_run"`
	Removed        *int     `json:"removed"`
	Kept           *int     `json:"kept"`
	Unmatched      []string `json:"unmatched,omitempty"`
	RolledBack     bool     `json:"rolled_back"`
	RollbackFailed bool     `json:"rollback_failed,omitempty"`
}

func printAllowlistRollback(out io.Writer, s allowlistTarget, failed bool) error {
	var kept, removed *int
	if !failed {
		zero := 0
		removed = &zero
		if lister, ok := s.(store.Lister); ok {
			if certs, err := lister.List(&store.ListOptions{Trusted: true}); err == nil {
				n := 0
				for _, c := range certs {
					if c != nil {
						n++
					}
				}
				kept = &n
			}
		}
	}

	if store.AllowlistFormat() == store.AllowlistFormatJSON {
		var doc any
		if store.AllowlistCountOnly() {
			doc = struct {
				Count          *int `json:"count"`
				RolledBack     bool `json:"rolled_back"`
				RollbackFailed bool `json:"rollback_failed,omitempty"`
			}{Count: removed, RolledBack: !failed, RollbackFailed: failed}
		} else {
			stats, _ := store.LastAllowlistStats()
			doc = allowlistRollbackJSON{Removed: removed, Kept: kept, Unmatched: stats.Unmatched, RolledBack: !failed, RollbackFailed: failed}
		}
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(doc)
	}

	if store.AllowlistCountOnly() {
		if failed {
			// The current number of removed certificates is unknown.
			return nil
		}
		_, err := fmt.Fprintln(out, 0)
		return err
	}
	if failed {
		_, err := fmt.Fprintln(out, "rollback failed; restore the backup manually")
		return err
	}
	if kept != nil {
		_, err := fmt.Fprintf(out, "0 removed, %d kept (rolled back)\n", *kept)
		return err
	}
	_, err := fmt.Fprintln(out, "0 removed (rolled back)")
	return err
}
