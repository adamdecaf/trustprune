// Copyright 2018 Adam Shannon
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package cmd

import (
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
	"sync"

	"github.com/adamdecaf/trustprune/pkg/allowlist"
	"github.com/adamdecaf/trustprune/pkg/store"
)

// ErrChangesPending is returned by allowlist --check and create --check when
// the store (or the output file) does not match what the allowlist would
// produce. The report is already on stdout. The CLI maps it to exit status 3.
var ErrChangesPending = errors.New("changes pending")

var (
	allowlistCheckMu sync.Mutex
	allowlistCheck   bool
)

// SetAllowlistCheck turns allowlist --check on or off. With it on, allowlist
// plans exactly like --dry-run (the caller sets dry-run as well), does not
// need a backup, and returns ErrChangesPending when the plan removes
// anything.
func SetAllowlistCheck(v bool) {
	allowlistCheckMu.Lock()
	defer allowlistCheckMu.Unlock()
	allowlistCheck = v
}

func allowlistChecking() bool {
	allowlistCheckMu.Lock()
	defer allowlistCheckMu.Unlock()
	return allowlistCheck
}

func AllowlistForApp(app, path string, opts allowlist.FetchOptions, stdout io.Writer) error {
	s, err := store.ForApp(app)
	if err != nil {
		return err
	}
	return allowlistStore(s, app, path, opts, stdout)
}

// AllowlistForAppWithStore applies the allowlist at path to app, using
// storePath as the trust-store override (java keystore or certifi bundle).
// path is a local allowlist file or an https URL. It is not the store path.
// sha256 is an optional SHA-256 of those bytes. Empty skips the check.
func AllowlistForAppWithStore(app, storePath, path string, opts allowlist.FetchOptions, stdout io.Writer) error {
	s, err := store.ForAppWithStore(app, storePath)
	if err != nil {
		return err
	}
	return allowlistStore(s, app, path, opts, stdout)
}

func AllowlistForPlatform(path string, opts allowlist.FetchOptions, stdout io.Writer) error {
	return allowlistStore(store.Platform(), "", path, opts, stdout)
}

// allowlistBackupFirst is allowlist --backup: back up the store first unless
// its newest backup already has the current content hash.
var allowlistBackupFirst bool

// SetAllowlistBackup sets allowlist --backup for the next allowlist run.
func SetAllowlistBackup(v bool) { allowlistBackupFirst = v }

// allowlistTarget is the store surface allowlist checks and edits.
// It reads the latest backup, distrusts certificates outside the allowlist,
// and reports store info for the NSS backup-path check. Only --backup lists,
// through store.Lister, to hash the store.
type allowlistTarget interface {
	store.Modifier
	store.Saver
	store.Informer
}

// allowlistStore applies the allowlist at path to s. app is the -app name, or
// "" for the platform store. path is a local file or an https URL. opts may
// pin a SHA-256 and verify a detached minisign signature. With no backup it
// refuses before any write, dry-run included. A pin mismatch, a signature
// failure, or an unreadable allowlist returns before the store is checked.
func allowlistStore(s allowlistTarget, app, path string, opts allowlist.FetchOptions, stdout io.Writer) error {
	al, err := allowlist.FromPathOrURL(path, opts)
	if err != nil {
		return err
	}

	label := app
	if label == "" {
		label = runtime.GOOS
	}
	check := allowlistChecking()
	if check {
		// --check must never write. The CLI turns dry-run on with it, but a
		// library caller may not, and then Remove would change the store
		// before the check reports. Plan as a dry run on this goroutine
		// only, so concurrent calls do not see or undo the setting.
		defer store.BeginAllowlistCheck()()
	}

	snapshot := ""
	unpin := func() {}
	defer func() { unpin() }()
	if allowlistBackupFirst {
		snap, snapID, wouldBackup, err := ensureBackupSnapshot(s, app, os.Stderr)
		snapshot = snap
		if err != nil {
			return err
		}
		if verifyRequested() && !store.DryRun() && !check && snapshot != "" {
			// Keep backup --keep from deleting the recovery point until
			// verification and any rollback finish.
			release, err := store.PinBackupSnapshotForRollback(snapshot, snapID)
			if err != nil {
				return err
			}
			unpin = release
		}
		if wouldBackup {
			// Dry-run with --backup: the backup would exist before Remove.
			// --check still reports pending changes through its exit code.
			if check {
				err := allowlistCheckStore(s, al, stdout)
				return verifyAfterCheck(s, stdout, err)
			}
			store.ResetAllowlistStats()
			if err := s.Remove(al); err != nil {
				return err
			}
			printErr := printAllowlistOutcome(stdout)
			return verifyThenPrintError(verifyAfterAllowlist(s, snapshot, false, stdout), printErr)
		}
	}

	latest, err := s.GetLatestBackup()
	if errors.Is(err, store.ErrWindowsNotImplemented) || errors.Is(err, store.ErrChromeRootStoreReadOnly) {
		return err
	}
	switch {
	case check:
		// --check never writes, so a missing backup is not a reason to
		// refuse. A store that cannot be found is still an error.
		// The backup-only hint (for example the openssl one, which is
		// returned even when the bundle exists) is not consulted: --check
		// does not need a backup. allowlistCheckStore still runs Remove as
		// a dry run, which validates the live store.
	case errors.Is(err, store.ErrNoBackupFound):
		return store.NoBackupError(app)
	case err != nil:
		return fmt.Errorf("can't check for a %s backup: %w", label, err)
	case latest == "":
		if hint, ok := s.(store.MissingBackupHint); ok {
			if err := hint.MissingBackupError(); err != nil {
				return err
			}
		}
		return store.NoBackupError(app)
	}
	if check {
		err := allowlistCheckStore(s, al, stdout)
		return verifyAfterCheck(s, stdout, err)
	}
	// An NSS backup recorded for a different directory does not authorize
	// changes here unless this directory has a backup of its own. --force
	// allows it, the same way restore does.
	if err := store.NSSAllowlistBackupError(s, app); err != nil {
		return err
	}

	// Drop a classification left by an earlier Remove in this process.
	// Remove records a new one when it decides what to keep.
	store.ResetAllowlistStats()
	if err := s.Remove(al); err != nil {
		return err
	}
	printErr := printAllowlistOutcome(stdout)
	return verifyThenPrintError(verifyAfterAllowlist(s, snapshot, false, stdout), printErr)
}

// verifyThenPrintError picks the error to return after the allowlist
// outcome was printed and verification ran. A verification or rollback
// error wins, because it describes the store; otherwise a failure to
// print the outcome is returned. Verification runs even when printing
// failed, since the store is already changed.
func verifyThenPrintError(verifyErr, printErr error) error {
	if verifyErr != nil {
		return verifyErr
	}
	return printErr
}

// allowlistCheckStore plans the allowlist like a dry run and reports
// ErrChangesPending when it would remove or distrust a certificate. Only
// trusted certificates the allowlist does not match count. Certificates the
// store already distrusts, unparsable entries, and allowlist entries that
// match nothing do not.
func allowlistCheckStore(s allowlistTarget, al allowlist.Allowlist, stdout io.Writer) error {
	store.ResetAllowlistStats()
	if err := s.Remove(al); err != nil {
		return err
	}
	stats, ok := store.LastAllowlistStats()
	if !ok {
		return errors.New("allowlist --check: this store does not report what allowlist would change")
	}
	if err := printAllowlistOutcome(stdout); err != nil {
		return err
	}
	if stats.Removed > 0 {
		return ErrChangesPending
	}
	return nil
}

// AllowlistFormats is the allowlist --format list, in help text and errors.
const AllowlistFormats = "json, table"

// NormalizeAllowlistFormat accepts table (the default) or json,
// case-insensitively. An empty value is table. Any other value is an error.
func NormalizeAllowlistFormat(format string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "", store.AllowlistFormatTable:
		return store.AllowlistFormatTable, nil
	case store.AllowlistFormatJSON:
		return store.AllowlistFormatJSON, nil
	default:
		return "", fmt.Errorf("unknown format %q (formats: %s)", format, AllowlistFormats)
	}
}

// printAllowlistOutcome prints the real-run summary, or only the removed
// count when --count is set. Dry-run plans, including the kept/removed
// (and unmatched) summary, are printed by the store so that line stays last.
// Unmatched fingerprints are listed only when -v / --verbose is set.
// --format json writes {"count": N} with --count, the dry-run plan from
// the store, or a compact real-run object; -v has no effect on JSON.
func printAllowlistOutcome(stdout io.Writer) error {
	if stdout == nil {
		stdout = os.Stdout
	}
	if store.AllowlistFormat() == store.AllowlistFormatJSON {
		if store.AllowlistCountOnly() {
			stats, ok := store.LastAllowlistStats()
			if !ok {
				return errors.New("allowlist did not report how many certificates were removed")
			}
			return store.WriteAllowlistCountJSON(stdout, stats.Removed)
		}
		if store.DryRun() {
			return nil
		}
		return store.WriteAllowlistResultJSON(stdout)
	}
	if store.AllowlistCountOnly() {
		stats, ok := store.LastAllowlistStats()
		if !ok {
			return errors.New("allowlist did not report how many certificates were removed")
		}
		fmt.Fprintln(stdout, stats.Removed)
		return nil
	}
	if store.DryRun() {
		return nil
	}
	// By default allowlist prints only the summary on success. The sentence
	// is kept behind -v.
	if store.Verbose() {
		fmt.Fprintln(stdout, "Allowlist completed successfully")
	}
	stats, ok := store.LastAllowlistStats()
	if !ok {
		return nil
	}
	if store.DryRunVerbose() {
		store.WriteUnmatchedAllowlist(stdout, stats.Unmatched)
	}
	fmt.Fprintln(stdout, store.AllowlistSummaryLine(stats.Removed, stats.Kept, len(stats.Unmatched), stats.Blocked, stats.BlockedSources))
	return nil
}
