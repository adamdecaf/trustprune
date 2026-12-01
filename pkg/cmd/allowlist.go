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

	"github.com/adamdecaf/trustprune/pkg/allowlist"
	"github.com/adamdecaf/trustprune/pkg/store"
)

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

// allowlistTarget is the store surface allowlist checks and edits.
// It reads the latest backup, distrusts certificates outside the allowlist,
// and reports store info for the NSS backup-path check. It does not list.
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
	latest, err := s.GetLatestBackup()
	if errors.Is(err, store.ErrNoBackupFound) {
		return store.NoBackupError(app)
	}
	if err != nil {
		return fmt.Errorf("can't check for a %s backup: %w", label, err)
	}
	if latest == "" {
		return store.NoBackupError(app)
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
	return printAllowlistOutcome(stdout)
}

// printAllowlistOutcome prints the real-run summary, or only the removed
// count when --count is set. Dry-run plans, including the kept/removed
// (and unmatched) summary, are printed by the store so that line stays last.
// Unmatched fingerprints are listed only when -v / --verbose is set.
func printAllowlistOutcome(stdout io.Writer) error {
	if stdout == nil {
		stdout = os.Stdout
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
	fmt.Fprintln(stdout, "Allowlist completed successfully")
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
