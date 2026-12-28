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

package cmd

import (
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"

	"github.com/adamdecaf/trustprune/pkg/store"
)

// backupSuccessPrefix is the historical success phrase. The written path is
// appended after ": " so existing prefix checks still match.
const backupSuccessPrefix = "Backup completed successfully"

// BackupOptions are the backup flags beyond store selection.
type BackupOptions struct {
	// IfChanged skips the backup when the newest backup of this store has a
	// manifest with the same content hash.
	IfChanged bool

	// Keep, when 1 or more, removes all but the newest Keep trustprune
	// backups of this store after the backup (or skip).
	Keep int
}

func BackupForApp(app string) error {
	return BackupForAppOpts(app, BackupOptions{})
}

// BackupForAppOpts backs up app's store with opts.
func BackupForAppOpts(app string, opts BackupOptions) error {
	s, err := store.ForApp(app)
	if err != nil {
		return err
	}
	return RunBackup(s, app, opts)
}

func BackupForPlatform() error {
	return BackupForPlatformOpts(BackupOptions{})
}

// BackupForPlatformOpts backs up the platform store with opts.
func BackupForPlatformOpts(opts BackupOptions) error {
	return RunBackup(store.Platform(), "", opts)
}

func BackupForAppWithFile(app, storePath string) error {
	return BackupForAppWithFileOpts(app, storePath, BackupOptions{})
}

// BackupForAppWithFileOpts backs up app's store at storePath with opts.
func BackupForAppWithFileOpts(app, storePath string, opts BackupOptions) error {
	s, err := store.ForAppWithStore(app, storePath)
	if err != nil {
		return err
	}
	return RunBackup(s, app, opts)
}

// BackupInRootOpts backs up app's store (or the Linux platform store when app
// is empty) inside an offline root filesystem directory.
func BackupInRootOpts(app, root, keystore string, opts BackupOptions) error {
	s, err := store.ForAppInRootStore(app, root, keystore)
	if err != nil {
		return err
	}
	defer func() { _ = store.CloseOfflineRoot(s) }()
	label := strings.TrimSpace(app)
	if label == "" {
		label = "linux"
	}
	return RunBackup(s, label, opts)
}

// backupIdentity names s for manifests: the app (or OS) name and the store
// path from GetInfo.
func backupIdentity(s store.Informer, app string) store.BackupIdentity {
	typ := app
	if strings.TrimSpace(typ) == "" {
		typ = runtime.GOOS
	}
	path := ""
	if info := s.GetInfo(); info != nil {
		path = info.Path
	}
	if _, ok := s.(store.OfflineStore); ok {
		// An offline store path is already the path inside the root as
		// given. Resolving it again on the host could name a different
		// directory if the root or an ancestor was replaced after opening.
		return store.NewOfflineBackupIdentity(typ, path)
	}
	return store.NewBackupIdentity(typ, path)
}

// RunBackup backs up s, writes the backup manifest, and applies opts. app is
// the --app name, or "" for the platform store.
func RunBackup(s store.Store, app string, opts BackupOptions) error {
	// Stores that cannot be backed up fail before the store is hashed or
	// named, so the Windows platform store never runs PowerShell or
	// systeminfo for a backup that Backup would refuse anyway.
	if err := store.BackupUnsupported(s); err != nil {
		_, err = store.BackupWithPath(s)
		return err
	}

	id := backupIdentity(s, app)
	label := id.Type

	// A store that cannot be hashed is still backed up; its backup has no
	// manifest and never matches --if-changed.
	hash, count, hashErr := store.StoreContentHash(s, id)
	if hashErr != nil && (opts.IfChanged || store.Verbose()) {
		fmt.Fprintf(os.Stderr, "WARNING: can't hash the %s store, backup will have no manifest: %v\n", label, hashErr)
	}

	if opts.IfChanged && hashErr == nil {
		latest, match, err := store.LatestBackupMatches(s, id, hash)
		if err != nil {
			return backupCheckError(label, err)
		}
		if match {
			switch {
			case store.DryRun():
				fmt.Printf("dry-run: backup skipped, %s store unchanged since %s\n", label, latest)
			case store.Verbose():
				fmt.Printf("Backup skipped, %s store unchanged since %s\n", label, latest)
			case latest != "":
				// By default only the backup path is printed, as for a plain
				// backup: here the newest backup, which already holds the store.
				fmt.Println(latest)
			}
			return pruneBackups(s, id, opts.Keep, false, "")
		}
	}

	created, err := store.BackupWithPath(s)
	if err != nil {
		return err
	}
	if !store.DryRun() && hashErr == nil {
		_ = stampBackup(os.Stderr, s, id, created, hash, count)
	}
	printBackupSuccess(s, created)
	// A dry run that would create a manifest-backed backup previews --keep
	// with that backup counted as the newest.
	return pruneBackups(s, id, opts.Keep, store.DryRun() && hashErr == nil, created)
}

// backupCheckError wraps a failure to read the newest backup. Stores that
// cannot back up at all (Windows platform, read-only Chrome Root Store) keep
// their own error unchanged.
func backupCheckError(label string, err error) error {
	if errors.Is(err, store.ErrWindowsNotImplemented) || errors.Is(err, store.ErrChromeRootStoreReadOnly) {
		return err
	}
	return fmt.Errorf("can't check for a %s backup: %w", label, err)
}

// stampBackup writes the manifest for the backup Backup just created at
// created. The manifest must describe the bytes that were saved, so for
// stores that can, the saved copy itself is hashed and must equal hash, the
// reading taken before the copy. A change that was copied and then reverted
// before a later reading of the live store is caught this way. Stores whose
// copies cannot be hashed (macOS, NSS) fall back to hashing the live store
// again after the copy. Either way, nothing is written on a mismatch. A store
// that did not report the backup it created gets no manifest rather than one
// guessed from a later lookup. Problems are printed as warnings, since the
// backup itself was written. The returned error is non-nil when the backup
// could not be verified as a copy of the store before the copy;
// allowlist --backup then stops before changing the store.
func stampBackup(w io.Writer, s store.Lister, id store.BackupIdentity, created, hash string, count int) error {
	if created == "" {
		fmt.Fprintf(w, "WARNING: the %s backup did not report its path, so it has no manifest\n", id.Type)
		return nil
	}
	// The manifest sits next to the backup, never inside it, so a copied
	// store file of any name is kept as store data. A manifest left at
	// that place by an earlier backup of the same name never describes
	// this one, so it goes first: on a mismatch below the backup then has
	// no manifest at all.
	if err := store.RemoveBackupManifest(created); err != nil {
		fmt.Fprintf(w, "WARNING: can't clear an old manifest for %s, so it has no manifest: %v\n", created, err)
		return fmt.Errorf("can't clear an old manifest for %s: %w", created, err)
	}
	saved, _, err := store.BackupContentHash(s, id, created)
	switch {
	case errors.Is(err, store.ErrBackupNotHashable):
		after, _, aerr := store.StoreContentHash(s, id)
		if aerr != nil || after != hash {
			fmt.Fprintf(w, "WARNING: the %s store changed while it was being backed up, so %s has no manifest\n", id.Type, created)
			return fmt.Errorf("the %s store changed while it was being backed up, so %s is not a verified copy of it", id.Type, created)
		}
	case err != nil:
		fmt.Fprintf(w, "WARNING: can't hash the saved %s backup, so %s has no manifest: %v\n", id.Type, created, err)
		return fmt.Errorf("can't verify the saved %s backup %s: %w", id.Type, created, err)
	case saved != hash:
		fmt.Fprintf(w, "WARNING: the %s store changed while it was being backed up (the saved copy differs), so %s has no manifest\n", id.Type, created)
		return fmt.Errorf("the saved %s backup %s differs from the store before the copy, so it is not a verified copy of it", id.Type, created)
	}
	if err := store.WriteBackupManifest(created, store.NewBackupManifest(id, hash, count)); err != nil {
		fmt.Fprintf(w, "WARNING: backup written but its manifest was not: %v\n", err)
	}
	return nil
}

// pruneBackups applies --keep. keep 0 means unset. pending previews a backup
// the dry run would create, and created is the backup this run created; both
// count as the newest backup.
func pruneBackups(s store.Saver, id store.BackupIdentity, keep int, pending bool, created string) error {
	if keep <= 0 {
		return nil
	}
	dry := store.DryRun()
	removed, err := store.PruneBackupsOpts(s, id, keep, store.PruneOptions{DryRun: dry, NewBackupPending: dry && pending, Created: created})
	for _, p := range removed {
		if dry {
			fmt.Printf("dry-run: would remove old backup %s\n", p)
		} else if store.Verbose() {
			// By default only the backup path is printed, as for a plain backup.
			fmt.Printf("Removed old backup %s\n", p)
		}
	}
	if err != nil {
		return fmt.Errorf("prune %s backups: %w", id.Type, err)
	}
	return nil
}

// ensureBackupSnapshot takes a backup of s before allowlist changes it, unless
// its newest backup already has the current content hash. Messages go to errOut
// so allowlist output (including JSON) is unchanged. Under dry-run nothing is
// written; it reports whether a backup would be taken and returns true so the
// missing-backup refusal is skipped. It also returns the backup that holds
// the store as it was before allowlist: the backup just written, or the
// existing newest backup that already matched. It is "" under dry-run or when
// the backup did not report its path.
func ensureBackupSnapshot(s allowlistTarget, app string, errOut io.Writer) (snapshot string, snapID *store.BackupSnapshot, wouldBackup bool, err error) {
	if err := store.BackupUnsupported(s); err != nil {
		return "", nil, false, err
	}
	id := backupIdentity(s, app)
	lister, ok := s.(store.Lister)
	var hash string
	var count int
	hashErr := errors.New("store cannot be listed")
	if ok {
		hash, count, hashErr = store.StoreContentHash(lister, id)
	}
	if hashErr == nil {
		latest, match, err := store.LatestBackupMatches(s, id, hash)
		if err != nil {
			return "", nil, false, backupCheckError(id.Type, err)
		}
		if match && verifyRequested() && !store.DryRun() {
			// The content hash covers certificates and trust state, not
			// every stored byte (comments and other retained text in a
			// bundle, for example). A verification run may roll back to
			// this backup, so it takes a fresh copy and rolls back to
			// exactly the bytes the store had.
			match = false
		}
		if match {
			// By default nothing is printed when the existing backup is
			// reused. The sentence is kept behind -v.
			if store.Verbose() {
				fmt.Fprintf(errOut, "Backup up to date, %s store unchanged since %s\n", id.Type, latest)
			}
			return latest, nil, false, nil
		}
	} else {
		fmt.Fprintf(errOut, "WARNING: can't hash the %s store, taking a backup: %v\n", id.Type, hashErr)
	}
	if store.DryRun() {
		fmt.Fprintf(errOut, "dry-run: would back up the %s store first\n", id.Type)
		return "", nil, true, nil
	}
	// Only a verification run pins the snapshot and compares its identity,
	// so only then is the identity captured while the backup is published.
	var created string
	var captured *store.BackupSnapshot
	var capturedErr error
	if verifyRequested() {
		created, captured, capturedErr, err = store.BackupWithPathAndSnapshot(s)
	} else {
		created, err = store.BackupWithPath(s)
	}
	if err != nil {
		return "", nil, false, err
	}
	if hashErr == nil {
		if err := stampBackup(errOut, lister, id, created, hash, count); err != nil {
			// The backup was written, but it does not hold the state the
			// store had before the copy, so it is not a recovery point for
			// the change allowlist is about to make.
			return "", nil, false, err
		}
	}
	if created == "" {
		if latest, err := s.GetLatestBackup(); err == nil {
			created = strings.TrimSpace(latest)
		}
	}
	if created != "" {
		// By default only the backup path is printed, as for a plain
		// backup. The sentence is kept behind -v.
		if store.Verbose() {
			fmt.Fprintf(errOut, "Backup written to %s\n", created)
		} else {
			fmt.Fprintln(errOut, created)
		}
	}
	if !verifyRequested() {
		// Only a verification run pins the snapshot and compares its
		// identity, so other runs do not depend on identifying it.
		return created, nil, false, nil
	}
	// Identify the snapshot now, so the pin can refuse a different backup
	// that took the same name before the pin. A backup that cannot be
	// identified is an error: pinning it without an identity would skip
	// the replacement check.
	// A store that captured the identity while it published the backup
	// (Java) is trusted over a later lookup by path.
	snapID, err = captured, capturedErr
	if captured == nil && capturedErr == nil {
		snapID, err = store.BackupSnapshotID(created)
	}
	if err != nil {
		return "", nil, false, err
	}
	if created != "" && snapID == nil {
		return "", nil, false, fmt.Errorf("identify backup %s for rollback: no snapshot identity", created)
	}
	return created, snapID, false, nil
}

// printBackupSuccess prints the dry-run notice, or the backup path: the one
// Backup reported, else GetLatestBackup. With -v it prints the success phrase
// plus that path. A backup that already succeeded still prints the phrase
// under -v when that path cannot be resolved.
func printBackupSuccess(s store.Saver, created string) {
	if store.DryRun() {
		fmt.Println("dry-run: no changes made")
		return
	}
	path := created
	if path == "" {
		latest, err := s.GetLatestBackup()
		if err == nil {
			path = strings.TrimSpace(latest)
		}
	}
	// By default only the backup path is printed. The sentence is kept
	// behind -v.
	if !store.Verbose() {
		if path != "" {
			fmt.Println(path)
		}
		return
	}
	if path == "" {
		fmt.Println(backupSuccessPrefix)
		return
	}
	fmt.Printf("%s: %s\n", backupSuccessPrefix, path)
}
