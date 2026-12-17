// Copyright 2026 Adam Shannon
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

package store

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/adamdecaf/trustprune/pkg/certutil"
)

const (
	// BackupDirPrefix starts every backup directory name trustprune creates:
	// trustprune-backup-YYYYMMDDTHHMMSSZ, with -2, -3, ... on a same-second
	// collision.
	BackupDirPrefix = "trustprune-backup-"

	// BackupManifestName is the manifest written inside a backup directory.
	BackupManifestName = "trustprune-backup.json"

	// backupManifestSidecarSuffix is appended to a file backup (Java .bck)
	// to name its manifest, which sits next to it.
	backupManifestSidecarSuffix = "." + BackupManifestName

	// BackupManifestVersion is the manifest schema version.
	BackupManifestVersion = 1

	// contentHashVersion prefixes every content hash.
	contentHashVersion = "v1"

	backupDirTimeLayout = "20060102T150405Z"

	// maxBackupNameSeq bounds the same-second collision suffix.
	maxBackupNameSeq = 999
)

// ToolVersion is recorded in backup manifests. main sets it.
var ToolVersion = "dev"

// backupNow is the clock for backup names and manifests. Tests swap it.
var backupNow = time.Now

// backupCall serializes Backup calls made through BackupWithPath and holds
// the path the running call created. Backup calls are serialized because the
// path is recorded by the backup helpers, not returned through Saver.Backup.
var backupCall struct {
	mu      sync.Mutex
	created *string
}

// recordBackupPath notes the backup the running Backup call just created.
// Outside BackupWithPath it does nothing.
func recordBackupPath(p string) {
	if backupCall.created != nil {
		*backupCall.created = p
	}
}

// BackupWithPath runs s.Backup and returns the backup directory (or Java
// .bck file) that this call created, or "" when it created none (dry-run, a
// store that cannot report it, or a failed call). Each call gets its own
// path, so overlapping calls in one process never see each other's backup.
// The manifest is written to exactly this path, never to a later lookup.
func BackupWithPath(s Saver) (created string, err error) {
	backupCall.mu.Lock()
	defer backupCall.mu.Unlock()
	backupCall.created = &created
	defer func() { backupCall.created = nil }()
	err = s.Backup()
	if err != nil {
		return "", err
	}
	if afterBackupHook != nil && created != "" {
		afterBackupHook(created)
	}
	return created, nil
}

// afterBackupHook runs after a Backup made through BackupWithPath created a
// backup. Tests use it to stand in for a store that changed during the copy.
var afterBackupHook func(created string)

// SetAfterBackupHook sets a function run with the created path after each
// backup made through BackupWithPath. Pass nil to clear it. Intended for
// tests.
func SetAfterBackupHook(fn func(created string)) {
	afterBackupHook = fn
}

// backupDirName returns the backup directory name for t and seq. seq 1 has no
// suffix, seq 2 and later add "-<seq>".
func backupDirName(t time.Time, seq int) string {
	name := BackupDirPrefix + t.UTC().Format(backupDirTimeLayout)
	if seq > 1 {
		name += "-" + strconv.Itoa(seq)
	}
	return name
}

// parseBackupDirName parses trustprune-backup-YYYYMMDDTHHMMSSZ[-N]. seq is 1
// when there is no suffix. A suffix must be 2 or more with no leading zero.
func parseBackupDirName(name string) (t time.Time, seq int, ok bool) {
	rest, found := strings.CutPrefix(name, BackupDirPrefix)
	if !found || len(rest) < len(backupDirTimeLayout) {
		return time.Time{}, 0, false
	}
	ts, suffix := rest[:len(backupDirTimeLayout)], rest[len(backupDirTimeLayout):]
	t, err := time.Parse(backupDirTimeLayout, ts)
	if err != nil {
		return time.Time{}, 0, false
	}
	if suffix == "" {
		return t, 1, true
	}
	digits, found := strings.CutPrefix(suffix, "-")
	if !found || digits == "" || digits[0] == '0' {
		return time.Time{}, 0, false
	}
	n, err := strconv.Atoi(digits)
	if err != nil || n < 2 || strconv.Itoa(n) != digits {
		return time.Time{}, 0, false
	}
	return t, n, true
}

// highestBackupSeq returns the highest collision suffix among backup names in
// parent for the same UTC second as t (1 for an unsuffixed name), or 0 when
// there is none. An unreadable parent returns 0; Mkdir reports the real error.
func highestBackupSeq(parent string, t time.Time) int {
	ents, err := os.ReadDir(parent)
	if err != nil {
		return 0
	}
	want := t.UTC().Truncate(time.Second)
	high := 0
	for _, e := range ents {
		bt, seq, ok := parseBackupDirName(e.Name())
		if ok && bt.Equal(want) && seq > high {
			high = seq
		}
	}
	return high
}

// backupNameKey is an ordering key for backup basenames: the parsed unix
// second times 1000 plus the collision sequence. Legacy names (bare digits,
// cert8.db-<ts>, <name>-<ts>.bck) have sequence 0, so a new-style backup
// taken in the same second sorts after them and -10 sorts after -2.
func backupNameKey(name string) (int64, bool) {
	if t, seq, ok := parseBackupDirName(name); ok {
		return t.Unix()*1000 + int64(seq), true
	}
	ts, ok := backupBasenameUnix(name)
	if !ok {
		return 0, false
	}
	key := ts * 1000
	if strings.HasSuffix(name, ".bck") {
		// Java same-second collisions add a counter, and Java restore
		// treats the higher counter as newer.
		if n := javaBackupCounter(name, strconv.FormatInt(ts, 10)); n > 0 && n < 1000 {
			key += int64(n)
		}
	}
	return key, true
}

// BackupManifest describes one backup. It is written as JSON to
// trustprune-backup.json inside a backup directory, or next to a file backup
// as <file>.trustprune-backup.json.
type BackupManifest struct {
	ManifestVersion int       `json:"manifest_version"`
	ToolVersion     string    `json:"tool_version"`
	Created         time.Time `json:"created"`
	StoreType       string    `json:"store_type"`
	StorePath       string    `json:"store_path"`
	ContentHash     string    `json:"content_hash"`
	CertCount       int       `json:"cert_count"`
}

// valid reports whether m is a manifest this version understands.
func (m BackupManifest) valid() bool {
	return m.ManifestVersion == BackupManifestVersion &&
		m.StoreType != "" &&
		!m.Created.IsZero() &&
		strings.HasPrefix(m.ContentHash, contentHashVersion+":")
}

// BackupIdentity names one store for backup matching: its type (the app name,
// or the OS name for the platform store) and its canonical path.
type BackupIdentity struct {
	Type string
	Path string
}

// matches reports whether m was written for id.
// Both paths are compared by pathKey, so a manifest written with another
// spelling of the store path (symlinked parent, Windows short name or case)
// still names the same store.
func (id BackupIdentity) matches(m BackupManifest) bool {
	return m.valid() && m.StoreType == id.Type && samePath(m.StorePath, id.Path)
}

// NewBackupIdentity lower-cases storeType and canonicalizes storePath.
func NewBackupIdentity(storeType, storePath string) BackupIdentity {
	return BackupIdentity{
		Type: strings.ToLower(strings.TrimSpace(storeType)),
		Path: CanonicalStorePath(storePath),
	}
}

// CanonicalStorePath returns an absolute, cleaned path with symlinks resolved
// when it can. Values that are not filesystem paths (Windows Cert:\ stores,
// descriptive Info paths) and empty values are returned trimmed.
func CanonicalStorePath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" || strings.HasPrefix(p, `Cert:\`) {
		return p
	}
	if !filepath.IsAbs(p) {
		if _, err := os.Lstat(p); err != nil { //nolint:gosec // only checks whether a user-supplied store path exists
			return p
		}
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return filepath.Clean(p)
	}
	return resolveExisting(abs)
}

// resolveExisting resolves symlinks in abs, which must be absolute and
// cleaned. When abs does not exist (a store that was removed, a backup
// directory not created yet), the deepest existing ancestor is resolved and
// the missing remainder appended, so a path and the same path spelled
// through a symlinked parent still agree. If nothing resolves, abs is
// returned unchanged.
func resolveExisting(abs string) string {
	rest := ""
	cur := abs
	for {
		if real, err := filepath.EvalSymlinks(cur); err == nil {
			if rest == "" {
				return real
			}
			return filepath.Join(real, rest)
		}
		dir, base := filepath.Split(cur)
		dir = filepath.Clean(dir)
		if dir == cur || base == "" {
			return abs
		}
		rest = filepath.Join(base, rest)
		cur = dir
	}
}

// pathKey returns a key that is equal for two spellings of the same path:
// absolute, symlinks resolved (through the deepest existing ancestor), and on
// Windows 8.3 short names expanded and case folded. It is only for
// comparison; stored and printed paths keep their own spelling.
func pathKey(p string) string {
	p = strings.TrimSpace(p)
	if p == "" || strings.HasPrefix(p, `Cert:\`) {
		return p
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		abs = filepath.Clean(p)
	}
	return platformPathKey(resolveExisting(abs))
}

// samePath reports whether a and b name the same path.
func samePath(a, b string) bool {
	return pathKey(a) == pathKey(b)
}

// keyWithin reports whether key a is key b or inside it, where both are
// pathKeys.
func keyWithin(a, b string) bool {
	sep := string(filepath.Separator)
	return a == b || strings.HasPrefix(a, strings.TrimSuffix(b, sep)+sep)
}

// backupTrustEntry is one certificate in a store and its trust state.
type backupTrustEntry struct {
	fingerprint string
	state       string
	// uncounted entries (non-certificate files, links, and copies of files
	// already counted another way) change the hash but not CertCount.
	uncounted bool
}

// backupTrustLister is implemented by stores that keep per-certificate trust
// state (NSS trust flags, macOS trust settings). Other stores are hashed from
// List(Trusted) with state "trusted".
type backupTrustLister interface {
	backupTrustEntries() ([]backupTrustEntry, error)
}

// StoreContentHash returns the versioned content hash of s for id and the
// number of certificates it covers.
func StoreContentHash(s Lister, id BackupIdentity) (string, int, error) {
	var entries []backupTrustEntry
	if tl, ok := s.(backupTrustLister); ok {
		got, err := tl.backupTrustEntries()
		if err != nil {
			return "", 0, err
		}
		entries = got
	} else {
		certs, err := s.List(&ListOptions{Trusted: true})
		if err != nil {
			return "", 0, err
		}
		for i := range certs {
			if certs[i] == nil {
				continue
			}
			entries = append(entries, backupTrustEntry{
				fingerprint: certutil.GetHexSHA256Fingerprint(*certs[i]),
				state:       "trusted",
			})
		}
	}
	h, n := hashEntries(id, entries)
	return h, n, nil
}

// hashEntries returns the content hash of entries for id and the number of
// counted certificates.
func hashEntries(id BackupIdentity, entries []backupTrustEntry) (string, int) {
	count := 0
	for _, e := range entries {
		if !e.uncounted {
			count++
		}
	}
	return contentHash(id, entries), count
}

// Entry states for backed-up files that hold no certificate.
const (
	stateFile = "file"
	stateLink = "link"
)

// markUncounted sets uncounted on every entry and returns entries.
func markUncounted(entries []backupTrustEntry) []backupTrustEntry {
	for i := range entries {
		entries[i].uncounted = true
	}
	return entries
}

// treeTrustEntries hashes the files under dir the way a backup copies them.
// Every regular file is one uncounted "file" entry keyed by the SHA-256 of
// label, its path relative to dir, and its complete bytes, so renaming a
// file, moving it between subdirectories (or, with label, between managed
// directories), or changing any byte changes the hash. On top of that, each
// certificate in a file is a counted entry with the state stateFor returns
// for that file. With followLinks a symlink is read through (the backup
// copies the target's bytes); without it the link itself is an entry keyed
// by its relative path and target (the backup copies the link). A missing
// dir is an error unless missingOK.
func treeTrustEntries(dir, label string, followLinks, missingOK bool, stateFor func(path string) string) ([]backupTrustEntry, error) {
	if _, err := os.Stat(dir); err != nil {
		if missingOK && errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	keyed := func(kind, rel string, data []byte) string {
		h := sha256.New()
		fmt.Fprintf(h, "%s\x00%s\x00%s\x00", kind, label, rel)
		h.Write(data)
		return hex.EncodeToString(h.Sum(nil))
	}
	var out []backupTrustEntry
	visited := map[string]struct{}{}
	var walk func(d string) error
	walk = func(d string) error {
		real, err := filepath.EvalSymlinks(d)
		if err != nil {
			return err
		}
		if _, ok := visited[real]; ok {
			return nil
		}
		visited[real] = struct{}{}
		ents, err := os.ReadDir(d)
		if err != nil {
			return err
		}
		for _, e := range ents {
			p := filepath.Join(d, e.Name())
			rel, err := filepath.Rel(dir, p)
			if err != nil {
				return err
			}
			rel = filepath.ToSlash(rel)
			if e.Type()&os.ModeSymlink != 0 && !followLinks {
				target, err := os.Readlink(p)
				if err != nil {
					return err
				}
				out = append(out, backupTrustEntry{fingerprint: keyed(stateLink, rel, []byte(target)), state: stateLink, uncounted: true})
				continue
			}
			st, err := os.Stat(p)
			if err != nil {
				return err
			}
			if st.IsDir() {
				if err := walk(p); err != nil {
					return err
				}
				continue
			}
			if !st.Mode().IsRegular() {
				continue
			}
			data, err := os.ReadFile(p) //nolint:gosec // a file inside the store directory being backed up
			if err != nil {
				return err
			}
			out = append(out, backupTrustEntry{fingerprint: keyed(stateFile, rel, data), state: stateFile, uncounted: true})
			certs, _ := certutil.Decode(data)
			state := ""
			for _, c := range certs {
				if c == nil {
					continue
				}
				if state == "" {
					state = stateFor(p)
				}
				out = append(out, backupTrustEntry{fingerprint: certutil.GetHexSHA256Fingerprint(*c), state: state})
			}
		}
		return nil
	}
	if err := walk(dir); err != nil {
		return nil, err
	}
	return out, nil
}

// contentHash is "v1:" plus the hex SHA-256 of a canonical text: the store
// type and path, then one "<sha256> <state>" line per certificate, sorted, with
// duplicates kept. Labels and nicknames are not part of it.
func contentHash(id BackupIdentity, entries []backupTrustEntry) string {
	lines := make([]string, 0, len(entries))
	for _, e := range entries {
		lines = append(lines, strings.ToLower(e.fingerprint)+" "+e.state)
	}
	sort.Strings(lines)
	h := sha256.New()
	fmt.Fprintf(h, "trustprune backup content %s\ntype %q\npath %q\ncount %d\n", contentHashVersion, id.Type, id.Path, len(lines))
	for _, l := range lines {
		fmt.Fprintf(h, "%s\n", l)
	}
	return contentHashVersion + ":" + hex.EncodeToString(h.Sum(nil))
}

// backupManifestPath is the manifest location for a backup directory or file.
func backupManifestPath(backup string) (string, error) {
	st, err := os.Stat(backup) //nolint:gosec // a trustprune backup path reported by the store
	if err != nil {
		return "", err
	}
	if st.IsDir() {
		return filepath.Join(backup, BackupManifestName), nil
	}
	return backup + backupManifestSidecarSuffix, nil
}

// isBackupManifestName reports names that are backup manifests, not backups.
func isBackupManifestName(name string) bool {
	return name == BackupManifestName || strings.HasSuffix(name, backupManifestSidecarSuffix)
}

// WriteBackupManifest writes m for backup (a directory or a file). The
// manifest is written to a new, uniquely named temp file created exclusively
// in the same directory and renamed into place. The backup may be a copy of
// a store the operator does not control, so no fixed temp name is opened:
// a copied symlink there is never followed, and rename replaces a link at
// the manifest name itself instead of writing through it.
func WriteBackupManifest(backup string, m BackupManifest) error {
	path, err := backupManifestPath(backup)
	if err != nil {
		return err
	}
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	f, err := os.CreateTemp(filepath.Dir(path), ".trustprune-manifest-*.tmp")
	if err != nil {
		return fmt.Errorf("write backup manifest %s: %w", path, err)
	}
	tmp := f.Name()
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("write backup manifest %s: %w", path, err)
	}
	return nil
}

// BackupManifestNameTaken reports whether something already exists at the
// manifest location of backup. In a backup just created, that can only be a
// file copied from the store, which is store data and must be kept.
func BackupManifestNameTaken(backup string) (bool, error) {
	path, err := backupManifestPath(backup)
	if err != nil {
		return false, err
	}
	if _, err := os.Lstat(path); err != nil { //nolint:gosec // path is the manifest location of a trustprune backup
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

// RemoveBackupManifest removes the manifest name inside or next to backup
// (without following a symlink there). A store copied into a backup can carry
// a file with that name; it must not be read as trustprune's manifest when
// no manifest is written for the copy.
func RemoveBackupManifest(backup string) error {
	path, err := backupManifestPath(backup)
	if err != nil {
		return err
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// ReadBackupManifest reads the manifest for backup. A missing or invalid
// manifest is an error.
func ReadBackupManifest(backup string) (BackupManifest, error) {
	var m BackupManifest
	path, err := backupManifestPath(backup)
	if err != nil {
		return m, err
	}
	// Only a regular file is a manifest. A symlink at the manifest name
	// came from a copied store, not from WriteBackupManifest.
	if st, err := os.Lstat(path); err != nil {
		return m, err
	} else if !st.Mode().IsRegular() {
		return m, fmt.Errorf("backup manifest %s is not a regular file", path)
	}
	data, err := os.ReadFile(path) //nolint:gosec // path is a trustprune backup manifest
	if err != nil {
		return m, err
	}
	if err := json.Unmarshal(data, &m); err != nil {
		return m, fmt.Errorf("read backup manifest %s: %w", path, err)
	}
	if !m.valid() {
		return m, fmt.Errorf("backup manifest %s is not a version %d manifest", path, BackupManifestVersion)
	}
	return m, nil
}

// NewBackupManifest fills a manifest for id with hash and count.
func NewBackupManifest(id BackupIdentity, hash string, count int) BackupManifest {
	return BackupManifest{
		ManifestVersion: BackupManifestVersion,
		ToolVersion:     ToolVersion,
		Created:         backupNow().UTC().Truncate(time.Second),
		StoreType:       id.Type,
		StorePath:       id.Path,
		ContentHash:     hash,
		CertCount:       count,
	}
}

// backupEntry is one backup found next to a store's newest backup.
type backupEntry struct {
	path     string
	key      int64
	file     bool
	manifest *BackupManifest
	// info is the backup as it was when scanned. Retention removes a backup
	// only while the path still names this same file.
	info os.FileInfo
}

// scanBackups lists the backups in the directory that holds s's newest
// backup: trustprune-backup-* and legacy timestamp directories, and Java .bck
// files. Symlinks, sidecars, and names that do not parse are skipped. The
// directory is resolved through symlinks first, so every returned path, and
// latest, is in the same resolved form as a canonical store path. Entries are
// ordered newest first by name. With no backup, parent is "".
func scanBackups(s Saver) (parent, latest string, entries []backupEntry, err error) {
	latest, err = s.GetLatestBackup()
	if errors.Is(err, ErrNoBackupFound) {
		return "", "", nil, nil
	}
	if err != nil {
		return "", "", nil, err
	}
	latest = strings.TrimSpace(latest)
	if latest == "" {
		return "", "", nil, nil
	}
	if abs, aerr := filepath.Abs(latest); aerr == nil {
		latest = abs
	}
	parent = filepath.Dir(latest)
	// Entries keep the spelling of the path GetLatestBackup reported.
	// Comparisons resolve both sides with pathKey instead.
	ents, err := os.ReadDir(parent)
	if err != nil {
		return "", "", nil, err
	}
	for _, ent := range ents {
		name := ent.Name()
		if isBackupSourceSidecar(name) {
			continue
		}
		var isFile bool
		switch {
		case ent.Type().IsDir():
		case ent.Type().IsRegular() && strings.HasSuffix(name, ".bck"):
			isFile = true
		default:
			continue
		}
		key, ok := backupNameKey(name)
		if !ok {
			continue
		}
		e := backupEntry{path: filepath.Join(parent, name), key: key, file: isFile}
		if fi, ierr := ent.Info(); ierr == nil {
			e.info = fi
		}
		if m, merr := ReadBackupManifest(e.path); merr == nil {
			e.manifest = &m
		}
		entries = append(entries, e)
	}
	sort.SliceStable(entries, func(i, j int) bool { return entries[i].key > entries[j].key })
	return parent, latest, entries, nil
}

// foreign reports whether e is known to belong to a different store than id:
// its manifest names another store, or it has no manifest and its source
// record (NSS profile, certifi bundle, Java keystore) names another path.
func (e backupEntry) foreign(id BackupIdentity) bool {
	if e.manifest != nil {
		return !id.matches(*e.manifest)
	}
	return sourceRecordDisagrees(e.path, id.Path)
}

// owned reports whether e is a backup of id that --keep may count and remove:
// its manifest names id and its source record, when there is one, agrees.
func (e backupEntry) owned(id BackupIdentity) bool {
	return e.manifest != nil && id.matches(*e.manifest) && !sourceRecordDisagrees(e.path, id.Path)
}

// sourceRecordDisagrees reports whether backup has a source record that names
// a store other than storePath. No record, or no store path, never disagrees.
func sourceRecordDisagrees(backup, storePath string) bool {
	if storePath == "" {
		return false
	}
	recorded, err := readNSSBackupSource(backup)
	if err != nil || recorded == "" {
		return false
	}
	return !samePath(recorded, storePath)
}

// LatestBackupMatches reports whether the newest backup of the store id names
// has a manifest for id with hash. Backups known to belong to another store
// (another NSS profile, another certifi bundle) are passed over, so
// alternating between two stores of one app does not defeat the check. The
// newest remaining backup decides: one without a manifest never matches, so
// an older matching backup is not reused past a newer unknown one. latest is
// the backup that decided ("" when there is none).
func LatestBackupMatches(s Saver, id BackupIdentity, hash string) (latest string, match bool, err error) {
	_, _, entries, err := scanBackups(s)
	if err != nil {
		return "", false, err
	}
	for _, e := range entries {
		if e.foreign(id) {
			continue
		}
		// The same rule as --keep: a manifest for id counts only when the
		// source record, if any, agrees. A manifest naming id on a copy
		// whose record names another store is a conflict, so the backup
		// decides with no match, like one of unknown origin.
		return e.path, e.owned(id) && e.manifest.ContentHash == hash, nil
	}
	return "", false, nil
}

// PruneOptions adjust PruneBackupsOpts.
type PruneOptions struct {
	// DryRun lists what would be removed and deletes nothing.
	DryRun bool
	// NewBackupPending previews a run that is about to create a new
	// manifest-backed backup (a dry run that is not skipped). That backup
	// counts toward keep and becomes the newest, so the current newest is no
	// longer protected.
	NewBackupPending bool
	// Created is the backup this run just created, if any. It always
	// counts as the newest and is never removed, whatever the clock said
	// when it was named: a clock that went backward must not make --keep
	// delete the backup it was asked to keep. NewBackupPending previews
	// the same placement for a dry run.
	Created string
}

// PruneBackups is PruneBackupsOpts with only DryRun set.
func PruneBackups(s Saver, id BackupIdentity, keep int, dryRun bool) ([]string, error) {
	return PruneBackupsOpts(s, id, keep, PruneOptions{DryRun: dryRun})
}

// PruneBackupsOpts removes all but the newest keep backups of the store s
// identifies as id. Only trustprune-backup-* directories (and Java .bck
// files) in the same directory as the newest backup, whose manifest names id
// and whose source record (if any) agrees, are candidates. The newest
// backup, anything without a matching manifest, and anything at or around
// the live store path are never removed. It returns the paths removed (or
// that would be).
func PruneBackupsOpts(s Saver, id BackupIdentity, keep int, opts PruneOptions) ([]string, error) {
	if keep < 1 {
		return nil, fmt.Errorf("--keep must be 1 or more, got %d", keep)
	}
	parent, latest, entries, err := scanBackups(s)
	if err != nil || parent == "" {
		return nil, err
	}
	var cands []backupEntry
	for _, e := range entries {
		name := filepath.Base(e.path)
		if !e.file && !strings.HasPrefix(name, BackupDirPrefix) {
			continue
		}
		if !e.owned(id) || overlapsStore(e.path, id.Path) {
			continue
		}
		cands = append(cands, e)
	}
	sort.SliceStable(cands, func(i, j int) bool {
		ci, cj := cands[i].manifest.Created, cands[j].manifest.Created
		if !ci.Equal(cj) {
			return ci.After(cj)
		}
		return cands[i].key > cands[j].key
	})
	if opts.Created != "" {
		for i, c := range cands {
			if samePath(c.path, opts.Created) {
				cands = append(append([]backupEntry{c}, cands[:i]...), cands[i+1:]...)
				break
			}
		}
	}
	retain := keep
	if opts.NewBackupPending {
		retain = keep - 1
	}
	var removed []string
	for i, c := range cands {
		// The newest backup by name is protected unless this run made (or
		// would make) a backup, which then takes that place.
		protectLatest := !opts.NewBackupPending && opts.Created == ""
		if i < retain || (protectLatest && samePath(c.path, latest)) {
			continue
		}
		if opts.Created != "" && samePath(c.path, opts.Created) {
			continue
		}
		if !opts.DryRun {
			if err := removeBackup(c, id); err != nil {
				return removed, err
			}
		}
		removed = append(removed, c.path)
	}
	if !opts.DryRun {
		if err := removeOrphanSidecars(parent, id); err != nil {
			return removed, err
		}
	}
	return removed, nil
}

// overlapsStore reports whether backup is the live store path, inside it, or
// contains it.
func overlapsStore(backup, storePath string) bool {
	if storePath == "" || !filepath.IsAbs(storePath) {
		return false
	}
	b, sp := pathKey(backup), pathKey(storePath)
	return keyWithin(b, sp) || keyWithin(sp, b)
}

// removeBackup deletes one backup. A Java .bck is removed before its
// sidecars, so an interrupted removal can leave only sidecars (which no
// restore reads), never a .bck whose origin record is gone.
func removeBackup(c backupEntry, id BackupIdentity) error {
	if !c.file {
		if !sameBackupAsScanned(c) {
			return nil
		}
		return os.RemoveAll(c.path)
	}
	// Hold the cleanup lock from before the payload is removed until its
	// sidecars are gone, and check under it that the path still names the
	// backup that was scanned. Another retention run may have removed it
	// and a new backup may have taken the name since.
	unlock, err := lockJavaCleanup(filepath.Dir(c.path))
	if err != nil {
		return err
	}
	defer unlock()
	if !sameBackupAsScanned(c) || !c.owned(id) {
		return nil
	}
	if err := os.Remove(c.path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return removeFileSidecars(c.path, id)
}

// sameBackupAsScanned reports whether the backup at c.path is still the one
// that was scanned: same file (device and inode), or for a Java .bck also
// the same size and modification time, because a freed inode can be reused
// at once. A backup that is gone counts as the same, so its leftover
// sidecars are still cleaned.
func sameBackupAsScanned(c backupEntry) bool {
	now, err := os.Lstat(c.path)
	if errors.Is(err, os.ErrNotExist) {
		return true
	}
	if err != nil || c.info == nil {
		return false
	}
	if !os.SameFile(c.info, now) {
		return false
	}
	if c.file {
		return c.info.Size() == now.Size() && c.info.ModTime().Equal(now.ModTime())
	}
	return true
}

// Removal markers for a Java backup name. A cleanup creates
// "<bck>.trustprune-removing" exclusively before it removes that backup's
// sidecars; a cleanup that finds a marker left by a crashed run renames it to
// "<bck>.trustprune-recovering" to take it over. While either exists the
// name is taken (javaBackupNameTaken), so the sidecars a cleanup removes are
// never a successor's.
const (
	javaRemovingSuffix   = ".trustprune-removing"
	javaRecoveringSuffix = ".trustprune-recovering"
)

// javaRemovalStaleAfter is how old a removal marker must be before another
// run treats its cleanup as crashed. A live cleanup holds it for
// milliseconds.
const javaRemovalStaleAfter = time.Hour

// javaBackupNameTaken reports whether any file for the Java backup name bck
// exists: the .bck, its .source record, its manifest sidecar, or a removal
// marker. A new backup never reuses such a name.
func javaBackupNameTaken(bck string) bool {
	for _, p := range []string{bck, bck + nssBackupSourceSuffix, bck + backupManifestSidecarSuffix, bck + javaRemovingSuffix, bck + javaRecoveringSuffix} {
		if _, err := os.Lstat(p); err == nil || !errors.Is(err, os.ErrNotExist) {
			return true
		}
	}
	return false
}

// removeFileSidecars removes the sidecars of the Java backup bck once the
// .bck is gone and its manifest names id. Only the run that creates the
// removal marker (O_EXCL) acts; it removes the .source record, then the
// manifest, then the marker, so a later run can finish an interrupted
// removal. A marker older than javaRemovalStaleAfter is taken over by
// recoverStaleRemoval.
func removeFileSidecars(bck string, id BackupIdentity) error {
	unlock, err := lockJavaCleanup(filepath.Dir(bck))
	if err != nil {
		return err
	}
	defer unlock()
	if _, err := os.Lstat(bck); err == nil {
		return nil
	}
	if !sidecarNames(bck+backupManifestSidecarSuffix, id) {
		return nil
	}
	marker := bck + javaRemovingSuffix
	f, err := os.OpenFile(marker, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return recoverStaleRemoval(bck)
		}
		return err
	}
	_ = f.Close()
	if _, err := os.Lstat(bck); err == nil {
		return os.Remove(marker) // a .bck appeared; not ours to clean
	}
	return finishSidecarRemoval(bck, marker)
}

// recoverStaleRemoval finishes the removal a crashed run started for bck,
// if its marker is stale. Renaming the marker is atomic, so one run wins.
func recoverStaleRemoval(bck string) error {
	// The lock is held for the whole removal, so a marker whose cleanup is
	// still running in another process cannot be recovered, however old it
	// looks after a pause or a clock change.
	unlock, err := lockJavaCleanup(filepath.Dir(bck))
	if err != nil {
		return err
	}
	defer unlock()
	marker := bck + javaRemovingSuffix
	st, err := os.Lstat(marker)
	if err != nil || time.Since(st.ModTime()) < javaRemovalStaleAfter {
		return nil
	}
	if _, err := os.Lstat(bck); err == nil {
		return nil
	}
	recovering := bck + javaRecoveringSuffix
	if _, err := os.Lstat(recovering); err == nil {
		return nil
	}
	if err := os.Rename(marker, recovering); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	return finishSidecarRemoval(bck, recovering)
}

func finishSidecarRemoval(bck, marker string) error {
	for _, p := range []string{bck + nssBackupSourceSuffix, bck + backupManifestSidecarSuffix, marker} {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

// sidecarNames reports whether the manifest file at path is a regular file
// whose manifest names id.
func sidecarNames(path string, id BackupIdentity) bool {
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() {
		return false
	}
	data, err := os.ReadFile(path) //nolint:gosec // a trustprune manifest sidecar in the backup directory
	if err != nil {
		return false
	}
	var m BackupManifest
	return json.Unmarshal(data, &m) == nil && id.matches(m)
}

// removeOrphanSidecars finishes interrupted Java removals: a manifest sidecar
// for id whose .bck is gone is cleaned up, and a stale removal marker whose
// .bck is gone is taken over and finished.
func removeOrphanSidecars(parent string, id BackupIdentity) error {
	ents, err := os.ReadDir(parent)
	if err != nil {
		return err
	}
	for _, ent := range ents {
		name := ent.Name()
		if bck, ok := strings.CutSuffix(name, javaRemovingSuffix); ok && strings.HasSuffix(bck, ".bck") {
			if err := recoverStaleRemoval(filepath.Join(parent, bck)); err != nil {
				return err
			}
			continue
		}
		bck, ok := strings.CutSuffix(name, backupManifestSidecarSuffix)
		if !ok || !strings.HasSuffix(bck, ".bck") || !ent.Type().IsRegular() {
			continue
		}
		if err := removeFileSidecars(filepath.Join(parent, bck), id); err != nil {
			return err
		}
	}
	return nil
}

// dropBackupManifest removes a manifest copied into a restore staging dir so
// it never lands in a live store.
func dropBackupManifest(dir string) error {
	err := os.Remove(filepath.Join(dir, BackupManifestName))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
