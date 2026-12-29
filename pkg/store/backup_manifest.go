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
	"crypto/rand"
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
	"github.com/adamdecaf/trustprune/pkg/file"
)

const (
	// BackupDirPrefix starts every backup directory name trustprune creates:
	// trustprune-backup-YYYYMMDDTHHMMSSZ, with -2, -3, ... on a same-second
	// collision.
	BackupDirPrefix = "trustprune-backup-"

	// BackupManifestName ends the name of every backup manifest. Manifests
	// are never stored inside a backup: a directory backup's manifest is
	// ".<dir>.trustprune-backup.json" next to it, and a file backup's (Java
	// .bck) is "<file>.trustprune-backup.json" next to it. A file with this
	// name inside a mirrored directory is store data and is backed up and
	// restored like any other file.
	BackupManifestName = "trustprune-backup.json"

	// backupManifestSidecarSuffix ends every manifest file name.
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
	// snapshot and snapshotErr, when set, receive the identity a store
	// captured for the backup it created, before it released the lock that
	// keeps the backup name from being reused.
	snapshot    **BackupSnapshot
	snapshotErr *error
}

// recordBackupPath notes the backup the running Backup call just created.
// Outside BackupWithPath it does nothing.
func recordBackupPath(p string) {
	if backupCall.created != nil {
		*backupCall.created = p
	}
}

// recordingBackupSnapshot reports whether the running Backup call wants the
// identity of the backup it creates. It is false for BackupWithPath, so a
// store can skip reading and hashing the backup when nothing will compare
// its identity. It is called from Backup while backupWithPath holds
// backupCall.mu.
func recordingBackupSnapshot() bool {
	return backupCall.snapshot != nil
}

// recordBackupSnapshot notes the identity of the backup the running Backup
// call just created. Outside BackupWithPathAndSnapshot it does nothing.
func recordBackupSnapshot(id *BackupSnapshot, err error) {
	if backupCall.snapshot != nil {
		*backupCall.snapshot = id
		*backupCall.snapshotErr = err
	}
}

// BackupWithPath runs s.Backup and returns the backup directory (or Java
// .bck file) that this call created, or "" when it created none (dry-run, a
// store that cannot report it, or a failed call). Each call gets its own
// path, so overlapping calls in one process never see each other's backup.
// The manifest is written to exactly this path, never to a later lookup.
func BackupWithPath(s Saver) (created string, err error) {
	created, _, _, err = backupWithPath(s, false)
	return created, err
}

// BackupWithPathAndSnapshot is BackupWithPath and also returns the snapshot
// identity a store captured for the backup it created, or nil when the store
// did not capture one. Java captures it while holding the cleanup lock that
// keeps the new backup name from being pruned and reused.
func BackupWithPathAndSnapshot(s Saver) (created string, snap *BackupSnapshot, snapErr error, err error) {
	return backupWithPath(s, true)
}

func backupWithPath(s Saver, capture bool) (created string, snap *BackupSnapshot, snapErr error, err error) {
	backupCall.mu.Lock()
	defer backupCall.mu.Unlock()
	backupCall.created = &created
	defer func() { backupCall.created = nil }()
	if capture {
		backupCall.snapshot = &snap
		backupCall.snapshotErr = &snapErr
		defer func() {
			backupCall.snapshot = nil
			backupCall.snapshotErr = nil
		}()
	}
	err = s.Backup()
	if err != nil {
		return "", nil, nil, err
	}
	if afterBackupHook != nil && created != "" {
		afterBackupHook(created)
	}
	return created, snap, snapErr, nil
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
// when there is no suffix. A suffix must be 2 through maxBackupNameSeq with
// no leading zero, the range the allocator uses, so a hand-made name with a
// larger suffix never outranks a backup from a later second.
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
	if err != nil || n < 2 || n > maxBackupNameSeq || strconv.Itoa(n) != digits {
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
// when it can. Leading and trailing spaces are part of a file name and are
// kept. Windows Cert:\ stores are returned trimmed, and a value of only
// spaces is returned as "".
func CanonicalStorePath(p string) string {
	if t := strings.TrimSpace(p); t == "" || strings.HasPrefix(t, `Cert:\`) {
		return t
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
	if t := strings.TrimSpace(p); t == "" || strings.HasPrefix(t, `Cert:\`) {
		return t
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
// for that file. With followLinks a symlink to a file is read through (the
// backup copies the target's bytes) and a symlink to a directory is an error
// (the backup refuses it); without followLinks the link itself is an entry
// keyed by its relative path and target (the backup copies the link). A missing
// dir is an error unless missingOK.
func treeTrustEntries(dir, label string, followLinks, missingOK bool, stateFor func(path string) string) ([]backupTrustEntry, error) {
	return treeTrustEntriesExcept(dir, label, followLinks, missingOK, nil, stateFor)
}

// treeTrustEntriesExcept is treeTrustEntries and skips top-level entries of
// dir whose names match skipTop, when skipTop is not nil.
func treeTrustEntriesExcept(dir, label string, followLinks, missingOK bool, skipTop func(string) bool, stateFor func(path string) string) ([]backupTrustEntry, error) {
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
			if skipTop != nil && d == dir && skipTop(e.Name()) {
				continue
			}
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
			if st.IsDir() && e.Type()&os.ModeSymlink != 0 {
				// The backup copy refuses a directory symlink, so hashing
				// refuses it too rather than reading the tree twice or
				// skipping it as already visited.
				return fmt.Errorf("refusing to follow directory symlink %s; replace it with a real directory", p)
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
// Both sit next to the backup, outside anything copied from the store.
func backupManifestPath(backup string) (string, error) {
	backup = filepath.Clean(backup)
	st, err := os.Stat(backup) //nolint:gosec // a trustprune backup path reported by the store
	if err != nil {
		return "", err
	}
	if st.IsDir() {
		return dirManifestPath(backup), nil
	}
	return backup + backupManifestSidecarSuffix, nil
}

// dirManifestPath is the manifest of the directory backup dir:
// ".<name>.trustprune-backup.json" in the same parent. The leading dot keeps
// older trustprune releases, which pick the last name in sorted order when
// no backup name parses, choosing a backup directory over a manifest.
func dirManifestPath(dir string) string {
	return filepath.Join(filepath.Dir(dir), "."+filepath.Base(dir)+backupManifestSidecarSuffix)
}

// dirBackupForManifest returns the directory backup name a directory
// manifest name belongs to, or "" when name is not one.
// isDirBackupName reports whether name is a directory backup name:
// trustprune-backup-* or a legacy unix-timestamp name.
func isDirBackupName(name string) bool {
	if _, _, ok := parseBackupDirName(name); ok {
		return true
	}
	_, ok := backupBasenameUnix(name)
	return ok && !strings.HasSuffix(name, ".bck")
}

func dirBackupForManifest(name string) string {
	rest, ok := strings.CutPrefix(name, ".")
	if !ok {
		return ""
	}
	dir, ok := strings.CutSuffix(rest, backupManifestSidecarSuffix)
	if !ok || dir == "" {
		return ""
	}
	return dir
}

// isBackupManifestName reports names in a backup folder that are backup
// manifests, not backups.
func isBackupManifestName(name string) bool {
	return strings.HasSuffix(name, backupManifestSidecarSuffix)
}

// WriteBackupManifest writes m for backup (a directory or a file) next to
// it, in the backup folder, never inside the copied store data. The manifest
// is written to a new, uniquely named temp file created exclusively in that
// folder and renamed into place, so a link at the manifest name is replaced
// rather than written through.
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

// RemoveBackupManifest removes the manifest next to backup (without
// following a symlink there). A new backup calls it before stamping, so a
// manifest left by an earlier backup of the same name never describes it.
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
	// Only a regular file is a manifest; WriteBackupManifest never writes a
	// link.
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
	// offlineID is the random id written beside an offline backup when it
	// was published, or "" for a backup without one.
	offlineID string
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
	entries, err = scanBackupDir(parent)
	if err != nil {
		return "", "", nil, err
	}
	return parent, latest, entries, nil
}

// scanBackupDir lists the backups in parent the way scanBackups does,
// newest first by name.
func scanBackupDir(parent string) ([]backupEntry, error) {
	// Entries keep the spelling of the path GetLatestBackup reported.
	// Comparisons resolve both sides with pathKey instead.
	ents, err := os.ReadDir(parent)
	if err != nil {
		return nil, err
	}
	var entries []backupEntry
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
		// Read the id before info and the manifest. Removal deletes the
		// manifest, the id, then the directory, and a new backup of the
		// name reserves it by creating a new id before its directory
		// exists. An id read first therefore belongs to the backup scanned
		// or to an earlier one, never to a later replacement, and
		// removeBackup skips the entry if the id changed.
		if !isFile && isOfflineBackupPath(e.path) {
			e.offlineID, _ = readOfflineBackupID(e.path)
		}
		if fi, ierr := ent.Info(); ierr == nil {
			e.info = fi
		}
		if m, merr := ReadBackupManifest(e.path); merr == nil {
			e.manifest = &m
		}
		entries = append(entries, e)
	}
	sort.SliceStable(entries, func(i, j int) bool { return entries[i].key > entries[j].key })
	return entries, nil
}

// withOtherBackupTree adds the backups of the matching folder in the other
// backup tree, primary or legacy, to entries and orders the result newest
// first. NSS stores report the newest backup recorded for their profile, so
// the scanned folder can be the primary one while a newer backup without a
// source record sits in the legacy tree. Such a backup must still decide
// matching. Retention does not use this: it prunes the writable tree only.
func withOtherBackupTree(parent string, entries []backupEntry) ([]backupEntry, error) {
	uhome := file.HomeDir()
	if parent == "" || uhome == "" {
		return entries, nil
	}
	legacy, primary := legacyBackupParent(uhome), primaryBackupParent(uhome)
	if legacy == "" || primary == "" {
		return entries, nil
	}
	var from, to string
	switch {
	case keyWithin(pathKey(parent), pathKey(primary)):
		from, to = primary, legacy
	case keyWithin(pathKey(parent), pathKey(legacy)):
		from, to = legacy, primary
	default:
		return entries, nil
	}
	rel, err := filepath.Rel(resolveExisting(from), resolveExisting(parent))
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return entries, nil
	}
	other := filepath.Join(to, rel)
	if pathKey(other) == pathKey(parent) {
		return entries, nil
	}
	more, err := scanBackupDir(other)
	if os.IsNotExist(err) {
		return entries, nil
	}
	if err != nil {
		return nil, err
	}
	entries = append(entries, more...)
	sort.SliceStable(entries, func(i, j int) bool { return entries[i].key > entries[j].key })
	return entries, nil
}

// writableBackupParent is the folder --keep prunes: the folder of the backup
// this run created, or else the folder of the newest backup. When that
// newest backup is in the read-only legacy tree (~/.cert-manage), the
// matching folder of the primary tree is used instead, so new backups are
// still pruned and nothing in the legacy tree is touched. ok is false when
// there is no writable folder to prune.
func writableBackupParent(parent, created string) (string, bool) {
	if created != "" {
		if abs, err := filepath.Abs(created); err == nil {
			created = abs
		}
		return filepath.Dir(created), true
	}
	uhome := file.HomeDir()
	if uhome == "" {
		return parent, true
	}
	legacy, primary := legacyBackupParent(uhome), primaryBackupParent(uhome)
	if legacy == "" || !keyWithin(pathKey(parent), pathKey(legacy)) {
		return parent, true
	}
	rel, err := filepath.Rel(resolveExisting(legacy), resolveExisting(parent))
	if err != nil || primary == "" || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", false
	}
	return filepath.Join(primary, rel), true
}

// foreign reports whether e is known to belong to a different store than id,
// with no record saying otherwise: its manifest names another store and its
// source record (NSS profile, certifi bundle, Java keystore) is absent or
// names another path too, or it has no manifest and its source record names
// another path. A backup whose manifest and source record conflict, or whose
// source record cannot be read, is of unknown ownership, not foreign.
func (e backupEntry) foreign(id BackupIdentity) bool {
	rec := sourceRecordFor(e.path, id)
	if e.manifest != nil {
		return !id.matches(*e.manifest) && (rec == recordNone || rec == recordDisagrees)
	}
	return rec == recordDisagrees
}

// owned reports whether e is a backup of id that --keep may count and remove:
// its manifest names id and its source record is absent or agrees. A source
// record that exists but cannot be read does not establish ownership.
func (e backupEntry) owned(id BackupIdentity) bool {
	if e.manifest == nil || !id.matches(*e.manifest) {
		return false
	}
	rec := sourceRecordFor(e.path, id)
	return rec == recordNone || rec == recordAgrees
}

// sourceRecord is what a backup's source record says about one store path.
type sourceRecord int

const (
	recordNone       sourceRecord = iota // no record, or no store path to compare
	recordAgrees                         // the record names the store path
	recordDisagrees                      // the record names another path
	recordUnreadable                     // a record exists but cannot be read
)

// dirBackupHasSourceRecord reports whether directory backups of store type
// typ carry a "source" record: NSS profiles, certifi and OpenSSL bundles, and
// the Acrobat address book.
func dirBackupHasSourceRecord(typ string) bool {
	switch typ {
	case "firefox", "chrome", "poppler", "okular", "certifi", "openssl", "acrobat":
		return true
	}
	return false
}

// sourceRecordFor reads backup's source record and compares it with the
// store id names.
func sourceRecordFor(backup string, id BackupIdentity) sourceRecord {
	storePath := id.Path
	if storePath == "" {
		return recordNone
	}
	if id.Type == "openssl" && id.Path != "" && isOfflineBackupPath(backup) && !offlineBundleBackup(backup) {
		// An offline OpenSSL cert-directory backup is a mirror of the guest
		// directory. A "source" entry in it is copied guest data, which the
		// guest controls, not a record of where the backup came from. Only
		// the mode marker that an offline PEM bundle backup writes beside
		// itself, outside the copied data, marks a bundle backup.
		return recordNone
	}
	if st, err := os.Stat(backup); err == nil && st.IsDir() && !dirBackupHasSourceRecord(id.Type) {
		// Linux, FreeBSD, macOS, and ssl directory backups are mirrors or
		// copies without a source record. A file named "source" in one is
		// copied store data, not a record of where the backup came from.
		return recordNone
	}
	recorded, err := readNSSBackupSource(backup)
	if err != nil {
		return recordUnreadable
	}
	if recorded == "" {
		return recordNone
	}
	if samePath(recorded, storePath) {
		return recordAgrees
	}
	return recordDisagrees
}

// backupReuseChecker is implemented by stores that need more than a matching
// manifest before an existing backup is reused. The darwin store requires
// the backup to have recorded the admin trust settings.
type backupReuseChecker interface {
	backupReusable(backup string) bool
}

// LatestBackupMatches reports whether the newest backup of the store id names
// has a manifest for id with hash. Backups known to belong to another store
// (another NSS profile, another certifi bundle) are passed over, so
// alternating between two stores of one app does not defeat the check. The
// newest remaining backup decides: one without a manifest never matches, so
// an older matching backup is not reused past a newer unknown one. latest is
// the backup that decided ("" when there is none).
func LatestBackupMatches(s Saver, id BackupIdentity, hash string) (latest string, match bool, err error) {
	parent, _, entries, err := scanBackups(s)
	if err != nil {
		return "", false, err
	}
	entries, err = withOtherBackupTree(parent, entries)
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
		match := e.owned(id) && e.manifest.ContentHash == hash
		if match {
			if rc, ok := s.(backupReuseChecker); ok && !rc.backupReusable(e.path) {
				match = false
			}
		}
		return e.path, match, nil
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
// files) in the writable backup folder (see writableBackupParent), whose
// manifest names id and whose source record (if any) agrees, are
// candidates. The newest backup, anything without a matching manifest, and
// anything at or around the live store path are never removed, and neither
// is a backup that a running allowlist verification holds for rollback (see
// PinBackupForRollback). It returns
// the paths this call removed (or, with DryRun, would remove); a backup
// another run removed or replaced first is not listed.
func PruneBackupsOpts(s Saver, id BackupIdentity, keep int, opts PruneOptions) ([]string, error) {
	if keep < 1 {
		return nil, fmt.Errorf("--keep must be 1 or more, got %d", keep)
	}
	parent, latest, entries, err := scanBackups(s)
	if err != nil || parent == "" {
		return nil, err
	}
	if wp, ok := writableBackupParent(parent, opts.Created); !ok {
		return nil, nil
	} else if !samePath(wp, parent) {
		parent = wp
		entries, err = scanBackupDir(parent)
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		// The newest backup is elsewhere, so protect the newest one here.
		latest = ""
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
	if latest == "" && len(cands) > 0 {
		latest = cands[0].path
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
		// An allowlist verification run may still roll back to this backup.
		// Its pin lock is held through the deletion, so the backup cannot
		// be pinned between this check and removeBackup.
		entry := c
		ran, gone, err := removeBackupUnlessPinned(c.path, opts.DryRun, func() (bool, error) {
			return removeBackup(entry, id)
		})
		if !ran {
			continue
		}
		if opts.DryRun || gone {
			removed = append(removed, c.path)
		}
		if err != nil {
			return removed, err
		}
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

// removeBackup deletes one backup and reports whether this call removed it.
// A directory backup loses its manifest first, so an interrupted removal
// leaves an unmanaged directory that --keep leaves alone, never a manifest
// that a later directory of the same name could inherit. A Java .bck is
// removed before its sidecars, so an interrupted removal can leave only
// sidecars (which no restore reads), never a .bck whose origin record is
// gone. A backup that was removed or replaced since the scan is left alone
// and reported as not removed.
func removeBackup(c backupEntry, id BackupIdentity) (removed bool, err error) {
	if !c.file {
		if !sameBackupAsScanned(c) || !c.owned(id) {
			return false, nil
		}
		offline := isOfflineBackupPath(c.path)
		if offline {
			// A freed directory inode can be reused at once by a newer
			// backup of the same name, and the modification time can match
			// too, so the device, inode, and time are not enough. Each
			// offline backup gets a random id sidecar when it is published;
			// require the id beside the path to be the one read at the scan.
			_, err := os.Lstat(c.path)
			if errors.Is(err, os.ErrNotExist) {
				// Another run already removed the directory. A newer
				// backup may hold the name by now, so sidecars left beside
				// it are not touched; a leftover sidecar keeps the name
				// occupied instead.
				return false, nil
			}
			if err != nil {
				return false, err
			}
			cur, err := readOfflineBackupID(c.path)
			if err != nil {
				return false, err
			}
			if cur != c.offlineID {
				return false, nil
			}
		}
		if err := RemoveBackupManifest(c.path); err != nil {
			return false, err
		}
		if offline {
			// Remove the sidecars while the backup directory still holds
			// the name. No other run can publish a new backup under that
			// name, or write new sidecars for it, until the directory is
			// removed, and no sidecar path is touched after that.
			if err := removeOfflineBundleMarker(c.path); err != nil {
				return false, err
			}
			if err := removeSidecarFile(offlineBackupIDPath(c.path)); err != nil {
				return false, err
			}
			if beforeRemoveBackupDir != nil {
				beforeRemoveBackupDir(c.path)
			}
		}
		// Move the directory out of the backup namespace before deleting
		// its contents. A recursive delete removes entries one by one, so
		// deleting in place can leave a backup whose files are partly gone
		// under its backup name. For a darwin backup that can drop the
		// admin trust settings record while login.keychain/ remains, and
		// restore would then treat the backup as one written before admin
		// trust settings were recorded. After the rename, the backup name
		// is either the complete backup or gone.
		retired, err := retireBackupDir(c.path)
		if err != nil {
			return false, err
		}
		if retired == "" {
			return false, nil
		}
		if afterRetireBackupDir != nil {
			afterRetireBackupDir(c.path, retired)
		}
		if err := removeRetiredBackupDir(retired); err != nil {
			return false, fmt.Errorf("remove backup %s: backup was moved out of use, but leftover directory %s could not be deleted; delete that directory manually: %w", c.path, retired, err)
		}
		return true, nil
	}
	// Hold the cleanup lock from before the payload is removed until its
	// sidecars are gone, and check under it that the path still names the
	// backup that was scanned. Another retention run may have removed it
	// and a new backup may have taken the name since.
	unlock, err := lockJavaCleanup(filepath.Dir(c.path))
	if err != nil {
		return false, err
	}
	defer unlock()
	if !sameBackupAsScanned(c) || !c.owned(id) {
		return false, nil
	}
	if err := os.Remove(c.path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	return true, removeFileSidecarsLocked(c.path, id)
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
	for _, p := range []string{bck, bck + nssBackupSourceSuffix, bck + javaBackupTargetSuffix, bck + backupManifestSidecarSuffix, bck + javaRemovingSuffix, bck + javaRecoveringSuffix} {
		if _, err := os.Lstat(p); err == nil || !errors.Is(err, os.ErrNotExist) {
			return true
		}
	}
	return false
}

// javaBackupAbsent reports whether the .bck is gone. Only a not-exist error
// counts as gone; any other lookup error is returned, so cleanup never
// removes sidecars without confirming the backup is absent.
func javaBackupAbsent(bck string) (bool, error) {
	_, err := os.Lstat(bck) //nolint:gosec // a Java backup path in a trustprune backup directory
	switch {
	case err == nil:
		return false, nil
	case errors.Is(err, os.ErrNotExist):
		return true, nil
	}
	return false, err
}

// removeFileSidecars removes the sidecars of the Java backup bck once the
// .bck is gone and its manifest names id. It takes the cleanup lock.
func removeFileSidecars(bck string, id BackupIdentity) error {
	unlock, err := lockJavaCleanup(filepath.Dir(bck))
	if err != nil {
		return err
	}
	defer unlock()
	return removeFileSidecarsLocked(bck, id)
}

// removeFileSidecarsLocked is removeFileSidecars for a caller that holds the
// cleanup lock. Only the run that creates the removal marker (O_EXCL) acts;
// it removes the .source record, then the manifest, then the marker, so a
// later run can finish an interrupted removal.
func removeFileSidecarsLocked(bck string, id BackupIdentity) error {
	if absent, err := javaBackupAbsent(bck); err != nil || !absent {
		return err
	}
	if !sidecarNames(bck+backupManifestSidecarSuffix, id) {
		return nil
	}
	marker := bck + javaRemovingSuffix
	f, err := os.OpenFile(marker, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return recoverStaleRemovalLocked(bck)
		}
		return err
	}
	_ = f.Close()
	absent, err := javaBackupAbsent(bck)
	if err != nil {
		// Unknown whether the .bck exists: keep the marker and the
		// sidecars so a later run can decide.
		return err
	}
	if !absent {
		return os.Remove(marker) // a .bck appeared; not ours to clean
	}
	return finishSidecarRemoval(bck)
}

// recoverStaleRemovalLocked finishes the removal a crashed run started for
// bck. The caller holds the cleanup lock. Every cleanup holds that lock for its whole removal, so a
// marker whose cleanup is still running in another process is never seen
// here, however old it looks after a pause or a clock change. A
// "<bck>.trustprune-recovering" marker is a recovery that stopped part way
// and is finished at once. A "<bck>.trustprune-removing" marker is renamed
// to the recovering name first, and only once it is older than
// javaRemovalStaleAfter. Nothing is done while the .bck exists.
func recoverStaleRemovalLocked(bck string) error {
	if absent, err := javaBackupAbsent(bck); err != nil || !absent {
		return err
	}
	recovering := bck + javaRecoveringSuffix
	if _, err := os.Lstat(recovering); err == nil {
		return finishSidecarRemoval(bck)
	}
	marker := bck + javaRemovingSuffix
	st, err := os.Lstat(marker)
	if err != nil || time.Since(st.ModTime()) < javaRemovalStaleAfter {
		return nil
	}
	if err := os.Rename(marker, recovering); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	return finishSidecarRemoval(bck)
}

// javaSidecarRemove removes one file during sidecar cleanup. Tests replace
// it to make a removal fail after ownership was established.
var javaSidecarRemove = os.Remove

// finishSidecarRemoval removes bck's .source record and manifest sidecar,
// then both removal markers, so the name stays taken until the sidecars are
// gone.
func finishSidecarRemoval(bck string) error {
	for _, p := range []string{bck + nssBackupSourceSuffix, bck + javaBackupTargetSuffix, bck + backupManifestSidecarSuffix, bck + javaRemovingSuffix, bck + javaRecoveringSuffix} {
		if err := javaSidecarRemove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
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

// removeOrphanSidecars finishes interrupted removals in parent. A directory
// manifest for id whose directory is gone is removed. For Java, under the
// cleanup lock, a manifest sidecar for id whose .bck is gone is cleaned up,
// a recovering marker whose .bck is gone is finished, and a stale removal
// marker whose .bck is gone is taken over and finished.
func removeOrphanSidecars(parent string, id BackupIdentity) error {
	ents, err := os.ReadDir(parent)
	if err != nil {
		return err
	}
	var java []string
	for _, ent := range ents {
		name := ent.Name()
		// Only a valid directory backup name makes a leading-dot sidecar a
		// directory manifest. A Java keystore named .cacerts has manifests
		// such as .cacerts-<ts>.bck.trustprune-backup.json, which are Java
		// sidecars and go through the locked cleanup below.
		if dir := dirBackupForManifest(name); dir != "" && isDirBackupName(dir) {
			if !ent.Type().IsRegular() || !sidecarNames(filepath.Join(parent, name), id) {
				continue
			}
			if _, err := os.Lstat(filepath.Join(parent, dir)); !errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err := os.Remove(filepath.Join(parent, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			continue
		}
		for _, suffix := range []string{javaRemovingSuffix, javaRecoveringSuffix, backupManifestSidecarSuffix} {
			if bck, ok := strings.CutSuffix(name, suffix); ok && strings.HasSuffix(bck, ".bck") {
				if suffix == backupManifestSidecarSuffix && !ent.Type().IsRegular() {
					break
				}
				java = append(java, name)
				break
			}
		}
	}
	if len(java) == 0 {
		return nil
	}
	unlock, err := lockJavaCleanup(parent)
	if err != nil {
		return err
	}
	defer unlock()
	for _, name := range java {
		if bck, ok := strings.CutSuffix(name, backupManifestSidecarSuffix); ok {
			if err := removeFileSidecarsLocked(filepath.Join(parent, bck), id); err != nil {
				return err
			}
			continue
		}
		bck := strings.TrimSuffix(strings.TrimSuffix(name, javaRemovingSuffix), javaRecoveringSuffix)
		if err := recoverStaleRemovalLocked(filepath.Join(parent, bck)); err != nil {
			return err
		}
	}
	return nil
}

// isOfflineBackupPath reports whether backup is inside an offline root
// backup namespace of this user's backup parent:
// <primary parent>/roots/<id>/<store>/<backup>.
func isOfflineBackupPath(backup string) bool {
	home := file.HomeDir()
	if home == "" {
		return false
	}
	parent := primaryBackupParent(home)
	if offlineBackupPathUnder(parent, backup) {
		return true
	}
	// The backup parent, or the home directory, can be reached through a
	// symlink, such as /var -> /private/var on macOS or a symlinked HOME.
	// A symlink-resolved backup path then names the resolved parent.
	if resolved, err := filepath.EvalSymlinks(parent); err == nil && resolved != parent {
		return offlineBackupPathUnder(resolved, backup)
	}
	return false
}

// offlineBackupPathUnder reports whether backup is
// <parent>/roots/<id>/<store>/<backup>, or, for the per-keystore Java
// layout, <parent>/roots/<id>/java/<keystore>/<backup>.
func offlineBackupPathUnder(parent, backup string) bool {
	rel, err := filepath.Rel(parent, backup)
	if err != nil {
		return false
	}
	parts := strings.Split(rel, string(filepath.Separator))
	if len(parts) < 4 || parts[0] != "roots" {
		return false
	}
	for _, p := range parts[1:] {
		if p == ".." {
			return false
		}
	}
	if len(parts) == 4 {
		return true
	}
	return len(parts) == 5 && parts[2] == javaBackupDir
}

// offlineBundleMarkerSuffix ends the marker written beside an offline
// OpenSSL PEM bundle backup. It sits in the backup folder, never inside the
// copied store data, so guest contents cannot supply it.
const offlineBundleMarkerSuffix = ".offline-bundle"

func offlineBundleMarkerPath(backup string) string {
	return filepath.Join(filepath.Dir(backup), "."+filepath.Base(backup)+offlineBundleMarkerSuffix)
}

// offlineBackupIDSuffix ends the sidecar holding a random id written beside
// an offline backup when it is published. It tells that backup apart from a
// later backup that takes the same name, even when the directory inode and
// modification time are reused.
const offlineBackupIDSuffix = ".offline-id"

func offlineBackupIDPath(backup string) string {
	return filepath.Join(filepath.Dir(backup), "."+filepath.Base(backup)+offlineBackupIDSuffix)
}

// writeOfflineBackupID reserves an offline backup name by creating its id
// sidecar with a new random id, using O_CREATE|O_EXCL. It returns an error
// matching os.ErrExist when the name is already reserved.
func writeOfflineBackupID(backup string) error {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return err
	}
	f, err := os.OpenFile(offlineBackupIDPath(backup), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = f.WriteString(hex.EncodeToString(b[:]))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// readOfflineBackupID returns the id beside an offline backup, or "" when
// there is none (a backup made before ids were written).
func readOfflineBackupID(backup string) (string, error) {
	p := offlineBackupIDPath(backup)
	st, err := os.Lstat(p)
	if os.IsNotExist(err) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if !st.Mode().IsRegular() || st.Size() > 128 {
		return "", nil
	}
	b, err := os.ReadFile(p) //nolint:gosec // a sidecar beside a trustprune backup
	if os.IsNotExist(err) {
		return "", nil
	}
	return string(b), err
}

// removeSidecarFile removes a sidecar file or symlink beside a backup,
// never a directory and never a symlink's target. A missing sidecar is not
// an error.
func removeSidecarFile(p string) error {
	st, err := os.Lstat(p)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if st.IsDir() {
		return nil
	}
	if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// beforeOfflineBackupRename runs in publishOfflineBackupPath after a name is
// reserved and before the staging directory is renamed into it. Tests set it.
var beforeOfflineBackupRename func(candidate string)

// beforeRemoveBackupDir runs in removeBackup after the bundle marker is
// removed and before the backup directory is removed. Tests set it.
var beforeRemoveBackupDir func(path string)

// removeOfflineBundleMarker removes the bundle marker beside a removed
// offline backup, so a later backup that takes the same name cannot inherit
// it. A missing marker is not an error. Only a regular file or symlink is
// removed; the symlink itself, never its target.
func removeOfflineBundleMarker(backup string) error {
	p := offlineBundleMarkerPath(backup)
	st, err := os.Lstat(p)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if st.IsDir() {
		return nil
	}
	if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// offlineNameOccupied reports whether a sidecar beside the backup name
// candidate is left, such as a bundle marker or manifest of an earlier
// backup of that name, so the name must not be reused.
func offlineNameOccupied(candidate string) (bool, error) {
	for _, p := range []string{offlineBundleMarkerPath(candidate), offlineBackupIDPath(candidate), dirManifestPath(candidate)} {
		if _, err := os.Lstat(p); err == nil {
			return true, nil
		} else if !os.IsNotExist(err) {
			return false, err
		}
	}
	return false, nil
}

// offlineBundleBackup reports whether backup is an offline OpenSSL PEM
// bundle backup, from the marker beside it.
func offlineBundleBackup(backup string) bool {
	st, err := os.Lstat(offlineBundleMarkerPath(backup))
	return err == nil && st.Mode().IsRegular()
}

// writeOfflineBundleMarker marks backup as an offline OpenSSL PEM bundle
// backup.
func writeOfflineBundleMarker(backup string) error {
	f, err := os.OpenFile(offlineBundleMarkerPath(backup), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	return f.Close()
}

// backupRemovalPrefix starts the hidden name a directory backup is renamed
// to before its contents are deleted. The name does not parse as a backup
// name, so backup listing and --keep ignore it.
const backupRemovalPrefix = ".removing-"

// retireBackupDir renames the directory backup at path to a hidden name in
// the same parent and returns the new path. It returns "" when the
// directory is already gone.
func retireBackupDir(path string) (string, error) {
	parent := filepath.Dir(path)
	base := backupRemovalPrefix + filepath.Base(path)
	for seq := 0; seq <= maxBackupNameSeq; seq++ {
		name := base
		if seq > 0 {
			name = fmt.Sprintf("%s-%d", base, seq)
		}
		dest := filepath.Join(parent, name)
		if _, err := os.Lstat(dest); err == nil {
			continue
		} else if !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
		if err := os.Rename(path, dest); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return "", nil
			}
			if _, statErr := os.Lstat(dest); statErr == nil {
				continue
			}
			return "", fmt.Errorf("remove backup %s: %w", path, err)
		}
		return dest, nil
	}
	return "", fmt.Errorf("remove backup %s: more than %d unfinished removals of this name", path, maxBackupNameSeq)
}

// isBackupRemovalName reports a directory left by an unfinished backup
// removal.
func isBackupRemovalName(name string) bool {
	return strings.HasPrefix(name, backupRemovalPrefix)
}

// afterRetireBackupDir runs in removeBackup after a directory backup has
// been renamed to its hidden removal name and before its contents are
// deleted. Tests use it to observe an interrupted removal.
var afterRetireBackupDir func(path, retired string)

// removeRetiredBackupDir deletes a directory backup after it was renamed to
// its hidden removal name. Tests replace it to make the deletion fail.
var removeRetiredBackupDir = os.RemoveAll
