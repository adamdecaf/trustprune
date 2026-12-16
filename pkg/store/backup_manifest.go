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

var (
	lastBackupMu   sync.Mutex
	lastBackupPath string
)

// recordBackupPath notes the backup a Backup call just created.
func recordBackupPath(p string) {
	lastBackupMu.Lock()
	defer lastBackupMu.Unlock()
	lastBackupPath = p
}

// ResetLastBackupPath clears the path recorded by the previous Backup.
// Call it before Backup so LastBackupPath names only that call's backup.
func ResetLastBackupPath() {
	recordBackupPath("")
}

// LastBackupPath is the backup directory (or Java .bck file) created by the
// latest Backup call since ResetLastBackupPath, or "" when that call did not
// create one (dry-run, a store that cannot report it, or no call yet). The
// manifest is written to exactly this path, never to a later lookup.
func LastBackupPath() string {
	lastBackupMu.Lock()
	defer lastBackupMu.Unlock()
	return lastBackupPath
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
	return ts * 1000, true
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
func (id BackupIdentity) matches(m BackupManifest) bool {
	return m.valid() && m.StoreType == id.Type && m.StorePath == id.Path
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
	if real, err := filepath.EvalSymlinks(abs); err == nil {
		return real
	}
	return abs
}

// backupTrustEntry is one certificate in a store and its trust state.
type backupTrustEntry struct {
	fingerprint string
	state       string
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
	return contentHash(id, entries), len(entries), nil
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
	st, err := os.Stat(backup)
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

// WriteBackupManifest writes m for backup (a directory or a file).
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
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return fmt.Errorf("write backup manifest %s: %w", path, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("write backup manifest %s: %w", path, err)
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

// LatestBackupMatches reports whether the newest backup of s has a manifest
// for id with hash. latest is that backup path ("" when there is none).
// Backups without a manifest never match.
func LatestBackupMatches(s Saver, id BackupIdentity, hash string) (latest string, match bool, err error) {
	latest, err = s.GetLatestBackup()
	if errors.Is(err, ErrNoBackupFound) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	latest = strings.TrimSpace(latest)
	if latest == "" {
		return "", false, nil
	}
	m, err := ReadBackupManifest(latest)
	if err != nil {
		return latest, false, nil
	}
	return latest, id.matches(m) && m.ContentHash == hash, nil
}

// prunableBackup is one backup --keep may remove.
type prunableBackup struct {
	path    string
	key     int64
	created time.Time
	file    bool
}

// PruneBackups removes all but the newest keep backups of the store s
// identifies as id. Only trustprune-backup-* directories (and Java .bck
// files) in the same directory as the newest backup, whose manifest names id,
// are candidates. The newest backup, anything without a matching manifest,
// and anything at or around the live store path are never removed. With
// dryRun nothing is deleted. It returns the paths removed (or that would be).
func PruneBackups(s Saver, id BackupIdentity, keep int, dryRun bool) ([]string, error) {
	if keep < 1 {
		return nil, fmt.Errorf("--keep must be 1 or more, got %d", keep)
	}
	latest, err := s.GetLatestBackup()
	if errors.Is(err, ErrNoBackupFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	latest = strings.TrimSpace(latest)
	if latest == "" {
		return nil, nil
	}
	latestAbs, _ := filepath.Abs(latest)
	parent := filepath.Dir(latestAbs)
	ents, err := os.ReadDir(parent)
	if err != nil {
		return nil, err
	}
	var cands []prunableBackup
	for _, ent := range ents {
		name := ent.Name()
		path := filepath.Join(parent, name)
		var isFile bool
		switch {
		case ent.Type().IsDir() && strings.HasPrefix(name, BackupDirPrefix):
		case ent.Type().IsRegular() && strings.HasSuffix(name, ".bck"):
			isFile = true
		default:
			// Symlinks, foreign names, sidecars: never candidates.
			continue
		}
		key, ok := backupNameKey(name)
		if !ok {
			continue
		}
		m, err := ReadBackupManifest(path)
		if err != nil || !id.matches(m) {
			continue
		}
		if overlapsStore(path, id.Path) {
			continue
		}
		cands = append(cands, prunableBackup{path: path, key: key, created: m.Created, file: isFile})
	}
	sort.SliceStable(cands, func(i, j int) bool {
		if !cands[i].created.Equal(cands[j].created) {
			return cands[i].created.After(cands[j].created)
		}
		return cands[i].key > cands[j].key
	})
	var removed []string
	for i, c := range cands {
		if i < keep || c.path == latestAbs {
			continue
		}
		if !dryRun {
			if err := removeBackup(c); err != nil {
				return removed, err
			}
		}
		removed = append(removed, c.path)
	}
	return removed, nil
}

// overlapsStore reports whether backup is the live store path, inside it, or
// contains it.
func overlapsStore(backup, storePath string) bool {
	if storePath == "" || !filepath.IsAbs(storePath) {
		return false
	}
	b := filepath.Clean(backup)
	sp := filepath.Clean(storePath)
	if b == sp {
		return true
	}
	sep := string(filepath.Separator)
	return strings.HasPrefix(sp, b+sep) || strings.HasPrefix(b, sp+sep)
}

func removeBackup(c prunableBackup) error {
	if !c.file {
		return os.RemoveAll(c.path)
	}
	for _, p := range []string{c.path + nssBackupSourceSuffix, c.path + backupManifestSidecarSuffix} {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return os.Remove(c.path)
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
