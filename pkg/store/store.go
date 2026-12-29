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

package store

import (
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/adamdecaf/trustprune/pkg/allowlist"
	"github.com/adamdecaf/trustprune/pkg/file"
)

var (
	// internal options
	debug = len(os.Getenv("DEBUG")) > 0 ||
		strings.Contains(os.Getenv("GODEBUG"), "x509roots=1")

	// Define a mapping between -app and the Store instance
	appStores = map[string]Store{
		"acrobat": AcrobatStore(),
		"android": AndroidStore(),
		"certifi": CertifiStore(),
		"chrome":  ChromeStore(),
		"firefox": FirefoxStore(),
		"foxit":   FoxitStore(),
		"java":    JavaStore(),
		"okular":  OkularStore(),
		"openssl": OpenSSLStore(),
		"poppler": PopplerStore(),
		"ssl":     SSLStore(),
	}

	// ErrNoBackupMade is returned if no backup of a certificate store can be found
	ErrNoBackupMade = errors.New("unable to make backup of store")

	// ErrNoBackupFound is wrapped by GetLatestBackup implementations that
	// report a missing backup as an error rather than an empty path.
	ErrNoBackupFound = errors.New("no backup found")

	backupDirPerms os.FileMode = file.TempDirPermissions
)

type ListOptions struct {
	// Include "trusted" certificates
	// This represents what'a good acting application or would return
	Trusted bool

	// Include certificates specifically untrusted by a user/admin
	Untrusted bool
}

// Lister lists certificates in a certificate store.
type Lister interface {
	// List returns the currently trusted X509 certificates contained
	// within the cert store
	List(opts *ListOptions) ([]*x509.Certificate, error)
}

// Modifier adds certificates to a store and distrusts certificates outside
// an allowlist.
type Modifier interface {
	// Add certificate(s) into the store
	Add([]*x509.Certificate) error

	// Remove will distrust the certificate in the store
	//
	// Note: This may not actually delete the certificate, but modify
	// the store such that the certificate is no longer trusted.
	// This is done when possible to limit the actual deletions to
	// preserve restore capabilities
	Remove(allowlist.Allowlist) error
}

// Saver backs up a certificate store and restores a previous backup.
type Saver interface {
	// Backup will attempt to save a backup of the certificate store
	// on the local system
	Backup() error

	// GetLatestBackup returns the latest directory (or file) backup
	// of a certificate store.
	//
	// If the path is non-empty the directory or file is guaranteed
	// to exist.
	GetLatestBackup() (string, error)

	// Restore will bring the system back to its previous state from a
	// backup. When no backup exists (and no path is given), Restore must
	// return an error before making any filesystem write, including under
	// dry-run; it never falls back to a system default state.
	//
	// Optionally, this can take a specific filepath to use as the
	// restore point (the backup source; CLI --backup). This may not be
	// supported on all stores.
	//
	// Note: It is strongly advised that any additional certs installed
	// be verified are still properly installed and working after
	// Restore() is called.
	Restore(where string) error
}

// Informer reports human-readable information about a certificate store.
type Informer interface {
	// GetInfo returns basic information about the store
	GetInfo() *Info
}

// Store represents a certificate store (set of x509 Certificates) and has
// operations on it which can mutate the underlying state (e.g. a file or
// directory).
//
// Store is the composition of Lister, Modifier, Saver, and Informer.
// A concrete store implements Store and therefore each of those. Callers
// that need only one of them should accept that smaller interface.
type Store interface {
	Lister
	Modifier
	Saver
	Informer
}

// Info represents high-level information about a certificate store
// There are no guarantees of machine parsing on this data, but it should
// be easily human readable.
type Info struct {
	Name    string
	Version string
	Path    string
}

// Platform returns a new instance of Store for the running os/platform
func Platform() Store {
	return platform()
}

// GetApps returns an array the supported app names
func GetApps() []string {
	var out []string
	for k := range appStores {
		out = append(out, k)
	}
	file.SortNames(out)
	return out
}

// platformAppName reports whether app is the running OS name (runtime.GOOS).
// ForApp accepts that name as the platform store. It is intentionally absent
// from GetApps and from the apps listing.
func platformAppName(app string) bool {
	return strings.ToLower(app) == runtime.GOOS
}

// storeOverrideApp is an app that accepts a non-empty trust-store path
// (CLI --store). storeOverrideApps is the only such list. ForAppWithStore and
// the rejection messages are built from it. Order is part of the text:
// java, then certifi, then poppler.
type storeOverrideApp struct {
	name string
	// what is the parenthetical in the rejection message.
	what string
	at   func(path string) Store
}

var storeOverrideApps = []storeOverrideApp{
	{name: "java", what: "keystore override", at: JavaStoreAt},
	{name: "certifi", what: "cacert.pem override", at: CertifiStoreAt},
	{name: "poppler", what: "nss db override", at: PopplerStoreAt},
}

// SupportsStoreOverride reports whether app accepts a non-empty trust-store
// path (CLI --store). The check is case-insensitive and does not trim.
// java, certifi, and poppler return true. Every other name, including the
// platform OS name and unknown apps, returns false.
func SupportsStoreOverride(app string) bool {
	key := strings.ToLower(app)
	for i := range storeOverrideApps {
		if storeOverrideApps[i].name == key {
			return true
		}
	}
	return false
}

// StoreOverrideNoAppError is returned when a trust-store path is set and app
// is empty. Callers must not fall through to the platform store. The text is
// built from storeOverrideApps.
func StoreOverrideNoAppError() error {
	return errors.New(storeOverrideNoAppMessage())
}

// StoreOverrideUnsupportedError is returned when app is recognized (including
// the platform OS name) but does not accept a trust-store path override.
// app is included as given.
func StoreOverrideUnsupportedError(app string) error {
	if strings.ToLower(strings.TrimSpace(app)) == "openssl" {
		return fmt.Errorf("--store with --app openssl is not supported; use --bundle <pem> to select a PEM CA bundle")
	}
	return fmt.Errorf("--store with --app %s is only supported for %s", app, storeOverrideSupportPhrase())
}

func storeOverrideNoAppMessage() string {
	parts := make([]string, len(storeOverrideApps))
	for i, a := range storeOverrideApps {
		parts[i] = "--app " + a.name
	}
	return "--store overrides the trust store path and is only supported with " + joinWords(parts, "or")
}

func storeOverrideSupportPhrase() string {
	parts := make([]string, len(storeOverrideApps))
	for i, a := range storeOverrideApps {
		parts[i] = a.name + " (" + a.what + ")"
	}
	return joinWords(parts, "and")
}

// joinWords joins parts with commas and conj before the last element.
// Two parts become "a or b" or "a and b".
func joinWords(parts []string, conj string) string {
	switch len(parts) {
	case 0:
		return ""
	case 1:
		return parts[0]
	default:
		return strings.Join(parts[:len(parts)-1], ", ") + " " + conj + " " + parts[len(parts)-1]
	}
}

// knownAppName reports whether ForApp accepts app. True for appStores and the
// platform OS name. It does not open or probe a store.
func knownAppName(app string) bool {
	if platformAppName(app) {
		return true
	}
	_, ok := appStores[strings.ToLower(app)]
	return ok
}

func unknownAppError(app string) error {
	return fmt.Errorf("unknown app %s (apps: %s)", app, strings.Join(GetApps(), ", "))
}

// CheckStoreOverride validates app together with a trust-store path.
// A blank storePath is allowed and returns a nil error. app and storePath
// are trimmed.
//
// usage is true when the caller should treat err as a usage error: app is
// empty, or app is recognized but does not support the override (including
// the platform OS name). usage is false for an unknown app; err is then the
// same error ForApp returns.
func CheckStoreOverride(app, storePath string) (usage bool, err error) {
	if strings.TrimSpace(storePath) == "" {
		return false, nil
	}
	app = strings.TrimSpace(app)
	if app == "" {
		return true, StoreOverrideNoAppError()
	}
	if SupportsStoreOverride(app) {
		return false, nil
	}
	if !knownAppName(app) {
		return false, unknownAppError(app)
	}
	return true, StoreOverrideUnsupportedError(app)
}

// ForApp returns a `Store` instance for the given app.
// The platform OS name (runtime.GOOS) returns Platform and is not listed by GetApps.
func ForApp(app string) (Store, error) {
	if platformAppName(app) {
		return Platform(), nil
	}
	key := strings.ToLower(app)
	if key == "okular" {
		// Always re-read the rc file and POPPLER_SIGNATURE_BACKEND so list
		// reports the current DB or GPG backend.
		return OkularStore(), nil
	}
	s, ok := appStores[key]
	if !ok {
		return nil, unknownAppError(app)
	}
	return s, nil
}

// ForAppWithStore returns a Store for app, optionally overriding the trust-store
// path with storePath. java uses it as a keystore override; certifi uses it as a
// cacert.pem override (one bundle per venv); poppler uses it as an NSS directory
// (pdfsig -nssdir). Used by -store on list, backup, connect, restore, add,
// allowlist, and create. Other apps, including the platform OS name, reject
// a non-empty storePath. Empty storePath is ForApp.
// Apps that accept storePath are storeOverrideApps (SupportsStoreOverride).
func ForAppWithStore(app, storePath string) (Store, error) {
	if strings.TrimSpace(storePath) == "" {
		return ForApp(app)
	}
	key := strings.ToLower(app)
	for i := range storeOverrideApps {
		if storeOverrideApps[i].name == key {
			return storeOverrideApps[i].at(storePath), nil
		}
	}
	if platformAppName(app) {
		return nil, StoreOverrideUnsupportedError(app)
	}
	if _, ok := appStores[key]; !ok {
		return nil, unknownAppError(app)
	}
	return nil, StoreOverrideUnsupportedError(app)
}

// ForAppWithFile is ForAppWithStore. The store path used to be passed as -file
// on list, backup, connect, and restore. New code should call ForAppWithStore.
func ForAppWithFile(app, filePath string) (Store, error) {
	return ForAppWithStore(app, filePath)
}

// getBackupDir returns the fs location (always creating first) where a specific
// store can save files into. New backups are written under ~/.trustprune
// (or ~/Library/trustprune on Darwin). The legacy ~/.cert-manage tree is never
// created or modified here.
//
// If `name` is an absolute fs reference then just ensure that directory is created
// and has permissions setup properly.
func getBackupDir(name string) (string, error) {
	parent, err := getBackupParentDir()
	if err != nil {
		return "", err
	}

	dir := filepath.Join(parent, name)
	// If `name` is actually an absolute fs reference then just ensure
	// it's created and owned properly, otherwise append whatever was
	// provided onto the parent dir.
	if filepath.IsAbs(name) {
		s, err := os.Stat(name)
		if err != nil && !os.IsNotExist(err) {
			return "", err
		}
		if s != nil && !s.IsDir() {
			return "", fmt.Errorf("since %s exists and cannot be a file, should be a dir", name)
		}
		dir = name
	}

	// Create the dir and set ownership (skipped under dry-run so previews
	// make no filesystem writes at all).
	if !DryRun() {
		err = os.MkdirAll(dir, os.ModeDir|backupDirPerms)
		if err != nil {
			return "", err
		}
	}

	return dir, nil
}

func getBackupParentDir() (string, error) {
	uhome := file.HomeDir()
	if uhome == "" {
		return "", fmt.Errorf("home directory is unavailable")
	}
	parent := primaryBackupParent(uhome)
	if parent == "" {
		return "", fmt.Errorf("unsupported platform for backups: %s", runtime.GOOS)
	}

	// Make parent dir and set ownership (skipped under dry-run).
	if !DryRun() {
		err := os.MkdirAll(parent, os.ModeDir|backupDirPerms)
		if err != nil {
			return "", err
		}
	}
	return parent, nil
}

// backupParentDisplay is a user-facing path for dry-run previews. It is
// the resolved backup parent, the same directory a real backup uses, so a
// custom HOME or --root shows where the backup would go. When the home
// directory is unavailable it falls back to the conventional location.
func backupParentDisplay() string {
	if uhome := file.HomeDir(); uhome != "" {
		if parent := primaryBackupParent(uhome); parent != "" {
			return parent
		}
	}
	switch runtime.GOOS {
	case "darwin":
		return "~/Library/trustprune"
	default:
		return "$HOME/.trustprune"
	}
}

// errNoBackup is returned by Restore when no backup exists for a store. It is
// raised before any filesystem write (including under --dry-run).
func errNoBackup(store, name string) error {
	return errNoBackupCmd(store, name, "trustprune backup")
}

// errNoBackupCmd is errNoBackup with a custom suggested backup command, used by
// app stores (e.g. "trustprune backup --app firefox").
func errNoBackupCmd(store, name, backupCmd string) error {
	parent := "~/.trustprune"
	if runtime.GOOS == "darwin" {
		parent = "~/Library/trustprune"
	}
	return fmt.Errorf("no backup for %s in %s/%s; run: %s", store, parent, name, backupCmd)
}

// MissingBackupHint is implemented by stores that can explain why
// GetLatestBackup returned an empty path, for example an openssl --bundle
// whose backups were recorded for a different PEM.
type MissingBackupHint interface {
	MissingBackupError() error
}

// NoBackupError is the error the allowlist command returns, before any
// write, when no backup exists for a store. app is the --app name, or "" for
// the platform store. It matches the wording Restore uses.
func NoBackupError(app string) error {
	app = strings.ToLower(strings.TrimSpace(app))
	if app == "" {
		return errNoBackup(runtime.GOOS, runtime.GOOS)
	}
	name := app
	if app == "java" {
		name = javaBackupDir
	}
	return errNoBackupCmd(app, name, "trustprune backup --app "+app)
}

// BackupParentDir is where new backups for the home directory uhome are
// written: ~/Library/trustprune on darwin, ~/.trustprune elsewhere ("" on an
// unsupported platform). Tests use it to find backups without repeating the
// platform rule.
func BackupParentDir(uhome string) string {
	return primaryBackupParent(uhome)
}

// primaryBackupParent is where new backups are written.
func primaryBackupParent(uhome string) string {
	switch runtime.GOOS {
	case "darwin":
		return filepath.Join(uhome, "Library", "trustprune")
	case "linux", "windows", "freebsd":
		return filepath.Join(uhome, ".trustprune")
	default:
		return ""
	}
}

// legacyBackupParent is the older backup tree. It is read-only: callers
// must never create, move, rename, or delete anything under it.
func legacyBackupParent(uhome string) string {
	switch runtime.GOOS {
	case "darwin":
		return filepath.Join(uhome, "Library", "cert-manage")
	case "linux", "windows", "freebsd":
		return filepath.Join(uhome, ".cert-manage")
	default:
		return ""
	}
}

// getLatestStoreBackup returns the newest backup entry for a store-relative
// path (for example "linux" or "java"), considering both the primary
// ~/.trustprune tree and the legacy ~/.cert-manage tree. When the same
// basename exists in both, the primary path wins. Legacy is never created.
func getLatestStoreBackup(name string) (string, error) {
	uhome := file.HomeDir()
	if uhome == "" {
		return "", fmt.Errorf("home directory is unavailable")
	}

	primary := filepath.Join(primaryBackupParent(uhome), name)
	legacy := ""
	if lp := legacyBackupParent(uhome); lp != "" {
		legacy = filepath.Join(lp, name)
	}
	return getLatestBackupAmong(primary, legacy)
}

// isDarwinBackupStagingName reports the hidden staging directory a darwin
// backup is written to before it is published under its timestamp name.
// An interrupted backup can leave one behind, and it is never a backup,
// even when it is the only entry in the backup directory.
func isDarwinBackupStagingName(name string) bool {
	return strings.HasPrefix(name, darwinBackupStagingPrefix)
}

// isBackupSourceSidecar reports names that record where a backup came from
// and are not backups. Directory backups keep a file named "source". File
// backups keep a sibling whose name ends in ".source".
// Manifest files next to a backup ("*.trustprune-backup.json") are not
// backups either.
func isBackupSourceSidecar(name string) bool {
	return isBackupSourceRecordName(name) || isBackupManifestName(name)
}

// sourceRecordPath is the path a source record holds: the file contents
// without the one "\n" the writers add. Spaces and "\r" can be part of a
// path and are kept; a record of only whitespace is empty.
func sourceRecordPath(b []byte) string {
	p := strings.TrimSuffix(string(b), "\n")
	if strings.TrimSpace(p) == "" {
		return ""
	}
	return p
}

// isBackupSourceRecordName reports the source record names a backup keeps:
// "source" inside a directory backup, "<file>.source" next to a file backup.
// Inside a directory backup, only these are trustprune's own files.
func isBackupSourceRecordName(name string) bool {
	return name == nssBackupSourceName || strings.HasSuffix(name, nssBackupSourceSuffix)
}

// backupBasenameUnix extracts a comparable unix timestamp from a backup
// basename. Supported forms:
//   - bare digits: "1761780000"
//   - legacy NSS: "cert8.db-1700000000", "cert.db-1700000000"
//   - Java: "cacerts-1761780000.bck" (any "<name>-<unix>.bck")
//   - current: "trustprune-backup-20261215T233000Z" (with an optional "-N")
//
// Use backupNameKey to order names; it also breaks same-second ties.
// Unparseable names return ok=false and are skipped by latest-backup selection.
func backupBasenameUnix(name string) (ts int64, ok bool) {
	if name == "" {
		return 0, false
	}
	if t, _, ok := parseBackupDirName(name); ok {
		return t.Unix(), true
	}
	if n, err := strconv.ParseInt(name, 10, 64); err == nil {
		return n, true
	}
	for _, prefix := range []string{"cert8.db-", "cert.db-"} {
		if strings.HasPrefix(name, prefix) {
			rest := name[len(prefix):]
			n, err := strconv.ParseInt(rest, 10, 64)
			if err != nil {
				return 0, false
			}
			return n, true
		}
	}
	if strings.HasSuffix(name, ".bck") {
		base := strings.TrimSuffix(name, ".bck")
		i := strings.LastIndexByte(base, '-')
		if i < 0 || i+1 >= len(base) {
			return 0, false
		}
		n, err := strconv.ParseInt(base[i+1:], 10, 64)
		if err != nil {
			return 0, false
		}
		return n, true
	}
	return 0, false
}

// pickLatestBackupName chooses the backup basename with the greatest parsed
// unix timestamp. When no name parses, it falls back to lexicographic SortNames
// (last wins) for older non-timestamp layouts used in tests.
func pickLatestBackupName(names []string) string {
	if len(names) == 0 {
		return ""
	}
	bestName := ""
	var bestTS int64
	found := false
	for _, name := range names {
		ts, ok := backupNameKey(name)
		if !ok {
			continue
		}
		if !found || ts > bestTS {
			bestName = name
			bestTS = ts
			found = true
		}
	}
	if found {
		return bestName
	}
	sorted := append([]string(nil), names...)
	file.SortNames(sorted)
	return sorted[len(sorted)-1]
}

// getLatestBackup returns the newest file or dir at a given path.
//
// Newer backups use unix-timestamp basenames (bare digits, legacy NSS
// cert8.db-<ts>/cert.db-<ts>, or Java <name>-<ts>.bck). Selection compares
// those parsed timestamps. If nothing parses, names are sorted lexicographically
// and the last entry is returned. Source sidecars are never selected.
func getLatestBackup(dir string) (string, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return "", err
	}
	if len(ents) == 0 {
		return "", nil
	}

	names := make([]string, 0, len(ents))
	for i := range ents {
		name := ents[i].Name()
		if isBackupSourceSidecar(name) {
			continue
		}
		names = append(names, name)
	}
	if len(names) == 0 {
		return "", nil
	}
	best := pickLatestBackupName(names)
	if best == "" {
		return "", nil
	}
	return filepath.Join(dir, best), nil
}

// getLatestBackupAmong merges directory listings and returns the path with the
// greatest parsed backup timestamp. primary is preferred for a given basename
// and on equal timestamps. A non-missing read error on primary is returned
// immediately; legacy is only consulted when primary is absent or readable.
// empty legacy is ignored. If no basename parses as a timestamp, falls back to
// lexicographic SortNames (last wins), still preferring primary for ties on the
// same basename.
type storeBackupCand struct {
	path        string
	fromPrimary bool
}

// listStoreBackupCandidates merges primary and legacy backup directory
// listings. primary is preferred for a given basename. A non-missing read
// error on primary is returned immediately; legacy is only consulted when
// primary is absent or readable. empty legacy is ignored.
func listStoreBackupCandidates(primary, legacy string) (map[string]storeBackupCand, []string, error) {
	seen := make(map[string]storeBackupCand)
	var names []string

	primaryEnts, primaryErr := os.ReadDir(primary)
	switch {
	case primaryErr == nil:
		for _, ent := range primaryEnts {
			name := ent.Name()
			if isBackupSourceSidecar(name) || isDarwinBackupStagingName(name) || isBackupRemovalName(name) {
				continue
			}
			seen[name] = storeBackupCand{path: filepath.Join(primary, name), fromPrimary: true}
			names = append(names, name)
		}
	case os.IsNotExist(primaryErr):
		// Fall through to legacy.
	default:
		return nil, nil, primaryErr
	}

	if legacy != "" {
		legacyEnts, legacyErr := os.ReadDir(legacy)
		switch {
		case legacyErr == nil:
			for _, ent := range legacyEnts {
				name := ent.Name()
				if isBackupSourceSidecar(name) || isDarwinBackupStagingName(name) || isBackupRemovalName(name) {
					continue
				}
				if _, ok := seen[name]; ok {
					continue
				}
				seen[name] = storeBackupCand{path: filepath.Join(legacy, name), fromPrimary: false}
				names = append(names, name)
			}
		case os.IsNotExist(legacyErr):
			// No legacy backups.
		default:
			// No usable primary entries and legacy is unreadable: surface that.
			if len(names) == 0 {
				return nil, nil, legacyErr
			}
		}
	}
	return seen, names, nil
}

// listStoreBackupPaths returns the merged backup paths, primary preferred
// for a given basename.
func listStoreBackupPaths(primary, legacy string) ([]string, error) {
	seen, names, err := listStoreBackupCandidates(primary, legacy)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(names))
	for _, name := range names {
		out = append(out, seen[name].path)
	}
	return out, nil
}

func getLatestBackupAmong(primary string, legacy string) (string, error) {
	seen, names, err := listStoreBackupCandidates(primary, legacy)
	if err != nil {
		return "", err
	}

	if len(names) == 0 {
		return "", nil
	}

	bestName := ""
	var bestTS int64
	bestPrimary := false
	found := false
	for _, name := range names {
		ts, ok := backupNameKey(name)
		if !ok {
			continue
		}
		c := seen[name]
		if !found || ts > bestTS || (ts == bestTS && c.fromPrimary && !bestPrimary) {
			bestName = name
			bestTS = ts
			bestPrimary = c.fromPrimary
			found = true
		}
	}
	if found {
		return seen[bestName].path, nil
	}

	// Nothing parsed: preserve prior lexicographic behavior.
	sorted := append([]string(nil), names...)
	file.SortNames(sorted)
	return seen[sorted[len(sorted)-1]].path, nil
}
