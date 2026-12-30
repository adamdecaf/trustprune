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
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/adamdecaf/trustprune/pkg/allowlist"
	"github.com/adamdecaf/trustprune/pkg/certutil"
	"github.com/adamdecaf/trustprune/pkg/file"
)

const (
	opensslBackupDir        = "openssl"
	opensslBackupFilename   = "ca-bundle.pem"
	opensslBackupSourceName = "source"
)

var (
	openSSLCertPaths = []string{
		"/etc/ssl/certs/ca-certificates.crt",  // Debian/Ubuntu/Alpine
		"/etc/pki/tls/certs/ca-bundle.crt",    // RHEL/CentOS/Fedora
		"/usr/local/etc/openssl/certs",        // Darwin Homebrew (Intel)
		"/usr/local/etc/openssl@3/certs",      // Darwin Homebrew openssl@3
		"/usr/local/etc/openssl@1.1/certs",    // Darwin Homebrew openssl@1.1
		"/opt/homebrew/etc/openssl/certs",     // Darwin Homebrew (Apple Silicon)
		"/opt/homebrew/etc/openssl@3/certs",   // Darwin Homebrew openssl@3 (Apple Silicon)
		"/opt/homebrew/etc/openssl@1.1/certs", // Darwin Homebrew openssl@1.1 (Apple Silicon)
	}

	openSSLRehashPaths = []string{
		"/usr/bin/c_rehash",                   // Ubuntu/Debian
		"/usr/local/opt/openssl/bin/c_rehash", // Darwin Homebrew (Intel)
		"/usr/local/opt/openssl@3/bin/c_rehash",
		"/usr/local/opt/openssl@1.1/bin/c_rehash",
		"/opt/homebrew/opt/openssl/bin/c_rehash", // Darwin Homebrew (Apple Silicon)
		"/opt/homebrew/opt/openssl@3/bin/c_rehash",
		"/opt/homebrew/opt/openssl@1.1/bin/c_rehash",
	}

	// gitHTTPSSLCAInfo is best-effort `git config --get http.sslCAInfo`.
	// Tests replace it so a developer gitconfig cannot leak into path lookup.
	gitHTTPSSLCAInfo = lookupGitHTTPSSLCAInfo

	// cRehashLookPath resolves c_rehash on PATH after openSSLRehashPaths.
	// Tests replace it.
	cRehashLookPath = exec.LookPath
)

type opensslStore struct {
	// path, when set, is an explicit store location (file or directory).
	// Tests inject a temp path via opensslStoreAt so real system CAs are never touched.
	path string
	// bundle is true when the store was created for CLI --bundle (OpenSSLBundleAt).
	bundle bool
}

var (
	_ Store             = opensslStore{}
	_ Lister            = opensslStore{}
	_ Modifier          = opensslStore{}
	_ Saver             = opensslStore{}
	_ Informer          = opensslStore{}
	_ MissingBackupHint = opensslStore{}
)

// OpenSSLStore returns an implementation of Store for OpenSSL / curl / git CA
// bundles and OpenSSL cert directories.
func OpenSSLStore() Store {
	return opensslStore{}
}

// opensslStoreAt returns an opensslStore pointed at path. Intended for tests.
func opensslStoreAt(path string) opensslStore {
	return opensslStore{path: path}
}

// OpenSSLBundleAt returns an openssl store for an explicit PEM CA bundle file.
// The path is not discovered from SSL_CERT_FILE, CURL_CA_BUNDLE, git, or
// distro defaults. Directories are rejected; hashed cert directories stay on
// OpenSSLStore without an explicit file (CLI --bundle).
func OpenSSLBundleAt(path string) (Store, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, errors.New("openssl --bundle path is empty")
	}
	st, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, storeNotFound("openssl", "CA bundle", path, "--bundle must name an existing PEM CA bundle file")
	}
	if err != nil {
		return nil, fmt.Errorf("openssl bundle %s: %w", path, err)
	}
	if st.IsDir() {
		return nil, fmt.Errorf("openssl --bundle %s is a directory; pass a PEM CA bundle file (hashed cert directories stay on --app openssl without --bundle)", path)
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("openssl --bundle %s is not a regular PEM file", path)
	}
	return opensslStore{path: path, bundle: true}, nil
}

func (s opensslStore) certPath() (string, error) {
	if s.path != "" {
		return resolveOpenSSLCertPath(s.path), nil
	}
	p, err := s.findCertPath()
	if err != nil {
		return "", err
	}
	return resolveOpenSSLCertPath(p), nil
}

// resolveOpenSSLCertPath follows symlinks so writes update the real file.
// On RHEL/Fedora, ca-bundle.crt is often a symlink into the ca-trust tree;
// renaming over the link would replace it with a regular file and break
// later update-ca-trust refreshes. If resolution fails, return path unchanged.
func resolveOpenSSLCertPath(path string) string {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil || resolved == "" {
		return path
	}
	return resolved
}

func (s opensslStore) Add(certs []*x509.Certificate) error {
	path, err := s.certPath()
	if err != nil {
		return err
	}
	if !file.Exists(path) {
		return storeNotFound("openssl", "CA bundle", path, "")
	}
	st, err := os.Stat(path)
	if err != nil {
		return err
	}
	if st.IsDir() {
		return s.addToDir(path, certs)
	}
	return s.addToFile(path, certs)
}

func (s opensslStore) addToFile(path string, certs []*x509.Certificate) error {
	existing, err := certutil.FromFileForAdd(path)
	if err != nil {
		if errors.Is(err, certutil.ErrNotPEMBundle) {
			return err
		}
		return fmt.Errorf("read %s: %w", path, err)
	}
	add, present := partitionNewCerts(existing.Certs, certs)
	if DryRun() {
		details := reportKeptRawPEM(existing.Entries)
		reportDryRunAdd("openssl", path, add, present, details...)
		return nil
	}
	reportAlreadyPresent(present)
	if len(add) == 0 {
		return nil
	}
	return s.replaceBundle(path, existing.AppendCerts(add))
}

func (s opensslStore) addToDir(dir string, certs []*x509.Certificate) error {
	existing, err := listOpenSSLDir(dir)
	if err != nil {
		return err
	}
	add, present := partitionNewCerts(existing, certs)
	pending := opensslDirRehashPending(dir, present)
	if DryRun() {
		var extras []string
		if len(add) > 0 || pending {
			if cmd := rehashCommandDisplay(dir); cmd != "" {
				extras = append(extras, "then run "+cmd)
			}
		}
		reportDryRunAdd("openssl", dir, add, present, extras...)
		return nil
	}
	reportAlreadyPresent(present)
	if len(add) == 0 && !pending {
		return nil
	}
	// Rehash when writing new files, or when files are already on disk
	// but hash links are missing (a retry after a failed rehash).
	if _, _, ok := rehashInvoke(dir); !ok {
		return errors.New("unable to find openssl c_rehash binary")
	}
	for i := range add {
		fp := certutil.GetHexSHA256Fingerprint(*add[i])
		path := filepath.Join(dir, fp+opensslDirCertExt())
		if err := certutil.ToFile(path, add[i:i+1]); err != nil {
			return err
		}
	}
	return s.rehash(dir, true)
}

func (s opensslStore) Backup() error {
	path, err := s.certPath()
	if err != nil {
		return err
	}
	if !file.Exists(path) {
		return storeNotFound("openssl", "CA bundle", path, "nothing to back up")
	}
	st, err := os.Stat(path)
	if err != nil {
		return err
	}
	if DryRun() {
		if st.IsDir() {
			names, err := listDirBasenames(path)
			if err != nil {
				return err
			}
			details := []string{fmt.Sprintf("mirror %s into %s/%s/<timestamp>", path, backupParentDisplay(), opensslBackupDir)}
			for _, name := range names {
				details = append(details, fmt.Sprintf("include %s", name))
			}
			reportDryRun("backup", "openssl", path, details...)
			return nil
		}
		reportDryRun("backup", "openssl", path,
			fmt.Sprintf("copy %s into %s/%s/<timestamp>/%s", path, backupParentDisplay(), opensslBackupDir, opensslBackupFilename),
			"record the bundle path in source")
		return nil
	}

	parent, err := getBackupDir(opensslBackupDir)
	if err != nil {
		return err
	}
	dir, err := mkdirExclusiveTimestamp(parent)
	if err != nil {
		return err
	}
	if st.IsDir() {
		if err := file.MirrorDir(path, dir); err != nil {
			_ = os.RemoveAll(dir)
			return fmt.Errorf("backup %s to %s: %w", path, dir, err)
		}
		return nil
	}
	dst := filepath.Join(dir, opensslBackupFilename)
	if err := file.CopyFile(path, dst); err != nil {
		_ = os.RemoveAll(dir)
		return fmt.Errorf("backup %s to %s: %w", path, dst, err)
	}
	if err := writeOpenSSLBackupSource(dir, path); err != nil {
		_ = os.RemoveAll(dir)
		return err
	}
	return nil
}

func (s opensslStore) GetLatestBackup() (string, error) {
	// Explicit PEM files match only backups recorded for that file. Discovery
	// of a PEM also accepts legacy backups with no source and ignores backups
	// recorded for another bundle. A live cert directory skips PEM backups,
	// which always write a source sidecar; directory mirrors never do. If
	// discovery cannot resolve a path, only unknown-source backups match.
	dest := s.path
	allowUnknown := dest == ""
	if dest == "" {
		if p, err := s.certPath(); err == nil {
			dest = p
		}
	}
	if dest != "" {
		isDir, err := opensslPathIsDir(dest)
		if err != nil {
			return "", err
		}
		if isDir {
			dir, err := latestOpenSSLDirBackupFor(dest)
			if err != nil {
				return "", fmt.Errorf("getLatestBackup: error getting openssl backup directory err=%w", err)
			}
			return dir, nil
		}
	}
	dir, err := latestOpenSSLFileBackupFor(dest, allowUnknown)
	if err != nil {
		return "", fmt.Errorf("getLatestBackup: error getting openssl backup directory err=%w", err)
	}
	return dir, nil
}

func (s opensslStore) GetInfo() *Info {
	info := &Info{Name: "OpenSSL"}
	if path, err := s.certPath(); err == nil {
		info.Path = path
	}
	bin := "openssl"
	if libre := findLibreSSLBin(); libre != "" {
		bin = libre
	}
	out, err := opensslVersionOutput(bin)
	if err != nil {
		return info
	}

	// 'LibreSSL 2.2.7' or 'OpenSSL 1.0.2g  1 Mar 2016'
	parts := strings.Split(out, " ")
	info.Name = strings.TrimSpace(parts[0])
	if len(parts) > 1 {
		info.Version = strings.TrimSpace(parts[1])
	}
	return info
}

func (s opensslStore) List(_ *ListOptions) ([]*x509.Certificate, error) {
	path, err := s.certPath()
	if err != nil {
		return nil, err
	}
	if !file.Exists(path) {
		return nil, storeNotFound("openssl", "CA bundle", path, "")
	}
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if st.IsDir() {
		return listOpenSSLDir(path)
	}
	certs, err := certutil.FromFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	return certs, nil
}

func (s opensslStore) Remove(al allowlist.Allowlist) error {
	path, err := s.certPath()
	if err != nil {
		return err
	}
	if !file.Exists(path) {
		return storeNotFound("openssl", "CA bundle", path, "nothing to allowlist")
	}
	st, err := os.Stat(path)
	if err != nil {
		return err
	}
	if st.IsDir() {
		return s.removeFromDir(path, al)
	}
	return s.removeFromFile(path, al)
}

func (s opensslStore) removeFromFile(path string, al allowlist.Allowlist) error {
	parsed, err := certutil.FromFileResult(path)
	if err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	kept, removed := parsed.KeepMatching(al.Matches)
	if len(kept.Certs) == 0 {
		return fmt.Errorf("allowlist would leave %s empty; refusing to write an empty bundle. Adjust the allowlist or restore from backup", path)
	}
	details := appendDryRunTexts(reportDryRunCertDetails("remove", removed), reportKeptRawPEM(kept.Entries)...)
	if finishAllowlist(al, "openssl", path, kept.Certs, removed, unparsablePEMLines("", kept.Entries), nil, details) {
		return nil
	}
	return s.replaceBundle(path, kept)
}

func (s opensslStore) removeFromDir(dir string, al allowlist.Allowlist) error {
	files, err := opensslCertFiles(dir)
	if err != nil {
		return err
	}
	type item struct {
		path    string
		kept    certutil.PEMResult
		removed []*x509.Certificate
	}
	var plan []item
	var totalKept int
	var allRemoved []*x509.Certificate
	for _, p := range files {
		parsed, err := certutil.FromFileResult(p)
		if err != nil {
			return fmt.Errorf("read %s: %w", p, err)
		}
		kept, removed := parsed.KeepMatching(al.Matches)
		plan = append(plan, item{path: p, kept: kept, removed: removed})
		totalKept += len(kept.Certs)
		allRemoved = append(allRemoved, removed...)
	}
	if totalKept == 0 {
		return fmt.Errorf("allowlist would leave %s empty; refusing to remove the last certificates. Adjust the allowlist or restore from backup", dir)
	}
	var keptCerts []*x509.Certificate
	var rawKeep []string
	var details []dryRunDetail
	for _, it := range plan {
		keptCerts = append(keptCerts, it.kept.Certs...)
		rawKeep = append(rawKeep, unparsablePEMLines("", it.kept.Entries)...)
		for i := range it.removed {
			details = append(details, dryRunCertLine(fmt.Sprintf("remove %s from %s", formatCertLine(it.removed[i]), it.path), it.removed[i]))
		}
		details = appendDryRunTexts(details, reportKeptRawPEM(it.kept.Entries)...)
	}
	var extras []string
	if DryRun() && !AllowlistCountOnly() {
		if cmd := rehashCommandDisplay(dir); cmd != "" {
			extras = append(extras, "then run "+cmd)
		}
	}
	if finishAllowlist(al, "openssl", dir, keptCerts, allRemoved, rawKeep, extras, details) {
		return nil
	}

	// Stage the pruned tree, then swap. A mid-loop failure must not leave the
	// live directory half-pruned (same safety as restoreDir).
	tmp := dir + ".restore-tmp"
	aside := dir + ".restore-old"
	if _, err := os.Lstat(aside); err == nil {
		return fmt.Errorf("previous restore left %s; inspect it and remove it, then rerun", aside)
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("stat %s: %w", aside, err)
	}
	if err := os.RemoveAll(tmp); err != nil {
		return err
	}
	if err := file.MirrorDir(dir, tmp); err != nil {
		_ = os.RemoveAll(tmp)
		return err
	}
	for _, it := range plan {
		if len(it.removed) == 0 {
			continue
		}
		rel, err := filepath.Rel(dir, it.path)
		if err != nil {
			_ = os.RemoveAll(tmp)
			return err
		}
		staged := filepath.Join(tmp, rel)
		if len(it.kept.Certs) == 0 && it.kept.Skipped == 0 {
			if err := os.Remove(staged); err != nil {
				_ = os.RemoveAll(tmp)
				return err
			}
			continue
		}
		if err := certutil.ToFileEntries(staged, it.kept.Entries); err != nil {
			_ = os.RemoveAll(tmp)
			return err
		}
	}
	if err := renameAside(dir, aside); err != nil {
		_ = os.RemoveAll(tmp)
		return err
	}
	if err := renameDir(tmp, dir); err != nil {
		_ = os.RemoveAll(tmp)
		if rerr := renameDir(aside, dir); rerr != nil {
			fmt.Fprintf(os.Stderr, "store/openssl: previous cert directory moved aside to %s\n", aside)
			return fmt.Errorf("%w (previous openssl cert dir still at %s)", err, aside)
		}
		return err
	}
	if err := s.rehash(dir, false); err != nil {
		failed := dir + ".restore-failed"
		_ = os.RemoveAll(failed)
		if rerr := renameDir(dir, failed); rerr != nil {
			fmt.Fprintf(os.Stderr, "store/openssl: previous cert directory moved aside to %s\n", aside)
			return fmt.Errorf("%w (previous openssl cert dir still at %s)", err, aside)
		}
		if rerr := renameDir(aside, dir); rerr != nil {
			_ = renameDir(failed, dir)
			fmt.Fprintf(os.Stderr, "store/openssl: previous cert directory moved aside to %s\n", aside)
			return fmt.Errorf("failed to restore previous openssl cert dir from %s: %w", aside, errors.Join(err, rerr))
		}
		_ = os.RemoveAll(failed)
		return err
	}
	if err := os.RemoveAll(aside); err != nil {
		fmt.Fprintf(os.Stderr, "store/openssl: warning: could not fully remove %s after allowlist: %v (remaining contents may be incomplete)\n", aside, err)
	}
	return nil
}

func (s opensslStore) Restore(where string) error {
	path, err := s.certPath()
	if err != nil {
		return err
	}
	src := where
	if src == "" {
		src, err = s.GetLatestBackup()
		if err != nil {
			return err
		}
		if src == "" {
			return s.MissingBackupError()
		}
	}

	liveIsDir, err := opensslPathIsDir(path)
	if err != nil {
		return err
	}
	if liveIsDir {
		return s.restoreDir(src, path)
	}
	return s.restoreFile(src, path)
}

func (s opensslStore) restoreFile(src, path string) error {
	return s.restoreFileForce(src, path, ForceRestore())
}

// RestoreRollback restores the backup at where for an automatic rollback.
// Unlike Restore it never honors --force on any branch, so a PEM backup
// recorded for a different bundle is refused even when allowlist ran with
// --force. The live path is classified once, and the restore uses that same
// path, so a path that changes type between lookups cannot route the
// rollback through Restore and its --force override. A PEM backup is not
// rolled back onto a cert directory, and a cert directory backup is not
// rolled back onto a PEM bundle.
func (s opensslStore) RestoreRollback(where string) error {
	path, err := s.certPath()
	if err != nil {
		return err
	}
	src := where
	if src == "" {
		src, err = s.GetLatestBackup()
		if err != nil {
			return err
		}
		if src == "" {
			return s.MissingBackupError()
		}
	}
	liveIsDir, err := opensslPathIsDir(path)
	if err != nil {
		return err
	}
	if liveIsDir {
		return s.restoreDir(src, path)
	}
	// A backup directory is a PEM backup only if it records its source.
	// A cert directory backup can hold a file named ca-bundle.pem, so the
	// file name alone does not make it a PEM backup. A legacy PEM backup
	// without a source record is refused here too, because it cannot be
	// told apart from a cert directory backup.
	if st, err := os.Stat(src); err == nil && st.IsDir() {
		pemBackup, err := opensslBackupHasSource(src)
		if err != nil {
			return fmt.Errorf("openssl backup %s: %w", src, err)
		}
		if !pemBackup {
			return fmt.Errorf("openssl backup %s is not a PEM backup with a source record and cannot restore into PEM bundle %s during automatic rollback", src, path)
		}
	}
	return s.restoreFileForce(src, path, false)
}

func (s opensslStore) restoreFileForce(src, path string, force bool) error {
	if err := checkNotOfflineDirMirror(src); err != nil {
		return err
	}
	srcFile, err := opensslBackupFile(src)
	if err != nil {
		return err
	}
	// Discovery and explicit PEM restores both refuse a backup recorded for a
	// different file unless -force. Source-less backups stay allowed.
	if err := checkOpenSSLBackupSource(src, path, true, force); err != nil {
		return err
	}
	certs, err := certutil.FromFile(srcFile)
	if err != nil {
		return fmt.Errorf("restore source %s is not a valid PEM bundle: %w; pass --backup to a PEM backup", srcFile, err)
	}
	if len(certs) == 0 {
		return fmt.Errorf("restore source %s contains no certificates; refusing to overwrite %s", srcFile, path)
	}
	if DryRun() {
		reportDryRun("restore", "openssl", path,
			fmt.Sprintf("source %s", srcFile),
			fmt.Sprintf("stage into %s.restore-tmp then swap over %s", path, path))
		return nil
	}
	if err := sslInstallFile(srcFile, path); err != nil {
		return fmt.Errorf("restore %s from %s: %w; re-run with permission to write that path (often sudo)", path, srcFile, err)
	}
	return nil
}

func (s opensslStore) restoreDir(src, dst string) error {
	st, err := os.Stat(src)
	if err != nil {
		return fmt.Errorf("openssl backup %s: %w", src, err)
	}
	if !st.IsDir() {
		return fmt.Errorf("openssl restore source %s is not a directory; the live store is a cert directory", src)
	}
	if err := checkNotOfflineDirMirror(src); err != nil {
		return err
	}
	// PEM file backups write a source sidecar (and ca-bundle.pem). Directory
	// mirrors never do. Refuse before any write, including an explicit -backup.
	pemBackup, err := opensslBackupHasSource(src)
	if err != nil {
		return fmt.Errorf("openssl backup %s: %w", src, err)
	}
	if pemBackup {
		return fmt.Errorf("openssl backup %s is a PEM bundle backup and cannot restore into cert directory %s", src, dst)
	}
	certFiles, err := opensslCertFiles(src)
	if err != nil {
		return err
	}
	if err := checkOpenSSLDirBackupFiles(src, dst, certFiles); err != nil {
		return err
	}
	if DryRun() {
		names, err := listDirBasenames(src)
		if err != nil {
			return err
		}
		details := restoreFileDetails(src, dst, names)
		if cmd := rehashCommandDisplay(dst); cmd != "" {
			details = append(details, "then run "+cmd)
		}
		reportDryRun("restore", "openssl", dst, details...)
		return nil
	}

	tmp := dst + ".restore-tmp"
	if err := os.RemoveAll(tmp); err != nil {
		return err
	}
	if err := file.MirrorDir(src, tmp); err != nil {
		_ = os.RemoveAll(tmp)
		return err
	}

	aside := dst + ".restore-old"
	liveExists := file.Exists(dst)
	if liveExists {
		if _, err := os.Lstat(aside); err == nil {
			_ = os.RemoveAll(tmp)
			return fmt.Errorf("previous restore left %s; inspect it and remove it, then rerun", aside)
		} else if !errors.Is(err, os.ErrNotExist) {
			_ = os.RemoveAll(tmp)
			return fmt.Errorf("stat %s: %w", aside, err)
		}
		if err := renameAside(dst, aside); err != nil {
			_ = os.RemoveAll(tmp)
			return err
		}
	}

	if err := renameDir(tmp, dst); err != nil {
		_ = os.RemoveAll(tmp)
		if liveExists {
			if rerr := renameDir(aside, dst); rerr != nil {
				fmt.Fprintf(os.Stderr, "store/openssl: previous cert directory moved aside to %s\n", aside)
				return fmt.Errorf("%w (previous openssl cert dir still at %s)", err, aside)
			}
		}
		return err
	}

	if err := s.rehash(dst, false); err != nil {
		if liveExists {
			failed := dst + ".restore-failed"
			_ = os.RemoveAll(failed)
			if rerr := renameDir(dst, failed); rerr != nil {
				fmt.Fprintf(os.Stderr, "store/openssl: previous cert directory moved aside to %s\n", aside)
				return fmt.Errorf("%w (previous openssl cert dir still at %s)", err, aside)
			}
			if rerr := renameDir(aside, dst); rerr != nil {
				_ = renameDir(failed, dst)
				fmt.Fprintf(os.Stderr, "store/openssl: previous cert directory moved aside to %s\n", aside)
				return fmt.Errorf("failed to restore previous openssl cert dir from %s: %w", aside, errors.Join(err, rerr))
			}
			_ = os.RemoveAll(failed)
		}
		return err
	}

	if liveExists {
		if err := os.RemoveAll(aside); err != nil {
			fmt.Fprintf(os.Stderr, "store/openssl: warning: could not fully remove %s after restore: %v (remaining contents may be incomplete)\n", aside, err)
		}
	}
	return nil
}

// replaceBundle writes bundle entries to a staging PEM then installs via
// sslInstallFile (sibling temp dir + rename swap).
func (s opensslStore) replaceBundle(path string, bundle certutil.PEMResult) error {
	if len(bundle.Certs) == 0 {
		return fmt.Errorf("refusing to write an empty bundle to %s", path)
	}
	tmp, err := os.CreateTemp("", "trustprune-openssl-*.pem")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	_ = tmp.Close()
	defer func() { _ = os.Remove(tmpName) }()

	if err := certutil.ToFileEntries(tmpName, bundle.Entries); err != nil {
		return fmt.Errorf("stage openssl bundle: %w", err)
	}
	if err := sslInstallFile(tmpName, path); err != nil {
		return fmt.Errorf("write %s: %w; re-run with permission to write that path (often sudo)", path, err)
	}
	return nil
}

// opensslCanonicalPath returns an absolute, cleaned path, following symlinks
// when they resolve so backup source matches the file that would be written.
func opensslCanonicalPath(p string) string {
	if abs, err := filepath.Abs(p); err == nil {
		p = abs
	}
	p = filepath.Clean(p)
	return resolveOpenSSLCertPath(p)
}

func sameOpenSSLPath(recorded, dest string) bool {
	return opensslCanonicalPath(recorded) == opensslCanonicalPath(dest)
}

func opensslBackupSourceFile(src string) string {
	st, err := os.Stat(src) // #nosec G703 -- src is a trustprune backup path or dest store
	if err == nil && st.IsDir() {
		return filepath.Join(src, opensslBackupSourceName)
	}
	if filepath.Base(src) == opensslBackupFilename {
		return filepath.Join(filepath.Dir(src), opensslBackupSourceName)
	}
	return src + "." + opensslBackupSourceName
}

func writeOpenSSLBackupSource(dir, storePath string) error {
	path := filepath.Join(dir, opensslBackupSourceName)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = f.WriteString(opensslCanonicalPath(storePath) + "\n")
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(path)
	}
	return err
}

func readOpenSSLBackupSource(src string) (string, error) {
	b, err := os.ReadFile(opensslBackupSourceFile(src))
	if os.IsNotExist(err) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return sourceRecordPath(b), nil
}

// checkOpenSSLBackupSource refuses a restore whose backup was taken from a
// different PEM than dest. Backups without a recorded source are allowed only
// when allowUnknown is set. force skips a path mismatch.
func checkOpenSSLBackupSource(backup, dst string, allowUnknown, force bool) error {
	recorded, err := readOpenSSLBackupSource(backup)
	if err != nil {
		return fmt.Errorf("reading source of openssl backup %s: %w", backup, err)
	}
	if recorded == "" {
		if allowUnknown || force {
			return nil
		}
		return fmt.Errorf("openssl backup %s has no recorded store path; pass it with restore --backup to use it", backup)
	}
	if sameOpenSSLPath(recorded, dst) {
		return nil
	}
	if force {
		return nil
	}
	return fmt.Errorf("refusing restore: openssl backup %s was taken from %s, not %s; pass --force to restore into a different path", backup, recorded, opensslCanonicalPath(dst))
}

// latestOpenSSLDirBackupFor returns the newest openssl backup directory that is
// a cert-directory mirror. PEM backups record a source sidecar and are
// skipped; directory mirrors never write one. It passes over directory
// mirrors whose manifest names a certificate directory other than dest, so
// alternating between two certificate directories restores (and reuses) the
// newest mirror of the active one. A mirror without a manifest is kept.
func latestOpenSSLDirBackupFor(dest string) (string, error) {
	uhome := file.HomeDir()
	if uhome == "" {
		return "", fmt.Errorf("home directory is unavailable")
	}
	dirs := []string{filepath.Join(primaryBackupParent(uhome), opensslBackupDir)}
	if lp := legacyBackupParent(uhome); lp != "" {
		dirs = append(dirs, filepath.Join(lp, opensslBackupDir))
	}

	best, bestTS := "", int64(-1)
	for _, d := range dirs {
		ents, err := os.ReadDir(d)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return "", err
		}
		for _, ent := range ents {
			if !ent.IsDir() {
				continue
			}
			ts, ok := backupNameKey(ent.Name())
			if !ok {
				continue
			}
			if ts < bestTS {
				continue
			}
			path := filepath.Join(d, ent.Name())
			pemBackup, err := opensslBackupHasSource(path)
			if err != nil {
				return "", err
			}
			if pemBackup {
				continue
			}
			if dest != "" {
				if m, merr := ReadBackupManifest(path); merr == nil && m.StorePath != "" && !sameOpenSSLPath(m.StorePath, dest) {
					continue
				}
			}
			if ts == bestTS && best != "" {
				continue
			}
			best, bestTS = path, ts
		}
	}
	return best, nil
}

// opensslBackupHasSource reports whether dir contains the PEM backup sidecar.
// PEM file backups always write it; directory mirrors never do. A legacy PEM
// backup with no sidecar is not detected here.
func opensslBackupHasSource(dir string) (bool, error) {
	_, err := os.Lstat(filepath.Join(dir, opensslBackupSourceName)) // #nosec G703 -- dir is a trustprune backup directory
	if err == nil {
		return true, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return false, err
}

// latestOpenSSLFileBackupFor returns the newest openssl backup directory
// recorded for storePath. Backups without a recorded source are considered
// only when allowUnknown is true. Empty storePath only matches unknown-source
// backups.
func latestOpenSSLFileBackupFor(storePath string, allowUnknown bool) (string, error) {
	uhome := file.HomeDir()
	if uhome == "" {
		return "", fmt.Errorf("home directory is unavailable")
	}
	dirs := []string{filepath.Join(primaryBackupParent(uhome), opensslBackupDir)}
	if lp := legacyBackupParent(uhome); lp != "" {
		dirs = append(dirs, filepath.Join(lp, opensslBackupDir))
	}

	best, bestTS := "", int64(-1)
	for _, d := range dirs {
		ents, err := os.ReadDir(d)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return "", err
		}
		for _, ent := range ents {
			if !ent.IsDir() {
				continue
			}
			ts, ok := backupNameKey(ent.Name())
			if !ok {
				continue
			}
			if ts < bestTS {
				continue
			}
			path := filepath.Join(d, ent.Name())
			if !file.Exists(filepath.Join(path, opensslBackupFilename)) {
				continue
			}
			recorded, err := readOpenSSLBackupSource(path)
			if err != nil {
				return "", err
			}
			match := false
			switch {
			case recorded != "" && storePath != "" && sameOpenSSLPath(recorded, storePath):
				match = true
			case recorded == "" && allowUnknown:
				match = true
			}
			if !match {
				continue
			}
			if ts == bestTS && best != "" {
				continue
			}
			best, bestTS = path, ts
		}
	}
	return best, nil
}

// MissingBackupError is the restore/allowlist hint when no openssl backup
// matches this store. For --bundle it names the PEM, includes --bundle in
// the suggested backup command, and, when a latest backup was recorded for
// a different PEM, points at --backup <dir> --force.
func (s opensslStore) MissingBackupError() error {
	dest := s.path
	if p, err := s.certPath(); err == nil && p != "" {
		dest = p
	}
	if s.bundle && dest != "" {
		return opensslBundleNoBackupError(dest)
	}
	return errNoBackupCmd("openssl", opensslBackupDir, "trustprune backup --app openssl")
}

func opensslBundleNoBackupError(dest string) error {
	dest = opensslCanonicalPath(dest)
	cmd := "trustprune backup --app openssl --bundle " + dest
	latest, recorded, err := latestOpenSSLPEMBackup()
	if err == nil && latest != "" && recorded != "" && !sameOpenSSLPath(recorded, dest) {
		return fmt.Errorf("no backup for %s (latest openssl backup is for %s; use --backup %s --force); run: %s", dest, recorded, latest, cmd)
	}
	return errNoBackupCmd(dest, opensslBackupDir, cmd)
}

// latestOpenSSLPEMBackup returns the newest PEM file backup (a directory
// containing ca-bundle.pem) and the store path recorded in its source
// sidecar. recorded is empty for a legacy backup with no sidecar.
func latestOpenSSLPEMBackup() (dir, recorded string, err error) {
	uhome := file.HomeDir()
	if uhome == "" {
		return "", "", fmt.Errorf("home directory is unavailable")
	}
	dirs := []string{filepath.Join(primaryBackupParent(uhome), opensslBackupDir)}
	if lp := legacyBackupParent(uhome); lp != "" {
		dirs = append(dirs, filepath.Join(lp, opensslBackupDir))
	}

	best, bestRecorded, bestTS := "", "", int64(-1)
	for _, d := range dirs {
		ents, err := os.ReadDir(d)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return "", "", err
		}
		for _, ent := range ents {
			if !ent.IsDir() {
				continue
			}
			ts, ok := backupNameKey(ent.Name())
			if !ok {
				continue
			}
			if ts < bestTS {
				continue
			}
			path := filepath.Join(d, ent.Name())
			if !file.Exists(filepath.Join(path, opensslBackupFilename)) {
				continue
			}
			src, err := readOpenSSLBackupSource(path)
			if err != nil {
				return "", "", err
			}
			if ts == bestTS && best != "" {
				continue
			}
			best, bestRecorded, bestTS = path, src, ts
		}
	}
	return best, bestRecorded, nil
}

// checkNotOfflineDirMirror refuses to restore from an offline OpenSSL
// cert-directory backup into the host store. Such a backup mirrors the
// guest directory, so its contents, including any ca-bundle.pem or source
// entry, are guest data, which the guest controls. Only an offline PEM
// bundle backup, marked by the bundle marker beside it, can be restored
// explicitly. The enclosing backup is found by walking up from the source
// path as given and from its symlink-resolved path, so a file in a
// subdirectory of the mirror, or a symlink alias outside the offline
// namespace, is refused too.
func checkNotOfflineDirMirror(src string) error {
	abs, err := filepath.Abs(src)
	if err != nil {
		return err
	}
	starts := []string{abs}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil && resolved != abs {
		starts = append(starts, resolved)
	}
	for _, start := range starts {
		for p := start; ; p = filepath.Dir(p) {
			if isOfflineBackupPath(p) {
				if !offlineBundleBackup(p) {
					return fmt.Errorf("openssl backup %s is inside an offline certificate directory backup and cannot restore into the host store", src)
				}
				break
			}
			if filepath.Dir(p) == p {
				break
			}
		}
	}
	return nil
}

func opensslBackupFile(src string) (string, error) {
	st, err := os.Stat(src)
	if err != nil {
		return "", fmt.Errorf("openssl backup %s: %w", src, err)
	}
	if st.IsDir() {
		candidate := filepath.Join(src, opensslBackupFilename)
		if !file.Exists(candidate) {
			return "", fmt.Errorf("openssl backup dir %s has no %s; pass --backup to a PEM backup", src, opensslBackupFilename)
		}
		return candidate, nil
	}
	return src, nil
}

func opensslPathIsDir(path string) (bool, error) {
	st, err := os.Stat(path) // #nosec G703 -- stat only; path is a user-selected store
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	return st.IsDir(), nil
}

// opensslDirRehashPending reports that at least one already-present
// certificate in dir has no hash symlink pointing at its source file,
// so a previous add may have written the file but not finished rehash.
// Source files may use any name listOpenSSLDir accepts, not only a
// fingerprint-based name from add.
func opensslDirRehashPending(dir string, present []*x509.Certificate) bool {
	if len(present) == 0 {
		return false
	}
	need := make(map[string]struct{}, len(present))
	for _, c := range present {
		if c == nil {
			continue
		}
		need[certutil.GetHexSHA256Fingerprint(*c)] = struct{}{}
	}
	files, err := opensslCertFiles(dir)
	if err != nil {
		return true
	}
	links := opensslDirCertHashLinks(dir)
	found := make(map[string]struct{})
	for _, p := range files {
		certs, err := certutil.FromFile(p)
		if err != nil {
			continue
		}
		resolved := p
		if rp, err := filepath.EvalSymlinks(p); err == nil {
			resolved = rp
		}
		hashes, ok := links[resolved]
		if !ok || len(hashes) == 0 {
			continue
		}
		for _, c := range certs {
			if c == nil {
				continue
			}
			fp := certutil.GetHexSHA256Fingerprint(*c)
			sub := opensslSubjectHashHex(c)
			if sub == "" {
				// Unverifiable subject hash is not proof that rehash finished.
				continue
			}
			if _, ok := hashes[sub]; ok {
				found[fp] = struct{}{}
			}
		}
	}
	for fp := range need {
		if _, ok := found[fp]; !ok {
			return true
		}
	}
	return false
}

// isOpenSSLHashLinkName reports c_rehash / certhash names such as
// 4a6481c9.0 (and CRL links such as 4a6481c9.r0). Other symlinks,
// including a name like backup, are not hash links.
func isOpenSSLHashLinkName(name string) bool {
	if len(name) < 10 || name[8] != '.' {
		return false
	}
	for i := 0; i < 8; i++ {
		c := name[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	rest := strings.TrimPrefix(name[9:], "r")
	if rest == "" {
		return false
	}
	for i := 0; i < len(rest); i++ {
		if rest[i] < '0' || rest[i] > '9' {
			return false
		}
	}
	return true
}

// isOpenSSLCertHashLinkName reports certificate hash links such as
// ce100da1.0. CRL links such as ce100da1.r0 are not certificate links.
func isOpenSSLCertHashLinkName(name string) bool {
	if len(name) < 10 || name[8] != '.' {
		return false
	}
	for i := 0; i < 8; i++ {
		c := name[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	if name[9] == 'r' {
		return false
	}
	for i := 9; i < len(name); i++ {
		if name[i] < '0' || name[i] > '9' {
			return false
		}
	}
	return true
}

// opensslDirCertHashLinks maps a resolved source-file path to the
// 8-hex subject hashes of certificate hash symlinks that point at it.
func opensslDirCertHashLinks(dir string) map[string]map[string]struct{} {
	out := make(map[string]map[string]struct{})
	ents, err := os.ReadDir(dir)
	if err != nil {
		return out
	}
	for _, e := range ents {
		name := e.Name()
		if !isOpenSSLCertHashLinkName(name) {
			continue
		}
		p := filepath.Join(dir, name)
		st, err := os.Lstat(p)
		if err != nil || st.Mode()&os.ModeSymlink == 0 {
			continue
		}
		target, err := filepath.EvalSymlinks(p)
		if err != nil {
			continue
		}
		if out[target] == nil {
			out[target] = make(map[string]struct{})
		}
		out[target][name[:8]] = struct{}{}
	}
	return out
}

func opensslSubjectHashHex(cert *x509.Certificate) string {
	if cert == nil || len(cert.Raw) == 0 {
		return ""
	}
	bin := opensslX509Bin()
	if bin == "" {
		return ""
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	if len(pemBytes) == 0 {
		return ""
	}
	cmd := exec.Command(bin, "x509", "-subject_hash", "-noout")
	cmd.Stdin = bytes.NewReader(pemBytes)
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	h := strings.ToLower(strings.TrimSpace(string(out)))
	if len(h) != 8 {
		return ""
	}
	for i := 0; i < 8; i++ {
		c := h[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return ""
		}
	}
	return h
}

func opensslX509Bin() string {
	if p := findLibreSSLBin(); p != "" {
		return p
	}
	if p, err := opensslLookPath("openssl"); err == nil && p != "" {
		return p
	}
	if c := findCRehash(); c != "" {
		cand := filepath.Join(filepath.Dir(c), "openssl")
		if file.Exists(cand) {
			return cand
		}
	}
	return ""
}

func listOpenSSLDir(dir string) ([]*x509.Certificate, error) {
	files, err := opensslCertFiles(dir)
	if err != nil {
		return nil, err
	}
	var certs []*x509.Certificate
	for _, p := range files {
		got, err := certutil.FromFile(p)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", p, err)
		}
		certs = append(certs, got...)
	}
	return certs, nil
}

// checkOpenSSLDirBackupFiles refuses a cert-directory backup with no
// certificate files, or with a zero-byte *.pem/*.crt, before any write
// (dry-run included). MirrorDir would otherwise install those empty files
// over the live store.
func checkOpenSSLDirBackupFiles(src, dst string, certFiles []string) error {
	for _, p := range certFiles {
		fi, err := os.Lstat(p)
		if err != nil {
			return fmt.Errorf("openssl backup %s: %w", p, err)
		}
		if fi.Mode().IsRegular() && fi.Size() == 0 {
			return fmt.Errorf("restore source %s has empty %s; refusing to overwrite %s", src, filepath.Base(p), dst)
		}
	}
	if len(certFiles) == 0 {
		return fmt.Errorf("restore source %s contains no certificates; refusing to overwrite %s", src, dst)
	}
	return nil
}

func opensslCertFiles(dir string) ([]string, error) {
	var out []string
	seen := map[string]struct{}{}
	for _, pattern := range []string{"*.pem", "*.crt"} {
		matches, err := filepath.Glob(filepath.Join(dir, pattern))
		if err != nil {
			return nil, err
		}
		for _, m := range matches {
			st, err := os.Lstat(m)
			if err != nil {
				continue
			}
			if st.IsDir() {
				continue
			}
			if isCerthashAliasPEM(m) {
				continue
			}
			if _, ok := seen[m]; ok {
				continue
			}
			seen[m] = struct{}{}
			out = append(out, m)
		}
	}
	file.SortNames(out)
	return out, nil
}

// findCertPath returns the first existing OpenSSL / LibreSSL CA location.
//
// Order: explicit store path, SSL_CERT_FILE, CURL_CA_BUNDLE, LibreSSL
// candidates when a LibreSSL binary is present, openSSLCertPaths, then git
// http.sslCAInfo. Darwin /etc/ssl/cert.pem is never chosen as a default
// (that file is -app ssl). On other OSes that path is a LibreSSL candidate
// only. An explicit SSL_CERT_FILE / CURL_CA_BUNDLE still wins if set.
func (s opensslStore) findCertPath() (string, error) {
	if s.path != "" {
		if file.Exists(s.path) {
			return s.path, nil
		}
		return "", storeNotFound("openssl", "CA bundle", s.path, "")
	}

	for _, raw := range []string{os.Getenv("SSL_CERT_FILE"), os.Getenv("CURL_CA_BUNDLE")} {
		p := strings.TrimSpace(raw)
		if p != "" && file.Exists(p) {
			return p, nil
		}
	}
	if findLibreSSLBin() != "" {
		for _, p := range libreSSLCertPaths {
			if skipLibreSSLCertPath(p) {
				continue
			}
			if libreSSLPathExists(p) {
				return p, nil
			}
		}
	}
	for i := range openSSLCertPaths {
		p := openSSLCertPaths[i]
		if skipOpenSSLDefault(p) {
			continue
		}
		if file.Exists(p) {
			return p, nil
		}
	}
	if p := gitHTTPSSLCAInfo(); p != "" && !skipOpenSSLDefault(p) && file.Exists(p) {
		return p, nil
	}
	return "", storeNotFound("openssl", "CA bundle", "", "no SSL_CERT_FILE, CURL_CA_BUNDLE, or known system bundle was found")
}

func skipOpenSSLDefault(path string) bool {
	if path == "" {
		return true
	}
	return filepath.Clean(path) == filepath.Clean(defaultDarwinSSLCertPEM)
}

func lookupGitHTTPSSLCAInfo() string {
	out, err := exec.Command("git", "config", "--get", "--path", "http.sslCAInfo").Output()
	if err != nil {
		out, err = exec.Command("git", "config", "--get", "http.sslCAInfo").Output()
		if err != nil {
			return ""
		}
	}
	return strings.TrimSpace(string(out))
}

func findCRehash() string {
	for i := range openSSLRehashPaths {
		if file.Exists(openSSLRehashPaths[i]) {
			return openSSLRehashPaths[i]
		}
	}
	if p, err := cRehashLookPath("c_rehash"); err == nil {
		return p
	}
	return ""
}

var rehashHook func(dir string)

func (s opensslStore) rehash(dir string, required bool) error {
	if rehashHook != nil {
		rehashHook(dir)
	}
	bin, args, ok := rehashInvoke(dir)
	if !ok {
		if required {
			return errors.New("unable to find openssl c_rehash binary")
		}
		return nil
	}

	if findLibreSSLBin() != "" {
		if err := dropDanglingCerthashAliases(dir); err != nil {
			return err
		}
		if err := promoteCRTsForCerthash(dir); err != nil {
			return err
		}
		// Renaming a .crt to .pem can leave a previous alias pointing at the
		// old name; drop those before certhash tries to open them.
		if err := dropDanglingCerthashAliases(dir); err != nil {
			return err
		}
	}

	cmd := exec.Command(bin, args...) // #nosec G204 -- bin is c_rehash or a discovered LibreSSL openssl; args are certhash and the cert dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		if debug {
			fmt.Printf("store/openssl: Command was: %s\n", strings.Join(cmd.Args, " "))
			fmt.Printf("store/openssl: Output: %q\n", string(out))
		}
		return err
	}
	return nil
}

// mkdirExclusiveTimestamp creates parent/trustprune-backup-YYYYMMDDTHHMMSSZ
// (UTC) with exclusive Mkdir. When backups from the same second already
// exist it starts above the highest suffix there (-2, -3, ...), so a name
// freed by --keep is never reused below a retained backup and the new
// directory always sorts last. An exclusive Mkdir still settles races. The
// created path is recorded for BackupWithPath.
func mkdirExclusiveTimestamp(parent string) (string, error) {
	now := backupNow()
	start := highestBackupSeq(parent, now) + 1
	for seq := start; seq <= maxBackupNameSeq; seq++ {
		candidate := filepath.Join(parent, backupDirName(now, seq))
		err := os.Mkdir(candidate, os.ModeDir|backupDirPerms)
		if err == nil {
			recordBackupPath(candidate)
			return candidate, nil
		}
		if os.IsExist(err) {
			continue
		}
		return "", fmt.Errorf("create backup dir %s: %w", candidate, err)
	}
	return "", fmt.Errorf("create backup dir in %s: more than %d backups in one second", parent, maxBackupNameSeq)
}
