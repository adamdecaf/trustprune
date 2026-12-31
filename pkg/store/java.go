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
	"bufio"
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/adamdecaf/trustprune/pkg/allowlist"
	"github.com/adamdecaf/trustprune/pkg/certutil"
	"github.com/adamdecaf/trustprune/pkg/file"
)

const (
	keystoreTamperedMessage = "Keystore was tampered with, or password was incorrect"
)

const javaStorePassEnv = "TRUSTPRUNE_JAVA_STOREPASS"

var (
	defaultKeystorePassword = "changeit"
	javaBackupDir           = "java"

	// keytoolTimeout bounds every keytool process so a password prompt or a
	// hung child cannot block forever. JVM startup on slow or arm64 hosts can
	// take tens of seconds, so leave generous headroom. Tests override this to
	// a short duration.
	keytoolTimeout = 2 * time.Minute

	// keytoolWaitDelay bounds how long Run waits for I/O after the process is
	// canceled. Needed when a child (keytool under sudo) keeps stdout open.
	keytoolWaitDelay = 2 * time.Second

	// keytoolSudoPath is the sudo binary used when runKeytool is asked to
	// escalate. Tests replace it with a wrapper; never a reason to call real
	// sudo from unit tests.
	keytoolSudoPath = "sudo"

	// findTimeoutBin locates coreutils `timeout` so a sudo-wrapped keytool can
	// be killed as root. Tests override this.
	findTimeoutBin = defaultFindTimeoutBin
)

// keystorePassword is the effective keystore password for keytool calls.
// When TRUSTPRUNE_JAVA_STOREPASS is set (non-empty after trim), that value is
// used; otherwise the Java default "changeit". No other passwords are guessed.
// Custom passwords are never placed on keytool/sudo argv; see prepareStorepass.
func keystorePassword() string {
	if v := strings.TrimSpace(os.Getenv(javaStorePassEnv)); v != "" {
		return v
	}
	return defaultKeystorePassword
}

// prepareStorepass returns keytool argv fragments and optional child env
// overrides for the store password. The default "changeit" stays as
// "-storepass changeit". A custom password uses "-storepass:env
// TRUSTPRUNE_JAVA_STOREPASS" with the trimmed value supplied in the child
// environment (and sudo --preserve-env) so the secret never appears in
// process or sudo argv. Prefer :env over :file because keytool's :file
// reader only takes the first line. Requires keytool -storepass:env (JDK 6+).
func prepareStorepass() (flags []string, env []string, err error) {
	pass := keystorePassword()
	if pass == defaultKeystorePassword {
		return []string{"-storepass", defaultKeystorePassword}, nil, nil
	}
	return []string{"-storepass:env", javaStorePassEnv},
		[]string{javaStorePassEnv + "=" + pass}, nil
}

// redactKeytoolArgs replaces -storepass values so debug logs never print secrets.
// -storepass:env's next arg is only the env var name (not secret).
func redactKeytoolArgs(args []string) []string {
	out := make([]string, len(args))
	copy(out, args)
	for i := 0; i < len(out)-1; i++ {
		if out[i] == "-storepass" {
			out[i+1] = "***"
		}
	}
	return out
}

// environWithOverrides returns base (or os.Environ) with override keys replaced.
func environWithOverrides(base []string, overrides []string) []string {
	if len(overrides) == 0 {
		return base
	}
	if base == nil {
		base = os.Environ()
	}
	drop := make(map[string]struct{}, len(overrides))
	for _, o := range overrides {
		if i := strings.IndexByte(o, '='); i > 0 {
			drop[o[:i]] = struct{}{}
		}
	}
	out := make([]string, 0, len(base)+len(overrides))
	for _, e := range base {
		if i := strings.IndexByte(e, '='); i > 0 {
			if _, ok := drop[e[:i]]; ok {
				continue
			}
		}
		out = append(out, e)
	}
	return append(out, overrides...)
}

type javaStore struct {
	// keystoreOverride, when set, is the cacerts (or other) keystore file to
	// use instead of searching JAVA_HOME / platform install paths. CLI --store
	// with --app java sets this for list, backup, connect, restore, add, and
	// allowlist.
	keystoreOverride string
}

var (
	_ Store    = javaStore{}
	_ Lister   = javaStore{}
	_ Modifier = javaStore{}
	_ Saver    = javaStore{}
	_ Informer = javaStore{}
)

// JavaStore returns an implementation of Store for Java certificate stores
//
// Docs:
// - https://docs.oracle.com/cd/E19830-01/819-4712/ablqw/index.html
// - https://www.sslshopper.com/article-most-common-java-keytool-keystore-commands.html
func JavaStore() Store {
	return javaStore{}
}

// JavaStoreAt returns a Java store that always uses the given keystore file
// path instead of searching JAVA_HOME. path must be an existing non-empty file.
func JavaStoreAt(path string) Store {
	return javaStore{keystoreOverride: path}
}

func (s javaStore) tool() keytool {
	k := ktool
	k.explicitKeystore = s.keystoreOverride
	return k
}

func (s javaStore) keystorePath() (string, error) {
	return s.tool().getKeystorePath()
}

func validateJavaKeystoreFile(path string) (string, error) {
	st, err := os.Stat(path)
	if err != nil {
		return "", fmt.Errorf("store/java: keystore %s: %w", path, err)
	}
	if st.IsDir() {
		return "", fmt.Errorf("store/java: keystore path %s is a directory, need the cacerts file", path)
	}
	if !st.Mode().IsRegular() {
		return "", fmt.Errorf("store/java: keystore path %s is not a regular file", path)
	}
	if st.Size() == 0 {
		return "", fmt.Errorf("store/java: keystore %s is empty", path)
	}
	return path, nil
}

func (s javaStore) Add(certs []*x509.Certificate) error {
	if DryRun() {
		kpath, err := s.keystorePath()
		if err != nil {
			return err
		}
		details := reportDryRunCerts("add", certs)
		reportDryRun("add certificates to", "java", kpath, details...)
		return nil
	}

	dir, err := os.MkdirTemp("", "trustprune-java-add")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(dir) }()

	for i := range certs {
		// Write each cert to its own file and then add it
		fp := certutil.GetHexSHA256Fingerprint(*certs[i])
		path := filepath.Join(dir, fmt.Sprintf("%s.pem", fp))
		err := certutil.ToFile(path, certs[i:i+1])
		if err != nil {
			return err
		}

		// this replace is too simplistic
		alias := strings.ReplaceAll(certutil.StringifyPKIXName(certs[i].Subject), " ", "_")
		err = s.tool().addCertificate(path, alias)
		if err != nil {
			return err
		}
	}
	return nil
}

func (s javaStore) Backup() error {
	kpath, err := s.keystorePath()
	if err != nil {
		return err
	}
	if DryRun() {
		_, filename := filepath.Split(kpath)
		reportDryRun("backup", "java", kpath,
			fmt.Sprintf("copy %s to %s/%s/%s-<timestamp>.bck", kpath, backupParentDisplay(), javaBackupDir, filename))
		return nil
	}
	dir, err := getBackupDir(javaBackupDir)
	if err != nil {
		return err
	}

	_, filename := filepath.Split(kpath)
	// The backup is published together with a record of which keystore it
	// came from, so restore never copies it over a different keystore
	// (-store backups share the java/ directory).
	path, err := createJavaBackupFile(dir, filename, time.Now().Unix(), kpath)
	if err != nil {
		return err
	}
	recordBackupPath(path)
	return nil
}

// javaBackupBeforePublish is a test hook run after the temp copy and .source
// record are durable but before the final .bck name is published.
var javaBackupBeforePublish = func() error { return nil }

// createJavaBackupFile copies src into a new, never-overwritten backup in dir
// and records src as its source keystore.
//
// The copy is written and fsynced under a temp name that listing ignores
// ("."+filename+"-*.partial"), then the .source record is written (O_EXCL) and
// fsynced, and only then is the copy published with os.Link to the final
// ".bck" name (fails if it exists). An interrupted run therefore never leaves
// a .bck without its record, or a partial .bck.
//
// The name is "<filename>-<unix>.bck"; on collision a counter goes before the
// timestamp ("<filename>.<n>-<unix>.bck") so the timestamp still parses.
func createJavaBackupFile(dir, filename string, unix int64, src string) (string, error) {
	targetBefore := javaResolvedPath(src)
	in, err := os.Open(src)
	if err != nil {
		return "", err
	}
	defer func() { _ = in.Close() }()
	st, err := in.Stat()
	if err != nil {
		return "", err
	}
	if opened, err := os.Stat(targetBefore); err != nil || !os.SameFile(st, opened) || javaResolvedPath(src) != targetBefore {
		return "", fmt.Errorf("store/java: keystore %s changed while its backup started; retry the backup", src)
	}

	tmp, err := os.CreateTemp(dir, "."+filename+"-*.partial")
	if err != nil {
		return "", err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }() // the published .bck is a hard link
	_, err = io.Copy(tmp, in)
	if err == nil {
		err = tmp.Chmod(st.Mode().Perm())
	}
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return "", err
	}
	if tst, err := os.Stat(tmpName); err != nil {
		return "", err
	} else if tst.Size() != st.Size() {
		return "", fmt.Errorf("store/java: short backup copy of %s (%d of %d bytes)", src, tst.Size(), st.Size())
	}
	// The .target sidecar records the resolved keystore. If src resolved
	// elsewhere at any point around the copy, the copy may hold another
	// keystore's bytes, so refuse rather than record the wrong target.
	if javaResolvedPath(src) != targetBefore {
		return "", fmt.Errorf("store/java: keystore %s resolved to a different file while it was copied; retry the backup", src)
	}

	// Hold the cleanup lock while choosing and publishing the name, so a
	// cleanup cannot free a name between the check and the publish.
	unlock, err := lockJavaCleanup(dir)
	if err != nil {
		return "", err
	}
	defer unlock()
	for n := 0; n < 1000; n++ {
		name := fmt.Sprintf("%s-%d.bck", filename, unix)
		if n > 0 {
			name = fmt.Sprintf("%s.%d-%d.bck", filename, n, unix)
		}
		dst := filepath.Join(dir, name)
		// A name with any leftover sidecar is not reused, so a --keep
		// cleanup of an older backup by that name never removes this
		// backup's record.
		if javaBackupNameTaken(dst) {
			continue
		}
		if javaResolvedPath(src) != targetBefore {
			return "", fmt.Errorf("store/java: keystore %s resolved to a different file while it was copied; retry the backup", src)
		}
		if err := writeJavaBackupSource(dst, src, targetBefore); err != nil {
			if errors.Is(err, os.ErrExist) {
				continue
			}
			return "", err
		}
		// Make .source durable before the .bck name can appear.
		if err := syncDir(dir); err != nil {
			_ = os.Remove(dst + javaBackupSourceSuffix)
			_ = os.Remove(dst + javaBackupTargetSuffix)
			return "", err
		}
		if err := javaBackupBeforePublish(); err != nil {
			_ = os.Remove(dst + javaBackupSourceSuffix)
			_ = os.Remove(dst + javaBackupTargetSuffix)
			return "", err
		}
		if javaResolvedPath(src) != targetBefore {
			_ = os.Remove(dst + javaBackupSourceSuffix)
			_ = os.Remove(dst + javaBackupTargetSuffix)
			return "", fmt.Errorf("store/java: keystore %s resolved to a different file while it was copied; retry the backup", src)
		}
		if err := os.Link(tmpName, dst); err != nil {
			_ = os.Remove(dst + javaBackupSourceSuffix)
			_ = os.Remove(dst + javaBackupTargetSuffix)
			if errors.Is(err, os.ErrExist) {
				continue
			}
			return "", err
		}
		if err := syncDir(dir); err != nil {
			return "", err
		}
		// Identify the backup while the cleanup lock is still held, so no
		// prune can delete it and let another backup take its name before
		// the identity is captured.
		if recordingBackupSnapshot() {
			recordBackupSnapshot(BackupSnapshotID(dst))
		}
		return dst, nil
	}
	return "", fmt.Errorf("store/java: could not pick a unique backup name for %s in %s", filename, dir)
}

// syncDir fsyncs a directory so new entries are durable. Windows can't
// fsync directories, so it's a no-op there.
func syncDir(dir string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	if err := d.Sync(); err != nil {
		_ = d.Close()
		return err
	}
	return d.Close()
}

// javaBackupCounter returns the collision counter in a backup name
// ("<file>.<n>-<unix>.bck"), or 0 when there is none.
func javaBackupCounter(name, unixPart string) int {
	base := strings.TrimSuffix(strings.TrimSuffix(name, ".bck"), "-"+unixPart)
	i := strings.LastIndexByte(base, '.')
	if i < 0 {
		return 0
	}
	n, err := strconv.Atoi(base[i+1:])
	if err != nil || n < 0 {
		return 0
	}
	return n
}

// javaBackupSourceSuffix names the sidecar holding a backup's source keystore.
// It does not end in .bck, so latest-backup selection skips it.
const javaBackupSourceSuffix = ".source"

// javaBackupTargetSuffix names the sidecar holding the resolved keystore a
// new backup was taken from: "<backup>.target". The .source record keeps the
// lexical path, which older releases read. Rollback uses the target to tell
// whether a symlinked cacerts still resolves to the keystore it was backed
// up from. A backup without a .target sidecar predates it.
const javaBackupTargetSuffix = ".target"

// javaCanonicalPath returns the absolute, cleaned keystore path. Symlinks are
// not resolved here: some distros ship cacerts as a symlink that a later
// write replaces with a regular file, which would change the resolved path.
func javaCanonicalPath(p string) string {
	if abs, err := filepath.Abs(p); err == nil {
		p = abs
	}
	return filepath.Clean(p)
}

// sameJavaKeystore reports whether a recorded source path names keystore,
// either literally or after resolving symlinks on both sides.
func sameJavaKeystore(recorded, keystore string) bool {
	k := javaCanonicalPath(keystore)
	if recorded == k {
		return true
	}
	r1, err1 := filepath.EvalSymlinks(recorded)
	r2, err2 := filepath.EvalSymlinks(k)
	return err1 == nil && err2 == nil && r1 == r2
}

// target is the resolved keystore whose bytes were copied (targetBefore in
// createJavaBackupFile). It is recorded as given, not resolved again, so a
// link that briefly pointed elsewhere cannot record another keystore.
func writeJavaBackupSource(backup, keystore, target string) error {
	f, err := os.OpenFile(backup+javaBackupSourceSuffix, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = f.WriteString(javaCanonicalPath(keystore) + "\n")
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(backup + javaBackupSourceSuffix)
		return err
	}
	if err := writeJavaBackupTarget(backup, target); err != nil {
		// This attempt created the .source record, and a leftover would
		// reserve the backup name.
		_ = os.Remove(backup + javaBackupSourceSuffix)
		if !errors.Is(err, os.ErrExist) {
			// A .target that already existed belongs to another backup.
			_ = os.Remove(backup + javaBackupTargetSuffix)
		}
		return err
	}
	return nil
}

// writeJavaBackupTarget records the resolved keystore path target beside backup.
func writeJavaBackupTarget(backup, target string) error {
	f, err := os.OpenFile(backup+javaBackupTargetSuffix, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = f.WriteString(target + "\n")
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(backup + javaBackupTargetSuffix)
	}
	return err
}

// readJavaBackupTarget returns the resolved keystore recorded for backup, or
// "" when the backup has no .target sidecar.
func readJavaBackupTarget(backup string) (string, error) {
	b, err := os.ReadFile(backup + javaBackupTargetSuffix)
	if os.IsNotExist(err) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return sourceRecordPath(b), nil
}

// readJavaBackupSource returns the recorded source keystore, or "" when the
// backup predates source recording.
func readJavaBackupSource(backup string) (string, error) {
	b, err := os.ReadFile(backup + javaBackupSourceSuffix)
	if os.IsNotExist(err) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return sourceRecordPath(b), nil
}

// checkJavaBackupSource refuses a restore whose backup was taken from a
// different keystore than dst. Backups without a recorded source are allowed
// only when allowUnknown is set. force skips a path mismatch.
func checkJavaBackupSource(backup, dst string, allowUnknown, force bool) error {
	recorded, err := readJavaBackupSource(backup)
	if err != nil {
		return fmt.Errorf("store/java: reading source of backup %s: %w", backup, err)
	}
	if recorded == "" {
		if allowUnknown {
			return nil
		}
		if force {
			return nil
		}
		return fmt.Errorf("store/java: backup %s has no recorded source keystore; pass it with restore --backup to use it", backup)
	}
	if sameJavaKeystore(recorded, dst) {
		return nil
	}
	if force {
		return nil
	}
	return fmt.Errorf("store/java: refusing restore: backup %s was taken from %s, not %s; pass --force to restore into a different path", backup, recorded, dst)
}

func (s javaStore) GetLatestBackup() (string, error) {
	dst, err := s.keystorePath()
	if err != nil {
		return "", err
	}
	return latestJavaBackupFor(dst, s.keystoreOverride == "")
}

// latestJavaBackupFor returns the newest java backup recorded for keystore.
// Backups without a recorded source (older releases only backed up the
// discovered keystore) are considered only when allowUnknown is true.
func latestJavaBackupFor(keystore string, allowUnknown bool) (string, error) {
	uhome := file.HomeDir()
	if uhome == "" {
		return "", fmt.Errorf("home directory is unavailable")
	}
	dirs := []string{filepath.Join(primaryBackupParent(uhome), javaBackupDir)}
	if lp := legacyBackupParent(uhome); lp != "" {
		dirs = append(dirs, filepath.Join(lp, javaBackupDir))
	}
	best, bestTS, bestN := "", int64(-1), -1
	for _, d := range dirs {
		ents, err := os.ReadDir(d)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return "", fmt.Errorf("getLatestBackup: error reading java backup directory, err=%w", err)
		}
		for _, ent := range ents {
			// Only regular .bck files are backups; skip .bck.source sidecars,
			// .partial temp copies, and anything else.
			if !ent.Type().IsRegular() || !strings.HasSuffix(ent.Name(), ".bck") {
				continue
			}
			ts, ok := backupBasenameUnix(ent.Name())
			if !ok {
				continue
			}
			n := javaBackupCounter(ent.Name(), strconv.FormatInt(ts, 10))
			if ts < bestTS || (ts == bestTS && n <= bestN) {
				continue
			}
			path := filepath.Join(d, ent.Name())
			recorded, err := readJavaBackupSource(path)
			if err != nil {
				return "", err
			}
			if (recorded != "" && sameJavaKeystore(recorded, keystore)) || (recorded == "" && allowUnknown) {
				best, bestTS, bestN = path, ts, n
			}
		}
	}
	if best == "" {
		return "", fmt.Errorf("store/java: %w for keystore %s", ErrNoBackupFound, keystore)
	}
	return best, nil
}

func (s javaStore) GetInfo() *Info {
	info := &Info{
		Name:    "Java",
		Version: s.version(),
	}
	if path, err := s.keystorePath(); err == nil {
		info.Path = path
	}
	return info
}

func (s javaStore) version() string {
	out, err := exec.Command("java", "-version").CombinedOutput()
	if err != nil {
		return ""
	}

	// e.g. java version "1.8.0_152"
	r := regexp.MustCompile(`"([\d\._]+)"`)
	m := r.FindString(string(out))
	return strings.ReplaceAll(m, `"`, "")
}

// classifyJavaAllowlist pairs keytool aliases with full certificates and
// splits them into kept and removed. A short certificate with no fingerprint
// is an error before any alias is deleted.
func classifyJavaAllowlist(al allowlist.Allowlist, certs []*x509.Certificate, shortCerts []*cert) (kept, removed []*x509.Certificate, details []dryRunDetail, err error) {
	for i := range shortCerts {
		if !shortCerts[i].hasFingerprints() {
			return nil, nil, nil, fmt.Errorf("no fingerprints found for certificate %s", shortCerts[i])
		}
		for j := range certs {
			if !shortCerts[i].matches(certs[j]) {
				continue
			}
			if al.Matches(certs[j]) {
				kept = append(kept, certs[j])
			} else {
				removed = append(removed, certs[j])
				details = append(details, dryRunCertLine(fmt.Sprintf("remove %s (alias %s)", formatCertLine(certs[j]), shortCerts[i].alias), certs[j]))
			}
			break
		}
	}
	return kept, removed, details, nil
}

// List returns the x509 Certificates from a java TrustStore
//
// Note: keytool does not offer the ability to "untrust" a certificate
func (s javaStore) List(_ *ListOptions) ([]*x509.Certificate, error) {
	return s.tool().getCertificates()
}

func (s javaStore) Remove(al allowlist.Allowlist) error {
	tool := s.tool()
	kpath, err := tool.getKeystorePath()
	if err != nil {
		return err
	}

	certs, err := tool.getCertificates()
	if err != nil {
		return err
	}

	shortCerts, err := tool.getShortCerts()
	if err != nil {
		return err
	}

	kept, removed, details, classErr := classifyJavaAllowlist(al, certs, shortCerts)
	if classErr != nil {
		return classErr
	}
	if finishAllowlist(al, "java", kpath, kept, removed, nil, nil, details) {
		return nil
	}

	// Map of short cert aliases we've already deleted
	// Used to cleanup debug logging
	deleted := make(map[string]bool)

	// compare against all listed certs
	for i := range shortCerts {
		if !shortCerts[i].hasFingerprints() {
			return fmt.Errorf("no fingerprints found for certificate %s", shortCerts[i])
		}

		// Find the cert
		for j := range certs {
			// Match the "short cert" to it's full x509.Certificate
			if shortCerts[i].matches(certs[j]) {
				// then remove if it's not allowlisted
				if !al.Matches(certs[j]) {
					err = tool.deleteCertificate(kpath, shortCerts[i].alias)
					if err != nil {
						return err
					}
					deleted[shortCerts[i].alias] = true
					if debug {
						fmt.Printf("store/java: deleted %s from %s\n", shortCerts[i], kpath)
					}
				}
				break // skip to next "short cert"
			}
		}

		_, alreadyDeleted := deleted[shortCerts[i].alias]
		if debug && !alreadyDeleted {
			// We didn't match the "short cert" to it's full x509.Certificate
			fmt.Printf("store/java: Unable to find cert %q in java store at %s\n", shortCerts[i].alias, kpath)
		}
	}

	return nil
}

// javaInstallPath is the file sslInstallFile should rename onto. Symlink
// cacerts paths are resolved so the swap updates the real keystore and
// leaves the symlink in place.
func javaInstallPath(p string) string {
	resolved, err := filepath.EvalSymlinks(p)
	if err != nil || resolved == "" {
		return p
	}
	return resolved
}

func (s javaStore) Restore(where string) error {
	// Get destination path
	dst, err := s.keystorePath()
	if err != nil {
		return err
	}

	src := where
	if src == "" {
		src, err = latestJavaBackupFor(dst, s.keystoreOverride == "")
		if err != nil {
			return err
		}
	}
	return s.restoreFrom(src, dst, ForceRestore())
}

// RestoreRollback restores the backup at where for an automatic rollback.
// Unlike Restore it never honors --force, so a backup recorded for a
// different keystore is refused even when allowlist ran with --force.
func (s javaStore) RestoreRollback(where string) error {
	dst, err := s.keystorePath()
	if err != nil {
		return err
	}
	src := where
	if src == "" {
		src, err = latestJavaBackupFor(dst, s.keystoreOverride == "")
		if err != nil {
			return err
		}
	}
	return s.restoreChecked(src, dst, false, true)
}

// checkJavaRollbackTarget refuses an automatic rollback when dst no longer
// resolves to the keystore the backup was taken from, as when a symlinked
// cacerts was retargeted. The .source record holds the lexical path, which
// stays the same after a retarget, so the .target sidecar decides. Without
// one, a backup whose lexical source is reached through a symlink cannot
// show which keystore it came from, and the rollback is refused.
// checkJavaRollbackTarget returns the resolved keystore the rollback may
// install to.
func checkJavaRollbackTarget(backup, dst string) (string, error) {
	recorded, err := readJavaBackupSource(backup)
	if err != nil {
		return "", fmt.Errorf("store/java: reading source of backup %s: %w", backup, err)
	}
	if recorded == "" {
		return javaInstallPath(dst), nil
	}
	target, err := readJavaBackupTarget(backup)
	if err != nil {
		return "", fmt.Errorf("store/java: reading target of backup %s: %w", backup, err)
	}
	k := javaCanonicalPath(dst)
	current, err := filepath.EvalSymlinks(k)
	if err != nil || current == "" {
		current = k
	}
	refuse := func(from string) (string, error) {
		return "", fmt.Errorf("store/java: refusing rollback: backup %s was taken from %s, and %s now resolves to %s; restore it manually with --force if that is intended", backup, from, dst, current)
	}
	if target != "" {
		if target != current {
			return refuse(target)
		}
		return current, nil
	}
	lexical, err := filepath.EvalSymlinks(recorded)
	if recorded != current || err != nil || lexical != recorded {
		return refuse(recorded)
	}
	return current, nil
}

// javaResolvedPath is the resolved keystore path, or the absolute cleaned
// path when it cannot be resolved.
func javaResolvedPath(p string) string {
	k := javaCanonicalPath(p)
	if resolved, err := filepath.EvalSymlinks(k); err == nil && resolved != "" {
		return resolved
	}
	return k
}

func (s javaStore) restoreFrom(src, dst string, force bool) error {
	return s.restoreChecked(src, dst, force, false)
}

func (s javaStore) restoreChecked(src, dst string, force, rollback bool) error {
	// Never copy a backup over a different keystore than it came from unless
	// -force is set. An explicit backup without a recorded source is the
	// operator's choice.
	if err := checkJavaBackupSource(src, dst, true, force); err != nil {
		return err
	}
	install := ""
	if rollback {
		// Install to the path the check validated, not to a second
		// resolution of dst, which a retarget could change in between.
		var err error
		install, err = checkJavaRollbackTarget(src, dst)
		if err != nil {
			return err
		}
	}
	if install == "" {
		install = javaInstallPath(dst)
	}
	st, err := os.Stat(src)
	if err != nil {
		return fmt.Errorf("store/java: backup %s: %w", src, err)
	}
	if st.Size() == 0 {
		return fmt.Errorf("store/java: backup %s is empty; refusing to overwrite %s", src, install)
	}

	if DryRun() {
		reportDryRun("restore", "java", dst,
			fmt.Sprintf("source %s", src),
			fmt.Sprintf("stage into %s.restore-tmp then swap over %s", install, install))
		return nil
	}

	// cacerts is often root-owned; sslInstallFile stages beside the live
	// file and renames into place, escalating when the parent is not writable.
	if err := sslInstallFile(src, install); err != nil {
		return fmt.Errorf("restore %s from %s: %w; re-run with permission to write that path (often sudo)", install, src, err)
	}
	return nil
}

type keytool struct {
	// JAVA_HOME env variable
	javahome string

	// Where is java installed, default is to look at JAVA_HOME
	javaInstallPaths []string

	// Under java install path where is the `cacerts` keystore located?
	// This changes on each platform...
	relativeKeystorePaths []string

	// explicitKeystore, when set, skips JAVA_HOME / install-path search and
	// uses this file directly (CLI --store with --app java).
	explicitKeystore string
}

// addCertificate installs a certificate into the truststore
//
// It follows this command:
//
// keytool -importcert -keystore $JAVA_HOME/jre/lib/security/cacerts -storepass .. -file .. -alias ..
func (k keytool) addCertificate(where string, alias string) error {
	kpath, err := k.getKeystorePath()
	if err != nil {
		return err
	}

	args := []string{
		"-importcert",
		"-keystore", kpath,
		"-file", where,
		"-alias", alias,
		"-noprompt",
	}
	_, err = k.runKeytool(kpath, args, false)
	return err
}

// expandSymlink takes in a symlink which refers to the `java` cli tool
// and attempts to return the home directory for that java install
//
// This shows up on linux flavors of /etc/alternatives/java which helps
// abstract over the java-$version-openjdk-$arch (or oracle) naming
func (k keytool) expandSymlink(p string) (string, error) {
	bin, err := os.Readlink(p)
	if err != nil {
		var pe *os.PathError
		if !errors.As(err, &pe) {
			// The error was something other than path related, so return it, could be bad
			return "", err
		}
		return "", nil // path doesn't exist
	}
	if bin != "" {
		// Relative link targets resolve against the link's own directory.
		if !filepath.IsAbs(bin) {
			bin = filepath.Join(filepath.Dir(p), bin)
		}
		if abs, err := filepath.Abs(bin); err == nil {
			bin = abs
		}
		dir := strings.TrimSuffix(bin, filepath.Join("bin", "java"))
		if debug {
			fmt.Printf("store/java: expanded %s to %s and stripped to %s\n", p, bin, dir)
		}
		return filepath.Clean(dir), nil
	}
	return "", nil // again, no error if we failed
}

func (k keytool) getKeystorePath() (string, error) {
	if k.explicitKeystore != "" {
		return validateJavaKeystoreFile(k.explicitKeystore)
	}

	kpath := ""
	if k.javahome == "" {
		for i := range k.javaInstallPaths {
			// Sometimes javaInstallPaths can be a symlink, if so expand it and use that
			installPath := k.javaInstallPaths[i]
			if debug {
				fmt.Printf("store/java: searching %s\n", installPath)
			}
			dir, err := k.expandSymlink(installPath)
			if err != nil {
				return "", err
			}
			if dir != "" {
				installPath = dir
			}

			// Check each possible relative location
			for j := range k.relativeKeystorePaths {
				where := filepath.Join(installPath, k.relativeKeystorePaths[j])
				if file.Exists(where) {
					kpath = where
					break
				}
			}
			if kpath != "" {
				if debug {
					fmt.Printf("store/java: found kpath %s\n", kpath)
				}
				break
			}
		}
	} else {
		// We've got JAVA_HOME, but need to add the relative path to `cacerts`
		for i := range k.relativeKeystorePaths {
			where := filepath.Join(k.javahome, k.relativeKeystorePaths[i])
			if file.Exists(where) {
				kpath = where
				if debug {
					fmt.Printf("store/java: found via JAVA_HOME %s\n", where)
				}
				break
			}
		}
		if kpath == "" {
			return "", storeNotFound("java", "cacerts", "JAVA_HOME="+k.javahome, fmt.Sprintf("looked for %v under it", k.relativeKeystorePaths))
		}
	}
	if kpath == "" {
		return "", storeNotFound("java", "Java installation with a cacerts file", "", "set JAVA_HOME or pass --store <cacerts>")
	}
	return validateJavaKeystoreFile(kpath)
}

func (k keytool) getShortCertsRaw(extraArgs ...string) ([]byte, error) {
	kpath, err := k.getKeystorePath()
	if err != nil {
		return nil, err
	}

	args := append([]string{
		// Force English output so entry lines have a stable date and type.
		"-J-Duser.language=en",
		"-J-Duser.country=US",
		"-list",
		"-keystore", kpath,
		"-noprompt",
	}, extraArgs...)
	return k.runKeytool(kpath, args, false)
}

func (k keytool) getCertificates() ([]*x509.Certificate, error) {
	out, err := k.getShortCertsRaw("-rfc")
	if err != nil {
		return nil, err
	}

	certs, err := certutil.ParsePEM(out)
	if err != nil {
		return nil, err
	}
	return certs, nil
}

type cert struct {
	alias string

	// fingerprints
	sha1Fingerprint   string
	sha256Fingerprint string
}

func (c *cert) matches(cert *x509.Certificate) bool {
	if cert == nil {
		return false
	}
	if c.sha1Fingerprint != "" {
		return certutil.GetHexSHA1Fingerprint(*cert) == c.sha1Fingerprint
	}
	if c.sha256Fingerprint != "" {
		return certutil.GetHexSHA256Fingerprint(*cert) == c.sha256Fingerprint
	}
	return false
}
func (c *cert) hasFingerprints() bool {
	return c.sha1Fingerprint != "" || c.sha256Fingerprint != ""
}
func (c *cert) String() string {
	if c.sha1Fingerprint != "" {
		return fmt.Sprintf("%s, SHA1=%s", c.alias, c.sha1Fingerprint)
	}
	if c.sha256Fingerprint != "" {
		return fmt.Sprintf("%s, SHA256=%s", c.alias, c.sha256Fingerprint)
	}
	return fmt.Sprintf("%s, but no fingerprints", c.alias)
}

// javaListEntryHeader matches the tail of a keytool -list entry line:
// "<alias>, <creation date>, <entry type>,". The alias itself can contain
// commas (JDK cacerts aliases look like "c_de,o_atos,cn_... [jdk]"), so the
// alias is everything before the creation date and entry type, not the text
// before the first comma. The listing runs with an English locale so the
// date and entry type are stable.
var javaListEntryHeader = regexp.MustCompile(`^(.*),\s+[^,]+,\s+\d{4},\s+(?:trustedCertEntry|PrivateKeyEntry|SecretKeyEntry|privateKeyEntry|secretKeyEntry),?\s*$`)

func javaListAlias(header string) string {
	header = strings.TrimSpace(header)
	if m := javaListEntryHeader.FindStringSubmatch(header); m != nil {
		return strings.TrimSpace(m[1])
	}
	// Unknown format: keep the historical behavior.
	return strings.TrimSpace(strings.Split(header, ",")[0])
}

// $ keytool -list -keystore <path> -storepass <pass>
// Keystore type: JKS
// Keystore provider: SUN
//
// # Your keystore contains 105 entries
//
// verisignclass2g2ca [jdk], Aug 25, 2016, trustedCertEntry,
// Certificate fingerprint (SHA1): B3:EA:C4:47:76:C9:C8:1C:EA:F2:9D:95:B6:CC:A0:08:1B:67:EC:9D
func (k keytool) getShortCerts() ([]*cert, error) {
	out, err := k.getShortCertsRaw()
	if err != nil {
		return nil, err
	}

	res := make([]*cert, 0)
	r := bufio.NewScanner(bytes.NewReader(out))
	var prev, curr string
	for r.Scan() {
		prev = curr     // $alias [info....]
		curr = r.Text() // Certificate fingerprint ...

		// Do we have a cert?
		if strings.HasPrefix(curr, "Certificate fingerprint") {
			item := &cert{
				// verisignclass2g2ca [jdk], Aug 25, 2016, trustedCertEntry,
				alias: javaListAlias(prev),
			}

			// Java 9 changes the fingerprint algorithm to SHA-256, which is identified inline
			// Certificate fingerprint (SHA1): B3:EA:C4:47:76:C9:C8:1C:EA:F2:9D:95:B6:CC:A0:08:1B:67:EC:9D
			// OR
			// Certificate fingerprint (SHA-256): 9A:CF:AB:7E:43:C8:D8:80:D0:6B:26:2A:94:DE:EE:E4:B4:65:99:89:C3:D0:CA:F1:9B:AF:64:05:E4:1A:B7:DF
			if strings.Contains(curr, "SHA1") {
				fp := curr[len(curr)-40-19:] // 40 chars from sha1 output, 19 :'s
				fp = strings.ToLower(strings.ReplaceAll(fp, ":", ""))
				item.sha1Fingerprint = fp
			}
			if strings.Contains(curr, "SHA-256") {
				fp := curr[len(curr)-64-31:] // 64 chars from sha1 output, 31 :'s
				fp = strings.ToLower(strings.ReplaceAll(fp, ":", ""))
				item.sha256Fingerprint = fp
			}

			if !item.hasFingerprints() {
				if debug {
					fmt.Printf("store/java: Failed to determine fingerprint algorithm of: %s\n%s\n", item.alias, curr)
				}
				return nil, fmt.Errorf("unable to determine fingerprint of cert: %s", item)
			}

			if debug {
				fmt.Printf("store/java: Parsed cert: %s\n", item)
			}

			res = append(res, item)
		}
	}

	return res, nil
}

// keytool -delete -alias <alias> -keystore <path> -storepass <pass>
// Pass kpath in so we don't have to rediscover it for every cert removal
func (k keytool) deleteCertificate(kpath, alias string) error {
	if strings.Contains(alias, "?") {
		// There seems to be an issue with aliases which contain certain characters. My guess
		// is that they're non-ascii and being encoded/decoded improperly.
		// I've filed a bug w/ openjdk (internal review ID 9051507), but until then
		// certs with these characters fail to be deleted.
		fmt.Fprintf(os.Stderr, "WARNING: alias %s cannot be currently removed from the keystore.\n", alias)
		return nil
	}

	args := []string{
		"-delete",
		"-alias", alias,
		"-keystore", kpath,
		"-noprompt",
	}
	useSudo := runtime.GOOS != "windows" && os.Getuid() != 0 && !file.NoEscalate()
	if useSudo && javaKeystoreWritable(kpath) {
		useSudo = false
	}
	_, err := k.runKeytool(kpath, args, useSudo)
	if err != nil && useSudo {
		return fmt.Errorf("%w (keytool ran with sudo)", err)
	}
	return err
}

// javaKeystoreWritable reports whether the current user can open the
// keystore for writing. keytool rewrites the existing file in place, so the
// parent directory does not need to be writable. Opening without truncating
// follows symlinks and does not change the file, its owner, or its mode.
func javaKeystoreWritable(kpath string) bool {
	if _, err := validateJavaKeystoreFile(kpath); err != nil {
		return false
	}
	f, err := os.OpenFile(kpath, os.O_WRONLY, 0) // #nosec G304 -- validated keystore selected by the user or Java installation
	if err != nil {
		return false
	}
	return f.Close() == nil
}

// keytoolBin prefers $JAVA_HOME/bin/keytool so a temp JAVA_HOME can supply a
// stub, then falls back to PATH.
func (k keytool) keytoolBin() string {
	home := strings.TrimSpace(k.javahome)
	if home == "" {
		return "keytool"
	}
	candidates := []string{filepath.Join(home, "bin", "keytool")}
	if runtime.GOOS == "windows" {
		candidates = []string{
			filepath.Join(home, "bin", "keytool.exe"),
			filepath.Join(home, "bin", "keytool.bat"),
			filepath.Join(home, "bin", "keytool.cmd"),
			filepath.Join(home, "bin", "keytool"),
		}
	}
	for _, p := range candidates {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	return "keytool"
}

func ensureKeytoolNonInteractive(args []string) (out []string, env []string, err error) {
	hasNoprompt, hasStorepass := false, false
	for _, a := range args {
		switch a {
		case "-noprompt":
			hasNoprompt = true
		case "-storepass", "-storepass:env", "-storepass:file":
			hasStorepass = true
		}
	}
	out = append([]string(nil), args...)
	if !hasStorepass {
		flags, e, err := prepareStorepass()
		if err != nil {
			return nil, nil, err
		}
		env = e
		out = append(out, flags...)
	}
	if !hasNoprompt {
		out = append(out, "-noprompt")
	}
	return out, env, nil
}

func defaultFindTimeoutBin() string {
	p, err := exec.LookPath("timeout")
	if err != nil {
		return ""
	}
	return p
}

// keytoolTimeoutSecs is keytoolTimeout rounded up to whole seconds, minimum 1,
// for `timeout -s KILL <secs>`.
func keytoolTimeoutSecs() int {
	d := keytoolTimeout
	if d < time.Second {
		return 1
	}
	secs := int(d / time.Second)
	if d%time.Second != 0 {
		secs++
	}
	return secs
}

func sudoKeytoolArgs(bin string, args []string, preserveEnv []string) (sudoArgs []string, usedRootTimeout bool) {
	sudoArgs = []string{"-n"}
	for _, name := range preserveEnv {
		if name != "" {
			sudoArgs = append(sudoArgs, "--preserve-env="+name)
		}
	}
	if tbin := findTimeoutBin(); tbin != "" {
		sudoArgs = append(sudoArgs, tbin, "-s", "KILL", strconv.Itoa(keytoolTimeoutSecs()))
		usedRootTimeout = true
	}
	sudoArgs = append(sudoArgs, bin)
	sudoArgs = append(sudoArgs, args...)
	return sudoArgs, usedRootTimeout
}

// storepassEnvNames extracts env var names from "-storepass:env NAME" pairs.
func storepassEnvNames(args []string) []string {
	var names []string
	for i := 0; i < len(args)-1; i++ {
		if args[i] == "-storepass:env" && args[i+1] != "" {
			names = append(names, args[i+1])
		}
	}
	return names
}

// runKeytool validates kpath, then runs keytool with a timeout and no stdin
// so it can never block on a password prompt.
func (k keytool) runKeytool(kpath string, args []string, useSudo bool) ([]byte, error) {
	if _, err := validateJavaKeystoreFile(kpath); err != nil {
		return nil, err
	}
	var err error
	var storeEnv []string
	args, storeEnv, err = ensureKeytoolNonInteractive(args)
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithTimeout(context.Background(), keytoolTimeout)
	defer cancel()

	bin := k.keytoolBin()
	usedRootTimeout := false
	var cmd *exec.Cmd
	if useSudo {
		var sudoArgs []string
		sudoArgs, usedRootTimeout = sudoKeytoolArgs(bin, args, storepassEnvNames(args))
		cmd = exec.CommandContext(ctx, keytoolSudoPath, sudoArgs...)
	} else {
		cmd = exec.CommandContext(ctx, bin, args...)
	}
	if len(storeEnv) > 0 {
		cmd.Env = environWithOverrides(nil, storeEnv)
	}
	// nil Stdin is the null device; keytool must never inherit a TTY.
	cmd.Stdin = nil
	cmd.WaitDelay = keytoolWaitDelay
	configureKeytoolCmd(cmd)

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err = cmd.Run()
	if err != nil {
		if debug {
			fmt.Printf("Command was: %s\n", strings.Join(redactKeytoolArgs(cmd.Args), " "))
			fmt.Printf("Stdout:\n%s\n", stdout.String())
			fmt.Printf("Stderr:\n%s\n", stderr.String())
		}
		timedOut := errors.Is(ctx.Err(), context.DeadlineExceeded)
		if !timedOut && usedRootTimeout {
			var ee *exec.ExitError
			if errors.As(err, &ee) && ee.ExitCode() == 124 {
				timedOut = true
			}
		}
		rootMayStillRun := useSudo && !usedRootTimeout && timedOut
		werr := wrapKeytoolError(kpath, err, stdout.String(), stderr.String(), timedOut, rootMayStillRun)
		if useSudo && !timedOut && file.Unattended() && sudoRefused(stderr.String()) {
			werr = fmt.Errorf("%s; %w", strings.Join(strings.Fields(werr.Error()), " "), file.PrivilegeFailure(file.PrivilegeTarget(kpath), true, err, ""))
		}
		return stdout.Bytes(), werr
	}
	return stdout.Bytes(), nil
}

// sudoRefused reports whether sudo itself refused to run, rather than keytool
// failing. sudo writes these messages before it starts the command.
func sudoRefused(stderr string) bool {
	return file.SudoRefused(stderr)
}

func wrapKeytoolError(kpath string, err error, stdout, stderr string, timedOut, rootMayStillRun bool) error {
	outStr := strings.TrimSpace(stdout)
	errStr := strings.TrimSpace(stderr)
	detail := errStr
	if detail == "" {
		detail = outStr
	} else if outStr != "" && outStr != errStr {
		// keytool prints its actual "keytool error: ..." on stdout while
		// printing warnings on stderr. Keep both so a warning never hides
		// the real error.
		detail = outStr + "; " + errStr
	}
	if timedOut {
		msg := fmt.Sprintf("store/java: keytool timed out after %s", keytoolTimeout)
		if rootMayStillRun {
			msg += "; keytool may still be running as root"
		}
		if detail != "" {
			return fmt.Errorf("%s: %s", msg, detail)
		}
		return errors.New(msg)
	}
	combined := stdout + "\n" + stderr
	if strings.Contains(combined, keystoreTamperedMessage) || strings.Contains(combined, errKeystorePassword.Error()) {
		return javaKeystorePasswordError(kpath)
	}
	// Newer JDKs say "Unrecognized keystore format"; JDK 8 says
	// "Invalid keystore format".
	if strings.Contains(combined, "Unrecognized keystore format") || strings.Contains(combined, "Invalid keystore format") {
		return javaKeystoreFormatError(kpath)
	}
	// Use %v, not %w: a wrapped *exec.ExitError satisfies cli.ExitCoder,
	// which would print the message without the ERROR: prefix.
	if detail != "" {
		return fmt.Errorf("store/java: keytool: %v: %s", err, detail) //nolint:errorlint // %v on purpose: a wrapped *exec.ExitError satisfies cli.ExitCoder
	}
	return fmt.Errorf("store/java: keytool: %v", err) //nolint:errorlint // %v on purpose: a wrapped *exec.ExitError satisfies cli.ExitCoder
}

// javaKeystoreErrorPath returns path unchanged unless it contains a
// non-printable character, such as a newline, which would break the
// single-line ERROR: output. Such a path is returned in Go-quoted form.
// Other Java keystore errors print paths unquoted, so ordinary paths stay
// unquoted here too.
func javaKeystoreErrorPath(path string) string {
	for _, r := range path {
		if !unicode.IsPrint(r) {
			return strconv.Quote(path)
		}
	}
	return path
}

// javaKeystorePasswordError reports that a Java keystore did not open with
// the configured password.
func javaKeystorePasswordError(path string) error {
	return fmt.Errorf("java keystore %s: wrong password; set %s to the keystore password", javaKeystoreErrorPath(path), javaStorePassEnv)
}

// javaKeystoreFormatError reports that a file is not a Java keystore.
func javaKeystoreFormatError(path string) error {
	return fmt.Errorf("java keystore %s: not a JKS or PKCS#12 keystore", javaKeystoreErrorPath(path))
}
