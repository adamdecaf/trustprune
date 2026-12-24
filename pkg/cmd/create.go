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
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/adamdecaf/trustprune/pkg/allowlist"
	"github.com/adamdecaf/trustprune/pkg/certutil"
	"github.com/adamdecaf/trustprune/pkg/file"
	"github.com/adamdecaf/trustprune/pkg/mobileconfig"
	"github.com/adamdecaf/trustprune/pkg/store"
)

// CreateFormats is the create --format list, in help text and errors.
// pem writes a certificate bundle. jks and pkcs12 write a Java truststore
// through keytool (see create_java.go). There is no pure-Go JKS or PKCS#12
// truststore writer in this module's dependencies. mobileconfig writes an
// unsigned Apple configuration profile that adds roots; it does not remove
// preinstalled iOS roots and does not include private keys.
const CreateFormats = "pem, jks, pkcs12, mobileconfig"

const (
	createFormatPEM          = "pem"
	createFormatJKS          = "jks"
	createFormatPKCS12       = "pkcs12"
	createFormatMobileconfig = "mobileconfig"
)

// createFilePerm is the mode of a PEM bundle written by create.
// CA bundles are world-readable so other programs can load them.
const createFilePerm os.FileMode = 0o644

// ErrNoMatchingCerts is returned when no trusted certificate matches the
// allowlist. create writes nothing in that case. allowlist refuses an empty
// result the same way, so an empty bundle or truststore is not a successful create.
var ErrNoMatchingCerts = errors.New("no certificates matched the allowlist; refusing to write an empty output")

// CreateOptions is the input to the create command.
type CreateOptions struct {
	// AllowlistPath is the allowlist (--file): a local YAML or JSON file,
	// or an https URL. Required.
	AllowlistPath string
	// SHA256 is an optional SHA-256 of the allowlist bytes (--sha256).
	// Empty skips the check. 64 hex digits, case-insensitive.
	SHA256 string
	// Signature is an optional detached minisign signature of the
	// allowlist bytes (--signature), a local path or https URL.
	Signature string
	// PubKey is the minisign public key for Signature (--pubkey): a
	// local file or the key itself, not a URL.
	PubKey string
	// Format is pem (the default), jks, pkcs12, or mobileconfig. Empty means pem.
	// Matching is case-insensitive.
	Format string
	// Out is the output path (--out). Empty writes a PEM bundle or an
	// unsigned configuration profile to Stdout. jks and pkcs12 require Out.
	Out string
	// Check (--check) writes nothing. It compares the certificates Out would
	// receive with the ones Out holds, by SHA-256 fingerprint, and returns
	// ErrChangesPending when the file is missing or differs. It needs Out
	// and format pem; any other combination is a CheckUsageError.
	Check bool
	// Stdout receives the PEM or XML profile when Out is empty and Format
	// is pem or mobileconfig. Nil means os.Stdout. Binary formats never write here.
	Stdout io.Writer
	// Stderr receives the install note for mobileconfig. Nil means os.Stderr.
	// Other formats do not write here.
	Stderr io.Writer
}

// CheckUsageError is returned when create --check is asked for something it
// cannot compare. The CLI reports it as a usage error.
type CheckUsageError struct{ msg string }

func (e CheckUsageError) Error() string { return e.msg }

// ValidateCreateCheck reports why --check cannot run with format (already
// normalized) and out. Only a PEM bundle written to a file can be compared:
// jks, pkcs12, and mobileconfig are not byte-stable, and stdout has nothing
// to compare with.
func ValidateCreateCheck(format, out string) error {
	if format != createFormatPEM {
		return CheckUsageError{fmt.Sprintf("--check supports only --format pem (got %s)", format)}
	}
	if strings.TrimSpace(out) == "" {
		return CheckUsageError{"--check requires --out, the PEM file to compare"}
	}
	return nil
}

// NormalizeCreateFormat accepts pem (the default, including ""), jks,
// pkcs12, and mobileconfig. Matching is case-insensitive. Any other
// value is an error that lists the valid formats. The returned name is
// lowercase. The error quotes format unchanged so the caller can show
// what was passed.
func NormalizeCreateFormat(format string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "", createFormatPEM:
		return createFormatPEM, nil
	case createFormatJKS:
		return createFormatJKS, nil
	case createFormatPKCS12:
		return createFormatPKCS12, nil
	case createFormatMobileconfig:
		return createFormatMobileconfig, nil
	default:
		return "", fmt.Errorf("unknown format %q (formats: %s)", format, CreateFormats)
	}
}

// CreateFormatRequiresOut reports whether format writes a binary truststore
// and therefore needs --out. format must already be normalized.
func CreateFormatRequiresOut(format string) bool {
	switch format {
	case createFormatJKS, createFormatPKCS12:
		return true
	default:
		return false
	}
}

// CreateOutRequiredError is returned when a binary format is missing --out.
func CreateOutRequiredError(format string) error {
	return fmt.Errorf("--out is required for format %s", format)
}

// CreateForPlatform reads the platform store and writes the trusted
// certificates that match the allowlist. The store is not modified.
func CreateForPlatform(opts CreateOptions) error {
	return CreateFromStore(store.Platform(), opts)
}

// CreateForApp reads the named app store and writes the trusted
// certificates that match the allowlist. The store is not modified.
func CreateForApp(app string, opts CreateOptions) error {
	st, err := store.ForApp(app)
	if err != nil {
		return err
	}
	return CreateFromStore(st, opts)
}

// CreateForAppWithStore reads app with an explicit trust-store path (CLI
// --store: java keystore, certifi bundle, or poppler NSS directory) and
// writes the certificates that match the allowlist. The store is not modified.
func CreateForAppWithStore(app, storePath string, opts CreateOptions) error {
	st, err := store.ForAppWithStore(app, storePath)
	if err != nil {
		return err
	}
	return CreateFromStore(st, opts)
}

// CreateForBundle reads an explicit openssl PEM CA bundle (CLI --bundle)
// and writes the certificates that match the allowlist.
// app must be openssl. The source PEM is not modified.
func CreateForBundle(app, bundle string, opts CreateOptions) error {
	if strings.ToLower(strings.TrimSpace(app)) != "openssl" {
		return fmt.Errorf("--bundle requires --app openssl")
	}
	st, err := store.OpenSSLBundleAt(bundle)
	if err != nil {
		return err
	}
	return CreateFromStore(st, opts)
}

// createSource is the store surface create reads. It lists certificates
// and reports store info. create does not add, remove, back up, or restore.
type createSource interface {
	store.Lister
	store.Informer
}

// CreateFromStore lists trusted certificates from st, keeps those
// allowlist.Matches accepts, and writes them. pem writes a PEM bundle
// (stdout when Out is empty). mobileconfig writes an unsigned XML
// configuration profile (stdout when Out is empty). jks and pkcs12 write
// a Java truststore to Out. The store is read-only.
//
// This calls List and, when a file output path is set, GetInfo. It does
// not call Add, Remove, Backup, Restore, or GetLatestBackup. An output
// path that is the store, or a file inside a directory store, is refused
// before any write. ErrNoMatchingCerts is returned before any write when
// nothing matches. A binary format with no Out is refused before any read.
func CreateFromStore(st createSource, opts CreateOptions) error {
	if st == nil {
		return errors.New("no certificate store")
	}
	format, err := NormalizeCreateFormat(opts.Format)
	if err != nil {
		return err
	}
	out := strings.TrimSpace(opts.Out)
	if CreateFormatRequiresOut(format) && out == "" {
		return CreateOutRequiredError(format)
	}
	if opts.Check {
		if err := ValidateCreateCheck(format, out); err != nil {
			return err
		}
	}
	al, err := allowlist.FromPathOrURL(opts.AllowlistPath, allowlist.FetchOptions{
		SHA256:    opts.SHA256,
		Signature: opts.Signature,
		PubKey:    opts.PubKey,
	})
	if err != nil {
		return err
	}
	certs, err := st.List(&store.ListOptions{Trusted: true})
	if err != nil {
		return err
	}
	kept := matchingCerts(certs, al)
	if len(kept) == 0 {
		return ErrNoMatchingCerts
	}
	if out != "" {
		if info := st.GetInfo(); info != nil {
			overlaps, err := createOutputOverlapsStore(info.Path, out)
			if err != nil {
				return err
			}
			alias := newCreateRootAlias(any(st))
			if !overlaps {
				for _, guest := range store.OfflineStoreEntries(any(st)) {
					overlaps, err = alias.overlaps(guest, out)
					if err != nil {
						return err
					}
					if overlaps {
						break
					}
				}
			}
			if overlaps {
				return fmt.Errorf("refusing to write %s over the certificate store; choose a different --out", out)
			}
			// --check writes nothing, so it may compare against a CA source.
			for _, src := range store.OfflineSourceDirs(any(st)) {
				if opts.Check {
					break
				}
				// Guest source paths are compared as the entries inside
				// the root, without resolving them on the host.
				overlaps, err := alias.overlaps(src, out)
				if err != nil {
					return err
				}
				if overlaps {
					return fmt.Errorf("refusing to write %s over the CA source %s of the certificate store; choose a different --out", out, src)
				}
			}
		}
	}
	if opts.Check {
		return checkCreatePEM(out, opts.Stdout, kept)
	}
	switch format {
	case createFormatPEM:
		return writeCreatePEM(out, opts.Stdout, kept)
	case createFormatMobileconfig:
		return writeCreateMobileconfig(out, opts.Stdout, opts.Stderr, kept)
	case createFormatJKS, createFormatPKCS12:
		return writeJavaTruststore(out, format, kept)
	default:
		return fmt.Errorf("unknown format %q (formats: %s)", format, CreateFormats)
	}
}

// checkCreatePEM compares the fingerprints of want with the certificates in
// the PEM file at out and writes nothing. A missing file, a file with no
// certificates, or a different set is ErrChangesPending. Any other read error
// is returned as is.
func checkCreatePEM(out string, stdout io.Writer, want []*x509.Certificate) error {
	w := stdout
	if w == nil {
		w = os.Stdout
	}
	wantSet := fingerprintSet(want)
	body, err := os.ReadFile(out) //nolint:gosec // G304: --out is the user-chosen file to compare
	if errors.Is(err, os.ErrNotExist) {
		fmt.Fprintf(w, "create --check: %s does not exist; would write %d certificates\n", out, len(wantSet))
		return ErrChangesPending
	}
	if err != nil {
		return err
	}
	// A file that does not parse holds no certificates we can compare.
	have, _ := certutil.ParsePEM(body)
	haveSet := fingerprintSet(have)
	var added, removed int
	for fp := range wantSet {
		if _, ok := haveSet[fp]; !ok {
			added++
		}
	}
	for fp := range haveSet {
		if _, ok := wantSet[fp]; !ok {
			removed++
		}
	}
	if added == 0 && removed == 0 {
		fmt.Fprintf(w, "create --check: %s is up to date (%d certificates)\n", out, len(wantSet))
		return nil
	}
	fmt.Fprintf(w, "create --check: %s differs: %d to add, %d to remove (would hold %d certificates)\n", out, added, removed, len(wantSet))
	return ErrChangesPending
}

func fingerprintSet(certs []*x509.Certificate) map[string]struct{} {
	set := make(map[string]struct{}, len(certs))
	for _, c := range certs {
		if c != nil {
			set[certutil.GetHexSHA256Fingerprint(*c)] = struct{}{}
		}
	}
	return set
}

func writeCreatePEM(out string, stdout io.Writer, certs []*x509.Certificate) error {
	body, err := encodeCreatePEM(certs)
	if err != nil {
		return err
	}
	if len(body) == 0 {
		return ErrNoMatchingCerts
	}
	if out == "" {
		w := stdout
		if w == nil {
			w = os.Stdout
		}
		_, err := w.Write(body)
		return err
	}
	return writeCreateFile(out, body)
}

const createMobileconfigNote = "NOTE: adds roots only; enable full trust after install.\n"

func writeCreateMobileconfig(out string, stdout, stderr io.Writer, certs []*x509.Certificate) error {
	body, err := mobileconfig.Encode(certs, mobileconfig.EncodeOptions{})
	if err != nil {
		return err
	}
	if len(body) == 0 {
		return ErrNoMatchingCerts
	}
	if out == "" {
		w := stdout
		if w == nil {
			w = os.Stdout
		}
		if _, err := w.Write(body); err != nil {
			return err
		}
	} else if err := writeCreateFile(out, body); err != nil {
		return err
	}
	ew := stderr
	if ew == nil {
		ew = os.Stderr
	}
	_, err = io.WriteString(ew, createMobileconfigNote)
	return err
}

// matchingCerts returns certificates Matches accepts, in store order.
// A nil certificate does not match.
func matchingCerts(certs []*x509.Certificate, al allowlist.Allowlist) []*x509.Certificate {
	var kept []*x509.Certificate
	for i := range certs {
		if al.Matches(certs[i]) {
			kept = append(kept, certs[i])
		}
	}
	return kept
}

func encodeCreatePEM(certs []*x509.Certificate) ([]byte, error) {
	entries := make([]certutil.PEMEntry, 0, len(certs))
	for i := range certs {
		if certs[i] == nil {
			continue
		}
		entries = append(entries, certutil.PEMEntry{Cert: certs[i]})
	}
	return certutil.EncodePEMEntries(entries)
}

// writeCreateFile publishes body at path with mode 0644.
// The bytes land in a sibling temp file and replace path only after the
// write and chmod succeed, so a failure leaves an existing path untouched.
func writeCreateFile(path string, body []byte) error {
	if err := file.CheckOutDestination(path); err != nil {
		return err
	}
	dir := filepath.Dir(path)
	// #nosec G304 -- --out is the user-requested PEM path; stage beside it so rename stays on one filesystem
	tmp, err := os.CreateTemp(dir, ".trustprune-create-*")
	if err != nil {
		return file.OutWriteError(path, err)
	}
	tmpName := tmp.Name()
	published := false
	defer func() {
		if !published {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(body); err != nil {
		_ = tmp.Close()
		return file.OutWriteError(path, err)
	}
	// CreateTemp uses 0600, and umask would narrow a direct WriteFile.
	// chmod after the bytes are written so the published file is 0644.
	if err := tmp.Chmod(createFilePerm); err != nil { //nolint:gosec // G302: PEM CA bundles are world-readable by design
		_ = tmp.Close()
		return file.OutWriteError(path, err)
	}
	if err := tmp.Close(); err != nil {
		return file.OutWriteError(path, err)
	}
	// #nosec G304 -- --out is the user-requested PEM path
	if err := os.Rename(tmpName, path); err != nil {
		return file.OutWriteError(path, err)
	}
	published = true
	return nil
}

// createOutputOverlapsStore reports whether out is the store path, or a
// file inside a directory store. out may not exist yet. A store path that
// cannot be stated is treated as a file: only an equal path overlaps.
func createOutputOverlapsStore(storePath, out string) (bool, error) {
	storePath = strings.TrimSpace(storePath)
	out = strings.TrimSpace(out)
	if storePath == "" || out == "" {
		return false, nil
	}
	storeCanon, err := canonicalCreatePath(storePath)
	if err != nil {
		return false, err
	}
	outCanon, err := canonicalCreatePath(out)
	if err != nil {
		return false, err
	}
	// Rename replaces the output entry itself, even when it is a symlink
	// to somewhere else, so also compare the resolved output parent plus
	// the unchanged basename. The store entry is compared the same way,
	// because the store path may be a symlink that is replaced.
	outEntry, err := createEntryPath(out)
	if err != nil {
		return false, err
	}
	storeEntry, err := createEntryPath(storePath)
	if err != nil {
		return false, err
	}
	// Keep the canonical target of the store path, so a host store reached
	// through a symlink still protects the file it names. Also compare the
	// store entry itself, because Rename replaces that entry.
	storePaths := []string{storeCanon, storeEntry}
	for _, sp := range storePaths {
		for _, op := range []string{outCanon, outEntry} {
			if sameCreateEntryPath(sp, op) {
				return true, nil
			}
		}
	}
	for _, sp := range storePaths {
		st, err := os.Stat(sp)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return false, err
		}
		if !st.IsDir() {
			continue
		}
		for _, op := range []string{outCanon, outEntry} {
			under, err := createPathUnderDir(sp, op)
			if err != nil {
				return false, err
			}
			if under {
				return true, nil
			}
		}
	}
	return false, nil
}

// createRootAlias matches host paths across the spellings of an offline
// root: the path as given, which may name the root through a symlink alias,
// and the root with host symlinks resolved. Only the root portion of a path
// is rewritten; components inside the root keep their guest spelling, so
// guest symlinks are not followed on the host.
type createRootAlias struct {
	resolved string
	info     os.FileInfo
}

func newCreateRootAlias(st any) *createRootAlias {
	given, resolved, ok := store.OfflineRootPaths(st)
	if !ok {
		return nil
	}
	info, err := os.Stat(given)
	if err != nil || !info.IsDir() {
		return nil
	}
	return &createRootAlias{resolved: resolved, info: info}
}

// overlaps reports whether out overlaps the guest path p, comparing the
// paths as given and, for an offline root reached through a host alias,
// again with the root portion of each path spelled as the resolved root.
func (a *createRootAlias) overlaps(p, out string) (bool, error) {
	overlaps, err := createOutputOverlapsGuestPath(p, out)
	if err != nil || overlaps || a == nil {
		return overlaps, err
	}
	return createOutputOverlapsGuestPath(a.respell(p), a.respell(out))
}

// respell returns p with the root portion replaced by the resolved root.
// The root portion is the highest ancestor of p that is the root directory,
// found by directory identity, so a symlink alias of the root is rewritten
// while symlinks inside the root are left as they are. A path outside the
// root is returned unchanged.
func (a *createRootAlias) respell(p string) string {
	abs, err := filepath.Abs(p)
	if err != nil {
		return p
	}
	abs = filepath.Clean(abs)
	var suffix []string // components below the current ancestor, leaf first
	rootDepth := -1
	for cur := abs; ; {
		if fi, err := os.Stat(cur); err == nil && fi.IsDir() && os.SameFile(fi, a.info) {
			rootDepth = len(suffix)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		suffix = append(suffix, filepath.Base(cur))
		cur = parent
	}
	if rootDepth < 0 {
		return abs
	}
	parts := []string{a.resolved}
	for i := rootDepth - 1; i >= 0; i-- {
		parts = append(parts, suffix[i])
	}
	return filepath.Join(parts...)
}

// createOutputOverlapsGuestPath reports whether out names the guest path
// p inside an offline root, is inside it when p is a directory, or names
// the entry that Rename would replace there. p is compared as it is,
// without resolving symlinks on the host, because a guest symlink is
// resolved inside the root. The resolved in-root target is protected
// separately by the path the store reports.
func createOutputOverlapsGuestPath(p, out string) (bool, error) {
	p = strings.TrimSpace(p)
	out = strings.TrimSpace(out)
	if p == "" || out == "" {
		return false, nil
	}
	guest, err := filepath.Abs(p)
	if err != nil {
		return false, err
	}
	guest = filepath.Clean(guest)
	outAbs, err := filepath.Abs(out)
	if err != nil {
		return false, err
	}
	outAbs = filepath.Clean(outAbs)
	outEntry, err := createEntryPath(out)
	if err != nil {
		return false, err
	}
	outs := []string{outAbs, outEntry}
	for _, op := range outs {
		if sameCreateEntryPath(op, guest) {
			return true, nil
		}
	}
	fi, err := os.Lstat(guest)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	if !fi.IsDir() {
		return false, nil
	}
	for _, op := range outs {
		under, err := createPathUnderDir(guest, op)
		if err != nil {
			return false, err
		}
		if under {
			return true, nil
		}
	}
	return false, nil
}

// normalizeExtendedWindowsPath rewrites extended-length Windows paths to
// their ordinary spelling: `\\?\C:\dir` becomes `C:\dir`, and
// `\\?\UNC\server\share\dir` becomes `\\server\share\dir` (the `UNC`
// component is matched case-insensitively, with `\` or `/` separators).
// Other paths, including device paths (`\\.\...`) and volume GUID paths
// (`\\?\Volume{...}\...`), are returned unchanged.
func normalizeExtendedWindowsPath(p string) string {
	if len(p) < 4 || !isWindowsSep(p[0]) || !isWindowsSep(p[1]) || p[2] != '?' || !isWindowsSep(p[3]) {
		return p
	}
	rest := p[4:]
	if len(rest) >= 3 && rest[1] == ':' && isASCIILetter(rest[0]) && (len(rest) == 3 || isWindowsSep(rest[2])) {
		return rest
	}
	if len(rest) >= 4 && strings.EqualFold(rest[:3], "UNC") && isWindowsSep(rest[3]) {
		return string(p[0]) + string(p[1]) + rest[4:]
	}
	return p
}

func isWindowsSep(c byte) bool { return c == '\\' || c == '/' }

func isASCIILetter(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// Windows volume kinds recognized by createWindowsVolume.
const (
	createVolumeNone = iota
	createVolumeDrive
	createVolumeUNC
)

// createWindowsVolume returns the Windows volume of p and its kind: a drive
// letter such as `C:`, or a UNC share such as `\\server\share`.
// Extended-length spellings are normalized first. Other paths, including
// device paths and volume GUID paths, have kind createVolumeNone. Unlike
// filepath.VolumeName it also recognizes these volumes when the code runs
// on Unix, so cross-volume comparisons can be tested there.
func createWindowsVolume(p string) (string, int) {
	p = normalizeExtendedWindowsPath(p)
	if len(p) >= 2 && p[1] == ':' && isASCIILetter(p[0]) {
		return p[:2], createVolumeDrive
	}
	if len(p) >= 2 && isWindowsSep(p[0]) && p[1] == p[0] {
		i := 2
		for i < len(p) && !isWindowsSep(p[i]) { // server
			i++
		}
		if i == 2 || i >= len(p) {
			return "", createVolumeNone
		}
		server := p[2:i]
		if server == "?" || server == "." {
			// Device or volume GUID path that was not normalized.
			return "", createVolumeNone
		}
		j := i + 1
		for j < len(p) && !isWindowsSep(p[j]) { // share
			j++
		}
		if j == i+1 {
			return "", createVolumeNone
		}
		return p[:j], createVolumeUNC
	}
	return "", createVolumeNone
}

// createPathUnderDir reports whether p is strictly inside the directory
// dir. Two different drive letters, or two different UNC shares, cannot
// contain each other, and filepath.Rel reports them as an error, so they
// are not under dir. Any other pair of different volume spellings, such as
// a drive letter and a UNC share, is not treated as separate, because a
// share can expose a local directory; those fall through to filepath.Rel,
// whose error keeps the guard fail-closed.
func createPathUnderDir(dir, p string) (bool, error) {
	dir = normalizeExtendedWindowsPath(dir)
	p = normalizeExtendedWindowsPath(p)
	dv, dk := createWindowsVolume(dir)
	pv, pk := createWindowsVolume(p)
	if dk != createVolumeNone && dk == pk && !strings.EqualFold(dv, pv) {
		return false, nil
	}
	rel, err := filepath.Rel(dir, p)
	if err != nil {
		return false, err
	}
	if rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return false, nil
	}
	return true, nil
}

// sameCreateEntryPath reports whether two host paths name the same entry,
// comparing them as they are and with extended-length Windows prefixes
// normalized.
func sameCreateEntryPath(a, b string) bool {
	return a == b || normalizeExtendedWindowsPath(a) == normalizeExtendedWindowsPath(b)
}

// createEntryPath returns the absolute path of the entry itself: its
// parent directory resolved, plus its unchanged basename.
func createEntryPath(p string) (string, error) {
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	abs = filepath.Clean(abs)
	parent, name := filepath.Split(abs)
	if parent == "" || name == "" {
		return abs, nil
	}
	parentResolved, perr := filepath.EvalSymlinks(filepath.Clean(parent))
	if perr != nil || parentResolved == "" {
		return abs, nil
	}
	return filepath.Join(parentResolved, name), nil
}

// canonicalCreatePath returns an absolute cleaned path. An existing path,
// including the final symlink, is resolved. A path whose last element does
// not exist yet resolves its parent so a symlink directory still compares
// equal to the store.
func canonicalCreatePath(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	abs = filepath.Clean(abs)
	resolved, err := filepath.EvalSymlinks(abs)
	if err == nil && resolved != "" {
		return filepath.Clean(resolved), nil
	}
	parent, name := filepath.Split(abs)
	if parent == "" {
		return abs, nil
	}
	parentResolved, perr := filepath.EvalSymlinks(filepath.Clean(parent))
	if perr != nil || parentResolved == "" {
		return abs, nil
	}
	return filepath.Join(parentResolved, name), nil
}
