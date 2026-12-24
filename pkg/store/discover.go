// Copyright 2026 Adam Shannon
//
// SPDX-License-Identifier: GPL-3.0-only
//
// Licensed under the GNU General Public License v3.0 only (GPL-3.0-only).
// You may obtain a copy of the License at
//
//	https://www.gnu.org/licenses/gpl-3.0.html
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
package store

import (
	"bytes"
	"crypto/sha1" //nolint:gosec // JKS integrity uses SHA-1 by definition
	"encoding/asn1"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/adamdecaf/trustprune/pkg/certutil"
	"github.com/go-sqlite/sqlite3"
)

// DiscoveredStore is one CA bundle or truststore found by DiscoverStores.
type DiscoveredStore struct {
	// Path is the absolute host path, or with an offline root the absolute
	// path inside that root (guest path), always with forward slashes.
	Path string `json:"path"`
	// Owner is the app or runtime that ships or uses the store, inferred
	// from its path, for example certifi, pip, botocore, aws-cli, gcloud,
	// node, java, firefox, chrome, or system.
	Owner string `json:"owner"`
	// Kind is the store format: pem, jks, pkcs12, nss-cert9, or nss-cert8.
	Kind string `json:"kind"`
	// Certificates is the number of certificates in the store, or nil when
	// it cannot be counted without a password or an external tool (an
	// encrypted PKCS#12 keystore with another password, or a legacy
	// cert8.db).
	Certificates *int `json:"certificates"`
	// Aliases lists other paths that reach the same file through symlinks
	// or hard links, sorted. It is empty when there are none.
	Aliases []string `json:"aliases"`
}

// DiscoverOptions selects what DiscoverStores walks.
type DiscoverOptions struct {
	// Root is an offline root filesystem directory (--root). Paths are then
	// resolved with guest-root semantics and reported relative to Root.
	Root string
	// Path is where the walk starts: a host path without Root (default the
	// current directory), or a path inside Root (default /).
	Path string
}

// discoverMaxFileSize bounds how much of one candidate file is read.
const discoverMaxFileSize = 64 << 20

// DiscoverStores walks a directory tree read-only and returns every CA
// bundle and truststore it recognizes, sorted by path. Each file is
// reported once: symlinked or hard-linked aliases of the same file are
// folded into one path, preferring a path that is not a symlink, and the other
// paths are listed in Aliases.
// Directory symlinks are followed only when they stay inside the walked
// tree, and each directory is visited once, so loops end. Unreadable
// directories and files are skipped. It makes no network calls and runs no
// external programs.
func DiscoverStores(opts DiscoverOptions) ([]DiscoveredStore, error) {
	w, err := newDiscoverWalker(opts)
	if err != nil {
		return nil, err
	}
	defer func() { _ = w.root.root.Close() }()
	if err := w.start(); err != nil {
		return nil, err
	}
	w.finish()
	return w.results, nil
}

type discoverCandidate struct {
	rel     string // resolved path of the file, slash-separated, relative to the root
	display string // path as reached, slash-separated, relative to the root
	symlink bool
	info    fs.FileInfo
	kind    string
	count   *int
}

type discoverWalker struct {
	root      *offlineRoot
	guest     bool
	base      string // host display base: cleaned absolute walked directory
	startRel  string
	startDisp string
	visited   []fs.FileInfo
	found     []discoverCandidate
	results   []DiscoveredStore
}

func newDiscoverWalker(opts DiscoverOptions) (*discoverWalker, error) {
	w := &discoverWalker{}
	if strings.TrimSpace(opts.Root) != "" {
		o, err := openOfflineRoot(opts.Root)
		if err != nil {
			return nil, err
		}
		w.root, w.guest = o, true
		guest := strings.TrimSpace(opts.Path)
		if guest == "" {
			guest = "/"
		}
		rel, err := o.resolve(guest)
		if err != nil {
			return nil, fmt.Errorf("discover %s in root %s: %w", guest, o.path, err)
		}
		w.startRel = rel
		w.startDisp = discoverGuestClean(guest)
		return w, nil
	}
	p := strings.TrimSpace(opts.Path)
	if p == "" {
		p = "."
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return nil, fmt.Errorf("discover %s: %w", p, err)
	}
	st, err := os.Stat(abs)
	if err != nil {
		return nil, fmt.Errorf("discover %s: %w", p, err)
	}
	dir, name := abs, "."
	if !st.IsDir() {
		dir, name = filepath.Dir(abs), filepath.Base(abs)
	}
	o, err := openOfflineRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("discover %s: %w", p, err)
	}
	w.root, w.base = o, filepath.Clean(dir)
	w.startRel, w.startDisp = name, name
	return w, nil
}

// discoverGuestClean normalizes a guest start path to an absolute guest
// path. The result is only used to name the start in the output.
func discoverGuestClean(guest string) string {
	g := path.Clean("/" + strings.ReplaceAll(guest, `\`, "/"))
	return g
}

func (w *discoverWalker) start() error {
	st, err := w.root.root.Stat(w.startRel)
	if err != nil {
		return fmt.Errorf("discover: %w", err)
	}
	if st.IsDir() {
		w.walkDir(w.startRel, w.startDisp)
		return nil
	}
	if !st.Mode().IsRegular() {
		return nil
	}
	lst, lerr := w.root.root.Lstat(w.startRel)
	w.consider(w.startRel, w.startDisp, lerr == nil && lst.Mode()&fs.ModeSymlink != 0, st)
	return nil
}

func (w *discoverWalker) seen(info fs.FileInfo) bool {
	for _, v := range w.visited {
		if os.SameFile(v, info) {
			return true
		}
	}
	return false
}

func (w *discoverWalker) walkDir(rel, disp string) {
	info, err := w.root.root.Stat(rel)
	if err != nil || !info.IsDir() || w.seen(info) {
		return
	}
	w.visited = append(w.visited, info)
	if w.skipVirtual(rel) {
		return
	}
	entries, err := w.root.readDir(rel)
	if err != nil {
		return
	}
	sortRootEntries(entries)
	for _, e := range entries {
		childRel := path.Join(rel, e.name)
		childDisp := path.Join(disp, e.name)
		target := childRel
		if e.isSymlink() {
			resolved, rerr := w.resolveLink(rel, e.name)
			if rerr != nil {
				continue
			}
			target = resolved
		}
		st, serr := w.root.root.Stat(target)
		if serr != nil {
			continue
		}
		switch {
		case st.IsDir():
			if e.isSymlink() && !w.withinStart(target) {
				continue
			}
			w.walkDir(target, childDisp)
		case st.Mode().IsRegular():
			w.consider(target, childDisp, e.isSymlink(), st)
		}
	}
}

// skipVirtual reports whether rel is a kernel filesystem at the top of a
// host walk of /, which holds no trust stores and can block or change.
func (w *discoverWalker) skipVirtual(rel string) bool {
	if w.guest || filepath.Dir(w.base) != w.base {
		return false
	}
	return rel == "proc" || rel == "sys" || rel == "dev"
}

// withinStart reports whether the resolved relative path target is the
// walk start or below it, so a directory symlink cannot widen the walk.
func (w *discoverWalker) withinStart(target string) bool {
	if w.startRel == "." {
		return true
	}
	return target == w.startRel || strings.HasPrefix(target, w.startRel+"/")
}

// resolveLink returns the resolved relative path of the symlink name in
// directory dir. With an offline root, absolute link targets resolve inside
// that root. On the host, the link is evaluated on the host filesystem and
// must stay inside the walked directory.
func (w *discoverWalker) resolveLink(dir, name string) (string, error) {
	if w.guest {
		return w.root.childPath(dir, name)
	}
	host := filepath.Join(w.base, filepath.FromSlash(path.Join(dir, name)))
	resolved, err := filepath.EvalSymlinks(host)
	if err != nil {
		return "", err
	}
	canonBase, err := filepath.EvalSymlinks(w.base)
	if err != nil {
		return "", err
	}
	rel, err := filepath.Rel(canonBase, resolved)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", ErrRootEscape
	}
	return filepath.ToSlash(rel), nil
}

func (w *discoverWalker) consider(rel, disp string, symlink bool, info fs.FileInfo) {
	kind, ok := discoverCandidateKind(path.Base(rel), path.Base(disp))
	if !ok || info.Size() > discoverMaxFileSize {
		return
	}
	data, err := w.readRegular(rel, info)
	if err != nil {
		return
	}
	kind, count, ok := classifyDiscoverStore(kind, data, strings.EqualFold(path.Base(rel), "cacerts") || strings.EqualFold(path.Base(disp), "cacerts"))
	if !ok {
		return
	}
	w.found = append(w.found, discoverCandidate{rel: rel, display: disp, symlink: symlink, info: info, kind: kind, count: count})
}

// readRegular reads the resolved file rel, refusing anything that is not
// the regular file that was inspected.
func (w *discoverWalker) readRegular(rel string, info fs.FileInfo) ([]byte, error) {
	f, err := w.root.open(rel)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || !os.SameFile(st, info) {
		return nil, errors.New("not the inspected regular file")
	}
	return io.ReadAll(io.LimitReader(f, discoverMaxFileSize+1))
}

// displayPath formats a slash-separated path relative to the root for
// output.
func (w *discoverWalker) displayPath(disp string) string {
	if w.guest {
		return path.Clean("/" + disp)
	}
	if disp == "." {
		return filepath.ToSlash(w.base)
	}
	return filepath.ToSlash(filepath.Join(w.base, filepath.FromSlash(disp)))
}

func (w *discoverWalker) finish() {
	type group struct {
		info  fs.FileInfo
		items []discoverCandidate
	}
	var groups []*group
	for _, c := range w.found {
		var g *group
		for _, cand := range groups {
			if os.SameFile(cand.info, c.info) {
				g = cand
				break
			}
		}
		if g == nil {
			g = &group{info: c.info}
			groups = append(groups, g)
		}
		dup := false
		for _, it := range g.items {
			if it.display == c.display {
				dup = true
			}
		}
		if !dup {
			g.items = append(g.items, c)
		}
	}
	w.results = make([]DiscoveredStore, 0, len(groups))
	for _, g := range groups {
		items := g.items
		sort.Slice(items, func(i, j int) bool {
			if items[i].symlink != items[j].symlink {
				return !items[i].symlink
			}
			return items[i].display < items[j].display
		})
		primary := items[0]
		aliases := []string{}
		for _, it := range items[1:] {
			aliases = append(aliases, w.displayPath(it.display))
		}
		sort.Strings(aliases)
		p := w.displayPath(primary.display)
		w.results = append(w.results, DiscoveredStore{
			Path:         p,
			Owner:        discoverOwner(p, primary.kind),
			Kind:         primary.kind,
			Certificates: primary.count,
			Aliases:      aliases,
		})
	}
	sort.Slice(w.results, func(i, j int) bool { return w.results[i].Path < w.results[j].Path })
}

// Store kinds reported by DiscoverStores.
const (
	DiscoverKindPEM      = "pem"
	DiscoverKindJKS      = "jks"
	DiscoverKindPKCS12   = "pkcs12"
	DiscoverKindNSSCert9 = "nss-cert9"
	DiscoverKindNSSCert8 = "nss-cert8"
)

var discoverPEMNames = map[string]bool{
	"cacert.pem":          true,
	"cacerts.pem":         true,
	"ca-bundle.crt":       true,
	"ca-bundle.pem":       true,
	"ca-certificates.crt": true,
	"cert.pem":            true,
	"certs.pem":           true,
	"curl-ca-bundle.crt":  true,
	"tls-ca-bundle.pem":   true,
	"ca-bundle.trust.crt": true,
}

// discoverCandidateKind reports whether a file name (resolved name, or the
// name it was reached by) is a known trust store name, and which family of
// formats to check its content against.
func discoverCandidateKind(resolvedName, displayName string) (string, bool) {
	for _, name := range []string{strings.ToLower(resolvedName), strings.ToLower(displayName)} {
		switch {
		case discoverPEMNames[name]:
			return DiscoverKindPEM, true
		case name == "cacerts" || strings.HasSuffix(name, ".jks") || strings.HasSuffix(name, ".keystore"):
			return DiscoverKindJKS, true
		case strings.HasSuffix(name, ".p12") || strings.HasSuffix(name, ".pfx"):
			return DiscoverKindPKCS12, true
		case name == "cert9.db":
			return DiscoverKindNSSCert9, true
		case name == "cert8.db":
			return DiscoverKindNSSCert8, true
		}
	}
	return "", false
}

// classifyDiscoverStore checks the content of a candidate and returns its
// kind and certificate count. ok is false when the content is not a trust
// store of that family.
func classifyDiscoverStore(kind string, data []byte, cacerts bool) (string, *int, bool) {
	switch kind {
	case DiscoverKindPEM:
		n, ok := countDiscoverPEM(data)
		if !ok {
			return "", nil, false
		}
		return DiscoverKindPEM, &n, true
	case DiscoverKindJKS, DiscoverKindPKCS12:
		return classifyDiscoverKeystore(data, cacerts)
	case DiscoverKindNSSCert9:
		n, ok := countNSSCert9(data)
		if !ok {
			return "", nil, false
		}
		return DiscoverKindNSSCert9, &n, true
	case DiscoverKindNSSCert8:
		if !isBerkeleyDB(data) {
			return "", nil, false
		}
		return DiscoverKindNSSCert8, nil, true
	}
	return "", nil, false
}

// countDiscoverPEM counts CERTIFICATE blocks that parse. ok is false when
// the file has no PEM certificate at all, or when it is a private key or
// certificate request bundle.
func countDiscoverPEM(data []byte) (int, bool) {
	n, blocks := 0, 0
	rest := data
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		switch {
		case block.Type == "CERTIFICATE":
			blocks++
			if _, err := certutil.ParseCertificate(block.Bytes); err == nil {
				n++
			}
		case strings.Contains(block.Type, "PRIVATE KEY"), block.Type == "CERTIFICATE REQUEST":
			return 0, false
		}
	}
	return n, blocks > 0 && n > 0
}

// classifyDiscoverKeystore recognizes JKS and PKCS#12 keystores. A file
// named cacerts is a Java truststore whatever its format. Other keystores
// count only when they hold at least one trusted certificate entry.
func classifyDiscoverKeystore(data []byte, cacerts bool) (string, *int, bool) {
	switch detectKeystoreFormat(data) {
	case keystoreJKS:
		trusted, total, err := countJKSEntries(data)
		if err != nil || total == 0 || (trusted == 0 && !cacerts) {
			return "", nil, false
		}
		return DiscoverKindJKS, &trusted, true
	case keystorePKCS12:
		return classifyDiscoverPKCS12(data, cacerts)
	}
	return "", nil, false
}

// countJKSEntries walks a JKS keystore without checking its integrity
// digest, so a truststore with a non-default password is still counted.
// It returns trusted certificate entries and all entries.
func countJKSEntries(data []byte) (trusted, total int, err error) {
	r := &jksReader{b: data}
	if magic, merr := r.u32(); merr != nil || magic != 0xfeedfeed {
		return 0, 0, errKeystoreFormat
	}
	version, err := r.u32()
	if err != nil {
		return 0, 0, err
	}
	if version != 1 && version != 2 {
		return 0, 0, fmt.Errorf("unsupported JKS version %d", version)
	}
	count, err := r.u32()
	if err != nil {
		return 0, 0, err
	}
	if count > uint32(len(data)) { //nolint:gosec // len is non-negative
		return 0, 0, errors.New("invalid JKS entry count")
	}
	for i := uint32(0); i < count; i++ {
		tag, terr := r.u32()
		if terr != nil {
			return 0, 0, terr
		}
		if _, terr = r.utf(); terr != nil {
			return 0, 0, terr
		}
		if _, terr = r.bytes(8); terr != nil {
			return 0, 0, terr
		}
		switch tag {
		case jksTagTrustedCert:
			certType := "X.509"
			if version == 2 {
				if certType, terr = r.utf(); terr != nil {
					return 0, 0, terr
				}
			}
			n, nerr := r.u32()
			if nerr != nil {
				return 0, 0, nerr
			}
			der, derr := r.bytes(int(n))
			if derr != nil {
				return 0, 0, derr
			}
			if certType == "X.509" {
				if _, cerr := certutil.ParseCertificate(der); cerr == nil {
					trusted++
				}
			}
		case jksTagPrivateKey:
			n, nerr := r.u32()
			if nerr != nil {
				return 0, 0, nerr
			}
			if _, nerr = r.bytes(int(n)); nerr != nil {
				return 0, 0, nerr
			}
			chain, cerr := r.u32()
			if cerr != nil {
				return 0, 0, cerr
			}
			for j := uint32(0); j < chain; j++ {
				if version == 2 {
					if _, terr = r.utf(); terr != nil {
						return 0, 0, terr
					}
				}
				n, nerr = r.u32()
				if nerr != nil {
					return 0, 0, nerr
				}
				if _, nerr = r.bytes(int(n)); nerr != nil {
					return 0, 0, nerr
				}
			}
		default:
			return 0, 0, fmt.Errorf("unsupported JKS entry tag %d", tag)
		}
		total++
	}
	if len(data)-r.off != sha1.Size {
		return 0, 0, errors.New("truncated JKS keystore digest")
	}
	return trusted, total, nil
}

func classifyDiscoverPKCS12(data []byte, cacerts bool) (string, *int, bool) {
	passwords := []string{keystorePassword(), defaultKeystorePassword, ""}
	tried := map[string]bool{}
	for _, pw := range passwords {
		if tried[pw] {
			continue
		}
		tried[pw] = true
		k, err := parsePKCS12(data, pw)
		if err != nil {
			if errors.Is(err, errKeystorePassword) {
				continue
			}
			return "", nil, false
		}
		if len(k.entries) == 0 {
			return "", nil, false
		}
		n := len(k.entries)
		return DiscoverKindPKCS12, &n, true
	}
	// The keystore did not open with a known password. Report it only when
	// it is structurally a PKCS#12 file, with an unknown count.
	if !cacerts || !looksLikePKCS12(data) {
		return "", nil, false
	}
	return DiscoverKindPKCS12, nil, true
}

func looksLikePKCS12(data []byte) bool {
	var pfx p12PFX
	rest, err := asn1.Unmarshal(data, &pfx)
	if err != nil || len(rest) != 0 {
		return false
	}
	return pfx.Version == 3 && pfx.AuthSafe.Type.Equal(oidData)
}

// nssCertificateClass is CKA_CLASS CKO_CERTIFICATE, stored in column a0 of
// the nssPublic table. Trust objects use other classes.
var nssCertificateClass = []byte{0x00, 0x00, 0x00, 0x01}

// countNSSCert9 counts certificate objects in an NSS cert9.db, read from
// memory so the database is never opened for writing.
func countNSSCert9(data []byte) (int, bool) {
	if !bytes.HasPrefix(data, []byte("SQLite format 3\x00")) {
		return 0, false
	}
	db, err := sqlite3.OpenFrom(bytes.NewReader(data))
	if err != nil {
		return 0, false
	}
	found := false
	for _, t := range db.Tables() {
		if strings.EqualFold(t.Name(), "nssPublic") {
			found = true
		}
	}
	if !found {
		return 0, false
	}
	n := 0
	err = db.VisitTableRecords("nssPublic", func(_ *int64, rec sqlite3.Record) error {
		if len(rec.Values) > 1 {
			if b, ok := rec.Values[1].([]byte); ok && bytes.Equal(b, nssCertificateClass) {
				n++
			}
		}
		return nil
	})
	if err != nil {
		return 0, false
	}
	return n, true
}

// isBerkeleyDB reports whether data starts a Berkeley DB btree or hash
// database, the format of a legacy NSS cert8.db.
func isBerkeleyDB(data []byte) bool {
	if len(data) < 28 {
		return false
	}
	magic := binary.BigEndian.Uint32(data[12:16])
	magicLE := binary.LittleEndian.Uint32(data[12:16])
	for _, m := range []uint32{magic, magicLE} {
		if m == 0x00053162 || m == 0x00061561 {
			return true
		}
	}
	return false
}

// discoverOwner infers the app or runtime that owns a store from its path.
func discoverOwner(p, kind string) string {
	lower := strings.ToLower(filepath.ToSlash(p))
	segs := strings.Split(lower, "/")
	has := func(names ...string) bool {
		for _, s := range segs {
			for _, n := range names {
				if s == n {
					return true
				}
			}
		}
		return false
	}
	contains := func(sub string) bool { return strings.Contains(lower, sub) }
	switch {
	case contains("/pip/_vendor/") || contains("/pip/vendor/"):
		return "pip"
	case has("awscli", "aws-cli") || contains("/aws/dist/"):
		return "aws-cli"
	case has("botocore"):
		return "botocore"
	case has("google-cloud-sdk") || contains("/gcloud/"):
		return "gcloud"
	case has("certifi"):
		return "certifi"
	case has("node_modules", "nodejs", "node"):
		return "node"
	case has("firefox"):
		return "firefox"
	case has("thunderbird"):
		return "thunderbird"
	case has("chromium", "chrome") || contains("/.pki/nssdb"):
		return "chrome"
	case kind == DiscoverKindJKS || kind == DiscoverKindPKCS12 || has("jvm", "java", "jre", "jdk") || strings.HasPrefix(segs[len(segs)-1], "cacerts"):
		return "java"
	case has("ca-certificates") || strings.HasPrefix(lower, "/etc/") || contains("/etc/ssl/") || contains("/etc/pki/"):
		return "system"
	case kind == DiscoverKindNSSCert9 || kind == DiscoverKindNSSCert8:
		return "nss"
	case has("python", "python3") || contains("/python3.") || contains("/lib/python"):
		return "python"
	}
	return "unknown"
}
