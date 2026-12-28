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
// folded into one path, preferring a direct path that is not reached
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

type discoverGroup struct {
	info  fs.FileInfo
	items []discoverCandidate
}

type discoverCandidate struct {
	rel      string // resolved path of the file, slash-separated, relative to the root
	display  string // path as reached, slash-separated, relative to the root
	symlink  bool   // the path itself is a file symlink
	viaDir   bool   // the path goes through a directory symlink
	dirLinks int    // directory symlinks along the display path not yet reached directly
	unnamed  bool   // hard link under a name that is not a store name
	info     fs.FileInfo
	kind     string
	count    *int
}

type discoverWalker struct {
	root      *offlineRoot
	guest     bool
	base      string // host display base: cleaned absolute walked directory
	startRel  string
	startDisp string
	visited   *discoverDirSet
	found     []discoverCandidate
	others    []discoverOther
	replaced  []discoverOther // paths rewritten by remapPrefix, kept as aliases
	dirAlias  []discoverDirAlias
	results   []DiscoveredStore
}

// discoverOther is a regular file whose name is not a recognized store
// name. A hard link with such a name can still be an alias of a found store.
type discoverOther struct {
	display string
	symlink bool
	info    fs.FileInfo
}

// discoverDirVisit is one directory identity already walked, with the
// display path it was reached by and whether that path goes through a
// directory symlink or a hard-linked directory alias.
type discoverDirVisit struct {
	info  fs.FileInfo
	disp  string
	depth int // directory symlinks along disp not yet reached directly
}

// discoverDirAlias records that the directory reached by display path to
// is the directory already walked as from, so files under from are also
// reachable under to.
type discoverDirAlias struct {
	from string
	to   string
	info fs.FileInfo
}

// discoverDirSet remembers walked directories by identity. Where the
// platform exposes device and inode numbers it is a map; otherwise it
// falls back to comparing with os.SameFile.
type discoverDirSet struct {
	byKey map[discoverFileKey]*discoverDirVisit
	list  []*discoverDirVisit
}

func newDiscoverDirSet() *discoverDirSet {
	return &discoverDirSet{byKey: map[discoverFileKey]*discoverDirVisit{}}
}

func (s *discoverDirSet) lookup(info fs.FileInfo) *discoverDirVisit {
	if key, ok := discoverKeyOf(info); ok {
		return s.byKey[key]
	}
	for _, v := range s.list {
		if os.SameFile(v.info, info) {
			return v
		}
	}
	return nil
}

// all returns every recorded directory visit.
func (s *discoverDirSet) all() []*discoverDirVisit {
	out := make([]*discoverDirVisit, 0, len(s.byKey)+len(s.list))
	for _, v := range s.byKey {
		out = append(out, v)
	}
	return append(out, s.list...)
}

func (s *discoverDirSet) add(v *discoverDirVisit) {
	if key, ok := discoverKeyOf(v.info); ok {
		s.byKey[key] = v
		return
	}
	s.list = append(s.list, v)
}

func newDiscoverWalker(opts DiscoverOptions) (*discoverWalker, error) {
	w := &discoverWalker{}
	if strings.TrimSpace(opts.Root) != "" {
		o, err := openOfflineRoot(opts.Root)
		if err != nil {
			return nil, err
		}
		w.root, w.guest = o, true
		// Keep the supplied path bytes; only an omitted path means /.
		guest := opts.Path
		if guest == "" {
			guest = "/"
		}
		rel, err := o.resolve(guest)
		if err != nil {
			return nil, fmt.Errorf("discover %s in root %s: %w", guest, o.path, err)
		}
		w.startRel = rel
		// Report the resolved path, so a start path that steps through a
		// symlink and then ".." names the directory or file inspected.
		w.startDisp = rel
		w.visited = newDiscoverDirSet()
		return w, nil
	}
	// Keep the supplied path bytes; only an omitted path means .
	p := opts.Path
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
	w.visited = newDiscoverDirSet()
	if name != "." {
		// A starting-file symlink is resolved on the host first, so an
		// absolute target inside the same directory is accepted, and the
		// target must stay inside that directory.
		lst, lerr := o.root.Lstat(name)
		if lerr == nil && lst.Mode()&fs.ModeSymlink != 0 {
			resolved, rerr := w.resolveLink(".", name)
			if rerr != nil {
				_ = o.root.Close()
				return nil, fmt.Errorf("discover %s: %w", p, rerr)
			}
			w.startRel = resolved
		}
	}
	return w, nil
}

func (w *discoverWalker) start() error {
	st, err := w.root.root.Stat(w.startRel)
	if err != nil {
		return fmt.Errorf("discover: %w", err)
	}
	if st.IsDir() {
		return w.walkDir(w.startRel, w.startDisp, 0, true)
	}
	if !st.Mode().IsRegular() {
		return nil
	}
	// An explicitly requested file must be readable, whatever its name or
	// size, even when discovery would not inspect its content.
	if err := w.checkReadable(w.startRel, st); err != nil {
		return fmt.Errorf("discover: %w", err)
	}
	lst, lerr := w.root.root.Lstat(w.startDisp)
	symlink := lerr == nil && lst.Mode()&fs.ModeSymlink != 0
	if err := w.consider(w.startRel, w.startDisp, symlink, false, 0, st); err != nil {
		return fmt.Errorf("discover: %w", err)
	}
	return nil
}

func (w *discoverWalker) walkDir(rel, disp string, depth int, start bool) error {
	info, err := w.root.root.Stat(rel)
	if err != nil || !info.IsDir() {
		if start && err != nil {
			return fmt.Errorf("discover: %w", err)
		}
		return nil
	}
	if v := w.visited.lookup(info); v != nil {
		// Reached again. A direct path replaces an earlier path through a
		// directory symlink, so the direct descendant paths are reported.
		if v.depth > 0 && depth == 0 {
			w.remapPrefix(v.disp, disp, v.depth)
			v.disp, v.depth = disp, 0
		} else if disp != v.disp && !loopsInto(disp, v.disp) {
			// Reached again by another path, such as a directory symlink
			// visited after the directory itself. Keep that path as an
			// alias prefix of the recorded one.
			w.dirAlias = append(w.dirAlias, discoverDirAlias{from: v.disp, to: disp, info: info})
		}
		return nil
	}
	w.visited.add(&discoverDirVisit{info: info, disp: disp, depth: depth})
	if w.skipVirtual(rel) {
		return nil
	}
	entries, err := w.readDir(rel)
	if err != nil {
		if start {
			return fmt.Errorf("discover: %w", err)
		}
		return nil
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
			childDepth := depth
			if e.isSymlink() {
				childDepth++
			}
			_ = w.walkDir(target, childDisp, childDepth, false)
		case st.Mode().IsRegular():
			if e.isSymlink() && !w.withinStart(target) {
				continue
			}
			_ = w.consider(target, childDisp, e.isSymlink(), depth > 0, depth, st)
		}
	}
	return nil
}

// remapPrefix rewrites display paths under the directory display path old
// to lie under new instead, because that directory is now reached by the
// direct path new. removed is the number of directory symlinks along old,
// which no longer apply to the rewritten paths; directory symlinks nested
// below old still count until their own directory is reached directly.
func (w *discoverWalker) remapPrefix(old, repl string, removed int) {
	swapped := func(p string) (string, bool) {
		if old == "." {
			if p == "." {
				return repl, true
			}
			return path.Join(repl, p), true
		}
		if p == old {
			return repl, true
		}
		if strings.HasPrefix(p, old+"/") {
			return path.Join(repl, strings.TrimPrefix(p, old+"/")), true
		}
		return p, false
	}
	var kept []discoverOther
	for i := range w.replaced {
		if n, ok := swapped(w.replaced[i].display); ok && n != w.replaced[i].display {
			kept = append(kept, w.replaced[i])
			w.replaced[i].display = n
		}
	}
	w.replaced = append(w.replaced, kept...)
	var routes []discoverDirAlias
	for i := range w.dirAlias {
		a := &w.dirAlias[i]
		from, to := a.from, a.to
		if n, ok := swapped(a.from); ok {
			a.from = n
		}
		if n, ok := swapped(a.to); ok {
			a.to = n
		}
		// Keep the route before the remap, reached from its rewritten
		// end, so later expansion from the direct path still finds it.
		if a.from != from {
			routes = append(routes, discoverDirAlias{from: a.from, to: from, info: a.info})
		}
		if a.to != to {
			routes = append(routes, discoverDirAlias{from: a.to, to: to, info: a.info})
		}
	}
	w.dirAlias = append(w.dirAlias, routes...)
	// Repeated remaps of nested symlink chains can add the same bridge
	// route again. Keep each distinct (from, to) route once, so the saved
	// routes stay bounded while every distinct bridge is preserved.
	w.dirAlias = dedupDirAliases(w.dirAlias)
	for i := range w.found {
		c := &w.found[i]
		if n, ok := swapped(c.display); ok {
			w.replaced = append(w.replaced, discoverOther{display: c.display, symlink: c.symlink, info: c.info})
			// Only the directory traversal changes; the file's own
			// symlink status stays, and nested directory symlinks still
			// count until their directory is reached directly.
			c.display = n
			c.dirLinks = max(c.dirLinks-removed, 0)
			c.viaDir = c.dirLinks > 0
		}
	}
	for i := range w.others {
		o := &w.others[i]
		if n, ok := swapped(o.display); ok {
			w.replaced = append(w.replaced, discoverOther{display: o.display, symlink: o.symlink, info: o.info})
			o.display = n
		}
	}
	// Descendant directories recorded under the old path move with it, so
	// a later direct visit of a descendant matches the rewritten paths.
	for _, v := range w.visited.all() {
		if n, ok := swapped(v.disp); ok && v.disp != old {
			v.disp = n
			v.depth = max(v.depth-removed, 0)
		}
	}
}

// dedupDirAliases returns routes with later duplicates of the same
// (from, to) pair removed, keeping the first occurrence and the order.
func dedupDirAliases(routes []discoverDirAlias) []discoverDirAlias {
	type routeKey struct{ from, to string }
	seen := make(map[routeKey]bool, len(routes))
	out := routes[:0]
	for _, a := range routes {
		k := routeKey{from: a.from, to: a.to}
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, a)
	}
	return out
}

// readDir lists the directory rel without following entries. Unlike
// offlineRoot.readDir, a symlink whose target cannot be read drops only
// that entry, not the whole listing.
func (w *discoverWalker) readDir(rel string) ([]rootEntry, error) {
	f, err := w.root.open(rel)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	infos, err := f.ReadDir(-1)
	if err != nil {
		return nil, err
	}
	out := make([]rootEntry, 0, len(infos))
	for _, info := range infos {
		e := rootEntry{name: info.Name(), mode: info.Type()}
		if e.isSymlink() {
			target, lerr := w.root.root.Readlink(path.Join(rel, info.Name()))
			if lerr != nil {
				continue
			}
			e.target = target
		}
		out = append(out, e)
	}
	return out, nil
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

// consider inspects one regular file. direct is false when the file was
// reached through a symlink or a directory symlink. Errors are returned
// only for a file the caller asked for explicitly.
func (w *discoverWalker) consider(rel, disp string, symlink, viaDir bool, dirLinks int, info fs.FileInfo) error {
	kind, ok := discoverCandidateKind(path.Base(rel), path.Base(disp))
	if !ok {
		w.others = append(w.others, discoverOther{display: disp, symlink: symlink, info: info})
		return nil
	}
	if info.Size() > discoverMaxFileSize {
		return nil
	}
	data, err := w.readRegular(rel, info)
	if err != nil {
		return err
	}
	kind, count, ok := classifyDiscoverStore(kind, data, strings.EqualFold(path.Base(rel), "cacerts") || strings.EqualFold(path.Base(disp), "cacerts"))
	if !ok {
		// Not a store itself, but a hard link to one is still an alias.
		w.others = append(w.others, discoverOther{display: disp, symlink: symlink, info: info})
		return nil
	}
	w.found = append(w.found, discoverCandidate{rel: rel, display: disp, symlink: symlink, viaDir: viaDir, info: info, kind: kind, count: count, dirLinks: dirLinks})
	return nil
}

// checkReadable opens the resolved regular file rel and checks that it is
// the inspected file, without reading its content.
func (w *discoverWalker) checkReadable(rel string, info fs.FileInfo) error {
	f, err := w.openRegular(rel)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() || !os.SameFile(st, info) {
		return errors.New("not the inspected regular file")
	}
	return nil
}

// readRegular reads the resolved file rel, refusing anything that is not
// the regular file that was inspected.
func (w *discoverWalker) readRegular(rel string, info fs.FileInfo) ([]byte, error) {
	// Check the type again right before opening, so a file replaced by a
	// FIFO or device since the walk inspected it is not opened. On Unix
	// the open itself does not block on a FIFO.
	if pre, err := w.root.root.Stat(rel); err != nil {
		return nil, err
	} else if !pre.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	f, err := w.openRegular(rel)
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

// loopsInto reports whether the directory path disp lies inside the
// directory path base or is base itself, so a link at disp leads back into
// a directory that already contains it and every path through it repeats.
func loopsInto(disp, base string) bool {
	_, ok := underPrefix(disp, base)
	return ok
}

// underPrefix returns p relative to the directory display path prefix, and
// whether p is prefix itself or lies under it.
func underPrefix(p, prefix string) (string, bool) {
	if prefix == "." {
		if p == "." {
			return "", true
		}
		return p, true
	}
	if p == prefix {
		return "", true
	}
	if strings.HasPrefix(p, prefix+"/") {
		return strings.TrimPrefix(p, prefix+"/"), true
	}
	return "", false
}

// addDirAliasPaths adds, for every directory reached by more than one
// path, the paths of found stores and their aliases as reached through the
// other directory paths.
func (w *discoverWalker) addDirAliasPaths(groups []*discoverGroup) {
	aliases := w.dirAlias
	for range aliases {
		added := false
		for _, a := range aliases {
			for _, g := range groups {
				items := append([]discoverCandidate(nil), g.items...)
				for _, it := range items {
					rest, ok := underPrefix(it.display, a.from)
					if !ok {
						continue
					}
					mapped := a.to
					if rest != "" {
						mapped = path.Join(a.to, rest)
					}
					dup := false
					for _, x := range g.items {
						if x.display == mapped {
							dup = true
						}
					}
					if !dup {
						m := it
						m.display, m.viaDir = mapped, true
						g.items = append(g.items, m)
						added = true
					}
				}
			}
		}
		if !added {
			break
		}
	}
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
	var groups []*discoverGroup
	for _, c := range w.found {
		var g *discoverGroup
		for _, cand := range groups {
			if os.SameFile(cand.info, c.info) {
				g = cand
				break
			}
		}
		if g == nil {
			g = &discoverGroup{info: c.info}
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
	// Hard links under names that are not recognized store names are
	// aliases of a found store all the same.
	for _, o := range append(append([]discoverOther(nil), w.others...), w.replaced...) {
		for _, g := range groups {
			if !os.SameFile(g.info, o.info) {
				continue
			}
			dup := false
			for _, it := range g.items {
				if it.display == o.display {
					dup = true
				}
			}
			if !dup {
				g.items = append(g.items, discoverCandidate{display: o.display, symlink: o.symlink, unnamed: true})
			}
			break
		}
	}
	w.addDirAliasPaths(groups)
	w.results = make([]DiscoveredStore, 0, len(groups))
	for _, g := range groups {
		items := g.items
		sort.Slice(items, func(i, j int) bool {
			if items[i].unnamed != items[j].unnamed {
				return !items[i].unnamed
			}
			if items[i].symlink != items[j].symlink {
				return !items[i].symlink
			}
			if items[i].viaDir != items[j].viaDir {
				return !items[i].viaDir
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

// countDiscoverPEM counts CERTIFICATE blocks, and TRUSTED CERTIFICATE
// blocks as in OpenSSL trust bundles, that parse. ok is false when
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
		case block.Type == "TRUSTED CERTIFICATE":
			blocks++
			// OpenSSL trusted certificates append CERT_AUX data after
			// the certificate DER. Parse only the leading certificate.
			var raw asn1.RawValue
			if _, err := asn1.Unmarshal(block.Bytes, &raw); err == nil {
				if _, err := certutil.ParseCertificate(raw.FullBytes); err == nil {
					n++
				}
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
		if err != nil || (!cacerts && (total == 0 || trusted == 0)) {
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
		if len(k.entries) == 0 && !cacerts {
			return "", nil, false
		}
		n := len(k.entries)
		return DiscoverKindPKCS12, &n, true
	}
	// The keystore did not open with a known password. Report it with an
	// unknown count when it is structurally a PKCS#12 file, unless its
	// unencrypted contents show that it is not a truststore. Such a
	// result is a candidate, not a confirmed truststore: encrypted
	// contents can hide a private key.
	if !looksLikePKCS12(data) {
		return "", nil, false
	}
	if !cacerts && !lockedPKCS12MayBeTruststore(data) {
		return "", nil, false
	}
	return DiscoverKindPKCS12, nil, true
}

// lockedPKCS12MayBeTruststore reports whether a PKCS#12 file that did not
// open with a known password may be a truststore. Contents stored without
// encryption can be read without the password: a private key bag means a
// key store, such as a client certificate bundle, and no trusted
// certificate bag means there is nothing to trust. Encrypted contents
// cannot be told apart without the password, so they are treated as a
// possible truststore.
func lockedPKCS12MayBeTruststore(data []byte) bool {
	var pfx p12PFX
	if _, err := asn1.Unmarshal(data, &pfx); err != nil {
		return false
	}
	authSafe, err := explicitContent(pfx.AuthSafe.Content)
	if err != nil || authSafe.Tag != asn1.TagOctetString {
		return false
	}
	var items []p12ContentInfo
	if _, err := asn1.Unmarshal(authSafe.Bytes, &items); err != nil {
		return false
	}
	encrypted, trusted := false, false
	for _, ci := range items {
		if ci.Type.Equal(oidEncryptedData) {
			inner, err := explicitContent(ci.Content)
			if err != nil {
				return false
			}
			var ed p12EncryptedData
			if _, err := asn1.Unmarshal(inner.FullBytes, &ed); err != nil || len(ed.EncryptedContentInfo.EncryptedContent) == 0 {
				return false
			}
			encrypted = true
			continue
		}
		if !ci.Type.Equal(oidData) {
			continue
		}
		inner, err := explicitContent(ci.Content)
		if err != nil || inner.Tag != asn1.TagOctetString {
			return false
		}
		var bags []asn1.RawValue
		if rest, err := asn1.Unmarshal(inner.Bytes, &bags); err != nil || len(rest) != 0 {
			return false
		}
		if !scanLockedPKCS12Bags(bags, 0, &trusted) {
			return false
		}
	}
	if !trusted && !encrypted {
		return false
	}
	return true
}

// oidSafeContentsBag is a bag whose value is another SafeContents.
var oidSafeContentsBag = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 6}

// lockedPKCS12MaxNesting bounds how deeply safeContentsBag values are
// walked.
const lockedPKCS12MaxNesting = 4

// scanLockedPKCS12Bags walks readable SafeContents, including nested
// safeContentsBag values, and reports whether they can belong to a
// truststore. It returns false when it finds a private key bag or a
// shrouded key bag, when a bag does not parse, or when nesting passes the
// depth limit. It sets trusted when it finds a trusted certificate bag.
func scanLockedPKCS12Bags(bags []asn1.RawValue, depth int, trusted *bool) bool {
	if depth > lockedPKCS12MaxNesting {
		return false
	}
	for _, rb := range bags {
		var bag p12SafeBag
		if _, err := asn1.Unmarshal(rb.FullBytes, &bag); err != nil {
			return false
		}
		if bag.ID.Equal(oidKeyBag) || bag.ID.Equal(oidShroudedKeyBag) {
			return false
		}
		if bag.ID.Equal(oidSafeContentsBag) {
			var nested []asn1.RawValue
			if rest, err := asn1.Unmarshal(bag.Value.Bytes, &nested); err != nil || len(rest) != 0 {
				return false
			}
			if !scanLockedPKCS12Bags(nested, depth+1, trusted) {
				return false
			}
			continue
		}
		if !bag.ID.Equal(oidCertBag) {
			continue
		}
		var cb struct {
			Type asn1.ObjectIdentifier
			Data asn1.RawValue `asn1:"tag:0,explicit"`
		}
		if rest, err := asn1.Unmarshal(bag.Value.Bytes, &cb); err != nil || len(rest) != 0 || !cb.Type.Equal(oidX509Cert) {
			return false
		}
		der, err := explicitContent(cb.Data)
		if err != nil {
			return false
		}
		if _, err := certutil.ParseCertificate(der.Bytes); err != nil {
			return false
		}
		for _, a := range bag.Attributes {
			if a.ID.Equal(oidTrustedUsage) {
				*trusted = true
			}
		}
	}
	return true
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
func countNSSCert9(data []byte) (n int, ok bool) {
	if !bytes.HasPrefix(data, []byte("SQLite format 3\x00")) {
		return 0, false
	}
	// The SQLite reader can panic on a corrupt database. Treat that as a
	// file that is not an NSS database.
	defer func() {
		if recover() != nil {
			n, ok = 0, false
		}
	}()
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
	n = 0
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
