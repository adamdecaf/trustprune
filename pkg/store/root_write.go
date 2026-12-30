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
	"bytes"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"github.com/adamdecaf/trustprune/pkg/allowlist"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/adamdecaf/trustprune/pkg/certutil"
)

// Guest paths of the Debian/Ubuntu/Alpine ca-certificates layout.
const (
	debianCertsConf  = "etc/ca-certificates.conf"
	debianCertsDir   = "usr/share/ca-certificates"
	debianLocalDir   = "usr/local/share/ca-certificates"
	debianEtcCertDir = "etc/ssl/certs"
	debianBundleName = "ca-certificates.crt"

	offlineTempPrefix = ".trustprune-tmp-"
)

var errRootP11KitLayout = errors.New("--root write operations support the Debian/Ubuntu/Alpine layout only; this root uses a p11-kit layout (Fedora/RHEL or Arch), which needs update-ca-trust in the target")

// redetectDebianDir finds /usr/share/ca-certificates again when the store
// was opened while another writer had that directory swapped aside, so
// s.dir was left empty. Call it while holding the root write lock. A
// p11-kit layout is left alone.
func (s *offlineLinuxStore) redetectDebianDir() {
	if s.dir != "" || s.blocklistGuest != "" || strings.HasPrefix(s.bundlePath(), "etc/pki/") || strings.HasPrefix(s.bundlePath(), "etc/ca-certificates/") {
		return
	}
	rel, err := s.root.resolve("/" + debianCertsDir)
	if err != nil {
		return
	}
	if st, err := s.root.root.Stat(rel); err == nil && st.IsDir() {
		s.dir = rel
	}
}

// debianLayout reports whether s is a Debian-style offline Linux store that
// offline writes can update, and returns an error for other layouts.
func (s offlineLinuxStore) debianLayout() error {
	if s.blocklistGuest != "" || strings.HasPrefix(s.bundlePath(), "etc/pki/") || strings.HasPrefix(s.bundlePath(), "etc/ca-certificates/") {
		return errRootP11KitLayout
	}
	if s.dir == "" {
		return errors.New("--root write operations need the CA source directory /usr/share/ca-certificates in the root")
	}
	return nil
}

// writeFileAtomic writes data to the resolved relative path rel through a
// temporary file in the same directory, then renames it into place. The
// write stays inside the root: os.Root refuses paths and symlinks that
// leave it. The mode is preserved when rel exists.
func (o *offlineRoot) writeFileAtomic(rel string, data []byte, mode os.FileMode) error {
	if st, err := o.root.Lstat(rel); err == nil {
		if st.Mode()&os.ModeSymlink != 0 {
			// Resolve the link inside the root and replace its target,
			// as writing the file in place would.
			target, err := o.resolve("/" + rel)
			if err != nil {
				return err
			}
			rel = target
			if st, err := o.root.Lstat(rel); err == nil {
				mode = st.Mode().Perm()
			}
		} else {
			mode = st.Mode().Perm()
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return o.writeFileAtomicMode(rel, data, mode)
}

// writeFileAtomicMode writes data to the relative path rel with mode, through
// a temporary file in the same directory that is renamed over rel. It does
// not follow a symlink at rel: the rename replaces the directory entry
// itself, so a symlink at rel is replaced by the new regular file and its
// target is left alone.
func (o *offlineRoot) writeFileAtomicMode(rel string, data []byte, mode os.FileMode) error {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return err
	}
	tmp := path.Join(path.Dir(rel), offlineTempPrefix+hex.EncodeToString(b[:]))
	f, err := o.root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Chmod(mode)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = o.root.Rename(tmp, rel)
	}
	if err != nil {
		_ = o.root.Remove(tmp)
	}
	return err
}

// debianSource is one certificate file that feeds the bundle.
type debianSource struct {
	guest string // absolute guest path, used as the symlink target
	rel   string // resolved path relative to the root
}

// debianCertFiles lists *.crt files under dir (resolved, relative), following
// directory and file symlinks that stay inside the root, sorted by guest
// path like find | sort. A symlink that leaves the root is an error.
func (o *offlineRoot) debianCertFiles(dir, guest string) ([]debianSource, error) {
	var out []debianSource
	var walk func(rel, guest string, depth int) error
	walk = func(rel, guest string, depth int) error {
		if depth > maxRootSymlinkHops {
			return fmt.Errorf("%s: too many symlink hops", o.abs(rel))
		}
		entries, err := o.readDir(rel)
		if err != nil {
			return err
		}
		for _, e := range entries {
			childGuest := path.Join(guest, e.name)
			childRel := path.Join(rel, e.name)
			isDir := e.isDir()
			isFile := e.mode.IsRegular()
			if e.isSymlink() {
				resolved, err := o.resolve(childGuest)
				if err != nil {
					if errors.Is(err, os.ErrNotExist) {
						continue
					}
					return err
				}
				st, err := o.root.Stat(resolved)
				if err != nil {
					if errors.Is(err, os.ErrNotExist) {
						continue
					}
					return err
				}
				childRel = resolved
				isDir = st.IsDir()
				isFile = st.Mode().IsRegular()
			}
			switch {
			case isDir:
				if err := walk(childRel, childGuest, depth+1); err != nil {
					return err
				}
			case isFile && strings.HasSuffix(e.name, ".crt"):
				out = append(out, debianSource{guest: childGuest, rel: childRel})
			}
		}
		return nil
	}
	if _, err := o.root.Stat(dir); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	if err := walk(dir, guest, 0); err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool { return out[i].guest < out[j].guest })
	return out, nil
}

// debianTrustedSources returns the certificate files update-ca-certificates
// would add, in its order: the entries of /etc/ca-certificates.conf (or
// none from /usr/share/ca-certificates when that file is missing or empty),
// then local *.crt files under /usr/local/share/ca-certificates. disabled
// holds the "!entry" lines of the configuration, which explicitly remove
// the matching /etc/ssl/certs symlink.
func (s offlineLinuxStore) debianTrustedSources() ([]debianSource, []string, error) {
	o := s.root
	var out []debianSource
	var disabled []string
	var conf []byte
	if rel, err := o.resolve("/" + debianCertsConf); err == nil {
		conf, err = o.readFile(rel)
		if err != nil {
			return nil, nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, nil, err
	}
	// With a missing or empty configuration, update-ca-certificates starts
	// fresh but adds the certificates in /usr/share/ca-certificates only
	// with --default, which trustprune does not pass when it refreshes.
	if strings.TrimSpace(string(conf)) != "" {
		for _, line := range strings.Split(string(conf), "\n") {
			line = strings.TrimRight(line, "\r")
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if strings.HasPrefix(line, "!") {
				disabled = append(disabled, strings.TrimPrefix(line, "!"))
				continue
			}
			guest := path.Join("/"+debianCertsDir, line)
			rel, err := o.resolve(guest)
			if err != nil {
				if errors.Is(err, ErrRootEscape) {
					return nil, nil, fmt.Errorf("%s, listed in /%s: %w", guest, debianCertsConf, err)
				}
				if errors.Is(err, os.ErrNotExist) {
					fmt.Fprintf(os.Stderr, "W: %s not found, but listed in /%s.\n", guest, debianCertsConf)
					continue
				}
				return nil, nil, err
			}
			st, err := o.root.Stat(rel)
			if err != nil || !st.Mode().IsRegular() {
				fmt.Fprintf(os.Stderr, "W: %s not found, but listed in /%s.\n", guest, debianCertsConf)
				continue
			}
			out = append(out, debianSource{guest: guest, rel: rel})
		}
	}
	if localRel, err := o.resolve("/" + debianLocalDir); err == nil {
		local, err := o.debianCertFiles(localRel, "/"+debianLocalDir)
		if err != nil {
			return nil, nil, err
		}
		out = append(out, local...)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, nil, err
	}
	return out, disabled, nil
}

// disabledDebianLinkNames returns the /etc/ssl/certs symlink names removed
// for a certificate disabled with a "!entry" line: the unnormalized base
// name that the remove function of update-ca-certificates uses, and, when
// it differs, the normalized name that adding the certificate creates
// (spaces and commas become underscores, parentheses become equals signs).
// update-ca-certificates leaves the normalized link in place, so hash
// directory lookups can still find the disabled certificate. Removing both
// names deactivates it there too; the bundle is unaffected and matches
// update-ca-certificates.
func disabledDebianLinkNames(entry string) []string {
	base := path.Base(entry)
	names := []string{strings.TrimSuffix(base, ".crt") + ".pem"}
	if normalized := debianLinkName(base); normalized != names[0] {
		names = append(names, normalized)
	}
	return names
}

// disabledLinkTargetMatches reports whether the symlink at link points to
// the source of the disabled entry, directly or through other links. The
// normalized name of a disabled certificate can be the managed link name of
// a different certificate, for example "My_Root.pem" for both
// "My Root.crt" and "My_Root.crt". Such a link is left alone unless it
// points to the disabled certificate.
func (o *offlineRoot) disabledLinkTargetMatches(link, etcRel, entry string) (bool, error) {
	target, err := o.root.Readlink(link)
	if err != nil {
		return false, err
	}
	guest := strings.ReplaceAll(target, "\\", "/")
	if !strings.HasPrefix(guest, "/") {
		guest = "/" + path.Join(etcRel, guest)
	}
	want := path.Join("/"+debianCertsDir, entry)
	// Resolve both paths component by component, following directory
	// symlinks, so a target such as alias/../Disabled.crt is compared by
	// where it really leads. Missing components are allowed, so a dangling
	// link to the disabled source still matches.
	gotRel, err := o.resolveAllowMissing(guest)
	if err != nil {
		if errors.Is(err, ErrRootEscape) {
			return false, nil
		}
		return false, err
	}
	wantRel, err := o.resolveAllowMissing(want)
	if err != nil {
		if errors.Is(err, ErrRootEscape) {
			return false, nil
		}
		return false, err
	}
	return gotRel == wantRel, nil
}

// resolveAllowMissing resolves guestPath like resolve, following every
// symlink on the way, but treats a missing component as an ordinary name.
// It returns the slash-separated path relative to the root.
func (o *offlineRoot) resolveAllowMissing(guestPath string) (string, error) {
	if strings.TrimSpace(guestPath) == "" {
		return "", errors.New("empty path in root")
	}
	if filepath.VolumeName(guestPath) != "" {
		return "", fmt.Errorf("path %s: %w %s", guestPath, ErrRootEscape, o.path)
	}
	remaining := splitGuestPath(guestPath)
	var stack []string
	hops := 0
	rel := func() string {
		if len(stack) == 0 {
			return "."
		}
		return path.Join(stack...)
	}
	for len(remaining) > 0 {
		seg := remaining[0]
		remaining = remaining[1:]
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			if len(stack) == 0 {
				return "", fmt.Errorf("path %s: %w %s", guestPath, ErrRootEscape, o.path)
			}
			stack = stack[:len(stack)-1]
			continue
		}
		cand := path.Join(rel(), seg)
		fi, err := o.root.Lstat(cand)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				return "", fmt.Errorf("resolve %s in root %s: %w", guestPath, o.path, err)
			}
			stack = append(stack, seg)
			continue
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			hops++
			if hops > maxRootSymlinkHops {
				return "", fmt.Errorf("resolve %s in root %s: too many symlink hops", guestPath, o.path)
			}
			target, err := o.root.Readlink(cand)
			if err != nil {
				return "", fmt.Errorf("readlink %s in root %s: %w", cand, o.path, err)
			}
			if filepath.VolumeName(target) != "" {
				return "", fmt.Errorf("symlink %s -> %s: %w %s", cand, target, ErrRootEscape, o.path)
			}
			tSlash := strings.ReplaceAll(target, "\\", "/")
			if strings.HasPrefix(tSlash, "/") {
				stack = nil
			}
			remaining = append(splitGuestPath(tSlash), remaining...)
			continue
		}
		stack = append(stack, seg)
	}
	return rel(), nil
}

// removeDisabledDebianLinks removes the symlinks named by
// disabledDebianLinkNames for each disabled certificate. Only symlinks
// that point to the disabled certificate's source are removed. A
// certificate that is also added later gets its link back.
func (o *offlineRoot) removeDisabledDebianLinks(etcRel string, disabled []string) error {
	for _, entry := range disabled {
		for _, name := range disabledDebianLinkNames(entry) {
			link := path.Join(etcRel, name)
			st, err := o.root.Lstat(link)
			if err != nil {
				if errors.Is(err, os.ErrNotExist) {
					continue
				}
				return err
			}
			if st.Mode()&os.ModeSymlink == 0 {
				continue
			}
			match, err := o.disabledLinkTargetMatches(link, etcRel, entry)
			if err != nil {
				return err
			}
			if !match {
				continue
			}
			if err := o.root.Remove(link); err != nil {
				return err
			}
		}
	}
	return nil
}

// debianLinkName is the /etc/ssl/certs symlink name update-ca-certificates
// gives a certificate file.
func debianLinkName(guest string) string {
	name := strings.TrimSuffix(path.Base(guest), ".crt")
	name = strings.ReplaceAll(name, " ", "_")
	name = strings.ReplaceAll(name, "(", "=")
	name = strings.ReplaceAll(name, ")", "=")
	name = strings.ReplaceAll(name, ",", "_")
	return name + ".pem"
}

// regenerateDebian rebuilds /etc/ssl/certs in the root the way
// update-ca-certificates does, without running it: the concatenated bundle
// and the <name>.pem symlinks to trusted certificate files, plus the
// <hash>.<n> subject-hash links openssl rehash maintains.
func (s offlineLinuxStore) regenerateDebian() error {
	if err := s.debianLayout(); err != nil {
		return err
	}
	o := s.root
	sources, disabled, err := s.debianTrustedSources()
	if err != nil {
		return err
	}
	etcRel, err := o.resolve("/" + debianEtcCertDir)
	if err != nil {
		return err
	}
	if err := checkDebianLinkNameCollisions(sources); err != nil {
		return err
	}
	bundleRel := path.Join(etcRel, debianBundleName)
	bundleLink := false
	bundleMode := os.FileMode(0o644)
	if st, err := o.root.Lstat(bundleRel); err == nil && st.Mode()&os.ModeSymlink != 0 {
		bundleLink = true
		// Capture the mode of the symlink's target before any link
		// changes, so the replacement bundle keeps it. A dangling or
		// unresolvable target falls back to 0644.
		if target, rerr := o.resolve("/" + bundleRel); rerr == nil {
			if tst, serr := o.root.Stat(target); serr == nil && tst.Mode().IsRegular() {
				bundleMode = tst.Mode().Perm()
				if bundleMode&0o444 == 0 {
					// An unreadable target, such as one with mode 0000,
					// would make the published bundle unreadable too.
					bundleMode = 0o644
				}
			}
		} else if !errors.Is(rerr, os.ErrNotExist) && !errors.Is(rerr, ErrRootEscape) {
			return rerr
		}
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	var bundle []byte
	for _, src := range sources {
		data, err := o.readFile(src.rel)
		if err != nil {
			return err
		}
		if len(data) > 0 && data[len(data)-1] != '\n' {
			data = append(data, '\n')
		}
		bundle = append(bundle, data...)
	}
	// Decide whether to preserve a bundle symlink before any preflight,
	// so the preflights model the directory the rebuild will produce. If
	// the symlink reaches its content through a certificate link that this
	// rebuild removes, it is replaced by a regular copy of that content
	// before any link changes, so the old bundle stays readable until the
	// new one is published. The old content is read only when preservation
	// is needed; if it cannot be read, the symlink is left for the final
	// replacement, as before.
	preserveBundle := false
	var bundleOld []byte
	if bundleLink {
		depends, err := o.bundleLinkDependsOnChanges(bundleRel, etcRel, sources, disabled)
		if err != nil {
			return err
		}
		if depends {
			if target, rerr := o.resolve("/" + bundleRel); rerr == nil {
				if data, derr := o.readFile(target); derr == nil {
					preserveBundle, bundleOld = true, data
				}
			}
		}
	}
	// Refuse hash-link conflicts before any link changes, so a refusal
	// leaves /etc/ssl/certs and the bundle as they were.
	if err := o.preflightRehash(etcRel, sources, disabled, preserveBundle); err != nil {
		return err
	}
	// Refuse before any link changes when a selected source would stop
	// resolving to the file read for the bundle once the link changes are
	// applied, for example a source that is a symlink through a managed
	// link this rebuild removes.
	if err := o.preflightSources(etcRel, sources, disabled, preserveBundle); err != nil {
		return err
	}
	if preserveBundle {
		if err := o.writeFileAtomicMode(bundleRel, bundleOld, bundleMode); err != nil {
			return err
		}
		bundleLink = false
		if s.all != nil {
			*s.all = bundleRel
		}
	}
	if err := o.removeDisabledDebianLinks(etcRel, disabled); err != nil {
		return err
	}
	for _, src := range sources {
		link := path.Join(etcRel, debianLinkName(src.guest))
		st, err := o.root.Lstat(link)
		switch {
		case err == nil && st.Mode()&os.ModeSymlink != 0:
			if target, rerr := o.root.Readlink(link); rerr == nil && target == src.guest {
				continue
			}
		case err == nil:
			continue
		case !errors.Is(err, os.ErrNotExist):
			return err
		}
		if err == nil {
			if err := o.root.Remove(link); err != nil {
				return err
			}
		}
		if err := o.symlinkGuest(src.guest, link); err != nil {
			return err
		}
	}
	// update-ca-certificates, on Debian 13 and Ubuntu 24.04 alike, runs
	// openssl rehash before it moves the new bundle into place, so the
	// rehash sees the previous bundle. Keep that order for parity: an old
	// bundle that held one certificate can keep a hash link until the next
	// run.
	if err := o.rehashEtcCerts(etcRel); err != nil {
		return err
	}
	// The bundle is written last, so an interruption before this point
	// leaves the previous bundle in place. Certificate links may already
	// reflect the new configuration; rerunning the rebuild completes it.
	if bundleLink {
		// The bundle path was a symlink. Rename the new bundle over the
		// link itself instead of writing through it, which could overwrite
		// a CA source file it resolves to. The rename also succeeds when
		// the rehash already removed the symlink because it dangled.
		if err := o.writeFileAtomicMode(bundleRel, bundle, bundleMode); err != nil {
			return err
		}
		if s.all != nil {
			*s.all = bundleRel
		}
		return nil
	}
	if err := o.writeFileAtomic(bundleRel, bundle, 0o644); err != nil {
		return err
	}
	// The bundle path now holds a regular bundle. Point this store, and its
	// copies, at it, including after a retry that found the bundle path
	// missing because an earlier attempt's rehash removed a dangling
	// bundle symlink.
	if s.all != nil {
		*s.all = bundleRel
	}
	return nil
}

// checkDebianLinkNameCollisions refuses when two distinct selected sources
// map to the same generated /etc/ssl/certs link name, for example
// mozilla/My Root.crt and local/My_Root.crt, which both become My_Root.pem.
// The bundle would hold both certificates, but the link could point to only
// one of them.
func checkDebianLinkNameCollisions(sources []debianSource) error {
	byName := map[string]string{}
	for _, src := range sources {
		name := debianLinkName(src.guest)
		if prev, ok := byName[name]; ok && prev != src.guest {
			return fmt.Errorf("%s and %s both map to /%s/%s; refusing to rebuild", prev, src.guest, debianEtcCertDir, name)
		}
		byName[name] = src.guest
	}
	return nil
}

// modeledDebianLinks returns the certificate directory model that
// preflightRehash uses: the directory after disabled links are removed and
// source links are created.
func (o *offlineRoot) modeledDebianLinks(etcRel string, sources []debianSource, disabled []string, preserveBundle bool) (map[string]rootEntry, error) {
	entries, err := o.readDir(etcRel)
	if err != nil {
		return nil, err
	}
	model := map[string]rootEntry{}
	for _, e := range entries {
		model[e.name] = e
	}
	for _, entry := range disabled {
		for _, name := range disabledDebianLinkNames(entry) {
			if e, ok := model[name]; ok && e.isSymlink() {
				match, err := o.disabledLinkTargetMatches(path.Join(etcRel, name), etcRel, entry)
				if err != nil {
					return nil, err
				}
				if match {
					delete(model, name)
				}
			}
		}
	}
	for _, src := range sources {
		name := debianLinkName(src.guest)
		if e, ok := model[name]; ok && !e.isSymlink() {
			continue
		}
		model[name] = rootEntry{name: name, mode: fs.ModeSymlink, target: src.guest}
	}
	if preserveBundle {
		// The bundle symlink is replaced by a regular copy of its content
		// before the link changes.
		model[debianBundleName] = rootEntry{name: debianBundleName}
	}
	return model, nil
}

// preflightSources checks that every selected source still resolves, after
// the modeled link changes and the hash-link reconciliation, to the file
// whose content was read for the bundle.
func (o *offlineRoot) preflightSources(etcRel string, sources []debianSource, disabled []string, preserveBundle bool) error {
	model, err := o.modeledDebianLinks(etcRel, sources, disabled, preserveBundle)
	if err != nil {
		return err
	}
	if err := o.rehashModel(etcRel, model, false); err != nil {
		return err
	}
	for _, src := range sources {
		rel, err := o.resolveModeled(src.guest, etcRel, model)
		if err == nil && rel == src.rel {
			continue
		}
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return fmt.Errorf("%s would no longer resolve to the certificate read for the bundle after the certificate link changes; refusing to rebuild", src.guest)
	}
	return nil
}

// bundleLinkDependsOnChanges reports whether the bundle symlink resolves
// now but would not resolve to the same file after the modeled link
// changes.
func (o *offlineRoot) bundleLinkDependsOnChanges(bundleRel, etcRel string, sources []debianSource, disabled []string) (bool, error) {
	now, err := o.resolve("/" + bundleRel)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	model, err := o.modeledDebianLinks(etcRel, sources, disabled, false)
	if err != nil {
		return false, err
	}
	after, err := o.resolveModeled("/"+bundleRel, etcRel, model)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return true, nil
		}
		return false, err
	}
	return after != now, nil
}

// preflightRehash checks, before regenerateDebian changes any link, that
// the hash links it will create do not collide with a regular file or
// directory. It models the link changes regenerateDebian makes first:
// disabled links removed and source links created. Symlink chains are
// resolved against that modeled directory, so the preflight sees what the
// rehash will see. The bundle is not modeled as changed: it is replaced
// only after the rehash, so the rehash sees a bundle symlink as it is.
func (o *offlineRoot) preflightRehash(etcRel string, sources []debianSource, disabled []string, preserveBundle bool) error {
	model, err := o.modeledDebianLinks(etcRel, sources, disabled, preserveBundle)
	if err != nil {
		return err
	}
	return o.rehashModel(etcRel, model, false)
}

// resolveModeled resolves guestPath like resolve, but looks up entries of
// the directory etcRel in model instead of on disk. The preflight model
// differs from the directory: disabled links are removed and source links
// are added. Following the disk would resolve a link such as
// Alias.pem -> Local.pem through a Local.pem that the rebuild removes, or
// miss a source link that the rebuild creates.
func (o *offlineRoot) resolveModeled(guestPath, etcRel string, model map[string]rootEntry) (string, error) {
	if strings.TrimSpace(guestPath) == "" {
		return "", errors.New("empty path in root")
	}
	if filepath.VolumeName(guestPath) != "" {
		return "", fmt.Errorf("path %s: %w %s", guestPath, ErrRootEscape, o.path)
	}
	remaining := splitGuestPath(guestPath)
	var stack []string
	hops := 0
	rel := func() string {
		if len(stack) == 0 {
			return "."
		}
		return path.Join(stack...)
	}
	follow := func(cand, target string) error {
		hops++
		if hops > maxRootSymlinkHops {
			return fmt.Errorf("resolve %s in root %s: too many symlink hops", guestPath, o.path)
		}
		if filepath.VolumeName(target) != "" {
			return fmt.Errorf("symlink %s -> %s: %w %s", cand, target, ErrRootEscape, o.path)
		}
		tSlash := strings.ReplaceAll(target, "\\", "/")
		if strings.HasPrefix(tSlash, "/") {
			stack = nil
		}
		remaining = append(splitGuestPath(tSlash), remaining...)
		return nil
	}
	for len(remaining) > 0 {
		seg := remaining[0]
		remaining = remaining[1:]
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			if len(stack) == 0 {
				return "", fmt.Errorf("path %s: %w %s", guestPath, ErrRootEscape, o.path)
			}
			stack = stack[:len(stack)-1]
			continue
		}
		cand := path.Join(rel(), seg)
		if path.Dir(cand) == etcRel {
			e, ok := model[seg]
			if !ok {
				return "", fmt.Errorf("resolve %s in root %s: %w", guestPath, o.path, os.ErrNotExist)
			}
			if e.isSymlink() {
				if err := follow(cand, e.target); err != nil {
					return "", err
				}
				continue
			}
			if len(remaining) > 0 && !e.isDir() {
				return "", fmt.Errorf("resolve %s in root %s: %s is not a directory", guestPath, o.path, cand)
			}
			stack = append(stack, seg)
			continue
		}
		fi, err := o.root.Lstat(cand)
		if err != nil {
			return "", fmt.Errorf("resolve %s in root %s: %w", guestPath, o.path, err)
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			target, err := o.root.Readlink(cand)
			if err != nil {
				return "", fmt.Errorf("readlink %s in root %s: %w", cand, o.path, err)
			}
			if err := follow(cand, target); err != nil {
				return "", err
			}
			continue
		}
		if len(remaining) > 0 && !fi.IsDir() {
			return "", fmt.Errorf("resolve %s in root %s: %s is not a directory", guestPath, o.path, cand)
		}
		stack = append(stack, seg)
	}
	return rel(), nil
}

// hashLinkConflictError is returned when a hash link would replace a
// regular file or directory.
func (o *offlineRoot) hashLinkConflictError(p string) error {
	return fmt.Errorf("%s exists and is not a symlink; refusing to replace it with a hash link", o.abs(p))
}

// rehashEntry is one /etc/ssl/certs entry that openssl rehash links.
type rehashEntry struct {
	name string
	der  []byte
}

// rehashEtcCerts maintains the <hash>.<n> links in /etc/ssl/certs the way
// update-ca-certificates does: it removes dangling symlinks, then applies
// openssl rehash. rehash considers every entry with a recognized extension
// (.pem, .crt, .cer, .crl) that holds exactly one certificate, and links
// <subject hash>.<n> to that entry's name. Existing correct links are kept,
// and hash links that no longer match an entry are removed.
func (o *offlineRoot) rehashEtcCerts(etcRel string) error {
	entries, err := o.readDir(etcRel)
	if err != nil {
		return err
	}
	model := map[string]rootEntry{}
	for _, e := range entries {
		model[e.name] = e
	}
	return o.rehashModel(etcRel, model, true)
}

// scannedHashLink is an existing <hash>.<n> symlink, with its exact name.
type scannedHashLink struct {
	name      string
	index     int
	target    string
	canonical bool
}

// rehashModel computes the openssl rehash result for the directory model of
// etcRel. With apply, it removes dangling symlinks and updates hash links;
// otherwise it only reports a conflict.
func (o *offlineRoot) rehashModel(etcRel string, model map[string]rootEntry, apply bool) error {
	names := make([]string, 0, len(model))
	for name := range model {
		names = append(names, name)
	}
	sort.Strings(names)
	// resolveEntry resolves an entry of the modeled directory against the
	// model, which can differ from the directory on disk during preflight.
	resolveEntry := func(name string) (string, error) {
		e, ok := model[name]
		if !ok {
			return "", fmt.Errorf("resolve %s: %w", name, os.ErrNotExist)
		}
		if !e.isSymlink() && name == debianBundleName {
			// A preserved bundle is modeled as a regular file while the
			// bundle path on disk is still the symlink. Read the content
			// the symlink reaches.
			if st, err := o.root.Lstat(path.Join(etcRel, name)); err == nil && st.Mode()&os.ModeSymlink != 0 {
				return o.resolve("/" + path.Join(etcRel, name))
			}
		}
		return o.resolveModeled("/"+path.Join(etcRel, name), etcRel, model)
	}

	// Remove dangling symlinks, as update-ca-certificates does before
	// openssl rehash.
	for _, name := range names {
		e := model[name]
		if !e.isSymlink() {
			continue
		}
		// Resolve through the guest-path resolver, which follows absolute
		// targets inside the root. os.Root.Stat rejects an absolute target
		// as an escape, so a dangling absolute link would stay.
		if _, err := resolveEntry(name); errors.Is(err, os.ErrNotExist) {
			if apply {
				if rerr := o.root.Remove(path.Join(etcRel, name)); rerr != nil {
					return rerr
				}
			}
			delete(model, name)
		}
	}
	names = names[:0]
	for name := range model {
		names = append(names, name)
	}
	sort.Strings(names)

	existing := map[uint32][]scannedHashLink{}
	wanted := map[uint32][]rehashEntry{}
	for _, name := range names {
		e := model[name]
		if e.isSymlink() {
			if h, n, ok := parseHashLinkName(name); ok {
				existing[h] = append(existing[h], scannedHashLink{
					name:      name,
					index:     n,
					target:    e.target,
					canonical: name == fmt.Sprintf("%08x.%d", h, n),
				})
				continue
			}
		}
		if !hasRehashExtension(name) {
			continue
		}
		rel, err := resolveEntry(name)
		if err != nil {
			continue
		}
		data, err := o.readFile(rel)
		if err != nil {
			continue
		}
		certs := pemCertificates(data)
		if len(certs) != 1 {
			continue
		}
		h, err := subjectHash(certs[0].RawSubject)
		if err != nil {
			continue
		}
		dup := false
		for _, w := range wanted[h] {
			if w.name == name || bytes.Equal(w.der, certs[0].Raw) {
				dup = true
			}
		}
		if !dup {
			wanted[h] = append(wanted[h], rehashEntry{name: name, der: certs[0].Raw})
		}
	}
	hashes := map[uint32]bool{}
	for h := range wanted {
		hashes[h] = true
	}
	for h := range existing {
		hashes[h] = true
	}
	ordered := make([]uint32, 0, len(hashes))
	for h := range hashes {
		ordered = append(ordered, h)
	}
	sort.Slice(ordered, func(i, j int) bool { return ordered[i] < ordered[j] })

	for _, h := range ordered {
		links := existing[h]
		sort.Slice(links, func(i, j int) bool {
			if links[i].index != links[j].index {
				return links[i].index < links[j].index
			}
			return links[i].name < links[j].name
		})
		bucket := make([]string, 0, len(wanted[h]))
		for _, w := range wanted[h] {
			bucket = append(bucket, w.name)
		}
		n := len(bucket)
		// Keep an existing canonical link only when it points to a wanted
		// entry and its index is below the number of entries, so the final
		// indices are 0..n-1 with no gaps. Lookups stop at the first
		// missing index. Noncanonical names such as <hash>.01 are never
		// kept.
		keep := map[int]scannedHashLink{}
		kept := map[string]bool{}
		for _, l := range links {
			if !l.canonical || l.index >= n || kept[l.target] || !slices.Contains(bucket, l.target) {
				continue
			}
			if _, taken := keep[l.index]; taken {
				continue
			}
			keep[l.index] = l
			kept[l.target] = true
		}
		final := map[int]string{}
		for idx, l := range keep {
			final[idx] = l.target
		}
		next := 0
		for _, w := range bucket {
			if kept[w] {
				continue
			}
			for {
				if _, ok := final[next]; !ok {
					break
				}
				next++
			}
			final[next] = w
		}
		// Remove scanned links that are stale, duplicated, noncanonical,
		// or moved to another index, by their exact names.
		for _, l := range links {
			if k, ok := keep[l.index]; ok && k.name == l.name && final[l.index] == l.target {
				continue
			}
			if apply {
				if err := o.removeSymlinkOnly(path.Join(etcRel, l.name)); err != nil {
					return err
				}
			} else if e, ok := model[l.name]; ok && e.isSymlink() {
				delete(model, l.name)
			}
		}
		for idx := 0; idx < n; idx++ {
			if k, ok := keep[idx]; ok && final[idx] == k.target {
				continue
			}
			name := fmt.Sprintf("%08x.%d", h, idx)
			p := path.Join(etcRel, name)
			// Never replace a regular file or directory that happens to
			// have a hash link name.
			st, err := o.root.Lstat(p)
			switch {
			case err == nil && st.Mode()&os.ModeSymlink == 0:
				return o.hashLinkConflictError(p)
			case err == nil:
				if apply {
					if err := o.root.Remove(p); err != nil {
						return err
					}
				}
			case !errors.Is(err, os.ErrNotExist):
				return err
			}
			if apply {
				if err := o.symlinkGuest(final[idx], p); err != nil {
					return err
				}
			} else {
				model[name] = rootEntry{name: name, mode: fs.ModeSymlink, target: final[idx]}
			}
		}
	}
	return nil
}

// removeSymlinkOnly removes p if it is a symlink. Anything else is left
// alone.
func (o *offlineRoot) removeSymlinkOnly(p string) error {
	st, err := o.root.Lstat(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if st.Mode()&os.ModeSymlink == 0 {
		return nil
	}
	return o.root.Remove(p)
}

// parseHashLinkName parses <8 hex>.<n>, the certificate hash link form.
func parseHashLinkName(name string) (uint32, int, bool) {
	if !isHashLinkName(name) {
		return 0, 0, false
	}
	h, err := strconv.ParseUint(name[:8], 16, 32)
	if err != nil {
		return 0, 0, false
	}
	n, err := strconv.Atoi(name[9:])
	if err != nil {
		return 0, 0, false
	}
	return uint32(h), n, true
}

func hasRehashExtension(name string) bool {
	dot := strings.LastIndex(name, ".")
	if dot < 0 {
		return false
	}
	switch strings.ToLower(name[dot+1:]) {
	case "pem", "crt", "cer", "crl":
		return true
	}
	return false
}

// pemCertificates returns the certificates in PEM data, in order.
func pemCertificates(data []byte) []*x509.Certificate {
	var out []*x509.Certificate
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			return out
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			continue
		}
		out = append(out, c)
	}
}

func isHashLinkName(name string) bool {
	dot := strings.LastIndex(name, ".")
	if dot != 8 || dot == len(name)-1 {
		return false
	}
	if _, err := hex.DecodeString(name[:dot]); err != nil {
		return false
	}
	for _, r := range name[dot+1:] {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// checkDirectoryAliases refuses the operation when a symlink to a directory
// inside the scanned source directories leads to trusted certificates that
// the scan does not visit. An alias into a directory that is traversed on
// its own, such as alias -> mozilla, is skipped safely. An alias to a
// directory elsewhere in the root, such as alias -> /opt/cas with
// alias/Extra.crt selected, would otherwise leave Extra trusted while
// Remove reports success.
func (o *offlineRoot) checkDirectoryAliases(dirs []string, sources []debianSource) error {
	var walk func(rel string) error
	walk = func(rel string) error {
		entries, err := o.readDir(rel)
		if err != nil {
			return err
		}
		for _, e := range entries {
			child := path.Join(rel, e.name)
			if e.isDir() {
				if err := walk(child); err != nil {
					return err
				}
				continue
			}
			if !e.isSymlink() {
				continue
			}
			resolved, err := o.resolve("/" + child)
			if err != nil {
				continue
			}
			st, err := o.root.Stat(resolved)
			if err != nil || !st.IsDir() {
				continue
			}
			traversed := false
			for _, d := range dirs {
				if _, inside := relUnder(d, resolved); inside {
					traversed = true
					break
				}
			}
			if traversed {
				continue
			}
			for _, src := range sources {
				if _, inside := relUnder(resolved, src.rel); inside || src.rel == resolved {
					return fmt.Errorf("refusing to change %s: %s is a symlink to the directory %s, which holds the trusted certificate %s but is not scanned; replace the symlink with a real directory", o.abs(child), o.abs(child), o.abs(resolved), o.abs(src.rel))
				}
			}
		}
		return nil
	}
	for _, d := range dirs {
		if err := walk(d); err != nil {
			return err
		}
	}
	return nil
}

// debianCAFiles lists the regular CA files under the source directory and
// the local directory, with their resolved paths, for allowlist rewriting.
type debianCAFile struct {
	rel      string
	isLink   bool
	linkText string
}

func (o *offlineRoot) debianCAFiles(dir string) ([]debianCAFile, error) {
	var out []debianCAFile
	var walk func(rel string) error
	walk = func(rel string) error {
		entries, err := o.readDir(rel)
		if err != nil {
			return err
		}
		for _, e := range entries {
			child := path.Join(rel, e.name)
			switch {
			case e.isDir():
				if err := walk(child); err != nil {
					return err
				}
			case e.isSymlink():
				// A symlink to a directory, such as alias -> mozilla, is
				// not a certificate file. Directories inside the tree are
				// walked on their own.
				if resolved, err := o.resolve("/" + child); err == nil {
					if st, serr := o.root.Stat(resolved); serr == nil && st.IsDir() {
						continue
					}
				}
				out = append(out, debianCAFile{rel: child, isLink: true, linkText: e.target})
			case e.mode.IsRegular():
				out = append(out, debianCAFile{rel: child})
			}
		}
		return nil
	}
	if _, err := o.root.Stat(dir); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	return out, walk(dir)
}

// Remove applies al to the Debian-style CA source files in the root and
// regenerates the bundle and links in-process.
func (s offlineLinuxStore) Remove(al allowlist.Allowlist) error {
	if !DryRun() {
		unlock, err := lockOfflineRootWrites(s.root)
		if err != nil {
			return err
		}
		defer unlock()
		if err := s.recoverInterruptedRestore(); err != nil {
			return err
		}
		s.redetectDebianDir()
	}
	if err := s.debianLayout(); err != nil {
		return err
	}
	if err := s.checkDebianConfBeforeWrite(nil); err != nil {
		return err
	}
	o := s.root
	type item struct {
		rel  string
		kept certutil.PEMResult
	}
	var items []item
	var keptCerts, removedCerts []*x509.Certificate
	dirs := []string{s.dir}
	if localRel, err := o.resolve("/" + debianLocalDir); err == nil {
		dirs = append(dirs, localRel)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	// Only certificates that are currently trusted count as pending
	// removals: selected configuration entries and local certificates.
	// Certificates that are disabled or not listed are already untrusted.
	trusted := map[string]bool{}
	sources, _, err := s.debianTrustedSources()
	if err != nil {
		return err
	}
	for _, src := range sources {
		trusted[src.rel] = true
	}
	if err := o.checkDirectoryAliases(dirs, sources); err != nil {
		return err
	}
	for _, d := range dirs {
		files, err := o.debianCAFiles(d)
		if err != nil {
			return err
		}
		for _, f := range files {
			target := f.rel
			if f.isLink {
				resolved, err := o.resolve("/" + f.rel)
				if err != nil {
					if errors.Is(err, ErrRootEscape) || errors.Is(err, os.ErrNotExist) {
						fmt.Fprintf(os.Stderr, "store/linux: leaving symlink %s -> %s unchanged: its target is outside the root or missing\n", o.abs(f.rel), f.linkText)
						continue
					}
					return err
				}
				if _, inside := relUnder(d, resolved); !inside {
					fmt.Fprintf(os.Stderr, "store/linux: leaving symlink %s -> %s unchanged: its target is outside %s and no backup holds it\n", o.abs(f.rel), f.linkText, o.abs(d))
					continue
				}
				target = resolved
			}
			data, err := o.readFile(target)
			if err != nil {
				return err
			}
			parsed := certutil.ParsePEMResult(data)
			kept, removed := parsed.KeepMatching(al.Matches)
			if !trusted[target] {
				continue
			}
			keptCerts = append(keptCerts, kept.Certs...)
			removedCerts = append(removedCerts, removed...)
			if len(removed) == 0 {
				continue
			}
			items = append(items, item{rel: target, kept: kept})
		}
	}
	if finishAllowlist(al, "linux", o.abs(s.dir), keptCerts, removedCerts, nil, []string{"then regenerate the bundle in the root"}, nil) {
		return nil
	}
	for _, it := range items {
		body, err := certutil.EncodePEMEntries(it.kept.Entries)
		if err != nil {
			return err
		}
		if err := o.writeFileAtomic(it.rel, body, 0o644); err != nil {
			return err
		}
	}
	return s.regenerateDebian()
}

// Add writes each certificate to /usr/local/share/ca-certificates/<sha256>.crt
// in the root and regenerates the bundle and links in-process.
func (s offlineLinuxStore) Add(certs []*x509.Certificate) error {
	o := s.root
	if DryRun() {
		if err := s.debianLayout(); err != nil {
			return err
		}
		if err := s.checkDebianConfBeforeWrite(certs); err != nil {
			return err
		}
		reportDryRun("add certificates to", "linux", o.abs(s.dir), reportDryRunCerts("add", certs)...)
		return nil
	}
	unlock, err := lockOfflineRootWrites(s.root)
	if err != nil {
		return err
	}
	defer unlock()
	if err := s.recoverInterruptedRestore(); err != nil {
		return err
	}
	s.redetectDebianDir()
	if err := s.debianLayout(); err != nil {
		return err
	}
	if err := s.checkDebianConfBeforeWrite(certs); err != nil {
		return err
	}
	if len(certs) == 0 {
		return nil
	}
	if err := o.mkdirAll("/"+debianLocalDir, 0o755); err != nil {
		return err
	}
	localRel, err := o.resolve("/" + debianLocalDir)
	if err != nil {
		return err
	}
	for _, c := range certs {
		if c == nil {
			continue
		}
		body, err := certutil.EncodePEMEntries([]certutil.PEMEntry{{Cert: c}})
		if err != nil {
			return err
		}
		dst := path.Join(localRel, certutil.GetHexSHA256Fingerprint(*c)+".crt")
		if err := o.writeFileAtomic(dst, body, 0o644); err != nil {
			return err
		}
	}
	return s.regenerateDebian()
}

// mkdirAll creates the guest directory guest, and parents, inside the root.
// Each component is resolved first, so a symlink that leaves the root is an
// error rather than a write outside it.
func (o *offlineRoot) mkdirAll(guest string, mode os.FileMode) error {
	var cur string
	for _, seg := range splitGuestPath(guest) {
		next := path.Join(cur, seg)
		resolved, err := o.resolve("/" + next)
		if err == nil {
			st, err := o.root.Stat(resolved)
			if err != nil {
				return err
			}
			if !st.IsDir() {
				return fmt.Errorf("%s is not a directory", o.abs(resolved))
			}
			cur = resolved
			continue
		}
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err := o.root.Mkdir(next, mode); err != nil && !errors.Is(err, os.ErrExist) {
			return err
		}
		cur = next
	}
	return nil
}

// restoreEntry is one directory or file in the root that Restore replaces.
// guest is its guest path. src is the host path copied into it, or "" when
// the backup records that it did not exist.
type restoreEntry struct {
	guest string
	src   string
	dir   bool
}

// Restore replaces the CA source directories in the root
// (/usr/share/ca-certificates and, when the backup records it,
// /usr/local/share/ca-certificates) and /etc/ca-certificates.conf with the
// contents of an offline backup of this root, then regenerates the bundle
// and links in-process. Each replacement is built beside its target and
// swapped in under a name unique to this run. If any step fails, every
// entry already swapped, and /etc/ssl/certs, is put back, so a failed
// restore leaves the root as it was.
func (s offlineLinuxStore) Restore(where string) error {
	o := s.root
	dir := where
	if dir == "" {
		var err error
		dir, err = s.GetLatestBackup()
		if err != nil {
			return err
		}
		if dir == "" {
			return errNoBackup("linux", s.backups())
		}
	}
	if err := offlineLinuxBackupHasFiles(dir, o.abs(s.dir)); err != nil {
		return err
	}
	if DryRun() {
		if err := s.debianLayout(); err != nil {
			return err
		}
		if err := s.checkDebianConfBeforeRestore(dir); err != nil {
			return err
		}
		reportDryRun("restore", "linux", o.abs(s.dir), "then regenerate the bundle in the root")
		return nil
	}
	unlock, err := lockOfflineRootWrites(s.root)
	if err != nil {
		return err
	}
	defer unlock()
	if err := s.recoverInterruptedRestore(); err != nil {
		return err
	}
	s.redetectDebianDir()
	if err := s.debianLayout(); err != nil {
		return err
	}
	if err := s.checkDebianConfBeforeRestore(dir); err != nil {
		return err
	}
	entries := []restoreEntry{{guest: s.dir, src: dir, dir: true}}
	if _, err := os.Lstat(filepath.Join(dir, debianBackupLocalName)); err == nil {
		entries = append(entries, restoreEntry{guest: debianLocalDir, src: filepath.Join(dir, debianBackupLocalName), dir: true})
	} else if _, err := os.Lstat(filepath.Join(dir, debianBackupLocalAbsent)); err == nil {
		entries = append(entries, restoreEntry{guest: debianLocalDir, dir: true})
	}
	if _, err := os.Lstat(filepath.Join(dir, debianBackupConfName)); err == nil {
		entries = append(entries, restoreEntry{guest: debianCertsConf, src: filepath.Join(dir, debianBackupConfName)})
	} else if _, err := os.Lstat(filepath.Join(dir, debianBackupConfAbsent)); err == nil {
		entries = append(entries, restoreEntry{guest: debianCertsConf})
	}

	suffix, err := restoreRunSuffix()
	if err != nil {
		return err
	}
	// Snapshot /etc/ssl/certs before regeneration can change it.
	certsSnap := ""
	keepCertsSnap := false
	snapMode := os.FileMode(0o755)
	if certsRel, cerr := o.resolve("/etc/ssl/certs"); cerr == nil {
		if st, serr := o.root.Stat(certsRel); serr == nil && st.IsDir() {
			certsSnap = path.Join(path.Dir(certsRel), ".certs.restore-snapshot-"+suffix)
			_ = removeRootTree(o, certsSnap)
			if lst, lerr := o.root.Lstat(certsRel); lerr == nil {
				snapMode = lst.Mode().Perm()
			}
			if err := copyRootDir(o, certsRel, certsSnap); err != nil {
				_ = removeRootTree(o, certsSnap)
				return err
			}
			// The snapshot must stay movable and removable even when the
			// live directory is not writable.
			if err := o.root.Chmod(certsSnap, snapMode|0o700); err != nil {
				_ = removeRootTree(o, certsSnap)
				return err
			}
			// A failed rollback of /etc/ssl/certs names the snapshot in
			// its error, so the snapshot is kept for manual recovery.
			defer func() {
				if !keepCertsSnap {
					_ = removeRootTree(o, certsSnap)
				}
			}()
		}
	} else if !errors.Is(cerr, os.ErrNotExist) {
		return cerr
	}

	var swapped []*restoreSwap
	rollback := func(cause error) error {
		var problems []string
		// Record that a rollback is in progress before it starts, so a
		// later writer can finish it if this process stops between
		// rolling back publication and rolling back the source swaps.
		markerErr := o.root.WriteFile(offlineRestoreRollbackMarker, []byte(suffix+"\n"), 0o600)
		if certsSnap != "" {
			if err := restoreCertsSnapshotFn(o, certsSnap, suffix, snapMode); err != nil {
				keepCertsSnap = true
				problems = append(problems, err.Error())
			}
		}
		for i := len(swapped) - 1; i >= 0; i-- {
			if err := swapped[i].undo(o); err != nil {
				problems = append(problems, err.Error())
			}
		}
		if len(problems) > 0 {
			return fmt.Errorf("%w; rolling back the restore also failed, so the root may be partly restored: %s", cause, strings.Join(problems, "; "))
		}
		if markerErr == nil {
			_ = o.root.Remove(offlineRestoreRollbackMarker)
		}
		return cause
	}

	for _, e := range entries {
		sw, err := stageRestoreEntry(o, e, suffix)
		if err != nil {
			if sw != nil {
				// Replacement and the immediate move-back both failed;
				// rollback retries putting this entry back.
				swapped = append(swapped, sw)
			}
			return rollback(err)
		}
		if sw == nil {
			continue
		}
		swapped = append(swapped, sw)
	}
	if err := s.regenerateDebian(); err != nil {
		return rollback(err)
	}
	for _, sw := range swapped {
		if sw.aside != "" {
			_ = o.root.RemoveAll(sw.aside)
		}
	}
	return nil
}

func restoreRunSuffix() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// restoreSwap records one entry Restore replaced so it can be undone.
type restoreSwap struct {
	live     string // resolved relative path of the live entry
	aside    string // where the previous contents were moved, or "" if none existed
	replaced bool   // whether the new contents were moved into place
	created  bool   // whether live did not exist before
}

func (sw *restoreSwap) undo(o *offlineRoot) error {
	if sw.replaced || sw.created {
		if err := o.root.RemoveAll(sw.live); err != nil {
			if sw.aside != "" {
				return fmt.Errorf("removing %s: %w (the previous contents are in %s)", o.abs(sw.live), err, o.abs(sw.aside))
			}
			return fmt.Errorf("removing %s: %w", o.abs(sw.live), err)
		}
	}
	if sw.aside != "" {
		if err := o.root.Rename(sw.aside, sw.live); err != nil {
			return fmt.Errorf("moving %s back to %s: %w (the previous contents are in %s)", o.abs(sw.aside), o.abs(sw.live), err, o.abs(sw.aside))
		}
	}
	return nil
}

// stageRestoreEntry builds the restored contents of e beside it and swaps
// them in. It returns nil when there is nothing to change.
func stageRestoreEntry(o *offlineRoot, e restoreEntry, suffix string) (*restoreSwap, error) {
	live, err := o.resolve("/" + e.guest)
	exists := true
	if e.src == "" && (err == nil || errors.Is(err, os.ErrNotExist)) {
		// An entry the backup records as absent is removed as it is. Do
		// not follow a final symlink, which would move aside and delete
		// its target instead.
		parent, perr := o.resolve("/" + path.Dir(e.guest))
		if perr != nil {
			// The parent is missing, so the entry is missing too.
			return nil, nil
		}
		live = path.Join(parent, path.Base(e.guest))
		if _, lerr := o.root.Lstat(live); errors.Is(lerr, os.ErrNotExist) {
			return nil, nil
		} else if lerr != nil {
			return nil, lerr
		}
		err = nil
		exists = true
	}
	if errors.Is(err, os.ErrNotExist) {
		exists = false
		live = e.guest
		if e.src == "" {
			return nil, nil
		}
		if err := o.mkdirAll("/"+path.Dir(e.guest), 0o755); err != nil {
			return nil, err
		}
		if parent, perr := o.resolve("/" + path.Dir(e.guest)); perr == nil {
			live = path.Join(parent, path.Base(e.guest))
		}
	} else if err != nil {
		return nil, err
	}
	parent := path.Dir(live)
	base := path.Base(live)
	tmp := path.Join(parent, "."+base+".restore-tmp-"+suffix)
	aside := path.Join(parent, "."+base+".restore-old-"+suffix)
	sw := &restoreSwap{live: live, created: !exists}

	if e.src != "" {
		_ = o.root.RemoveAll(tmp)
		if e.dir {
			err = mirrorHostDirIntoRootExcept(e.src, o, tmp, isDebianBackupSidecar)
		} else {
			var data []byte
			data, err = os.ReadFile(e.src) //nolint:gosec // a trustprune backup file
			if err == nil {
				mode := os.FileMode(0o644)
				if st, serr := os.Lstat(e.src); serr == nil {
					mode = st.Mode().Perm()
				}
				err = o.root.WriteFile(tmp, data, mode)
				if err == nil {
					// WriteFile applies the umask.
					err = o.root.Chmod(tmp, mode)
				}
			}
		}
		if err != nil {
			_ = o.root.RemoveAll(tmp)
			return nil, err
		}
	}
	if exists {
		if err := o.root.Rename(live, aside); err != nil {
			_ = o.root.RemoveAll(tmp)
			return nil, err
		}
		sw.aside = aside
	}
	if e.src != "" {
		if err := o.root.Rename(tmp, live); err != nil {
			_ = o.root.RemoveAll(tmp)
			if sw.aside != "" {
				if rerr := o.root.Rename(sw.aside, live); rerr != nil {
					return sw, fmt.Errorf("%w; moving %s back to %s: %w (the previous contents are in %s)", err, o.abs(sw.aside), o.abs(live), rerr, o.abs(sw.aside))
				}
				sw.aside = ""
			}
			return nil, err
		}
	}
	sw.replaced = e.src != ""
	return sw, nil
}

// copyRootDir copies the directory src inside the root to dst inside the
// root, keeping symlinks as symlinks.
func copyRootDir(o *offlineRoot, src, dst string) error {
	st, err := o.root.Stat(src)
	if err != nil {
		return err
	}
	if err := o.root.Mkdir(dst, st.Mode().Perm()|0o700); err != nil {
		return err
	}
	entries, err := o.readDir(src)
	if err != nil {
		return err
	}
	for _, e := range entries {
		s := path.Join(src, e.name)
		d := path.Join(dst, e.name)
		switch {
		case e.isSymlink():
			if err := o.symlinkGuest(e.target, d); err != nil {
				return err
			}
		case e.isDir():
			if err := copyRootDir(o, s, d); err != nil {
				return err
			}
		case e.mode.IsRegular():
			// readDir reports only the type bits, so read the permissions
			// from the entry itself.
			fst, err := o.root.Lstat(s)
			if err != nil {
				return err
			}
			data, err := o.readFile(s)
			if err != nil {
				return err
			}
			if err := o.root.WriteFile(d, data, fst.Mode().Perm()); err != nil {
				return err
			}
			// WriteFile applies the umask.
			if err := o.root.Chmod(d, fst.Mode().Perm()); err != nil {
				return err
			}
		}
	}
	// Mkdir applies the umask and adds owner access; keep the original mode.
	return o.root.Chmod(dst, st.Mode().Perm())
}

// restoreCertsSnapshot puts /etc/ssl/certs back to the snapshot taken
// before Restore regenerated it.
// restoreCertsSnapshotFn is restoreCertsSnapshot; tests replace it to make
// the rollback of /etc/ssl/certs fail.
var restoreCertsSnapshotFn = restoreCertsSnapshot

func restoreCertsSnapshot(o *offlineRoot, snap, suffix string, snapMode os.FileMode) error {
	live := path.Dir(snap)
	// When regeneration failed before it could change /etc/ssl/certs, for
	// example because the directory is not writable, the directory still
	// matches the snapshot. Drop the snapshot without swapping directories,
	// which can itself fail on a directory that is not writable.
	if certs := certsDirForSnapshot(o, snap); certs != "" {
		if same, err := sameRootDir(o, certs, snap); err == nil && same {
			return removeRootTree(o, snap)
		}
	}
	certs := path.Join(live, "certs")
	if rel, err := o.resolve("/etc/ssl/certs"); err == nil {
		certs = rel
	}
	aside := path.Join(live, ".certs.restore-failed-"+suffix)
	_ = o.root.RemoveAll(aside)
	moved := false
	if _, err := o.root.Lstat(certs); err == nil {
		if err := o.root.Rename(certs, aside); err != nil {
			return fmt.Errorf("restoring /etc/ssl/certs: %w (the snapshot is in %s)", err, o.abs(snap))
		}
		moved = true
	}
	if err := o.root.Rename(snap, certs); err != nil {
		if moved {
			_ = o.root.Rename(aside, certs)
		}
		return fmt.Errorf("restoring /etc/ssl/certs: %w (the snapshot is in %s)", err, o.abs(snap))
	}
	if err := o.root.Chmod(certs, snapMode); err != nil {
		return fmt.Errorf("restoring the mode of /etc/ssl/certs: %w", err)
	}
	if moved {
		// Removing the replaced directory needs write permission on it.
		_ = o.root.Chmod(aside, 0o700)
		_ = o.root.RemoveAll(aside)
	}
	return nil
}

// offlineLinuxBackupHasFiles is the portable form of linuxBackupHasFiles,
// which is built for Linux only: it refuses a restore source that is not a
// directory or that contains no files (source sidecars do not count).
func offlineLinuxBackupHasFiles(dir, dst string) error {
	st, err := os.Stat(dir)
	if err != nil {
		return fmt.Errorf("linux backup %s: %w", dir, err)
	}
	if !st.IsDir() {
		return fmt.Errorf("linux restore source %s is not a directory; the live store is a CA directory", dir)
	}
	found := false
	err = filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() || isBackupSourceRecordName(info.Name()) {
			return nil
		}
		if filepath.Dir(path) == filepath.Clean(dir) && isDebianBackupSidecar(info.Name()) {
			return nil
		}
		found = true
		return filepath.SkipAll
	})
	if err != nil {
		return fmt.Errorf("linux backup %s: %w", dir, err)
	}
	if !found {
		return fmt.Errorf("restore source %s contains no certificate files; refusing to overwrite %s", dir, dst)
	}
	return nil
}

// mirrorHostDirIntoRoot copies the host backup directory src into the
// directory dst inside the root. Symlinks in the backup are recreated as
// symlinks with the same link text.
func mirrorHostDirIntoRoot(src string, o *offlineRoot, dst string) error {
	return mirrorHostDirIntoRootExcept(src, o, dst, nil)
}

// mirrorHostDirIntoRootExcept is mirrorHostDirIntoRoot and skips top-level
// entries whose names match skip.
func mirrorHostDirIntoRootExcept(src string, o *offlineRoot, dst string, skip func(string) bool) error {
	st, err := os.Stat(src)
	if err != nil {
		return err
	}
	if err := o.root.Mkdir(dst, st.Mode().Perm()|0o700); err != nil {
		return err
	}
	entries, err := os.ReadDir(src)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if skip != nil && skip(e.Name()) {
			continue
		}
		s := filepath.Join(src, e.Name())
		d := path.Join(dst, e.Name())
		switch {
		case e.Type()&os.ModeSymlink != 0:
			target, err := os.Readlink(s)
			if err != nil {
				return err
			}
			if err := o.symlinkGuest(target, d); err != nil {
				return err
			}
		case e.IsDir():
			if err := mirrorHostDirIntoRoot(s, o, d); err != nil {
				return err
			}
		case e.Type().IsRegular():
			data, err := os.ReadFile(s) //nolint:gosec // a trustprune backup file
			if err != nil {
				return err
			}
			info, err := e.Info()
			if err != nil {
				return err
			}
			if err := o.root.WriteFile(d, data, info.Mode().Perm()); err != nil {
				return err
			}
			// WriteFile applies the umask.
			if err := o.root.Chmod(d, info.Mode().Perm()); err != nil {
				return err
			}
		}
	}
	// Mkdir applies the umask and adds owner access; keep the backup mode.
	return o.root.Chmod(dst, st.Mode().Perm())
}

var errRootOpenSSLDirWrite = errors.New("--root write operations for openssl support a PEM bundle only; this root has only the hashed cert directory /etc/ssl/certs")

// opensslBundle returns an error when the offline openssl store is a cert
// directory rather than a PEM bundle.
func (s offlineOpenSSLStore) opensslBundle() error {
	if s.isDir {
		return errRootOpenSSLDirWrite
	}
	return nil
}

func (s offlineOpenSSLStore) Add(certs []*x509.Certificate) error {
	if err := s.opensslBundle(); err != nil {
		return err
	}
	o := s.root
	if !DryRun() {
		// Hold the lock while reading, so the bundle read is the latest
		// one and a concurrent add or removal is not overwritten.
		unlock, err := lockOfflineRootWrites(s.root)
		if err != nil {
			return err
		}
		defer unlock()
	}
	data, err := o.readFile(s.path)
	if err != nil {
		return err
	}
	existing, err := certutil.ParseAddPEMResult(o.abs(s.path), data)
	if err != nil {
		return err
	}
	add, present := partitionNewCerts(existing.Certs, certs)
	if DryRun() {
		reportDryRunAdd("openssl", o.abs(s.path), add, present)
		return nil
	}
	reportAlreadyPresent(present)
	if len(add) == 0 {
		return nil
	}
	body, err := certutil.EncodePEMEntries(existing.AppendCerts(add).Entries)
	if err != nil {
		return err
	}
	return o.writeFileAtomic(s.path, body, 0o644)
}

func (s offlineOpenSSLStore) Remove(al allowlist.Allowlist) error {
	if !DryRun() {
		unlock, err := lockOfflineRootWrites(s.root)
		if err != nil {
			return err
		}
		defer unlock()
	}
	if err := s.opensslBundle(); err != nil {
		return err
	}
	o := s.root
	data, err := o.readFile(s.path)
	if err != nil {
		return err
	}
	parsed := certutil.ParsePEMResult(data)
	kept, removed := parsed.KeepMatching(al.Matches)
	if len(kept.Certs) == 0 {
		return fmt.Errorf("allowlist would leave %s empty; refusing to write an empty bundle. Adjust the allowlist or restore from backup", o.abs(s.path))
	}
	if finishAllowlist(al, "openssl", o.abs(s.path), kept.Certs, removed, nil, nil, nil) {
		return nil
	}
	body, err := certutil.EncodePEMEntries(kept.Entries)
	if err != nil {
		return err
	}
	return o.writeFileAtomic(s.path, body, 0o644)
}

// Restore replaces the offline openssl PEM bundle with the bundle saved in
// an offline backup of this root.
func (s offlineOpenSSLStore) Restore(where string) error {
	if err := s.opensslBundle(); err != nil {
		return err
	}
	o := s.root
	src := where
	if src == "" {
		var err error
		src, err = s.GetLatestBackup()
		if err != nil {
			return err
		}
		if src == "" {
			return errNoBackup("openssl", s.backups)
		}
	}
	bundle := filepath.Join(src, opensslBackupFilename)
	if st, err := os.Stat(src); err == nil && !st.IsDir() {
		bundle = src
	}
	data, err := os.ReadFile(bundle) //nolint:gosec // a trustprune backup file
	if err != nil {
		return fmt.Errorf("openssl backup %s: %w", src, err)
	}
	// Refuse a backup recorded for a different PEM bundle in the root,
	// unless --force is set, as the host openssl store does.
	// Look the source record up by the resolved backup path, so a symlink
	// alias of a recorded backup PEM is checked against that record too.
	recordPath := src
	if resolved, rerr := filepath.EvalSymlinks(src); rerr == nil {
		recordPath = resolved
	}
	if err := checkOpenSSLBackupSource(recordPath, o.abs(s.path), true, ForceRestore()); err != nil {
		return err
	}
	certs, err := certutil.ParsePEM(data)
	if err != nil || len(certs) == 0 {
		return fmt.Errorf("restore source %s is not a valid PEM bundle", bundle)
	}
	if DryRun() {
		reportDryRun("restore", "openssl", o.abs(s.path))
		return nil
	}
	unlock, err := lockOfflineRootWrites(s.root)
	if err != nil {
		return err
	}
	defer unlock()
	return o.writeFileAtomic(s.path, data, 0o644)
}

func certsDirForSnapshot(o *offlineRoot, snap string) string {
	if rel, err := o.resolve("/etc/ssl/certs"); err == nil {
		return rel
	}
	return path.Join(path.Dir(snap), "certs")
}

// sameRootDir reports whether two directories inside the root hold the same
// entries: the same names, types, symlink targets, and file contents.
func sameRootDir(o *offlineRoot, a, b string) (bool, error) {
	ea, err := o.readDir(a)
	if err != nil {
		return false, err
	}
	eb, err := o.readDir(b)
	if err != nil {
		return false, err
	}
	if len(ea) != len(eb) {
		return false, nil
	}
	byName := map[string]rootEntry{}
	for _, e := range eb {
		byName[e.name] = e
	}
	for _, x := range ea {
		y, ok := byName[x.name]
		if !ok || x.isSymlink() != y.isSymlink() || x.isDir() != y.isDir() || x.mode.IsRegular() != y.mode.IsRegular() {
			return false, nil
		}
		pa, pb := path.Join(a, x.name), path.Join(b, x.name)
		switch {
		case x.isSymlink():
			if x.target != y.target {
				return false, nil
			}
		case x.isDir():
			same, err := sameRootDir(o, pa, pb)
			if err != nil || !same {
				return false, err
			}
		case x.mode.IsRegular():
			da, err := o.readFile(pa)
			if err != nil {
				return false, err
			}
			db, err := o.readFile(pb)
			if err != nil {
				return false, err
			}
			if !bytes.Equal(da, db) {
				return false, nil
			}
			sa, err1 := o.root.Lstat(pa)
			sb, err2 := o.root.Lstat(pb)
			if err1 == nil && err2 == nil && sa.Mode().Perm() != sb.Mode().Perm() {
				return false, nil
			}
		}
	}
	return true, nil
}

// recoverInterruptedRestore repairs a Debian root left by a restore that
// stopped after moving a live entry aside and before installing its
// replacement. Restore names the aside copy
// .<name>.restore-old-<suffix> beside the entry. When the live entry is
// missing and exactly one such aside copy exists, it is moved back. When
// the live entry exists, leftover aside copies are kept, because a failed
// rollback can leave the replacement live and the original aside. Call it
// while holding the root write lock.
func (s offlineLinuxStore) recoverInterruptedRestore() error {
	o := s.root
	rollingBack := false
	if _, err := o.root.Lstat(offlineRestoreRollbackMarker); err == nil {
		rollingBack = true
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	for _, guest := range []string{debianCertsDir, debianLocalDir, debianCertsConf} {
		parent, base := path.Dir(guest), path.Base(guest)
		gparent, err := o.resolve("/" + parent)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return err
		}
		live := path.Join(gparent, base)
		if st, lerr := o.root.Lstat(live); lerr == nil && st.Mode()&os.ModeSymlink != 0 {
			// A replacement entry is resolved through its final symlink,
			// so its aside copy sits beside the link target.
			if target, terr := o.resolveGuestLink(live); terr != nil {
				return terr
			} else if target != "" {
				parent, base = path.Dir(target), path.Base(target)
			}
		} else if lerr != nil && !errors.Is(lerr, os.ErrNotExist) {
			return lerr
		}
		rparent, err := o.resolve("/" + parent)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return err
		}
		entries, err := o.readDir(rparent)
		if err != nil {
			return err
		}
		prefix := "." + base + ".restore-old-"
		var asides []string
		for _, e := range entries {
			if strings.HasPrefix(e.name, prefix) {
				asides = append(asides, path.Join(rparent, e.name))
			}
		}
		if len(asides) == 0 {
			continue
		}
		live = path.Join(rparent, base)
		_, lerr := o.root.Lstat(live)
		switch {
		case lerr == nil && rollingBack:
			if len(asides) > 1 {
				return fmt.Errorf("a restore rollback was interrupted, and %d copies moved aside exist for %s (%s); move the right one back to %s", len(asides), o.abs(live), strings.Join(asides, ", "), o.abs(live))
			}
			if err := o.root.RemoveAll(live); err != nil {
				return fmt.Errorf("finishing the interrupted restore rollback of %s: %w (the previous contents are in %s)", o.abs(live), err, o.abs(asides[0]))
			}
			if err := o.root.Rename(asides[0], live); err != nil {
				return fmt.Errorf("finishing the interrupted restore rollback: moving %s back to %s: %w", o.abs(asides[0]), o.abs(live), err)
			}
			fmt.Fprintf(os.Stderr, "store/linux: finished an interrupted restore rollback: restored %s from %s\n", o.abs(live), o.abs(asides[0]))
		case lerr == nil:
			// A live entry does not prove the restore committed: a failed
			// rollback can leave the replacement live and the original
			// aside. Keep the aside copies for the operator.
			fmt.Fprintf(os.Stderr, "store/linux: keeping %s, left aside by an earlier restore; remove it once %s is verified\n", strings.Join(asides, ", "), o.abs(live))
		case errors.Is(lerr, os.ErrNotExist):
			if len(asides) > 1 {
				return fmt.Errorf("%s is missing and %d copies moved aside by interrupted restores exist (%s); move the right one back to %s", o.abs(live), len(asides), strings.Join(asides, ", "), o.abs(live))
			}
			if err := o.root.Rename(asides[0], live); err != nil {
				return fmt.Errorf("recovering %s from %s: %w", o.abs(live), o.abs(asides[0]), err)
			}
			fmt.Fprintf(os.Stderr, "store/linux: recovered %s from %s, left by an interrupted restore\n", o.abs(live), o.abs(asides[0]))
		default:
			return lerr
		}
	}
	if rollingBack {
		if err := o.root.Remove(offlineRestoreRollbackMarker); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

// offlineRestoreRollbackMarker is written in the root while a Debian
// restore rolls back, and removed when the rollback finishes.
const offlineRestoreRollbackMarker = ".trustprune-restore-rollback"

// resolveGuestLink returns the root-relative path that the entry rel names
// after following its symlink chain, resolved component by component
// inside the root. The final target may be missing, as it is while a
// restore is interrupted. It returns "" when rel is not a symlink, when a
// link target escapes the root, or when the chain is too long.
func (o *offlineRoot) resolveGuestLink(rel string) (string, error) {
	st, err := o.root.Lstat(rel)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		return "", err
	}
	if st.Mode()&os.ModeSymlink == 0 {
		return "", nil
	}
	remaining := splitGuestPath(rel)
	var stack []string
	hops := 0
	for len(remaining) > 0 {
		seg := remaining[0]
		remaining = remaining[1:]
		switch seg {
		case "", ".":
			continue
		case "..":
			if len(stack) == 0 {
				return "", nil
			}
			stack = stack[:len(stack)-1]
			continue
		}
		cand := path.Join(append(append([]string{}, stack...), seg)...)
		fi, err := o.root.Lstat(cand)
		if errors.Is(err, os.ErrNotExist) {
			// Only the final component may be missing.
			if len(remaining) > 0 {
				return "", nil
			}
			stack = append(stack, seg)
			continue
		}
		if err != nil {
			return "", err
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			hops++
			if hops > maxRootSymlinkHops {
				return "", nil
			}
			target, err := o.root.Readlink(cand)
			if err != nil {
				return "", err
			}
			if filepath.VolumeName(target) != "" {
				return "", nil
			}
			tSlash := strings.ReplaceAll(target, "\\", "/")
			if strings.HasPrefix(tSlash, "/") {
				stack = nil
			}
			remaining = append(splitGuestPath(tSlash), remaining...)
			continue
		}
		if len(remaining) > 0 && !fi.IsDir() {
			return "", nil
		}
		stack = append(stack, seg)
	}
	if len(stack) == 0 {
		return "", nil
	}
	return path.Join(stack...), nil
}

// removeRootTree removes the directory rel inside the root and everything in
// it. Directories that are not writable, such as a nested 0555 directory
// whose mode the snapshot kept, get owner write access first so their
// entries can be removed.
func removeRootTree(o *offlineRoot, rel string) error {
	if st, err := o.root.Lstat(rel); err == nil && st.IsDir() {
		_ = o.root.Chmod(rel, st.Mode().Perm()|0o700)
		if entries, err := o.readDir(rel); err == nil {
			for _, e := range entries {
				if e.isDir() {
					_ = makeRootDirsWritable(o, path.Join(rel, e.name))
				}
			}
		}
	}
	return o.root.RemoveAll(rel)
}

func makeRootDirsWritable(o *offlineRoot, rel string) error {
	st, err := o.root.Lstat(rel)
	if err != nil {
		return err
	}
	if err := o.root.Chmod(rel, st.Mode().Perm()|0o700); err != nil {
		return err
	}
	entries, err := o.readDir(rel)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.isDir() {
			_ = makeRootDirsWritable(o, path.Join(rel, e.name))
		}
	}
	return nil
}
