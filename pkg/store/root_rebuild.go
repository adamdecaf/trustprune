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
	"bytes"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"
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

// debianLayout reports whether s is a Debian-style offline Linux store that
// offline writes can update, and returns an error for other layouts.
func (s offlineLinuxStore) debianLayout() error {
	if s.blocklistGuest != "" || strings.HasPrefix(s.all, "etc/pki/") || strings.HasPrefix(s.all, "etc/ca-certificates/") {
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

// removeDisabledDebianLinks removes the /etc/ssl/certs symlink of each
// certificate disabled with a "!entry" line, as the remove function of
// update-ca-certificates does: the link is named after the base name only,
// without the character replacements used when adding, and only a symlink
// is removed. A certificate that is also added later gets its link back.
func (o *offlineRoot) removeDisabledDebianLinks(etcRel string, disabled []string) error {
	for _, entry := range disabled {
		name := path.Base(entry)
		link := path.Join(etcRel, strings.TrimSuffix(name, ".crt")+".pem")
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
		if err := o.root.Remove(link); err != nil {
			return err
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
	if err := o.removeDisabledDebianLinks(etcRel, disabled); err != nil {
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
		if err := o.root.Symlink(src.guest, link); err != nil {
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
	return o.writeFileAtomic(path.Join(etcRel, debianBundleName), bundle, 0o644)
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
	for _, e := range entries {
		if !e.isSymlink() {
			continue
		}
		p := path.Join(etcRel, e.name)
		// Resolve through the guest-path resolver, which follows absolute
		// targets inside the root. os.Root.Stat rejects an absolute target
		// as an escape, so a dangling absolute link would stay.
		if _, err := o.resolve("/" + debianEtcCertDir + "/" + e.name); errors.Is(err, os.ErrNotExist) {
			if rerr := o.root.Remove(p); rerr != nil {
				return rerr
			}
		}
	}
	if entries, err = o.readDir(etcRel); err != nil {
		return err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].name < entries[j].name })

	// existing links: hash -> index -> target name
	existing := map[uint32]map[int]string{}
	// wanted: hash -> entries, in scan order
	wanted := map[uint32][]rehashEntry{}
	for _, e := range entries {
		p := path.Join(etcRel, e.name)
		if e.isSymlink() {
			if h, n, ok := parseHashLinkName(e.name); ok {
				t, err := o.root.Readlink(p)
				if err != nil {
					continue
				}
				if existing[h] == nil {
					existing[h] = map[int]string{}
				}
				existing[h][n] = t
				continue
			}
		}
		if !hasRehashExtension(e.name) {
			continue
		}
		// Follow symlinks that stay inside the root. Link targets are
		// guest paths, which the host's Stat would look up outside it.
		rel, err := o.resolve("/" + debianEtcCertDir + "/" + e.name)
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
		// openssl rehash skips a certificate whose DER it has already
		// linked in this bucket. Distinct certificates with the same
		// subject are separate entries.
		dup := false
		for _, w := range wanted[h] {
			if w.name == e.name || bytes.Equal(w.der, certs[0].Raw) {
				dup = true
			}
		}
		if !dup {
			wanted[h] = append(wanted[h], rehashEntry{name: e.name, der: certs[0].Raw})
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
		names := make([]string, 0, len(wanted[h]))
		for _, w := range wanted[h] {
			names = append(names, w.name)
		}
		n := len(names)
		// Keep an existing link only when it points to a wanted entry and
		// its index is below the number of entries, so the final indices
		// are 0..n-1 with no gaps. Lookups stop at the first missing index.
		keep := map[int]string{}
		kept := map[string]bool{}
		idxs := make([]int, 0, len(links))
		for idx := range links {
			idxs = append(idxs, idx)
		}
		sort.Ints(idxs)
		for _, idx := range idxs {
			t := links[idx]
			if idx >= n || kept[t] || !slices.Contains(names, t) {
				continue
			}
			keep[idx] = t
			kept[t] = true
		}
		final := map[int]string{}
		for idx, t := range keep {
			final[idx] = t
		}
		next := 0
		for _, w := range names {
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
		// Remove links that are stale, duplicated, or moved to another index.
		for _, idx := range idxs {
			if t, ok := keep[idx]; ok && final[idx] == t {
				continue
			}
			p := path.Join(etcRel, fmt.Sprintf("%08x.%d", h, idx))
			if err := o.root.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
		for idx := 0; idx < n; idx++ {
			if t, ok := keep[idx]; ok && final[idx] == t {
				continue
			}
			p := path.Join(etcRel, fmt.Sprintf("%08x.%d", h, idx))
			// Never replace a regular file or directory that happens to
			// have a hash link name.
			if st, err := o.root.Lstat(p); err == nil {
				if st.Mode()&os.ModeSymlink == 0 {
					return fmt.Errorf("%s exists and is not a symlink; refusing to replace it with a hash link", o.abs(p))
				}
				if err := o.root.Remove(p); err != nil {
					return err
				}
			} else if !errors.Is(err, os.ErrNotExist) {
				return err
			}
			if err := o.root.Symlink(final[idx], p); err != nil {
				return err
			}
		}
	}
	return nil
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

// debianCAFiles lists the regular CA files under the source directory and
// the local directory, with their resolved paths, for allowlist rewriting.
