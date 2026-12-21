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
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path"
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
// then local *.crt files under /usr/local/share/ca-certificates.
func (s offlineLinuxStore) debianTrustedSources() ([]debianSource, error) {
	o := s.root
	var out []debianSource
	var conf []byte
	if rel, err := o.resolve("/" + debianCertsConf); err == nil {
		conf, err = o.readFile(rel)
		if err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	// With a missing or empty configuration, update-ca-certificates starts
	// fresh but adds the certificates in /usr/share/ca-certificates only
	// with --default, which trustprune does not pass when it refreshes.
	if strings.TrimSpace(string(conf)) != "" {
		for _, line := range strings.Split(string(conf), "\n") {
			line = strings.TrimRight(line, "\r")
			if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "!") {
				continue
			}
			guest := path.Join("/"+debianCertsDir, line)
			rel, err := o.resolve(guest)
			if err != nil {
				if errors.Is(err, ErrRootEscape) {
					return nil, fmt.Errorf("%s, listed in /%s: %w", guest, debianCertsConf, err)
				}
				if errors.Is(err, os.ErrNotExist) {
					fmt.Fprintf(os.Stderr, "W: %s not found, but listed in /%s.\n", guest, debianCertsConf)
					continue
				}
				return nil, err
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
			return nil, err
		}
		out = append(out, local...)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	return out, nil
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
	sources, err := s.debianTrustedSources()
	if err != nil {
		return err
	}
	etcRel, err := o.resolve("/" + debianEtcCertDir)
	if err != nil {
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
	if err := o.rehashEtcCerts(etcRel); err != nil {
		return err
	}
	return o.writeFileAtomic(path.Join(etcRel, debianBundleName), bundle, 0o644)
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
		if _, err := o.root.Stat(p); errors.Is(err, os.ErrNotExist) {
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
	// wanted: hash -> entry names, in scan order
	wanted := map[uint32][]string{}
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
		dup := false
		for _, w := range wanted[h] {
			if w == e.name {
				dup = true
			}
		}
		if !dup {
			wanted[h] = append(wanted[h], e.name)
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
		used := map[int]bool{}
		kept := map[string]bool{}
		for n, t := range links {
			for _, w := range wanted[h] {
				if w == t && !kept[w] {
					used[n] = true
					kept[w] = true
				}
			}
		}
		next := 0
		for _, w := range wanted[h] {
			if kept[w] {
				continue
			}
			for used[next] {
				next++
			}
			p := path.Join(etcRel, fmt.Sprintf("%08x.%d", h, next))
			if err := o.root.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			if err := o.root.Symlink(w, p); err != nil {
				return err
			}
			used[next] = true
		}
		for n := range links {
			if used[n] {
				continue
			}
			// Stale or duplicate: no wanted entry kept this link.
			p := path.Join(etcRel, fmt.Sprintf("%08x.%d", h, n))
			if err := o.root.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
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
