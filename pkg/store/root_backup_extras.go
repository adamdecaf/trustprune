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
	"errors"
	"fmt"
	"github.com/adamdecaf/trustprune/pkg/certutil"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// An offline Linux backup mirrors /usr/share/ca-certificates at its top
// level. Remove and Add also change /usr/local/share/ca-certificates, and
// the selection in /etc/ca-certificates.conf decides which certificates are
// trusted, so a backup also records those two sources as sidecars. The
// local directory is stored under debianBackupLocalName, with
// debianBackupLocalAbsent marking that the root had no local directory.
// The configuration file is stored as debianBackupConfName, with
// debianBackupConfAbsent marking that the root had none. Backups made
// before these sidecars existed have neither; restoring one leaves the
// local directory and configuration as they are.
const (
	debianBackupLocalName   = ".trustprune-local-ca-certificates"
	debianBackupLocalAbsent = ".trustprune-local-ca-certificates.absent"
	debianBackupConfName    = ".trustprune-ca-certificates.conf"
	debianBackupConfAbsent  = ".trustprune-ca-certificates.conf.absent"
	debianLocalKeyPrefix    = "usr/local/share/ca-certificates/"
	debianConfKey           = "etc/ca-certificates.conf"
)

func isDebianBackupSidecar(name string) bool {
	switch name {
	case debianBackupLocalName, debianBackupLocalAbsent, debianBackupConfName, debianBackupConfAbsent:
		return true
	}
	return false
}

func debianBackupHasSidecars(backup string) (bool, error) {
	entries, err := os.ReadDir(backup)
	if err != nil {
		return false, err
	}
	for _, e := range entries {
		if isDebianBackupSidecar(e.Name()) {
			return true, nil
		}
	}
	return false, nil
}

// backupExtraEntries lists the local CA directory and configuration file in
// the root, keyed the same way as debianBackupExtraContentEntries.
func (s offlineLinuxStore) backupExtraEntries() (local, conf []backupTrustEntry, err error) {
	if localRel, lerr := s.root.resolve("/" + debianLocalDir); lerr == nil {
		if err := s.root.walkTree(localRel, debianLocalKeyPrefix[:len(debianLocalKeyPrefix)-1], "", &local); err != nil {
			return nil, nil, err
		}
	} else if !errors.Is(lerr, os.ErrNotExist) {
		return nil, nil, lerr
	}
	if confRel, cerr := s.root.resolve("/" + debianCertsConf); cerr == nil {
		data, rerr := s.root.readFile(confRel)
		if rerr != nil {
			return nil, nil, rerr
		}
		conf = append(conf, backupTrustEntry{fingerprint: treeKey(stateFile, debianConfKey, data), state: stateFile, uncounted: true})
	} else if !errors.Is(cerr, os.ErrNotExist) {
		return nil, nil, cerr
	}
	return local, conf, nil
}

// debianBackupExtraContentEntries lists the local CA directory and
// configuration file recorded in a backup, keyed like backupExtraEntries.
func debianBackupExtraContentEntries(backup string) (local, conf []backupTrustEntry, err error) {
	localDir := filepath.Join(backup, debianBackupLocalName)
	if st, serr := os.Lstat(localDir); serr == nil && st.IsDir() {
		if err := hostWalkTree(localDir, debianLocalKeyPrefix[:len(debianLocalKeyPrefix)-1], &local); err != nil {
			return nil, nil, err
		}
	}
	if data, rerr := os.ReadFile(filepath.Join(backup, debianBackupConfName)); rerr == nil { //nolint:gosec // a trustprune backup file
		conf = append(conf, backupTrustEntry{fingerprint: treeKey(stateFile, debianConfKey, data), state: stateFile, uncounted: true})
	} else if !errors.Is(rerr, os.ErrNotExist) {
		return nil, nil, rerr
	}
	return local, conf, nil
}

// hostWalkTree lists the host directory dir the way offlineRoot.walkTree
// lists a directory in the root.
func hostWalkTree(dir, rel string, out *[]backupTrustEntry) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		childRel := path.Join(rel, e.Name())
		p := filepath.Join(dir, e.Name())
		switch {
		case e.Type()&os.ModeSymlink != 0:
			target, err := os.Readlink(p)
			if err != nil {
				return err
			}
			*out = append(*out, backupTrustEntry{fingerprint: treeKey(stateLink, childRel, []byte(target)), state: stateLink, uncounted: true})
		case e.IsDir():
			if err := hostWalkTree(p, childRel, out); err != nil {
				return err
			}
		case e.Type().IsRegular():
			data, err := os.ReadFile(p) //nolint:gosec // a trustprune backup file
			if err != nil {
				return err
			}
			*out = append(*out, backupTrustEntry{fingerprint: treeKey(stateFile, childRel, data), state: stateFile, uncounted: true})
			certs, _ := certutil.Decode(data)
			state := ""
			for _, c := range certs {
				if c == nil {
					continue
				}
				if state == "" {
					state = "trusted"
				}
				*out = append(*out, backupTrustEntry{fingerprint: certutil.GetHexSHA256Fingerprint(*c), state: state})
			}
		}
	}
	return nil
}

// writeBackupExtras records the local CA directory and configuration file
// of the root in the backup directory dir.
func (s offlineLinuxStore) writeBackupExtras(dir string) error {
	o := s.root
	// The mirrored /usr/share/ca-certificates tree can hold an entry with a
	// reserved sidecar name, such as a symlink that would redirect these
	// host writes outside the backup. Refuse before writing anything.
	for _, name := range []string{debianBackupLocalName, debianBackupLocalAbsent, debianBackupConfName, debianBackupConfAbsent} {
		if _, err := os.Lstat(filepath.Join(dir, name)); err == nil {
			return fmt.Errorf("backup %s: /%s contains an entry named %s, which is reserved for backup metadata; rename it before backing up", dir, debianCertsDir, name)
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if localRel, err := o.resolve("/" + debianLocalDir); err == nil {
		if err := o.mirrorDir(localRel, filepath.Join(dir, debianBackupLocalName)); err != nil {
			return err
		}
	} else if errors.Is(err, os.ErrNotExist) {
		if err := os.WriteFile(filepath.Join(dir, debianBackupLocalAbsent), nil, 0o600); err != nil {
			return err
		}
	} else {
		return err
	}
	if confRel, err := o.resolve("/" + debianCertsConf); err == nil {
		return o.copyFile(confRel, filepath.Join(dir, debianBackupConfName))
	} else if errors.Is(err, os.ErrNotExist) {
		return os.WriteFile(filepath.Join(dir, debianBackupConfAbsent), nil, 0o600)
	} else {
		return err
	}
}

// hostComparisonRoot returns the host path of the opened root with host
// symlinks resolved, for paths that are compared with other host paths such
// as create --out. o.path itself stays the path as given, because offline
// backup namespaces are keyed by it. Only the root is resolved here; paths
// inside it keep their guest spelling, so guest symlinks are not followed on
// the host.
func (o *offlineRoot) hostComparisonRoot() string {
	if resolved, err := filepath.EvalSymlinks(o.path); err == nil && resolved != "" {
		return filepath.Clean(resolved)
	}
	return o.path
}

// comparisonAbs returns the host comparison path of the slash-separated
// relative path rel inside the root, under the resolved host root.
func (o *offlineRoot) comparisonAbs(rel string) string {
	root := o.hostComparisonRoot()
	if rel == "." || rel == "" {
		return root
	}
	return filepath.Join(root, filepath.FromSlash(rel))
}

// OfflineSourceDirs returns the host paths of the CA source directories an
// offline Linux store reads trust from: /usr/share/ca-certificates and
// /usr/local/share/ca-certificates, plus the configuration file. Other
// stores return nil.
func OfflineSourceDirs(s any) []string {
	ls, ok := s.(offlineLinuxStore)
	if !ok {
		return nil
	}
	var paths []string
	if ls.dir != "" {
		paths = append(paths, ls.root.comparisonAbs(ls.dir))
		// A write to the guest entry replaces it, even when it resolves elsewhere.
		if entry := filepath.Join(ls.root.hostComparisonRoot(), filepath.FromSlash(debianCertsDir)); entry != ls.root.comparisonAbs(ls.dir) {
			paths = append(paths, entry)
		}
	}
	// Resolve guest symlinks inside the root, so the paths name the files
	// the root itself uses. The guest entry is listed as well, because a
	// write to it replaces the entry. Guest entries are compared as they
	// are, without resolving symlinked parents on the host.
	for _, guest := range []string{debianLocalDir, debianCertsConf} {
		entry := filepath.Join(ls.root.hostComparisonRoot(), filepath.FromSlash(guest))
		if rel, err := ls.root.resolve("/" + guest); err == nil {
			if resolved := ls.root.comparisonAbs(rel); resolved != entry {
				paths = append(paths, resolved)
			}
		}
		paths = append(paths, entry)
	}
	return paths
}

// OfflineStoreEntries returns the host paths of the guest entries through
// which an offline store is discovered, when such an entry is a symlink to
// the resolved store file. Image consumers open the entry, so replacing it
// changes the trust they see. Other stores return nil.
func OfflineStoreEntries(s any) []string {
	var o *offlineRoot
	var resolved string
	var guests []string
	switch st := s.(type) {
	case offlineLinuxStore:
		o, resolved = st.root, st.bundlePath()
		for _, ca := range cadirs {
			guests = append(guests, ca.all)
		}
	case offlineOpenSSLStore:
		o, resolved = st.root, st.path
		guests = offlineOpenSSLPaths
	case offlineFileStore:
		o, resolved = st.root, st.path
		guests = offlineCertifiPaths
	case offlineJavaStore:
		o, resolved = st.root, st.path
		for _, g := range st.guests {
			guests = append(guests, "/"+g)
		}
		// Any discovered location that resolves to this keystore is an
		// entry image consumers may open, even when --store named it.
		guests = append(guests, offlineJavaDebianCacerts)
		if dir, err := o.resolve("/" + offlineJavaJVMDir); o != nil && err == nil {
			if entries, err := o.readDir(dir); err == nil {
				for _, e := range entries {
					if e.isDir() || e.isSymlink() {
						guests = append(guests,
							"/"+offlineJavaJVMDir+"/"+e.name+"/lib/security/cacerts",
							"/"+offlineJavaJVMDir+"/"+e.name+"/jre/lib/security/cacerts")
					}
				}
			}
		}
	default:
		return nil
	}
	if o == nil || resolved == "" {
		return nil
	}
	var paths []string
	seen := map[string]bool{}
	add := func(guest string) {
		entry := filepath.Join(o.hostComparisonRoot(), filepath.FromSlash(strings.TrimPrefix(guest, "/")))
		if entry != o.comparisonAbs(resolved) && !seen[entry] {
			seen[entry] = true
			paths = append(paths, entry)
		}
	}
	_, isJava := s.(offlineJavaStore)
	for _, guest := range guests {
		rel, err := o.resolve(guest)
		if err != nil || rel != resolved {
			continue
		}
		if !hasDotDotComponent(guest) {
			add(guest)
		}
		if !isJava {
			continue
		}
		// Links further along the chain, such as an intermediate link
		// between the discovered entry and the keystore, are entries a
		// guest opens too.
		for _, link := range o.symlinkChain(guest) {
			add(link)
		}
	}
	return paths
}

// symlinkChain returns the guest paths, as "/a/b", of every symlink met
// while resolving guestPath inside the root, in the order they are met.
// Link targets are followed as guest paths, so absolute targets stay inside
// the root. It returns nil when resolution fails, for example because a
// link leaves the root.
func (o *offlineRoot) symlinkChain(guestPath string) []string {
	remaining := splitGuestPath(guestPath)
	var stack []string
	var links []string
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
				return nil
			}
			stack = stack[:len(stack)-1]
			continue
		}
		cand := path.Join(rel(), seg)
		fi, err := o.root.Lstat(cand)
		if err != nil {
			return nil
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			hops++
			if hops > maxRootSymlinkHops {
				return nil
			}
			links = append(links, "/"+cand)
			target, err := o.root.Readlink(cand)
			if err != nil || filepath.VolumeName(target) != "" {
				return nil
			}
			tSlash := strings.ReplaceAll(target, "\\", "/")
			if strings.HasPrefix(tSlash, "/") {
				stack = nil
			}
			remaining = append(splitGuestPath(tSlash), remaining...)
			continue
		}
		if len(remaining) > 0 && !fi.IsDir() {
			return nil
		}
		stack = append(stack, seg)
	}
	return links
}

// hasDotDotComponent reports whether a guest path has a ".." component.
// Backslashes separate components too, as in splitGuestPath. Joining such a
// path lexically under the root can name a different entry than the one the
// guest reaches.
func hasDotDotComponent(guest string) bool {
	for _, seg := range strings.Split(strings.ReplaceAll(guest, "\\", "/"), "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}
