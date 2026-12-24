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
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/adamdecaf/trustprune/pkg/certutil"
)

// offlineRoot is an offline root filesystem directory opened once, when the
// offline store is constructed. Every later resolution, read, listing, and
// copy goes through this handle. The handle refers to the directory that was
// opened, so replacing the root directory or one of its ancestors later, for
// example with a symlink to /, does not redirect access: os.OpenRoot follows
// symlinks in the root pathname itself, so reopening the pathname on each
// operation would.
type offlineRoot struct {
	path string // canonical path at the time the root was opened
	root *os.Root
}

// openOfflineRoot opens dir once and validates it through that handle, which
// the returned offlineRoot keeps for every later access. There is no earlier
// path lookup whose result the open would have to match, so no comparison of
// directory identities is needed: whatever directory the path named when it
// was opened is the root, and replacing the path afterwards does not change
// the opened directory.
func openOfflineRoot(dir string) (*offlineRoot, error) {
	trimmed := strings.TrimSpace(dir)
	if trimmed == "" {
		return nil, errors.New("--root path is empty")
	}
	abs, err := filepath.Abs(trimmed)
	if err != nil {
		return nil, fmt.Errorf("root %s: %w", dir, err)
	}
	r, err := os.OpenRoot(abs)
	if err != nil {
		return nil, fmt.Errorf("root %s: %w", dir, err)
	}
	st, err := r.Stat(".")
	if err != nil {
		_ = r.Close()
		return nil, fmt.Errorf("root %s: %w", dir, err)
	}
	if !st.IsDir() {
		_ = r.Close()
		return nil, fmt.Errorf("root %s is not a directory", dir)
	}
	// path is only a name, used for display and to tell offline backup
	// namespaces apart. It is the cleaned absolute path as given, with no
	// second lookup after the open that could name a different directory
	// than the one opened. Access never uses it.
	o := &offlineRoot{path: filepath.Clean(abs), root: r}
	runtime.AddCleanup(o, func(r *os.Root) { _ = r.Close() }, r)
	return o, nil
}

// Close releases the root handle. It is safe to call more than once.
func (o *offlineRoot) Close() error {
	if o == nil || o.root == nil {
		return nil
	}
	return o.root.Close()
}

// abs returns the display path of the slash-separated relative path rel
// inside the root, as it was when the root was opened.
func (o *offlineRoot) abs(rel string) string {
	if rel == "." || rel == "" {
		return o.path
	}
	return filepath.Join(o.path, filepath.FromSlash(rel))
}

// resolve resolves guestPath with guest-root semantics, like
// resolveInCanonicalRoot, but looks up every component through the open root
// handle. It returns the slash-separated path relative to the root.
func (o *offlineRoot) resolve(guestPath string) (string, error) {
	// Only an empty path is missing; a whitespace-only name is a valid
	// file or directory name.
	if guestPath == "" {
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
			return "", fmt.Errorf("resolve %s in root %s: %w", guestPath, o.path, err)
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
		if len(remaining) > 0 && !fi.IsDir() {
			return "", fmt.Errorf("resolve %s in root %s: %s is not a directory", guestPath, o.path, cand)
		}
		stack = append(stack, seg)
	}
	return rel(), nil
}

// open opens the resolved relative path rel through the root handle.
func (o *offlineRoot) open(rel string) (*os.File, error) {
	return o.root.Open(rel)
}

// readFile reads the file at the resolved relative path rel.
func (o *offlineRoot) readFile(rel string) ([]byte, error) {
	f, err := o.open(rel)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return io.ReadAll(f)
}

// rootEntry is one entry of a directory inside an offline root. target is
// the link text of a symlink.
type rootEntry struct {
	name   string
	mode   fs.FileMode
	target string
}

func (e rootEntry) isSymlink() bool { return e.mode&fs.ModeSymlink != 0 }
func (e rootEntry) isDir() bool     { return e.mode.IsDir() && !e.isSymlink() }

// readRootDir lists the directory at the resolved relative path rel without
// following any entry.
func (o *offlineRoot) readDir(rel string) ([]rootEntry, error) {
	f, err := o.open(rel)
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
			target, err := o.root.Readlink(path.Join(rel, info.Name()))
			if err != nil {
				return nil, err
			}
			e.target = target
		}
		out = append(out, e)
	}
	return out, nil
}

// copyFile copies the regular file at the resolved relative path src to dst,
// keeping its permissions.
func (o *offlineRoot) copyFile(src, dst string) error {
	in, err := o.open(src)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	st, err := in.Stat()
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", o.abs(src))
	}
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, st.Mode().Perm()) //nolint:gosec // a new backup path
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	return err
}

// mirrorDir copies the directory at the resolved relative path src into dst,
// the way file.MirrorDir does: directories, regular files, and symlinks
// copied as links with their link text. Every read goes through the root
// handle. A symlink to a directory is copied as a link, never followed.
func (o *offlineRoot) mirrorDir(src, dst string) error {
	dir, err := o.open(src)
	if err != nil {
		return err
	}
	st, err := dir.Stat()
	_ = dir.Close()
	if err != nil {
		return err
	}
	if !st.IsDir() {
		return fmt.Errorf("%s is not a directory", o.abs(src))
	}
	if err := os.MkdirAll(dst, st.Mode().Perm()|0o700); err != nil {
		return err
	}
	entries, err := o.readDir(src)
	if err != nil {
		return err
	}
	for _, e := range entries {
		s := path.Join(src, e.name)
		d := filepath.Join(dst, e.name)
		switch {
		case e.isSymlink():
			if err := os.Symlink(e.target, d); err != nil {
				return err
			}
		case e.isDir():
			if err := o.mirrorDir(s, d); err != nil {
				return err
			}
		case e.mode.IsRegular():
			if err := o.copyFile(s, d); err != nil {
				return err
			}
		}
	}
	return nil
}

// childPath returns the resolved relative path of name inside the directory
// at the resolved relative path dir, resolving symlinks with guest-root
// semantics. A missing target returns an error wrapping os.ErrNotExist.
func (o *offlineRoot) childPath(dir, name string) (string, error) {
	return o.resolve(path.Join("/", dir, name))
}

// treeKey keys a backed-up file or link the way treeTrustEntries does with an
// empty label.
func treeKey(kind, rel string, data []byte) string {
	h := sha256.New()
	fmt.Fprintf(h, "%s\x00%s\x00%s\x00", kind, "", rel)
	h.Write(data)
	return hex.EncodeToString(h.Sum(nil))
}

// offlinePartialPrefix names a backup directory while it is still being
// filled. Such a name is not a backup name, so it is never selected.
const offlinePartialPrefix = ".partial-"

// publishOfflineBackup fills a new backup in the offline namespace namespace
// by calling write on a hidden staging directory, then renames it to its
// timestamp name. An interrupted or failed copy therefore never leaves a
// partial directory that a later lookup could select.
func publishOfflineBackup(namespace string, write func(dir string) error) error {
	_, err := publishOfflineBackupPath(namespace, write)
	return err
}

// publishOfflineBackupPath is publishOfflineBackup and returns the published
// backup path, or "" under dry-run.
func publishOfflineBackupPath(namespace string, write func(dir string) error) (string, error) {
	parent, err := getBackupDir(namespace)
	if err != nil {
		return "", err
	}
	staging, err := os.MkdirTemp(parent, offlinePartialPrefix)
	if err != nil {
		return "", fmt.Errorf("create backup dir in %s: %w", parent, err)
	}
	if err := os.Chmod(staging, backupDirPerms); err != nil {
		_ = os.RemoveAll(staging)
		return "", err
	}
	if err := write(staging); err != nil {
		_ = os.RemoveAll(staging)
		return "", err
	}
	now := backupNow()
	for seq := highestBackupSeq(parent, now) + 1; seq <= maxBackupNameSeq; seq++ {
		candidate := filepath.Join(parent, backupDirName(now, seq))
		occupied := false
		if _, err := os.Lstat(candidate); err == nil {
			occupied = true
		} else if !os.IsNotExist(err) {
			_ = os.RemoveAll(staging)
			return "", err
		} else if left, err := offlineNameOccupied(candidate); err != nil {
			_ = os.RemoveAll(staging)
			return "", err
		} else if left {
			occupied = true
		}
		if occupied {
			continue
		}
		// Claim the name atomically by creating its id sidecar with
		// O_CREATE|O_EXCL. Only one publisher can create it, so only that
		// publisher goes on to rename into the name. On Linux, renaming a
		// directory over another empty directory replaces it.
		if err := writeOfflineBackupID(candidate); err != nil {
			if errors.Is(err, os.ErrExist) {
				continue
			}
			_ = os.RemoveAll(staging)
			return "", fmt.Errorf("reserve backup name %s: %w", candidate, err)
		}
		release := func() { _ = removeSidecarFile(offlineBackupIDPath(candidate)) }
		// The name may have been taken by a backup without an id sidecar,
		// or removed and replaced, between the checks above and the claim.
		if _, err := os.Lstat(candidate); err == nil {
			release()
			continue
		} else if !os.IsNotExist(err) {
			release()
			_ = os.RemoveAll(staging)
			return "", err
		}
		if beforeOfflineBackupRename != nil {
			beforeOfflineBackupRename(candidate)
		}
		if err := os.Rename(staging, candidate); err != nil {
			release()
			if _, lerr := os.Lstat(candidate); lerr == nil {
				continue
			}
			_ = os.RemoveAll(staging)
			return "", fmt.Errorf("create backup dir %s: %w", candidate, err)
		}
		recordBackupPath(candidate)
		return candidate, nil
	}
	_ = os.RemoveAll(staging)
	return "", fmt.Errorf("create backup dir in %s: more than %d backups in one second", parent, maxBackupNameSeq)
}

// latestNamedBackup returns the newest directory in dir whose name is a
// backup name, or "" when there is none.
func latestNamedBackup(dir string) (string, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return "", nil
		}
		return "", err
	}
	best := ""
	var bestTS int64
	for _, e := range ents {
		ts, ok := backupNameKey(e.Name())
		if !ok || !e.IsDir() {
			continue
		}
		if best == "" || ts > bestTS || (ts == bestTS && e.Name() > best) {
			best, bestTS = e.Name(), ts
		}
	}
	if best == "" {
		return "", nil
	}
	return filepath.Join(dir, best), nil
}

// materializedLink reports whether the symlink name in the OpenSSL cert
// directory dir (both resolved paths relative to the root) resolves to a
// regular file, and either ends outside dir or passes through a path outside
// dir on the way. List reads the final target, so backup saves the target's
// bytes in place of such a link, and hashing counts them the same way. A
// link whose chain leaves dir and comes back can change what list reports
// when an outside hop changes, even though the saved link text would not.
func (o *offlineRoot) materializedLink(dir, name string) (target string, ok bool, err error) {
	target, left, err := o.resolveFrom(dir, name)
	if err != nil {
		// A dangling or escaping link is saved as a link, as before.
		// Any other failure, such as a permission error or a symlink
		// loop, is returned so the backup does not silently save a link
		// where the target's bytes belong.
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, ErrRootEscape) {
			return "", false, nil
		}
		return "", false, err
	}
	_, inside := relUnder(dir, target)
	if inside && !left {
		return target, false, nil
	}
	st, err := o.root.Stat(target)
	if err != nil {
		return "", false, err
	}
	return target, st.Mode().IsRegular(), nil
}

// resolveFrom resolves name inside the directory dir like childPath, and
// also reports whether any path looked up on the way, including each
// symlink followed, was outside dir.
func (o *offlineRoot) resolveFrom(dir, name string) (resolved string, left bool, err error) {
	guestPath := path.Join("/", dir, name)
	// Start at dir, so the directories above dir are not counted as
	// leaving it.
	remaining := splitGuestPath(name)
	stack := splitGuestPath(dir)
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
				return "", left, fmt.Errorf("path %s: %w %s", guestPath, ErrRootEscape, o.path)
			}
			if _, inside := relUnder(dir, rel()); !inside || rel() == dir {
				left = true
			}
			stack = stack[:len(stack)-1]
			continue
		}
		cand := path.Join(rel(), seg)
		if _, inside := relUnder(dir, cand); !inside {
			left = true
		}
		fi, err := o.root.Lstat(cand)
		if err != nil {
			return "", left, fmt.Errorf("resolve %s in root %s: %w", guestPath, o.path, err)
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			hops++
			if hops > maxRootSymlinkHops {
				return "", left, fmt.Errorf("resolve %s in root %s: too many symlink hops", guestPath, o.path)
			}
			target, err := o.root.Readlink(cand)
			if err != nil {
				return "", left, fmt.Errorf("readlink %s in root %s: %w", cand, o.path, err)
			}
			if filepath.VolumeName(target) != "" {
				return "", left, fmt.Errorf("symlink %s -> %s: %w %s", cand, target, ErrRootEscape, o.path)
			}
			tSlash := strings.ReplaceAll(target, "\\", "/")
			if strings.HasPrefix(tSlash, "/") {
				stack = nil
			}
			remaining = append(splitGuestPath(tSlash), remaining...)
			continue
		}
		if len(remaining) > 0 && !fi.IsDir() {
			return "", left, fmt.Errorf("resolve %s in root %s: %s is not a directory", guestPath, o.path, cand)
		}
		stack = append(stack, seg)
	}
	return rel(), left, nil
}

// mirrorOpenSSLDir mirrors the OpenSSL cert directory at src like mirrorDir,
// except that a symlink resolving to a regular file outside src is saved as
// a regular file with the target's bytes.
func (o *offlineRoot) mirrorOpenSSLDir(src, dst string) error {
	dir, err := o.open(src)
	if err != nil {
		return err
	}
	st, err := dir.Stat()
	_ = dir.Close()
	if err != nil {
		return err
	}
	if !st.IsDir() {
		return fmt.Errorf("%s is not a directory", o.abs(src))
	}
	if err := os.MkdirAll(dst, st.Mode().Perm()|0o700); err != nil {
		return err
	}
	entries, err := o.readDir(src)
	if err != nil {
		return err
	}
	for _, e := range entries {
		s := path.Join(src, e.name)
		d := filepath.Join(dst, e.name)
		switch {
		case e.isSymlink():
			target, materialize, err := o.materializedLink(src, e.name)
			if err != nil {
				return err
			}
			if materialize {
				if err := o.copyFile(target, d); err != nil {
					return err
				}
				continue
			}
			if err := os.Symlink(e.target, d); err != nil {
				return err
			}
		case e.isDir():
			// Subdirectories use the same link policy, as walkOpenSSLDir does.
			if err := o.mirrorOpenSSLDir(s, d); err != nil {
				return err
			}
		case e.mode.IsRegular():
			if err := o.copyFile(s, d); err != nil {
				return err
			}
		}
	}
	return nil
}

// walkOpenSSLDir hashes the OpenSSL cert directory at dir the way
// mirrorOpenSSLDir saves it.
func (o *offlineRoot) walkOpenSSLDir(dir, rel string, out *[]backupTrustEntry) error {
	entries, err := o.readDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		childRel := path.Join(rel, e.name)
		p := path.Join(dir, e.name)
		fileAt := ""
		switch {
		case e.isSymlink():
			target, materialize, err := o.materializedLink(dir, e.name)
			if err != nil {
				return err
			}
			if !materialize {
				*out = append(*out, backupTrustEntry{fingerprint: treeKey(stateLink, childRel, []byte(e.target)), state: stateLink, uncounted: true})
				continue
			}
			fileAt = target
		case e.isDir():
			if err := o.walkOpenSSLDir(p, childRel, out); err != nil {
				return err
			}
			continue
		case e.mode.IsRegular():
			fileAt = p
		default:
			continue
		}
		data, err := o.readFile(fileAt)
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
	return nil
}
