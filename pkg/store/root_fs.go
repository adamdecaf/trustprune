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
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// rootRelPath returns the slash-separated path of resolved, which
// ResolveInRoot returned for canonRoot, relative to canonRoot.
func rootRelPath(canonRoot, resolved string) (string, error) {
	rel, err := filepath.Rel(canonRoot, resolved)
	if err != nil {
		return "", err
	}
	rel = filepath.ToSlash(rel)
	if rel == ".." || strings.HasPrefix(rel, "../") {
		return "", fmt.Errorf("path %s: %w %s", resolved, ErrRootEscape, canonRoot)
	}
	return rel, nil
}

// openRooted opens resolved through an os.Root on canonRoot, so the open
// itself refuses any symlink that leaves the root, even one swapped in after
// ResolveInRoot checked the path. resolved must name the final target, with
// every symlink already resolved inside the root: os.Root refuses absolute
// symlink targets, which an offline rootfs uses for links inside itself.
func openRooted(canonRoot, resolved string) (*os.File, error) {
	rel, err := rootRelPath(canonRoot, resolved)
	if err != nil {
		return nil, err
	}
	r, err := os.OpenRoot(canonRoot)
	if err != nil {
		return nil, err
	}
	defer func() { _ = r.Close() }()
	return r.Open(rel)
}

// readRootFile reads the regular file at resolved inside canonRoot.
func readRootFile(canonRoot, resolved string) ([]byte, error) {
	f, err := openRooted(canonRoot, resolved)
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

// readRootDir lists the directory at resolved inside canonRoot without
// following any entry.
func readRootDir(canonRoot, resolved string) ([]rootEntry, error) {
	f, err := openRooted(canonRoot, resolved)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	infos, err := f.ReadDir(-1)
	if err != nil {
		return nil, err
	}
	dirRel, err := rootRelPath(canonRoot, resolved)
	if err != nil {
		return nil, err
	}
	r, err := os.OpenRoot(canonRoot)
	if err != nil {
		return nil, err
	}
	defer func() { _ = r.Close() }()
	out := make([]rootEntry, 0, len(infos))
	for _, info := range infos {
		e := rootEntry{name: info.Name(), mode: info.Type()}
		if e.isSymlink() {
			target, err := r.Readlink(path.Join(dirRel, info.Name()))
			if err != nil {
				return nil, err
			}
			e.target = target
		}
		out = append(out, e)
	}
	return out, nil
}

// copyRootFile copies the regular file at srcResolved inside canonRoot to
// dst, keeping its permissions.
func copyRootFile(canonRoot, srcResolved, dst string) error {
	in, err := openRooted(canonRoot, srcResolved)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	st, err := in.Stat()
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", srcResolved)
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

// mirrorRootDir copies the directory at srcResolved inside canonRoot into
// dst, the way file.MirrorDir does: directories, regular files, and symlinks
// copied as links with their link text. Every read goes through an os.Root
// on canonRoot. A symlink to a directory is copied as a link, never
// followed.
func mirrorRootDir(canonRoot, srcResolved, dst string) error {
	src, err := openRooted(canonRoot, srcResolved)
	if err != nil {
		return err
	}
	st, err := src.Stat()
	_ = src.Close()
	if err != nil {
		return err
	}
	if !st.IsDir() {
		return fmt.Errorf("%s is not a directory", srcResolved)
	}
	if err := os.MkdirAll(dst, st.Mode().Perm()|0o700); err != nil {
		return err
	}
	entries, err := readRootDir(canonRoot, srcResolved)
	if err != nil {
		return err
	}
	for _, e := range entries {
		s := filepath.Join(srcResolved, e.name)
		d := filepath.Join(dst, e.name)
		switch {
		case e.isSymlink():
			if err := os.Symlink(e.target, d); err != nil {
				return err
			}
		case e.isDir():
			if err := mirrorRootDir(canonRoot, s, d); err != nil {
				return err
			}
		case e.mode.IsRegular():
			if err := copyRootFile(canonRoot, s, d); err != nil {
				return err
			}
		}
	}
	return nil
}

// rootChildPath returns the resolved path of name inside the directory at
// dirResolved, resolving symlinks with guest-root semantics. A missing
// target returns an error wrapping os.ErrNotExist.
func rootChildPath(canonRoot, dirResolved, name string) (string, error) {
	dirRel, err := rootRelPath(canonRoot, dirResolved)
	if err != nil {
		return "", err
	}
	return resolveInCanonicalRoot(canonRoot, path.Join("/", dirRel, name))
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
	parent, err := getBackupDir(namespace)
	if err != nil {
		return err
	}
	staging, err := os.MkdirTemp(parent, offlinePartialPrefix)
	if err != nil {
		return fmt.Errorf("create backup dir in %s: %w", parent, err)
	}
	if err := os.Chmod(staging, backupDirPerms); err != nil {
		_ = os.RemoveAll(staging)
		return err
	}
	if err := write(staging); err != nil {
		_ = os.RemoveAll(staging)
		return err
	}
	now := backupNow()
	for seq := highestBackupSeq(parent, now) + 1; seq <= maxBackupNameSeq; seq++ {
		candidate := filepath.Join(parent, backupDirName(now, seq))
		if _, err := os.Lstat(candidate); err == nil {
			continue
		} else if !os.IsNotExist(err) {
			_ = os.RemoveAll(staging)
			return err
		}
		if err := os.Rename(staging, candidate); err != nil {
			if _, lerr := os.Lstat(candidate); lerr == nil {
				continue
			}
			_ = os.RemoveAll(staging)
			return fmt.Errorf("create backup dir %s: %w", candidate, err)
		}
		recordBackupPath(candidate)
		return nil
	}
	_ = os.RemoveAll(staging)
	return fmt.Errorf("create backup dir in %s: more than %d backups in one second", parent, maxBackupNameSeq)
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
