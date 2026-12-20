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
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// ErrRootEscape is returned when a path or symlink inside an offline root
// filesystem attempts to escape the root directory.
var ErrRootEscape = errors.New("path escapes root")

// maxRootSymlinkHops bounds symlink traversal inside an offline root,
// matching POSIX SYMLOOP_MAX / Linux MAXSYMLINKS.
const maxRootSymlinkHops = 40

// ValidateRoot checks that dir names an existing directory and returns its
// canonical absolute path (with any symlinks in dir itself resolved).
func ValidateRoot(dir string) (string, error) {
	canon, _, err := validateRoot(dir)
	return canon, err
}

// validateRoot is ValidateRoot plus the FileInfo of the directory it
// validated, so a later open can check that it opened that same directory.
func validateRoot(dir string) (string, os.FileInfo, error) {
	trimmed := strings.TrimSpace(dir)
	if trimmed == "" {
		return "", nil, errors.New("--root path is empty")
	}
	abs, err := filepath.Abs(trimmed)
	if err != nil {
		return "", nil, fmt.Errorf("root %s: %w", dir, err)
	}
	st, err := os.Stat(abs) //nolint:gosec // user-selected offline root directory
	if err != nil {
		return "", nil, fmt.Errorf("root %s: %w", dir, err)
	}
	if !st.IsDir() {
		return "", nil, fmt.Errorf("root %s is not a directory", dir)
	}
	canon, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", nil, fmt.Errorf("root %s: %w", dir, err)
	}
	st, err = os.Stat(canon) //nolint:gosec // canonicalized offline root directory
	if err != nil {
		return "", nil, fmt.Errorf("root %s: %w", dir, err)
	}
	if !st.IsDir() {
		return "", nil, fmt.Errorf("root %s is not a directory", dir)
	}
	return filepath.Clean(canon), st, nil
}

// ResolveInRoot resolves guestPath strictly inside the offline root directory
// root. Symlinks encountered along the path are resolved relative to root
// (an absolute symlink target like /etc/pki/... resolves inside root, never
// on the host filesystem). Any traversal or symlink that escapes root returns
// an error wrapping ErrRootEscape. Missing components return an error wrapping
// os.ErrNotExist.
func ResolveInRoot(root, guestPath string) (string, error) {
	canonRoot, err := ValidateRoot(root)
	if err != nil {
		return "", err
	}
	return resolveInCanonicalRoot(canonRoot, guestPath)
}

func resolveInCanonicalRoot(canonRoot, guestPath string) (string, error) {
	if strings.TrimSpace(guestPath) == "" {
		return "", errors.New("empty path in root")
	}
	if filepath.VolumeName(guestPath) != "" {
		return "", fmt.Errorf("path %s: %w %s", guestPath, ErrRootEscape, canonRoot)
	}
	remaining := splitGuestPath(guestPath)
	var stack []string
	hops := 0

	for len(remaining) > 0 {
		seg := remaining[0]
		remaining = remaining[1:]
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			if len(stack) == 0 {
				return "", fmt.Errorf("path %s: %w %s", guestPath, ErrRootEscape, canonRoot)
			}
			stack = stack[:len(stack)-1]
			continue
		}
		cand := joinRootStack(canonRoot, stack, seg)
		fi, err := os.Lstat(cand)
		if err != nil {
			return "", fmt.Errorf("resolve %s in root %s: %w", guestPath, canonRoot, err)
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			hops++
			if hops > maxRootSymlinkHops {
				return "", fmt.Errorf("resolve %s in root %s: too many symlink hops", guestPath, canonRoot)
			}
			target, err := os.Readlink(cand)
			if err != nil {
				return "", fmt.Errorf("readlink %s in root %s: %w", cand, canonRoot, err)
			}
			if filepath.VolumeName(target) != "" {
				return "", fmt.Errorf("symlink %s -> %s: %w %s", cand, target, ErrRootEscape, canonRoot)
			}
			tSlash := strings.ReplaceAll(target, "\\", "/")
			if strings.HasPrefix(tSlash, "/") {
				// Absolute symlink inside an offline rootfs resolves relative
				// to the offline root, never to the host filesystem.
				stack = nil
			}
			tParts := splitGuestPath(tSlash)
			remaining = append(tParts, remaining...)
			continue
		}
		if len(remaining) > 0 && !fi.IsDir() {
			return "", fmt.Errorf("resolve %s in root %s: %s is not a directory", guestPath, canonRoot, cand)
		}
		stack = append(stack, seg)
	}

	resolved := joinRootStack(canonRoot, stack, "")
	rel, err := filepath.Rel(canonRoot, resolved)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("path %s: %w %s", guestPath, ErrRootEscape, canonRoot)
	}
	return resolved, nil
}

// splitGuestPath splits a guest path on '/' (and '\') without cleaning ".."
// segments so parent traversal above the offline root is caught explicitly.
func splitGuestPath(p string) []string {
	s := strings.ReplaceAll(p, "\\", "/")
	raw := strings.Split(s, "/")
	out := make([]string, 0, len(raw))
	for _, seg := range raw {
		if seg == "" || seg == "." {
			continue
		}
		out = append(out, seg)
	}
	return out
}

func joinRootStack(canonRoot string, stack []string, extra string) string {
	parts := make([]string, 0, 1+len(stack)+1)
	parts = append(parts, canonRoot)
	parts = append(parts, stack...)
	if extra != "" {
		parts = append(parts, extra)
	}
	return filepath.Join(parts...)
}
