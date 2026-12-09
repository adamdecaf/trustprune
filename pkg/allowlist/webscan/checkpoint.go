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

package webscan

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// Checkpoint file format (version 1): a JSON header line, then one JSON
// HostResult per completed host, each terminated by a newline. Results are
// appended as the scan proceeds so a crash or signal only risks the last
// incomplete line.

const CheckpointVersion = 1

const (
	KindSuccess    = "success"
	KindDialFail   = "dial_fail"
	KindVerifyFail = "verify_fail"
	KindDistrusted = "distrusted"
)

// CheckpointHeader is the first line of a checkpoint file. HostsHash is the
// SHA-256 of the planned host list (one host per line) so a resume can
// reject a mismatched source list.
type CheckpointHeader struct {
	Version   int    `json:"version"`
	N         int    `json:"n"`
	Threshold int    `json:"threshold"`
	HostsHash string `json:"hostsHash"`
	// CertdataHash is the hex SHA-256 of the trust-store file (certdata) the
	// results were verified against. Results such as verify_fail depend on
	// it, so a resume refuses a checkpoint recorded with a different store.
	CertdataHash string `json:"certdataHash,omitempty"`
}

// HostResult is one completed name from a web-allowlist scan.
type HostResult struct {
	Host   string `json:"host"`
	Kind   string `json:"kind"`
	SHA256 string `json:"sha256,omitempty"`
}

// HostsHash returns the hex SHA-256 of the planned scan list.
func HostsHash(hosts []string) string {
	h := sha256.New()
	for _, host := range hosts {
		_, _ = io.WriteString(h, host)
		_, _ = io.WriteString(h, "\n")
	}
	return hex.EncodeToString(h.Sum(nil))
}

// DoneSet returns the set of hosts that already have a recorded result.
// The first record for a host wins if the file contains duplicates.
func DoneSet(results []HostResult) map[string]struct{} {
	done := make(map[string]struct{}, len(results))
	for _, r := range results {
		if r.Host == "" {
			continue
		}
		if _, ok := done[r.Host]; ok {
			continue
		}
		done[r.Host] = struct{}{}
	}
	return done
}

// Remaining returns hosts that are not in done, in the original order.
func Remaining(hosts []string, done map[string]struct{}) []string {
	if len(done) == 0 {
		return append([]string(nil), hosts...)
	}
	out := make([]string, 0, len(hosts))
	for _, h := range hosts {
		if _, ok := done[h]; ok {
			continue
		}
		out = append(out, h)
	}
	return out
}

// ApplyResults rebuilds site counts and tallies from recorded host results.
// Success results must name a fingerprint present in known; otherwise the
// certdata used on resume does not match the run that wrote the checkpoint.
func ApplyResults(results []HostResult, known map[string]*Root) (counts *Counts, success, dialFail, verifyFail, distrusted int, err error) {
	counts = NewCounts()
	for i, r := range results {
		switch r.Kind {
		case KindSuccess:
			if r.SHA256 == "" {
				return nil, 0, 0, 0, 0, fmt.Errorf("checkpoint result %d (%s): success is missing sha256", i, r.Host)
			}
			root, ok := known[r.SHA256]
			if !ok || root == nil {
				return nil, 0, 0, 0, 0, fmt.Errorf("checkpoint result %d (%s): root %s is not in the current trust store", i, r.Host, r.SHA256)
			}
			counts.Add(root)
			success++
		case KindDialFail:
			dialFail++
		case KindVerifyFail:
			verifyFail++
		case KindDistrusted:
			distrusted++
		default:
			return nil, 0, 0, 0, 0, fmt.Errorf("checkpoint result %d (%s): unknown kind %q", i, r.Host, r.Kind)
		}
	}
	return counts, success, dialFail, verifyFail, distrusted, nil
}

// LoadCheckpoint reads a checkpoint file. A torn last line (no trailing
// newline, or invalid JSON) is ignored so a crash during append does not
// make the file unreadable.
func LoadCheckpoint(path string) (CheckpointHeader, []HostResult, error) {
	f, err := os.Open(path)
	if err != nil {
		return CheckpointHeader{}, nil, err
	}
	defer func() { _ = f.Close() }()
	return readCheckpoint(f)
}

func readCheckpoint(r io.Reader) (CheckpointHeader, []HostResult, error) {
	br := bufio.NewReader(r)
	headerLine, err := br.ReadBytes('\n')
	if err != nil && (err != io.EOF || len(headerLine) == 0) {
		if err == io.EOF {
			return CheckpointHeader{}, nil, fmt.Errorf("checkpoint: empty file")
		}
		return CheckpointHeader{}, nil, err
	}
	var hdr CheckpointHeader
	if err := json.Unmarshal(trimNL(headerLine), &hdr); err != nil {
		return CheckpointHeader{}, nil, fmt.Errorf("checkpoint header: %w", err)
	}
	if hdr.Version != CheckpointVersion {
		return CheckpointHeader{}, nil, fmt.Errorf("checkpoint: unsupported version %d", hdr.Version)
	}
	if hdr.N < 0 {
		return CheckpointHeader{}, nil, fmt.Errorf("checkpoint: invalid n %d", hdr.N)
	}
	var results []HostResult
	for {
		line, err := br.ReadBytes('\n')
		if len(line) > 0 {
			complete := len(line) > 0 && line[len(line)-1] == '\n'
			if !complete && err == io.EOF {
				// Torn last line from a crash during write: drop it.
				break
			}
			var rec HostResult
			if jerr := json.Unmarshal(trimNL(line), &rec); jerr != nil {
				if err == io.EOF && !complete {
					break
				}
				return CheckpointHeader{}, nil, fmt.Errorf("checkpoint result: %w", jerr)
			}
			if rec.Host == "" || rec.Kind == "" {
				return CheckpointHeader{}, nil, fmt.Errorf("checkpoint result: missing host or kind")
			}
			results = append(results, rec)
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return CheckpointHeader{}, nil, err
		}
	}
	return hdr, results, nil
}

func trimNL(b []byte) []byte {
	return []byte(strings.TrimRight(string(b), "\r\n"))
}

// CheckpointFile is an append-only checkpoint on disk.
type CheckpointFile struct {
	path string
	f    *os.File
}

// CreateCheckpoint creates a new checkpoint file. It fails if path already
// exists, so a completed or interrupted run is not overwritten by accident.
func CreateCheckpoint(path string, hdr CheckpointHeader) (*CheckpointFile, error) {
	if hdr.Version == 0 {
		hdr.Version = CheckpointVersion
	}
	if hdr.Version != CheckpointVersion {
		return nil, fmt.Errorf("checkpoint: unsupported version %d", hdr.Version)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	cf := &CheckpointFile{path: path, f: f}
	if err := cf.writeJSONLine(hdr); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return nil, err
	}
	return cf, nil
}

// OpenCheckpoint reads path and opens it for append, truncating a torn last
// line if needed.
func OpenCheckpoint(path string) (*CheckpointFile, CheckpointHeader, []HostResult, error) {
	hdr, results, err := LoadCheckpoint(path)
	if err != nil {
		return nil, CheckpointHeader{}, nil, err
	}
	f, err := os.OpenFile(path, os.O_RDWR, 0o600)
	if err != nil {
		return nil, CheckpointHeader{}, nil, err
	}
	if err := truncateTornLine(f); err != nil {
		_ = f.Close()
		return nil, CheckpointHeader{}, nil, err
	}
	if _, err := f.Seek(0, io.SeekEnd); err != nil {
		_ = f.Close()
		return nil, CheckpointHeader{}, nil, err
	}
	return &CheckpointFile{path: path, f: f}, hdr, results, nil
}

func truncateTornLine(f *os.File) error {
	st, err := f.Stat()
	if err != nil {
		return err
	}
	size := st.Size()
	if size == 0 {
		return fmt.Errorf("checkpoint: empty file")
	}
	buf := make([]byte, 1)
	if _, err := f.ReadAt(buf, size-1); err != nil {
		return err
	}
	if buf[0] == '\n' {
		return nil
	}
	end := size - 1
	for end > 0 {
		if _, err := f.ReadAt(buf, end-1); err != nil {
			return err
		}
		if buf[0] == '\n' {
			break
		}
		end--
	}
	return f.Truncate(end)
}

// Append writes results as JSON lines and flushes them to stable storage.
func (c *CheckpointFile) Append(results []HostResult) error {
	if c == nil || c.f == nil {
		return fmt.Errorf("checkpoint: not open")
	}
	for _, r := range results {
		if err := c.writeJSONLine(r); err != nil {
			return err
		}
	}
	return nil
}

// Close closes the underlying file.
func (c *CheckpointFile) Close() error {
	if c == nil || c.f == nil {
		return nil
	}
	err := c.f.Close()
	c.f = nil
	return err
}

// Path returns the checkpoint file path.
func (c *CheckpointFile) Path() string {
	if c == nil {
		return ""
	}
	return c.path
}

func (c *CheckpointFile) writeJSONLine(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if _, err := c.f.Write(append(b, '\n')); err != nil {
		return err
	}
	return c.f.Sync()
}

func ShortHash(h string) string {
	if h == "" {
		return "(none)"
	}
	if len(h) > 12 {
		return h[:12]
	}
	return h
}

// FileSHA256 returns the hex SHA-256 of the file at path.
func FileSHA256(path string) (string, error) {
	bs, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", sha256.Sum256(bs)), nil
}

// maxSymlinkTraversals bounds the total number of symlinks followed while
// resolving one path, across all branches, so a link loop or a chain of
// sibling links ends in an error instead of running for a long time.
const maxSymlinkTraversals = 40

// resolvedPath returns an absolute path with symlinks resolved, including a
// dangling symlink, whose target is resolved through its parent directories.
// Components are resolved in filesystem order, so "link/.." is the parent of
// the link's target, not the parent of the link. Components that do not
// exist yet are kept as they are, so a checkpoint that has not been created
// can still be compared with the output path.
func resolvedPath(path string) (string, error) {
	traversals := 0
	return resolvePath(path, &traversals)
}

// resolvePath resolves path. traversals counts the symlinks followed so far
// in the whole resolution and is shared by every recursive call.
func resolvePath(path string, traversals *int) (string, error) {
	abs, err := absNoClean(path)
	if err != nil {
		return "", err
	}
	// Windows DOS paths normalize ".." before following reparse points, so
	// clean lexically first there. POSIX keeps filesystem order.
	abs = cleanDotDotForOS(abs)
	root, rest := splitVolumeRoot(abs)
	prefix := root
	comps := splitComponents(rest)
	for i, comp := range comps {
		switch comp {
		case ".":
			continue
		case "..":
			prefix = parentDir(prefix)
			continue
		}
		next := joinElem(prefix, comp)
		fi, err := os.Lstat(next)
		if err != nil {
			if os.IsNotExist(err) {
				// Nothing from here on exists, so no later component can
				// be a symlink and the rest can be applied lexically.
				return applyLexical(prefix, comps[i:]), nil
			}
			return "", err
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			*traversals++
			if *traversals > maxSymlinkTraversals {
				return "", fmt.Errorf("too many symlinks resolving %s", path)
			}
			target, err := os.Readlink(next)
			if err != nil {
				return "", err
			}
			target, err = symlinkTargetPath(prefix, target)
			if err != nil {
				return "", err
			}
			prefix, err = resolvePath(target, traversals)
			if err != nil {
				return "", err
			}
			continue
		}
		prefix = canonicalExistingPath(next)
	}
	return prefix, nil
}

// absNoClean makes path absolute without calling Clean, so that ".."
// components survive until the walk can apply them after any symlinks.
func absNoClean(path string) (string, error) {
	if path == "" {
		path = "."
	}
	if filepath.IsAbs(path) {
		return path, nil
	}
	wd, err := os.Getwd()
	if err != nil {
		return "", err
	}
	vol := filepath.VolumeName(path)
	if vol != "" {
		// Windows drive-relative path such as "D:foo": relative to that
		// drive's own current directory.
		base, err := driveCurrentDir(vol)
		if err != nil {
			return "", err
		}
		return joinElem(base, path[len(vol):]), nil
	}
	if os.IsPathSeparator(path[0]) {
		// Windows path rooted on the current drive, such as "\foo".
		return joinElem(filepath.VolumeName(wd)+string(filepath.Separator), path), nil
	}
	return joinElem(wd, path), nil
}

// splitVolumeRoot splits an absolute path into its root (volume name plus
// separator, such as "/", "C:\" or "\\host\share\") and the remainder.
func splitVolumeRoot(abs string) (root, rest string) {
	vol := filepath.VolumeName(abs)
	rest = trimLeadingSeps(abs[len(vol):])
	return vol + string(filepath.Separator), rest
}

func splitComponents(rest string) []string {
	var comps []string
	start := 0
	for i := 0; i <= len(rest); i++ {
		if i == len(rest) || os.IsPathSeparator(rest[i]) {
			if i > start {
				comps = append(comps, rest[start:i])
			}
			start = i + 1
		}
	}
	return comps
}

func trimLeadingSeps(s string) string {
	for len(s) > 0 && os.IsPathSeparator(s[0]) {
		s = s[1:]
	}
	return s
}

func joinElem(prefix, comp string) string {
	comp = trimLeadingSeps(comp)
	if comp == "" {
		return prefix
	}
	if prefix == "" || os.IsPathSeparator(prefix[len(prefix)-1]) {
		return prefix + comp
	}
	return prefix + string(filepath.Separator) + comp
}

// parentDir returns the parent of a resolved prefix, stopping at the root.
func parentDir(prefix string) string {
	root, rest := splitVolumeRoot(prefix)
	if rest == "" {
		return root
	}
	i := len(rest) - 1
	for i >= 0 && !os.IsPathSeparator(rest[i]) {
		i--
	}
	if i < 0 {
		return root
	}
	return root + rest[:i]
}

func applyLexical(prefix string, comps []string) string {
	for _, comp := range comps {
		switch comp {
		case ".":
		case "..":
			prefix = parentDir(prefix)
		default:
			prefix = joinElem(prefix, comp)
		}
	}
	return prefix
}

// symlinkTargetPath makes a symlink target absolute relative to dir, the
// resolved directory that holds the link, without cleaning "..".
func symlinkTargetPath(dir, target string) (string, error) {
	if filepath.IsAbs(target) {
		return target, nil
	}
	vol := filepath.VolumeName(target)
	rest := target[len(vol):]
	rooted := len(rest) > 0 && os.IsPathSeparator(rest[0])
	switch {
	case rooted:
		// Windows path rooted on a drive, such as "\foo": use the drive
		// of the target, or of the link when the target names none.
		if vol == "" {
			vol = filepath.VolumeName(dir)
		}
		return joinElem(vol+string(filepath.Separator), rest), nil
	case vol != "":
		// Windows drive-relative symlink target such as "D:foo": relative
		// to that drive's own current directory, not to the link.
		base, err := driveCurrentDir(vol)
		if err != nil {
			return "", err
		}
		return joinElem(base, rest), nil
	}
	return joinElem(dir, target), nil
}

// SameFilePath reports whether a and b name the same file, either because
// both exist and are the same inode (hard links, symlinks) or because their
// resolved absolute paths are equal (including when neither exists yet).
func SameFilePath(a, b string) (bool, error) {
	if a == "" || b == "" {
		return false, nil
	}
	ai, aerr := os.Stat(a)
	bi, berr := os.Stat(b)
	if aerr == nil && berr == nil && os.SameFile(ai, bi) {
		return true, nil
	}
	ra, err := resolvedPath(a)
	if err != nil {
		return false, err
	}
	rb, err := resolvedPath(b)
	if err != nil {
		return false, err
	}
	return sameResolvedPath(ra, rb), nil
}
