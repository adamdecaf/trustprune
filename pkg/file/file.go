// Copyright 2018 Adam Shannon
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

package file

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"unicode/utf8"
)

const (
	TempFilePermissions = 0600 // rw for owner only
	TempDirPermissions  = 0700 | os.ModeDir
)

var (
	windowsExecutableSuffixes = []string{".exe", ".cmd", ".bat"}
)

// Exists returns true if the give path represents a file or directory
func Exists(path string) bool {
	path, err := filepath.Abs(strings.TrimSpace(path))
	if err != nil {
		return false
	}

	_, err = os.Stat(path)
	return err == nil
}

// IsExecutable checks if a given path exists, is a file, not a symlink, and has
// its owner's executable bit set
func IsExecutable(path string) bool {
	s, err := os.Stat(path)
	if err != nil {
		return false
	}
	if runtime.GOOS == "windows" {
		name := filepath.Base(s.Name())
		for i := range windowsExecutableSuffixes {
			if strings.HasSuffix(name, windowsExecutableSuffixes[i]) {
				return true
			}
		}
		return false
	}
	return s.Mode()&0100 == 0100
}

// MirrorDir will take a `src` directory and mirror it exactly under `dst` location.
// If no errors occur during the mirroring `nil` is returned, otherwise an non-nil error
// Adapted From: https://gist.github.com/r0l1/92462b38df26839a3ca324697c8cba04
// - Symlinks are copied
func MirrorDir(src, dst string) error {
	src = filepath.Clean(src)
	dst = filepath.Clean(dst)

	// Exit early if `src` isn't a directory
	s, err := os.Stat(src)
	if err != nil {
		return err
	}
	if !s.IsDir() {
		return fmt.Errorf("%s is not a directory", src)
	}

	// Make `dst`
	_, err = os.Stat(dst)
	if err != nil && !os.IsNotExist(err) {
		return err // some fs error occurred
	}
	err = os.MkdirAll(dst, s.Mode()) // create `dst` with `src` perms
	if err != nil {
		return err
	}

	// copy files, symlinks, and dirs
	items, err := os.ReadDir(src)
	if err != nil {
		return err
	}
	for _, item := range items {
		s := filepath.Join(src, item.Name())
		d := filepath.Join(dst, item.Name())

		if item.IsDir() {
			err = MirrorDir(s, d)
			if err != nil {
				return err
			}
			continue
		}

		// Create the symlink by reading the path pointed to in `src`
		// https://stackoverflow.com/questions/18062026/resolve-symlinks-in-go/18062079
		if item.Type()&os.ModeSymlink != 0 {
			var final string
			final, err = os.Readlink(s)
			if err != nil && !os.IsNotExist(err) {
				return err
			}
			err = os.Symlink(final, d)
			if err != nil {
				return err
			}
		} else {
			err = CopyFile(s, d)
			if err != nil {
				return err
			}
		}
	}

	return nil
}

// CopyFile duplicates the contents of `src` and writes it to a file at `dst` with the same permissions
// The parent dirs of `dst` are assumed to exist.
// Adapted From: https://gist.github.com/r0l1/92462b38df26839a3ca324697c8cba04
func CopyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()

	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer func() { _ = out.Close() }()

	// contents
	_, err = io.Copy(out, in)
	if err != nil {
		return err
	}
	err = out.Sync()
	if err != nil {
		return err
	}

	// perms
	s, err := os.Stat(src)
	if err != nil {
		return err
	}
	err = os.Chmod(dst, s.Mode())
	if err != nil {
		return err
	}

	return nil
}

// SudoCopyFile attempts to copy a file (and wraps CopyFile), but if required will escalate to
// higher permissions in order to copy a file.
func SudoCopyFile(src, dst string) error {
	// Clean both paths
	src = filepath.Clean(src)
	dst = filepath.Clean(dst)

	// quit if the paths look weird, or src doesn't exist
	ssrc, err := os.Stat(src)
	if err != nil {
		return err
	}
	if ssrc.Size() == 0 {
		return fmt.Errorf("%q appears to be an empty file", src)
	}
	// Paths of just / or C:\
	// Clean(p) returns '.' if p is blank
	if utf8.RuneCountInString(src) <= 3 || utf8.RuneCountInString(dst) <= 3 {
		return fmt.Errorf("either src=%q and dst=%q doesn't seem like a valid path", src, dst)
	}

	// Drop down to platform specific file copy (with elevated permissions)
	return execCopy(src, dst)
}

// Privilege settings for unattended runs (issue #631). They are set once per
// run from the global flags and the environment.
var (
	nonInteractive bool
	noEscalate     bool
	privilegeCmd   string
	privilegePath  string
)

// NonInteractiveEnv turns on non-interactive mode when it is 1, true or yes.
const NonInteractiveEnv = "TRUSTPRUNE_NONINTERACTIVE"

// SetPrivilegeMode records --non-interactive (or the environment variable) and
// --no-escalate for this run. command is the subcommand name used in errors.
func SetPrivilegeMode(nonInteractiveFlag, noEscalateFlag bool, command string) {
	nonInteractive = nonInteractiveFlag || envTrue(os.Getenv(NonInteractiveEnv))
	noEscalate = noEscalateFlag
	privilegeCmd = command
	privilegePath = ""
}

// PrivilegeState is a snapshot of the privilege settings, for tests that
// change them and restore them exactly afterwards.
type PrivilegeState struct {
	nonInteractive bool
	noEscalate     bool
	cmd            string
	path           string
}

// SavePrivilegeState returns the current privilege settings.
func SavePrivilegeState() PrivilegeState {
	return PrivilegeState{nonInteractive, noEscalate, privilegeCmd, privilegePath}
}

// RestorePrivilegeState sets the privilege settings back to a snapshot from
// SavePrivilegeState, without reading the environment again.
func RestorePrivilegeState(s PrivilegeState) {
	nonInteractive, noEscalate, privilegeCmd, privilegePath = s.nonInteractive, s.noEscalate, s.cmd, s.path
}

// SetPrivilegePath records the store path named in privilege errors.
func SetPrivilegePath(path string) { privilegePath = path }

func envTrue(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes":
		return true
	}
	return false
}

// NonInteractive reports whether privilege escalation must not prompt.
func NonInteractive() bool { return nonInteractive }

// NoEscalate reports whether privilege escalation is disabled.
func NoEscalate() bool { return noEscalate }

// privilegeTarget names the command and the store path for an error.
func privilegeTarget(fallback string) string {
	cmd := privilegeCmd
	if cmd == "" {
		cmd = "trustprune"
	}
	path := privilegePath
	if path == "" {
		path = fallback
	}
	return fmt.Sprintf("%s: %s", cmd, path)
}

// SudoCommand returns a command that runs args as root through sudo, for the
// callers that invoke sudo directly (macOS keychain, Darwin ssl restore).
// In non-interactive mode sudo gets -n so it fails instead of prompting, and
// its stdin is not a terminal. With --no-escalate args run directly, without
// sudo. Default behavior is unchanged.
func SudoCommand(args ...string) (*exec.Cmd, error) {
	if len(args) == 0 {
		return nil, fmt.Errorf("SudoCommand: empty argv")
	}
	if noEscalate {
		// Run directly; see ElevatedCommand.
		return exec.Command(args[0], args[1:]...), nil //nolint:gosec // G204: same fixed argv the callers passed to sudo before
	}
	if nonInteractive {
		cmd := exec.Command("sudo", append([]string{"-n"}, args...)...) //nolint:gosec // G204: argv comes from internal callers, as before
		cmd.Stdin = nil
		return cmd, nil
	}
	return exec.Command("sudo", args...), nil //nolint:gosec // G204: argv comes from internal callers, as before
}

// PrivilegeTarget names the running command and the store path, for the
// one-line errors of unattended runs. fallback is used when no store path
// was recorded.
func PrivilegeTarget(fallback string) string { return privilegeTarget(fallback) }

// Unattended reports whether this run is non-interactive or refuses
// escalation (--non-interactive, TRUSTPRUNE_NONINTERACTIVE, --no-escalate).
func Unattended() bool { return nonInteractive || noEscalate }

// PrivilegeFailure explains, in one line, why a privileged step failed in an
// unattended run. ranSudo is false when the step ran directly: as root, or
// under --no-escalate. detail is the step's own output, collapsed to one line.
// The password explanation is used only when sudo's own refusal appears in
// detail; a command that ran under sudo and failed gets neutral wording. The
// original error is included as text, not wrapped: a wrapped *exec.ExitError
// satisfies cli.ExitCoder, which would change the CLI's exit code and drop the
// ERROR: prefix.
func PrivilegeFailure(target string, ranSudo bool, err error, detail string) error {
	d := strings.Join(strings.Fields(detail), " ")
	suffix := ""
	if d != "" {
		suffix = ": " + d
	}
	switch {
	case !ranSudo && noEscalate && os.Getuid() != 0:
		return fmt.Errorf("%s: the privileged step failed and --no-escalate is set, so sudo was not tried: %v%s", target, err, suffix) //nolint:errorlint // %v on purpose: a wrapped *exec.ExitError satisfies cli.ExitCoder
	case ranSudo && SudoRefused(detail):
		return fmt.Errorf("%s: need root; sudo could not run without a password: %v%s", target, err, suffix) //nolint:errorlint // %v on purpose: a wrapped *exec.ExitError satisfies cli.ExitCoder
	default:
		return fmt.Errorf("%s: the privileged step failed: %v%s", target, err, suffix) //nolint:errorlint // %v on purpose: a wrapped *exec.ExitError satisfies cli.ExitCoder
	}
}

// SudoRefused reports whether sudo itself refused to run, rather than the
// command it was asked to run failing. Only a line that sudo wrote counts: it
// starts with "sudo: " and contains one of the refusal texts. Output of the
// refreshed command, or a message such as "no new privileges", does not count.
func SudoRefused(detail string) bool {
	for _, line := range strings.Split(detail, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "sudo: ") {
			continue
		}
		for _, m := range []string{"a password is required", "a terminal is required", "no tty present"} {
			if strings.Contains(line, m) {
				return true
			}
		}
	}
	return false
}
