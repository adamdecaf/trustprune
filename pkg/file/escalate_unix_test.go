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

//go:build darwin || linux || freebsd
// +build darwin linux freebsd

package file

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func withElevateHooks(t *testing.T, getuid func() int, lookPath func(string) (string, error)) {
	t.Helper()
	origUID, origLook, origCmd := elevateGetuid, elevateLookPath, elevateCommand
	t.Cleanup(func() {
		elevateGetuid = origUID
		elevateLookPath = origLook
		elevateCommand = origCmd
	})
	elevateGetuid = getuid
	elevateLookPath = lookPath
	// Keep elevateCommand as exec.Command so Path/Args are real; we only
	// inspect the returned Cmd without running it.
}

func TestElevatedCommand_rootRunsDirect(t *testing.T) {
	withElevateHooks(t, func() int { return 0 }, func(name string) (string, error) {
		if name == "/usr/sbin/update-ca-certificates" {
			return name, nil
		}
		t.Fatalf("unexpected LookPath(%q)", name)
		return "", errors.New("unused")
	})
	cmd, err := ElevatedCommand("/usr/sbin/update-ca-certificates")
	if err != nil {
		t.Fatal(err)
	}
	if len(cmd.Args) != 1 || cmd.Args[0] != "/usr/sbin/update-ca-certificates" {
		t.Fatalf("args=%v", cmd.Args)
	}
}

func TestElevatedCommand_prefersSudo(t *testing.T) {
	withElevateHooks(t, func() int { return 1000 }, func(name string) (string, error) {
		switch name {
		case "sudo":
			return "/usr/bin/sudo", nil
		case "/bin/true", "true":
			return "/bin/true", nil
		default:
			return "", exec.ErrNotFound
		}
	})
	cmd, err := ElevatedCommand("/bin/true", "a")
	if err != nil {
		t.Fatal(err)
	}
	if cmd.Args[0] != "/usr/bin/sudo" || cmd.Args[1] != "/bin/true" || cmd.Args[2] != "a" {
		t.Fatalf("args=%v", cmd.Args)
	}
}

func TestElevatedCommand_fallsBackToSu(t *testing.T) {
	withElevateHooks(t, func() int { return 1000 }, func(name string) (string, error) {
		switch name {
		case "su":
			return "/bin/su", nil
		default:
			return "", exec.ErrNotFound
		}
	})
	cmd, err := ElevatedCommand("true", "x y")
	if err != nil {
		t.Fatal(err)
	}
	// su root -c '<quoted argv>' ( -c after login → shell, not FreeBSD class)
	if len(cmd.Args) != 4 || cmd.Args[0] != "/bin/su" || cmd.Args[1] != "root" || cmd.Args[2] != "-c" {
		t.Fatalf("args=%v", cmd.Args)
	}
	// bare "true" resolves under trustedBinDirs, not caller PATH
	if !strings.Contains(cmd.Args[3], "/true") || !strings.Contains(cmd.Args[3], `'x y'`) {
		t.Fatalf("su payload=%q", cmd.Args[3])
	}
	if strings.HasPrefix(strings.Trim(cmd.Args[3], "'"), "true") {
		t.Fatalf("expected trusted abs path in payload %q", cmd.Args[3])
	}
}

func TestElevatedCommand_sudoKeepsBareName(t *testing.T) {
	withElevateHooks(t, func() int { return 1000 }, func(name string) (string, error) {
		switch name {
		case "sudo":
			return "/usr/bin/sudo", nil
		case "cp":
			t.Fatalf("sudo path must not LookPath bare %q", name)
			return "", exec.ErrNotFound
		default:
			return "", exec.ErrNotFound
		}
	})
	cmd, err := ElevatedCommand("cp", "/tmp/a", "/tmp/b")
	if err != nil {
		t.Fatal(err)
	}
	if cmd.Args[0] != "/usr/bin/sudo" || cmd.Args[1] != "cp" || cmd.Args[2] != "/tmp/a" || cmd.Args[3] != "/tmp/b" {
		t.Fatalf("args=%v", cmd.Args)
	}
}

func TestElevatedCommand_suExecutesPayload(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "ran")
	payload := filepath.Join(dir, "payload.sh")
	if err := os.WriteFile(payload, []byte("#!/bin/sh\n echo ok > '"+marker+"'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	suPath := filepath.Join(dir, "su")
	// Emulate FreeBSD/Darwin/Linux post-login args: su root -c '<cmd>'
	suScript := "#!/bin/sh\n" +
		"if [ \"$1\" != \"root\" ] || [ \"$2\" != \"-c\" ] || [ -z \"$3\" ]; then\n" +
		"\techo \"bad su args: $*\" >&2\n" +
		"\texit 2\n" +
		"fi\n" +
		"exec /bin/sh -c \"$3\"\n"
	if err := os.WriteFile(suPath, []byte(suScript), 0o755); err != nil {
		t.Fatal(err)
	}
	withElevateHooks(t, func() int { return 1000 }, func(name string) (string, error) {
		switch name {
		case "su":
			return suPath, nil
		default:
			return "", exec.ErrNotFound
		}
	})
	cmd, err := ElevatedCommand(payload)
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("run: %v out=%s", err, out)
	}
	b, err := os.ReadFile(marker)
	if err != nil || strings.TrimSpace(string(b)) != "ok" {
		t.Fatalf("marker=%q err=%v", b, err)
	}
}

func TestElevatedCommand_neitherTool(t *testing.T) {
	withElevateHooks(t, func() int { return 1000 }, func(string) (string, error) {
		return "", exec.ErrNotFound
	})
	_, err := ElevatedCommand("/bin/true")
	if err == nil || !strings.Contains(err.Error(), "sudo and su not found") {
		t.Fatalf("err=%v", err)
	}
}

func TestElevatedCommand_empty(t *testing.T) {
	_, err := ElevatedCommand()
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestPosixJoin(t *testing.T) {
	got := posixJoin([]string{"/bin/echo", "a'b", "c"})
	want := `'/bin/echo' 'a'"'"'b' 'c'`
	if got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}

func withPrivilegeMode(t *testing.T, nonInt, noEsc bool) {
	t.Helper()
	oldN, oldE, oldC, oldP := nonInteractive, noEscalate, privilegeCmd, privilegePath
	t.Cleanup(func() {
		nonInteractive, noEscalate, privilegeCmd, privilegePath = oldN, oldE, oldC, oldP
	})
	nonInteractive, noEscalate = nonInt, noEsc
	privilegeCmd, privilegePath = "allowlist", "/etc/ssl/certs/ca-certificates.crt"
}

func lookSudoOrSu(name string) (string, error) {
	switch name {
	case "sudo":
		return "/usr/bin/sudo", nil
	case "su":
		return "/usr/bin/su", nil
	}
	return "", errors.New("not found")
}

func TestElevatedCommandNonInteractiveUsesSudoDashN(t *testing.T) {
	withElevateHooks(t, func() int { return 1000 }, lookSudoOrSu)
	withPrivilegeMode(t, true, false)
	cmd, err := ElevatedCommand("/usr/sbin/update-ca-certificates")
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(cmd.Args, " "); got != "/usr/bin/sudo -n /usr/sbin/update-ca-certificates" {
		t.Fatalf("args = %q", got)
	}
}

func TestElevatedCommandNonInteractiveRefusesSu(t *testing.T) {
	withElevateHooks(t, func() int { return 1000 }, func(name string) (string, error) {
		if name == "su" {
			return "/usr/bin/su", nil
		}
		return "", errors.New("not found")
	})
	withPrivilegeMode(t, true, false)
	_, err := ElevatedCommand("/usr/sbin/update-ca-certificates")
	if err == nil || !strings.Contains(err.Error(), "allowlist: /etc/ssl/certs/ca-certificates.crt") {
		t.Fatalf("err = %v, want an error naming the command and path", err)
	}
}

func TestElevatedCommandNoEscalateRunsDirect(t *testing.T) {
	withElevateHooks(t, func() int { return 1000 }, lookSudoOrSu)
	withPrivilegeMode(t, false, true)
	cmd, err := ElevatedCommand("/usr/sbin/update-ca-certificates")
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(cmd.Args, " "); got != "/usr/sbin/update-ca-certificates" {
		t.Fatalf("args = %q", got)
	}
}

func TestElevatedCommandRootUnchangedByModes(t *testing.T) {
	withElevateHooks(t, func() int { return 0 }, lookSudoOrSu)
	withPrivilegeMode(t, true, true)
	cmd, err := ElevatedCommand("/usr/sbin/update-ca-certificates")
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(cmd.Args, " "); got != "/usr/sbin/update-ca-certificates" {
		t.Fatalf("args = %q", got)
	}
}

func TestSetPrivilegeModeEnv(t *testing.T) {
	withPrivilegeMode(t, false, false)
	for _, v := range []string{"1", "true", "YES"} {
		t.Setenv(NonInteractiveEnv, v)
		SetPrivilegeMode(false, false, "restore")
		if !NonInteractive() {
			t.Errorf("%s=%q should enable non-interactive mode", NonInteractiveEnv, v)
		}
	}
	for _, v := range []string{"", "0", "false"} {
		t.Setenv(NonInteractiveEnv, v)
		SetPrivilegeMode(false, false, "restore")
		if NonInteractive() {
			t.Errorf("%s=%q should not enable non-interactive mode", NonInteractiveEnv, v)
		}
	}
	SetPrivilegeMode(true, true, "add")
	if !NonInteractive() || !NoEscalate() {
		t.Fatal("flags should enable both modes")
	}
}

// TestElevatedCommandNonInteractiveFakeSudo runs a fake sudo that blocks for
// 30 seconds unless it is given -n, the way sudo waits for a password. In
// non-interactive mode the command must fail at once.
func TestElevatedCommandNonInteractiveFakeSudo(t *testing.T) {
	dir := t.TempDir()
	script := "#!/bin/sh\nfor a in \"$@\"; do\n  if [ \"$a\" = \"-n\" ]; then echo 'sudo: a password is required' >&2; exit 1; fi\ndone\nsleep 30\n"
	fake := filepath.Join(dir, "sudo")
	if err := os.WriteFile(fake, []byte(script), 0o755); err != nil { //nolint:gosec // G306: the fake sudo must be executable
		t.Fatal(err)
	}
	withElevateHooks(t, func() int { return 1000 }, func(name string) (string, error) {
		if name == "sudo" {
			return fake, nil
		}
		return "", errors.New("not found")
	})
	withPrivilegeMode(t, true, false)
	cmd, err := ElevatedCommand("/usr/sbin/update-ca-certificates")
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if err := cmd.Run(); err == nil {
		t.Fatal("fake sudo without cached credentials should fail")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("sudo took %s, want under 2s", elapsed)
	}
}

func TestPrivilegeFailureWordingAndCauseText(t *testing.T) {
	cause := errors.New("exit status 1")
	withPrivilegeMode(t, true, false)
	got := PrivilegeFailure("add: /etc/ssl", true, cause, "sudo: a password is required")
	if !strings.Contains(got.Error(), "could not run without a password") {
		t.Errorf("confirmed refusal: %q", got)
	}
	got = PrivilegeFailure("add: /etc/ssl", true, cause, "update failed\nsecond line")
	if strings.Contains(got.Error(), "password") || !strings.Contains(got.Error(), "update failed second line") {
		t.Errorf("command failure after sudo: %q", got)
	}
	// The cause is kept as text only, so the CLI still exits 1 with ERROR:.
	if errors.Is(got, cause) {
		t.Errorf("cause should not be unwrappable: %q", got)
	}
	if !strings.Contains(got.Error(), "exit status 1") {
		t.Errorf("cause text missing: %q", got)
	}
	withPrivilegeMode(t, true, true)
	if os.Getuid() != 0 {
		got = PrivilegeFailure("add: /etc/ssl", false, cause, "")
		if !strings.Contains(got.Error(), "--no-escalate is set") {
			t.Errorf("no-escalate: %q", got)
		}
	}
}

func TestPrivilegeCopyErrorNoEscalateWins(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root does not escalate")
	}
	withPrivilegeMode(t, true, true)
	got := privilegeCopyError("/etc/ssl/cert.pem", errors.New("exit status 1"), "cp: permission denied")
	if !strings.Contains(got.Error(), "--no-escalate is set, so sudo was not tried") || strings.Contains(got.Error(), "password") {
		t.Errorf("combined modes: %q", got)
	}
}

func TestSudoRefusedMarkers(t *testing.T) {
	for _, d := range []string{"sudo: a password is required", "sudo: a terminal is required to read the password", "sudo: no tty present and no askpass program specified"} {
		if !SudoRefused(d) {
			t.Errorf("SudoRefused(%q) = false, want true", d)
		}
	}
	for _, d := range []string{"sudo: update-ca-certificates: command not found", "sudo: /usr/sbin/x: command not found", "update-ca-certificates failed"} {
		if SudoRefused(d) {
			t.Errorf("SudoRefused(%q) = true, want false", d)
		}
	}

	cause := errors.New("exit status 127")
	withPrivilegeMode(t, true, false)
	got := PrivilegeFailure("add: /etc/ssl", true, cause, "sudo: update-ca-certificates: command not found")
	if strings.Contains(got.Error(), "password") {
		t.Errorf("command not found got password wording: %q", got)
	}
	got = PrivilegeFailure("add: /etc/ssl", true, cause, "sudo: a password is required")
	if !strings.Contains(got.Error(), "could not run without a password") {
		t.Errorf("password refusal lost its wording: %q", got)
	}
}

func TestSudoRefusedOnlySudoLines(t *testing.T) {
	cases := []struct {
		detail string
		want   bool
	}{
		{"sudo: a password is required", true},
		{"some output\n  sudo: a terminal is required to read the password\n", true},
		{"sudo: no tty present and no askpass program specified", true},
		{"sudo: no new privileges", false},
		{"sudo: update-ca-certificates: command not found", false},
		{"error: a password is required", false},
		{"refresh said a password is required", false},
	}
	for _, c := range cases {
		if got := SudoRefused(c.detail); got != c.want {
			t.Errorf("SudoRefused(%q) = %v, want %v", c.detail, got, c.want)
		}
	}
	withPrivilegeMode(t, true, false)
	cause := errors.New("exit status 1")
	for _, d := range []string{"sudo: no new privileges", "the refresh printed: a password is required"} {
		if got := PrivilegeFailure("add: /etc/ssl", true, cause, d); strings.Contains(got.Error(), "could not run without a password") {
			t.Errorf("%q got password wording: %q", d, got)
		}
	}
	if got := PrivilegeFailure("add: /etc/ssl", true, cause, "sudo: a password is required"); !strings.Contains(got.Error(), "could not run without a password") {
		t.Errorf("real refusal lost password wording: %q", got)
	}
}

func TestPrivilegeFailureChecksOriginalLines(t *testing.T) {
	withPrivilegeMode(t, true, false)
	cause := errors.New("exit status 1")
	// A sudo warning line, then refresh output that contains the phrase.
	detail := "sudo: unable to resolve host box\nrefresh: a password is required\n"
	got := PrivilegeFailure("add: /etc/ssl", true, cause, detail)
	if strings.Contains(got.Error(), "could not run without a password") {
		t.Errorf("phrase on a non-sudo line got password wording: %q", got)
	}
	if strings.Contains(got.Error(), "\n") {
		t.Errorf("display should be one line: %q", got)
	}
	got = PrivilegeFailure("add: /etc/ssl", true, cause, "sudo: a password is required\n")
	if !strings.Contains(got.Error(), "could not run without a password") {
		t.Errorf("real refusal lost password wording: %q", got)
	}
}
