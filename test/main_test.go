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

package test

import (
	"fmt"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestTrustprune_help(t *testing.T) {
	t.Parallel()

	usage := "Usage: trustprune <command> [flags]"
	subCmdUsage := func(name string) string {
		return fmt.Sprintf("trustprune %s ", name)
	}

	// no args: usage failure, help on stderr, exit 2
	out, err := run(t)
	if err == nil || !strings.Contains(err.Error(), "exit status 2") {
		t.Errorf("expected exit 2 with no sub-command, got err=%v output=%q", err, out)
	}
	if strings.Contains(out, "\n\n  ") {
		t.Error("expected no blank lines between SUB-COMMANDS entries")
	}
	if !strings.Contains(out, "Restore certificate trust from a backup") {
		t.Error("expected fixed restore description")
	}
	if !strings.Contains(out, usage) {
		t.Error("expected Usage() text")
	}
	if strings.Contains(out, "Usage of trustprune version") {
		t.Error("root help should not open with the version string")
	}
	if !strings.Contains(out, "  allowlist") {
		t.Error("expected allowlist in top-level SUB-COMMANDS")
	}
	if !strings.Contains(out, "  gen-allowlist") {
		t.Error("expected gen-allowlist in top-level SUB-COMMANDS")
	}
	if strings.Contains(out, "whitelist") {
		t.Error("top-level help should not list whitelist aliases")
	}
	if !strings.Contains(out, "COMMANDS") {
		t.Error("expected COMMANDS in top-level help")
	}
	if !strings.Contains(out, "APPS") {
		t.Error("expected APPS in top-level help")
	}
	if !strings.Contains(out, "DEBUGGING") {
		t.Error("expected DEBUGGING in top-level help")
	}
	if !strings.Contains(out, "TRUSTPRUNE_JAVA_STOREPASS") {
		t.Error("expected TRUSTPRUNE_JAVA_STOREPASS in top-level help")
	}
	if !strings.Contains(out, "Run 'trustprune <command> --help' for that command's flags.") {
		t.Error("expected per-command flags hint in top-level help")
	}
	if strings.Contains(out, "\nFLAGS") || strings.Contains(out, "\nOUTPUT") {
		t.Error("top-level help should not list FLAGS/OUTPUT")
	}

	// unknown command is a usage error (exit 2), not full help
	out, err = run(t, "bad-arg")
	if err == nil || !strings.Contains(err.Error(), "exit status 2") {
		t.Errorf("expected exit status 2 for unknown command, got err=%v output=%q", err, out)
	}
	if !strings.Contains(out, `ERROR: unknown command "bad-arg"`) {
		t.Errorf("expected unknown command message, got %q", out)
	}

	// unknown subcommand with help still prints usage, and exits 0
	out, err = run(t, "bad-arg", "-h")
	if err != nil {
		t.Errorf("bad-arg -h should exit 0, err=%v output=%q", err, out)
	}
	if !strings.Contains(out, usage) {
		t.Error("bad-arg -h expected Usage() text")
	}

	// no sub-command, with help flag
	helpChoices := []string{"-h", "-help", "--help"}
	for i := range helpChoices {
		out, err = run(t, helpChoices[i])
		if err != nil {
			t.Errorf("choice %q, err=%v", helpChoices[i], err)
		}
		if !strings.Contains(out, usage) {
			t.Errorf("choice %q, expected Usage()", helpChoices[i])
		}
		if strings.Contains(out, "Usage of trustprune version") {
			t.Errorf("choice %q still uses the version string as usage", helpChoices[i])
		}
	}

	out, err = run(t, "version", "--help")
	if err != nil {
		t.Errorf("version --help err=%v output=%q", err, out)
	}
	if !strings.Contains(out, "USAGE:") || !strings.Contains(out, "trustprune version") {
		t.Errorf("version --help should show trustprune version as usage, got %q", out)
	}
	if strings.Contains(out, "(Go:") {
		t.Errorf("version --help used the version string as usage, got %q", out)
	}

	// sub-command, but no args. Missing required --file is a usage error (exit 2).
	subCommands := []string{"add", "allowlist", "create"}
	for i := range subCommands {
		out, err := run(t, subCommands[i])
		if err == nil || !strings.Contains(err.Error(), "exit status 2") {
			t.Errorf("sub-command %q, expected exit 2, err=%v output=%q", subCommands[i], err, out)
		}
		if !strings.Contains(out, "ERROR: required flag --file not set") {
			t.Errorf("sub-command %q, expected required --file error, got %q", subCommands[i], out)
		}
	}

	// sub-commands, with help flag
	subCommands = []string{"add", "backup", "chain", "gen-allowlist", "list", "restore", "allowlist", "create"}
	for i := range subCommands {
		for j := range helpChoices {
			out, err := run(t, subCommands[i], helpChoices[j])
			if err != nil {
				t.Errorf("sub-command %q %s, err=%v", subCommands[i], helpChoices[j], err)
			}
			if !strings.Contains(out, subCmdUsage(subCommands[i])) {
				t.Errorf("sub-command %q, expected sub-command usage", subCommands[i])
			}
		}
	}

	out, err = run(t, "list", "-app", "nope")
	if err == nil {
		t.Error("expected list -app nope to fail")
	}
	if !strings.Contains(out, "ERROR: unknown app nope (apps:") || !strings.Contains(out, "java") {
		t.Errorf("expected ERROR: unknown app with apps list, got %q", out)
	}

	// --store with the platform OS name is a usage error (exit 2) before listing.
	out, err = run(t, "list", "-app", runtime.GOOS, "-store", filepath.Join(t.TempDir(), "nope"))
	if err == nil || !strings.Contains(err.Error(), "exit status 2") || !strings.Contains(out, "ERROR: --store with --app "+runtime.GOOS) || strings.Contains(out, "unknown app") {
		t.Errorf("list -app %s -store err=%v output=%q", runtime.GOOS, err, out)
	}
	out, _ = run(t, "list", "-h")
	if !strings.Contains(out, "-out ") {
		t.Error("expected -out documented in list help")
	}

	out, err = run(t, "list", "-h")
	if err != nil {
		t.Errorf("list -h err=%v", err)
	}
	if !strings.Contains(out, "Options: cli, web") {
		t.Errorf("list help should list UI options as cli, web; got %q", extractFlagLine(out, "Options:"))
	}
	if strings.Contains(out, "used by -format observatory") {
		t.Error("list help still limits -out to -format observatory")
	}
	if !strings.Contains(out, "every --format") {
		t.Errorf("list help should document -out for every format, got %q", out)
	}

	out, err = run(t, "whitelist")
	if err == nil || !strings.Contains(err.Error(), "exit status 2") {
		t.Errorf("expected exit status 2 for whitelist, got err=%v output=%q", err, out)
	}
	if !strings.Contains(out, `ERROR: unknown command "whitelist"`) {
		t.Errorf("expected unknown command message for whitelist, got %q", out)
	}
}

func extractFlagLine(out, flag string) string {
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, flag) {
			return strings.TrimSpace(line)
		}
	}
	return ""
}

// accepts arguments to trustprune and then returns the
// stdout/stderr response and error (or nil on success)
func run(t *testing.T, args ...string) (string, error) {
	t.Helper()

	cmd := Trustprune(args...)
	return cmd.String(), cmd.Err()
}

func TestTrustprune_genAllowlistNoFlags(t *testing.T) {
	out, err := run(t, "gen-allowlist")
	if err == nil || !strings.Contains(err.Error(), "exit status 2") {
		t.Fatalf("expected exit status 2, got err=%v output=%q", err, out)
	}
	if !strings.Contains(out, "ERROR: required flag --out not set") {
		t.Errorf("expected --out error, got %q", out)
	}
	if strings.Contains(out, "Usage: trustprune gen-allowlist") {
		t.Errorf("expected no usage text, got %q", out)
	}
}
