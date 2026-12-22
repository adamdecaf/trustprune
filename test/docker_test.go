// Copyright 2018 Adam Shannon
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
	"testing"
)

func TestFormatScriptLine(t *testing.T) {
	got := formatScriptLine(Command("sh", "-c", `total=$(/bin/trustprune list -count); test "$total" -gt 10`))
	want := `sh -c 'total=$(/bin/trustprune list -count); test "$total" -gt 10'`
	if got != want {
		t.Fatalf("got %q want %q", got, want)
	}

	got = formatScriptLine(Command("set", "+e"))
	if got != "set +e" {
		t.Fatalf("got %q", got)
	}

	got = formatScriptLine(Command("cd", "/", "&&", "java", "Download"))
	if got != "cd / && java Download" {
		t.Fatalf("got %q", got)
	}

	if posixQuote("it's") != `'it'"'"'s'` {
		t.Fatalf("quote=%q", posixQuote("it's"))
	}

	if got := dockerTempPrefix("trustprune:alpine"); got != "trustprune-alpine" {
		t.Fatalf("temp prefix=%q", got)
	}

	// javaKeystoreByteRoundTrip resolves $JAVA_HOME layouts inside sh -c.
	got = formatScriptLine(Command("sh", "-c", `test -n "$JAVA_HOME"; if [ -f "$JAVA_HOME/lib/security/cacerts" ]; then cacerts="$JAVA_HOME/lib/security/cacerts"; fi`))
	want = `sh -c 'test -n "$JAVA_HOME"; if [ -f "$JAVA_HOME/lib/security/cacerts" ]; then cacerts="$JAVA_HOME/lib/security/cacerts"; fi'`
	if got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}

func TestDocker_basic(t *testing.T) {
	t.Parallel()

	img := Dockerfile("envs/basic")
	img.Run("date", "-u")
	img.SuccessT(t)
}

func TestDocker_hasSuffix(t *testing.T) {
	t.Parallel()

	img := Dockerfile("envs/basic/Dockerfile")
	img.Run("date", "-u")
	img.SuccessT(t)
}

func TestDocker_shouldFail(t *testing.T) {
	t.Parallel()

	img := Dockerfile("envs/basic")
	img.ShouldFail("nothing")
	img.SuccessT(t)

	img = Dockerfile("envs/basic")
	img.ShouldFail("nothing", "other")
	img.SuccessT(t)
}

func TestDocker__exitCode(t *testing.T) {
	t.Parallel()

	img := Dockerfile("envs/basic")
	img.ExitCode("0", "date")
	img.ExitCode("127", "asjdsfjsafkjas")
	img.SuccessT(t)
}
