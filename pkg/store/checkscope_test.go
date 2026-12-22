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

import "testing"

// Ending a nested allowlist check restores the outer check scope, so the
// outer goroutine still plans as a dry run and still sees its own stats.
func TestBeginAllowlistCheck__nestedScopeRestoresOuter(t *testing.T) {
	prevDryRun := DryRun()
	SetDryRun(false)
	t.Cleanup(func() { SetDryRun(false); SetDryRun(prevDryRun) })

	outer := BeginAllowlistCheck()
	ResetAllowlistStats()
	recordAllowlistStats(2, 1, nil, 0, nil)
	if !DryRun() {
		t.Fatal("outer check scope: DryRun() = false, want true")
	}

	inner := BeginAllowlistCheck()
	if !DryRun() {
		t.Error("inner check scope: DryRun() = false, want true")
	}
	if _, ok := LastAllowlistStats(); ok {
		t.Error("inner check scope sees the outer stats")
	}
	inner()

	if !DryRun() {
		t.Error("after inner cleanup: DryRun() = false, want true while the outer scope is open")
	}
	stats, ok := LastAllowlistStats()
	if !ok || stats.Kept != 2 || stats.Removed != 1 {
		t.Errorf("after inner cleanup: stats = %+v (ok=%v), want kept 2 removed 1", stats, ok)
	}

	outer()
	if DryRun() {
		t.Error("after outer cleanup: DryRun() = true, want false")
	}
}
