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
	"testing"

	"github.com/adamdecaf/trustprune/pkg/file"
)

// Turning privilege escalation off for a test and restoring the snapshot
// afterwards leaves the privilege settings exactly as they were, even when
// TRUSTPRUNE_NONINTERACTIVE is set and non-interactive mode was off before.
func TestPrivilegeStateRestore__keepsEarlierState(t *testing.T) {
	orig := file.SavePrivilegeState()
	t.Cleanup(func() { file.RestorePrivilegeState(orig) })

	for _, env := range []string{"", "1"} {
		t.Run("env="+env, func(t *testing.T) {
			t.Setenv(file.NonInteractiveEnv, env)
			file.RestorePrivilegeState(file.PrivilegeState{})
			file.SetPrivilegePath("/previous/store")
			before := file.SavePrivilegeState()

			// What the Java second-run test does.
			prev := file.SavePrivilegeState()
			file.SetPrivilegeMode(false, true, "allowlist")
			if !file.NoEscalate() {
				t.Fatal("escalation was not turned off")
			}
			file.RestorePrivilegeState(prev)

			if after := file.SavePrivilegeState(); after != before {
				t.Errorf("state after cleanup = %+v, want %+v", after, before)
			}
			if file.NonInteractive() {
				t.Error("non-interactive mode changed")
			}
		})
	}
}
