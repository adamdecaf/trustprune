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
	"bytes"
	"runtime"
	"strconv"
	"sync"
)

// checkScope is the state of one allowlist check. It belongs to the goroutine
// that started the check, so a check never changes the process-wide dry-run
// flag or the stats another call reads.
type checkScope struct {
	stats *AllowlistStats
}

var (
	checkScopesMu sync.Mutex
	checkScopes   = map[uint64]*checkScope{}
)

// BeginAllowlistCheck makes the calling goroutine plan allowlist Remove calls
// as dry runs until the returned function is called. DryRun reports true on
// that goroutine, and the allowlist stats recorded there are kept apart from
// other goroutines. The process-wide dry-run setting is not changed. Store
// code runs on the calling goroutine, so the scope covers the whole call.
// Scopes can nest: ending an inner scope restores the outer one.
func BeginAllowlistCheck() func() {
	id := goroutineID()
	checkScopesMu.Lock()
	prev := checkScopes[id]
	checkScopes[id] = &checkScope{}
	checkScopesMu.Unlock()
	return func() {
		checkScopesMu.Lock()
		if prev != nil {
			// A nested check ends: the outer scope and its stats stay.
			checkScopes[id] = prev
		} else {
			delete(checkScopes, id)
		}
		checkScopesMu.Unlock()
	}
}

// currentCheckScope returns the check scope of the calling goroutine, or nil.
func currentCheckScope() *checkScope {
	checkScopesMu.Lock()
	defer checkScopesMu.Unlock()
	if len(checkScopes) == 0 {
		return nil
	}
	return checkScopes[goroutineID()]
}

// goroutineID reads the id from the current goroutine's stack header,
// "goroutine 123 [running]:".
func goroutineID() uint64 {
	var buf [64]byte
	n := runtime.Stack(buf[:], false)
	b := bytes.TrimPrefix(buf[:n], []byte("goroutine "))
	if i := bytes.IndexByte(b, ' '); i >= 0 {
		b = b[:i]
	}
	id, _ := strconv.ParseUint(string(b), 10, 64)
	return id
}
