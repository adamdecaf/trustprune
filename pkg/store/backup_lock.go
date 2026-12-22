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

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// javaCleanupLockName is the lock file in a Java backup folder. Cleanup,
// recovery of a stale removal, --keep removal of a .bck, and Java backup name
// allocation take an exclusive lock on it, held until the operation
// finishes. The OS releases it when the process ends, so a crashed cleanup
// never blocks recovery. The file is never removed, because removing it
// would let two runs lock different files.
const javaCleanupLockName = ".trustprune-java-cleanup.lock"

// javaCleanupLockWait bounds how long a run waits for another process to
// release the lock.
var javaCleanupLockWait = 30 * time.Second

// javaCleanupMutexes holds one mutex per Java backup folder. The OS lock
// (flock, LockFileEx) belongs to an open file, so on its own it would not
// keep two goroutines of one process apart; the mutex does, and only its
// holder takes the OS lock. The lock is not reentrant: code that already
// holds it calls the *Locked helpers.
var javaCleanupMutexes sync.Map // map[string]*sync.Mutex

// lockJavaCleanup takes the Java cleanup lock for the backup folder dir: the
// folder's mutex, then the OS lock on its lock file. It returns the function
// that releases both. Calling that function more than once is harmless.
func lockJavaCleanup(dir string) (func(), error) {
	key := pathKey(dir)
	mv, _ := javaCleanupMutexes.LoadOrStore(key, &sync.Mutex{})
	mu := mv.(*sync.Mutex)
	mu.Lock()

	f, err := os.OpenFile(filepath.Join(dir, javaCleanupLockName), os.O_RDWR|os.O_CREATE, 0o600) //nolint:gosec // a fixed name in a trustprune backup directory
	if err != nil {
		mu.Unlock()
		return nil, err
	}
	deadline := time.Now().Add(javaCleanupLockWait)
	for {
		err = tryLockFile(f)
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			_ = f.Close()
			mu.Unlock()
			return nil, errors.New("timed out waiting for another trustprune run to finish cleaning Java backups in " + dir)
		}
		time.Sleep(20 * time.Millisecond)
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			unlockFile(f)
			_ = f.Close()
			mu.Unlock()
		})
	}, nil
}
