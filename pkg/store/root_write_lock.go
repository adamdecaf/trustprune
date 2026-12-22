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
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Offline writes to one root (Add, Remove, and Restore) take an exclusive
// lock for that root, so overlapping runs cannot swap or roll back each
// other's live directories. The lock file is
// <root>/.trustprune-write.lock, so every writer of the same root contends
// on it whatever its home, backup, or temporary directory is. The OS
// releases the lock when the process ends, and the file is never removed,
// because removing it would let two runs lock different files.
const offlineRootLockName = ".trustprune-write.lock"

var (
	offlineRootLockWait = 30 * time.Second
	offlineRootMutexes  sync.Map // map[string]*sync.Mutex
)

func errOfflineRootLockTimeout(root string) error {
	return errors.New("timed out waiting for another trustprune run to finish writing the root " + root)
}

// lockOfflineRootWrites takes the write lock for the root o, waiting up to
// offlineRootLockWait for another run in this or another process, and returns the
// function that releases it.
func lockOfflineRootWrites(o *offlineRoot) (func(), error) {
	name := filepath.Join(o.path, offlineRootLockName)
	key := pathKey(o.path)

	mv, _ := offlineRootMutexes.LoadOrStore(key, &sync.Mutex{})
	mu := mv.(*sync.Mutex)
	deadline := time.Now().Add(offlineRootLockWait)
	for !mu.TryLock() {
		if time.Now().After(deadline) {
			return nil, errOfflineRootLockTimeout(o.path)
		}
		time.Sleep(20 * time.Millisecond)
	}
	// Open through the retained root handle, so a symlink at the lock name
	// cannot redirect the open outside the root and the lock belongs to the
	// opened root even if its path is replaced. The OS lock is taken on the
	// open file, which works the same for a file opened through os.Root.
	f, err := o.root.OpenFile(offlineRootLockName, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		mu.Unlock()
		return nil, fmt.Errorf("create root lock %s: %w", name, err)
	}
	for {
		err = tryLockFile(f)
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			_ = f.Close()
			mu.Unlock()
			return nil, errOfflineRootLockTimeout(o.path)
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
