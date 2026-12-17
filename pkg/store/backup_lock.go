package store

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// javaCleanupLockName is the lock file in a Java backup folder. Cleanup,
// recovery of a stale removal, and Java backup name allocation take an
// exclusive lock on it, held until the operation finishes or the process
// exits. The OS releases it when the process ends, so a crashed cleanup
// never blocks recovery. The file is never removed, because removing it
// would let two runs lock different files.
const javaCleanupLockName = ".trustprune-java-cleanup.lock"

// javaCleanupLocks lets one process take the lock again while it holds it.
// flock and LockFileEx belong to the open file, so a second open in the same
// process would otherwise wait on itself.
var javaCleanupLocks = struct {
	mu   sync.Mutex
	held map[string]int
}{held: map[string]int{}}

// lockJavaCleanup takes the Java cleanup lock for the backup folder dir and
// returns the function that releases it.
func lockJavaCleanup(dir string) (func(), error) {
	key, err := filepath.Abs(dir)
	if err != nil {
		key = dir
	}
	javaCleanupLocks.mu.Lock()
	if javaCleanupLocks.held[key] > 0 {
		javaCleanupLocks.held[key]++
		javaCleanupLocks.mu.Unlock()
		return func() {
			javaCleanupLocks.mu.Lock()
			javaCleanupLocks.held[key]--
			javaCleanupLocks.mu.Unlock()
		}, nil
	}
	f, err := os.OpenFile(filepath.Join(dir, javaCleanupLockName), os.O_RDWR|os.O_CREATE, 0o600) //nolint:gosec // a fixed name in a trustprune backup directory
	if err != nil {
		javaCleanupLocks.mu.Unlock()
		return nil, err
	}
	deadline := time.Now().Add(30 * time.Second)
	for {
		err = tryLockFile(f)
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			_ = f.Close()
			javaCleanupLocks.mu.Unlock()
			return nil, errors.New("timed out waiting for another trustprune run to finish cleaning Java backups in " + dir)
		}
		time.Sleep(20 * time.Millisecond)
	}
	javaCleanupLocks.held[key] = 1
	javaCleanupLocks.mu.Unlock()
	return func() {
		javaCleanupLocks.mu.Lock()
		defer javaCleanupLocks.mu.Unlock()
		javaCleanupLocks.held[key]--
		if javaCleanupLocks.held[key] == 0 {
			delete(javaCleanupLocks.held, key)
			unlockFile(f)
			_ = f.Close()
		}
	}, nil
}
