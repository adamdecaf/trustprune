package store

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Offline writes to one root (Add, Remove, and Restore) take an exclusive
// lock for that root, so overlapping runs cannot swap or roll back each
// other's live directories. The lock file lives in the backup parent, not in
// the root, so the root gains no files. The OS releases the lock when the
// process ends, and the file is never removed.
const offlineRootLockDir = "root-locks"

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
	parent, err := getBackupParentDir()
	if err != nil {
		return nil, err
	}
	dir := filepath.Join(parent, offlineRootLockDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create root lock directory %s: %w", dir, err)
	}
	key := pathKey(o.path)
	sum := sha256.Sum256([]byte(key))
	name := filepath.Join(dir, hex.EncodeToString(sum[:16])+".lock")

	mv, _ := offlineRootMutexes.LoadOrStore(key, &sync.Mutex{})
	mu := mv.(*sync.Mutex)
	deadline := time.Now().Add(offlineRootLockWait)
	for !mu.TryLock() {
		if time.Now().After(deadline) {
			return nil, errOfflineRootLockTimeout(o.path)
		}
		time.Sleep(20 * time.Millisecond)
	}
	f, err := os.OpenFile(name, os.O_RDWR|os.O_CREATE, 0o600) //nolint:gosec // a trustprune lock file in the backup parent
	if err != nil {
		mu.Unlock()
		return nil, err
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
