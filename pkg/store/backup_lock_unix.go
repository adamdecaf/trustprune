//go:build !windows

package store

import (
	"os"
	"syscall"
)

// tryLockFile takes a non-blocking exclusive advisory lock on f.
func tryLockFile(f *os.File) error {
	return syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
}

func unlockFile(f *os.File) {
	_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
}
