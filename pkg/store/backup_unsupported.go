package store

import "errors"

// BackupUnsupported reports why s can never be backed up, or nil when it
// can. The Windows platform store and the read-only Chrome Root Store return
// ErrWindowsNotImplemented and ErrChromeRootStoreReadOnly from Backup. Callers
// check this before hashing the store, because hashing lists it, which on
// Windows runs PowerShell.
func BackupUnsupported(s Saver) error {
	if _, ok := s.(windowsStore); ok {
		return ErrWindowsNotImplemented
	}
	if _, err := s.GetLatestBackup(); errors.Is(err, ErrChromeRootStoreReadOnly) {
		return err
	}
	return nil
}
