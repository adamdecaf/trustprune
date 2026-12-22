//go:build !windows

package store

// symlinkGuest creates the symlink newname -> oldname inside the root.
// oldname is a guest path with POSIX separators, which non-Windows hosts
// store unchanged.
func (o *offlineRoot) symlinkGuest(oldname, newname string) error {
	return o.root.Symlink(oldname, newname)
}
