package store

import (
	"errors"
	"github.com/adamdecaf/trustprune/pkg/certutil"
	"os"
	"path"
	"path/filepath"
)

// An offline Linux backup mirrors /usr/share/ca-certificates at its top
// level. Remove and Add also change /usr/local/share/ca-certificates, and
// the selection in /etc/ca-certificates.conf decides which certificates are
// trusted, so a backup also records those two sources as sidecars. The
// local directory is stored under debianBackupLocalName, with
// debianBackupLocalAbsent marking that the root had no local directory.
// The configuration file is stored as debianBackupConfName, with
// debianBackupConfAbsent marking that the root had none. Backups made
// before these sidecars existed have neither; restoring one leaves the
// local directory and configuration as they are.
const (
	debianBackupLocalName   = ".trustprune-local-ca-certificates"
	debianBackupLocalAbsent = ".trustprune-local-ca-certificates.absent"
	debianBackupConfName    = ".trustprune-ca-certificates.conf"
	debianBackupConfAbsent  = ".trustprune-ca-certificates.conf.absent"
	debianLocalKeyPrefix    = "usr/local/share/ca-certificates/"
	debianConfKey           = "etc/ca-certificates.conf"
)

func isDebianBackupSidecar(name string) bool {
	switch name {
	case debianBackupLocalName, debianBackupLocalAbsent, debianBackupConfName, debianBackupConfAbsent:
		return true
	}
	return false
}

func debianBackupHasSidecars(backup string) (bool, error) {
	entries, err := os.ReadDir(backup)
	if err != nil {
		return false, err
	}
	for _, e := range entries {
		if isDebianBackupSidecar(e.Name()) {
			return true, nil
		}
	}
	return false, nil
}

// backupExtraEntries lists the local CA directory and configuration file in
// the root, keyed the same way as debianBackupExtraContentEntries.
func (s offlineLinuxStore) backupExtraEntries() (local, conf []backupTrustEntry, err error) {
	if localRel, lerr := s.root.resolve("/" + debianLocalDir); lerr == nil {
		if err := s.root.walkTree(localRel, debianLocalKeyPrefix[:len(debianLocalKeyPrefix)-1], "", &local); err != nil {
			return nil, nil, err
		}
	} else if !errors.Is(lerr, os.ErrNotExist) {
		return nil, nil, lerr
	}
	if confRel, cerr := s.root.resolve("/" + debianCertsConf); cerr == nil {
		data, rerr := s.root.readFile(confRel)
		if rerr != nil {
			return nil, nil, rerr
		}
		conf = append(conf, backupTrustEntry{fingerprint: treeKey(stateFile, debianConfKey, data), state: stateFile, uncounted: true})
	} else if !errors.Is(cerr, os.ErrNotExist) {
		return nil, nil, cerr
	}
	return local, conf, nil
}

// debianBackupExtraContentEntries lists the local CA directory and
// configuration file recorded in a backup, keyed like backupExtraEntries.
func debianBackupExtraContentEntries(backup string) (local, conf []backupTrustEntry, err error) {
	localDir := filepath.Join(backup, debianBackupLocalName)
	if st, serr := os.Lstat(localDir); serr == nil && st.IsDir() {
		if err := hostWalkTree(localDir, debianLocalKeyPrefix[:len(debianLocalKeyPrefix)-1], &local); err != nil {
			return nil, nil, err
		}
	}
	if data, rerr := os.ReadFile(filepath.Join(backup, debianBackupConfName)); rerr == nil { //nolint:gosec // a trustprune backup file
		conf = append(conf, backupTrustEntry{fingerprint: treeKey(stateFile, debianConfKey, data), state: stateFile, uncounted: true})
	} else if !errors.Is(rerr, os.ErrNotExist) {
		return nil, nil, rerr
	}
	return local, conf, nil
}

// hostWalkTree lists the host directory dir the way offlineRoot.walkTree
// lists a directory in the root.
func hostWalkTree(dir, rel string, out *[]backupTrustEntry) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		childRel := path.Join(rel, e.Name())
		p := filepath.Join(dir, e.Name())
		switch {
		case e.Type()&os.ModeSymlink != 0:
			target, err := os.Readlink(p)
			if err != nil {
				return err
			}
			*out = append(*out, backupTrustEntry{fingerprint: treeKey(stateLink, childRel, []byte(target)), state: stateLink, uncounted: true})
		case e.IsDir():
			if err := hostWalkTree(p, childRel, out); err != nil {
				return err
			}
		case e.Type().IsRegular():
			data, err := os.ReadFile(p) //nolint:gosec // a trustprune backup file
			if err != nil {
				return err
			}
			*out = append(*out, backupTrustEntry{fingerprint: treeKey(stateFile, childRel, data), state: stateFile, uncounted: true})
			certs, _ := certutil.Decode(data)
			state := ""
			for _, c := range certs {
				if c == nil {
					continue
				}
				if state == "" {
					state = "trusted"
				}
				*out = append(*out, backupTrustEntry{fingerprint: certutil.GetHexSHA256Fingerprint(*c), state: state})
			}
		}
	}
	return nil
}

// writeBackupExtras records the local CA directory and configuration file
// of the root in the backup directory dir.
func (s offlineLinuxStore) writeBackupExtras(dir string) error {
	o := s.root
	if localRel, err := o.resolve("/" + debianLocalDir); err == nil {
		if err := o.mirrorDir(localRel, filepath.Join(dir, debianBackupLocalName)); err != nil {
			return err
		}
	} else if errors.Is(err, os.ErrNotExist) {
		if err := os.WriteFile(filepath.Join(dir, debianBackupLocalAbsent), nil, 0o600); err != nil {
			return err
		}
	} else {
		return err
	}
	if confRel, err := o.resolve("/" + debianCertsConf); err == nil {
		return o.copyFile(confRel, filepath.Join(dir, debianBackupConfName))
	} else if errors.Is(err, os.ErrNotExist) {
		return os.WriteFile(filepath.Join(dir, debianBackupConfAbsent), nil, 0o600)
	} else {
		return err
	}
}
