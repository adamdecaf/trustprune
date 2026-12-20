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
	"path/filepath"

	"github.com/adamdecaf/trustprune/pkg/file"
)

type cadir struct {
	// directory for new/custom certificates
	add string

	// base dir for all ca certs
	dir string

	// the filepath containing all certs (optional)
	all string

	// reload/refresh command
	refresh string

	// p11-kit distrust dir. When set, Remove writes PEM overlays here
	// instead of rewriting files in dir: update-ca-trust regenerates the
	// bundle from trust-source, so editing extracted PEMs does not stick.
	blocklist string
}

func (ca *cadir) empty() bool {
	if ca == nil {
		return false
	}
	path, err := filepath.Abs(ca.all)
	return err != nil || !file.Exists(path)
}

var (
	// First matching `all` bundle wins. Fedora/RHEL/Rocky and Arch are
	// listed before Debian because they also ship
	// /etc/ssl/certs/ca-certificates.crt as a compatibility symlink.
	cadirs = []cadir{
		// Fedora/RHEL/CentOS/Rocky
		{
			add:       "/etc/pki/ca-trust/source/anchors",
			dir:       "/etc/pki/ca-trust/source",
			all:       "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
			refresh:   "/usr/bin/update-ca-trust",
			blocklist: "/etc/pki/ca-trust/source/blocklist",
		},
		// Arch (p11-kit)
		{
			add:       "/etc/ca-certificates/trust-source/anchors",
			dir:       "/etc/ca-certificates/trust-source",
			all:       "/etc/ca-certificates/extracted/tls-ca-bundle.pem",
			refresh:   "/usr/bin/update-ca-trust",
			blocklist: "/etc/ca-certificates/trust-source/blocklist",
		},
		// Debian/Ubuntu/Alpine/Gentoo (wiki.gentoo.org/wiki/Certificates:
		// app-misc/ca-certificates + update-ca-certificates; local anchors
		// live under /usr/local/share/ca-certificates, which may be absent).
		{
			add:     "/usr/local/share/ca-certificates",
			dir:     "/usr/share/ca-certificates",
			all:     "/etc/ssl/certs/ca-certificates.crt",
			refresh: "/usr/sbin/update-ca-certificates",
		},
	}

	linuxBackupDir = "linux"
)

func selectCadir(dirs []cadir) (cadir, bool) {
	for _, ca := range dirs {
		if !ca.empty() {
			return ca, true
		}
	}
	return cadir{}, false
}
