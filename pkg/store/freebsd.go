// Copyright 2018 Adam Shannon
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

//go:build freebsd
// +build freebsd

package store

import (
	"os/exec"
	"strings"
	"sync"
)

// The store itself is freebsdStore in freebsd_certctl.go. This file reads
// the host's local base and release, which only exist on FreeBSD.

var (
	freebsdHostOnce sync.Once
	freebsdHostBase string
	freebsdHostVer  string
)

func freebsdHost() (localbase, version string) {
	freebsdHostOnce.Do(func() {
		freebsdHostBase = "/usr/local"
		if out, err := exec.Command("sysctl", "-n", "user.localbase").Output(); err == nil {
			if b := strings.TrimSpace(string(out)); b != "" {
				freebsdHostBase = b
			}
		}
		if out, err := exec.Command("freebsd-version", "-u").Output(); err == nil {
			freebsdHostVer = strings.TrimSpace(string(out))
		} else if out, err := exec.Command("uname", "-r").Output(); err == nil {
			freebsdHostVer = strings.TrimSpace(string(out))
		}
	})
	return freebsdHostBase, freebsdHostVer
}

func hostFreebsdLayout() freebsdLayout {
	base, version := freebsdHost()
	l, _ := freebsdLayoutFromEnv(base, version, nil)
	return l
}

func platform() Store {
	return freebsdStore{layout: hostFreebsdLayout()}
}
