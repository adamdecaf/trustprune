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
	"os"
)

var ktool = keytool{
	javahome: os.Getenv("JAVA_HOME"),
	javaInstallPaths: []string{
		"/usr/local/bin/java",
		"/usr/local/openjdk21",
		"/usr/local/openjdk17",
		"/usr/local/openjdk11",
	},
	relativeKeystorePaths: []string{
		"/lib/security/cacerts",
		"/jre/lib/security/cacerts",
	},
}
