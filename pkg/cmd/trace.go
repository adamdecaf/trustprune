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

package cmd

import (
	"fmt"
	"os"
	"runtime/trace"
)

func NewTrace(where string) (*Trace, error) {
	if where == "" {
		return nil, nil
	}

	fd, err := os.Create(where)
	if err != nil {
		return nil, fmt.Errorf("error creating trace, err=%w", err)
	}

	return &Trace{
		fd: fd,
	}, nil
}

type Trace struct {
	fd *os.File
}

func (t *Trace) Start() error {
	if t == nil {
		return nil
	}
	return trace.Start(t.fd)
}

func (t *Trace) Stop() error {
	if t == nil {
		return nil
	}

	trace.Stop()
	return t.fd.Close()
}
