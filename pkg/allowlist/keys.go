// Copyright 2026 Adam Shannon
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

package allowlist

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"
)

func unknownAllowlistKey(key string) error {
	return fmt.Errorf("unknown key %q (keys: fingerprints, countries, country-source; legacy key: Fingerprints)", key)
}

// validateJSONAllowlistKeys rejects keys that encoding/json would ignore.
// JSON has always matched countries and country-source case-insensitively.
func validateJSONAllowlistKeys(b []byte) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return nil
	}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		key, _ := tok.(string)
		if key != "fingerprints" && key != "Fingerprints" &&
			!strings.EqualFold(key, "Countries") && !strings.EqualFold(key, "country-source") {
			return unknownAllowlistKey(key)
		}
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return err
		}
	}
	return nil
}

type yamlAllowlistKeys struct {
	seen   map[string]bool
	nodes  map[*yaml.Node]bool
	legacy bool
}

func resolveYAMLAlias(n *yaml.Node) *yaml.Node {
	for i := 0; n != nil && n.Kind == yaml.AliasNode && i < 1000; i++ {
		n = n.Alias
	}
	return n
}

// prepareYAMLAllowlist checks YAML keys and rewrites the legacy Fingerprints
// key to fingerprints. It returns a changed document only when a legacy key
// was found.
func prepareYAMLAllowlist(b []byte) (*yaml.Node, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(b, &doc); err != nil {
		// Let the normal decoder report the syntax error.
		return nil, nil
	}
	if len(doc.Content) == 0 {
		return nil, nil
	}
	keys := yamlAllowlistKeys{seen: map[string]bool{}, nodes: map[*yaml.Node]bool{}}
	if err := keys.walk(doc.Content[0]); err != nil {
		return nil, err
	}
	if keys.legacy && keys.seen["fingerprints"] {
		return nil, errors.New("both fingerprints and legacy Fingerprints are set; keep only fingerprints")
	}
	if !keys.legacy {
		return nil, nil
	}
	keys.rename(doc.Content[0], map[*yaml.Node]bool{})
	return &doc, nil
}

func isYAMLMerge(k *yaml.Node) bool {
	return k.Kind == yaml.ScalarNode && k.Value == "<<" && (k.Tag == "" || k.Tag == "!" || k.Tag == "!!merge")
}

func (y *yamlAllowlistKeys) walk(n *yaml.Node) error {
	n = resolveYAMLAlias(n)
	if n == nil || y.nodes[n] {
		return nil
	}
	y.nodes[n] = true
	if n.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		k := n.Content[i]
		v := n.Content[i+1]
		if isYAMLMerge(k) {
			m := resolveYAMLAlias(v)
			if m == nil {
				continue
			}
			if m.Kind == yaml.SequenceNode {
				for _, item := range m.Content {
					if err := y.walk(item); err != nil {
						return err
					}
				}
			} else if err := y.walk(m); err != nil {
				return err
			}
			continue
		}
		k = resolveYAMLAlias(k)
		if k == nil || k.Kind != yaml.ScalarNode {
			return unknownAllowlistKey("<non-scalar key>")
		}
		switch k.Value {
		case "fingerprints", "countries", "country-source":
			y.seen[k.Value] = true
		case "Fingerprints":
			y.legacy = true
		default:
			return unknownAllowlistKey(k.Value)
		}
	}
	return nil
}

func (y *yamlAllowlistKeys) rename(n *yaml.Node, visited map[*yaml.Node]bool) {
	n = resolveYAMLAlias(n)
	if n == nil || visited[n] {
		return
	}
	visited[n] = true
	if n.Kind != yaml.MappingNode {
		return
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		k := n.Content[i]
		v := n.Content[i+1]
		if isYAMLMerge(k) {
			m := resolveYAMLAlias(v)
			if m != nil && m.Kind == yaml.SequenceNode {
				for _, item := range m.Content {
					y.rename(item, visited)
				}
			} else {
				y.rename(m, visited)
			}
			continue
		}
		resolved := resolveYAMLAlias(k)
		if resolved != nil && resolved.Value == "Fingerprints" {
			replacement := *resolved
			replacement.Value = "fingerprints"
			n.Content[i] = &replacement
		}
	}
}
