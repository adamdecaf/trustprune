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

package ui

import (
	"os/exec"
	"strings"
	"testing"
)

// appearanceHarness runs the page's appearance script in node against a
// small fake DOM. It clicks the button three times and prints the label,
// aria-label, data-theme, localStorage, and cookie after each click.
const appearanceHarness = `
const store = {};
const attrs = {};
const btnAttrs = {};
let cookie = "";
let click = null;
const root = {
  getAttribute: (k) => (k in attrs ? attrs[k] : null),
  setAttribute: (k, v) => { attrs[k] = v; },
  removeAttribute: (k) => { delete attrs[k]; },
};
const btn = {
  textContent: "",
  setAttribute: (k, v) => { btnAttrs[k] = v; },
  removeAttribute: (k) => { delete btnAttrs[k]; },
  addEventListener: (e, f) => { if (e === "click") click = f; },
};
globalThis.document = {
  documentElement: root,
  getElementById: (id) => (id === "theme-toggle" ? btn : null),
  get cookie() { return cookie; },
  set cookie(v) { cookie = v; },
};
globalThis.localStorage = {
  getItem: (k) => (k in store ? store[k] : null),
  setItem: (k, v) => { store[k] = String(v); },
  removeItem: (k) => { delete store[k]; },
};
globalThis.window = { matchMedia: () => ({ matches: false, addEventListener() {} }) };
eval(process.argv[1]);
const show = () => console.log([btn.textContent, btnAttrs["aria-label"], root.getAttribute("data-theme"), store["trustprune-theme"], cookie].join("|"));
show();
for (let i = 0; i < 3; i++) { click(); show(); }
`

// TestAppearanceToggleCyclesSystemLightDark runs the appearance script and
// checks that the button cycles system, light, dark, system, that the label
// names the selected mode, and that choosing system clears the saved
// preference from localStorage and saves "system" in the cookie.
func TestAppearanceToggleCyclesSystemLightDark(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed")
	}
	start := strings.Index(footer, `var themeKey = "trustprune-theme";`)
	if start < 0 {
		t.Fatal("footer has no appearance script")
	}
	open := strings.LastIndex(footer[:start], "(function () {")
	end := strings.Index(footer[start:], "})();")
	if open < 0 || end < 0 {
		t.Fatal("cannot find the appearance script bounds")
	}
	script := footer[open : start+end+len("})();")]

	// #nosec G204 -- node runs the page's own script from this package
	out, err := exec.Command(node, "-e", appearanceHarness, script).CombinedOutput()
	if err != nil {
		t.Fatalf("node: %v\n%s", err, out)
	}
	label := func(mode string) string {
		return "Appearance: " + mode + "|Appearance: " + mode + " (click to change: system, light, dark)"
	}
	want := strings.Join([]string{
		label("system") + "|||",
		label("light") + "|light|light|trustprune-theme=light; path=/; max-age=31536000; SameSite=Lax",
		label("dark") + "|dark|dark|trustprune-theme=dark; path=/; max-age=31536000; SameSite=Lax",
		label("system") + "|||trustprune-theme=system; path=/; max-age=31536000; SameSite=Lax",
	}, "\n")
	if got := strings.TrimSpace(string(out)); got != want {
		t.Fatalf("appearance cycle\ngot:\n%s\nwant:\n%s", got, want)
	}
}

// twoPortHarness models two local ports on one host. Each port has its own
// localStorage, and both share one cookie jar. It loads port A, saves dark
// there, loads port B, selects system there, then reloads port A. Each load
// runs the head script and then the appearance script, like a page load.
const twoPortHarness = `
const jar = {};
const ports = { A: {}, B: {} };
function load(port) {
  const store = ports[port];
  const attrs = {};
  const btnAttrs = {};
  let click = null;
  const root = {
    getAttribute: (k) => (k in attrs ? attrs[k] : null),
    setAttribute: (k, v) => { attrs[k] = v; },
    removeAttribute: (k) => { delete attrs[k]; },
  };
  const btn = {
    textContent: "",
    setAttribute: (k, v) => { btnAttrs[k] = v; },
    removeAttribute: (k) => { delete btnAttrs[k]; },
    addEventListener: (e, f) => { if (e === "click") click = f; },
  };
  globalThis.document = {
    documentElement: root,
    getElementById: (id) => (id === "theme-toggle" ? btn : null),
    get cookie() { return Object.keys(jar).map((k) => k + "=" + jar[k]).join("; "); },
    set cookie(v) {
      const pair = v.split(";")[0];
      const eq = pair.indexOf("=");
      const name = pair.slice(0, eq);
      if (/max-age=0(;|$)/.test(v)) { delete jar[name]; } else { jar[name] = pair.slice(eq + 1); }
    },
  };
  globalThis.localStorage = {
    getItem: (k) => (k in store ? store[k] : null),
    setItem: (k, v) => { store[k] = String(v); },
    removeItem: (k) => { delete store[k]; },
  };
  globalThis.window = { matchMedia: () => ({ matches: false, addEventListener() {} }) };
  eval(process.argv[1]);
  eval(process.argv[2]);
  return {
    click: () => click(),
    show: () => [port, btn.textContent, root.getAttribute("data-theme") || "", store["trustprune-theme"] || "", jar["trustprune-theme"] || ""].join("|"),
  };
}
let page = load("A");
console.log(page.show());
page.click(); // system -> light
page.click(); // light -> dark
console.log(page.show());
page = load("B");
console.log(page.show());
page.click(); // dark -> system
console.log(page.show());
page = load("A");
console.log(page.show());
`

// TestAppearanceSystemChoiceIsSharedAcrossPorts checks that choosing system
// on one local port is seen by another port on the same host. Cookies are
// shared across ports but localStorage is not, so the system choice must
// stay in the cookie and stop the other port from falling back to the dark
// value it saved in its own localStorage.
func TestAppearanceSystemChoiceIsSharedAcrossPorts(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed")
	}
	scriptEnd := strings.Index(head, "</script>")
	scriptStart := strings.Index(head, "<script>")
	if scriptStart < 0 || scriptEnd < scriptStart {
		t.Fatal("head has no theme script")
	}
	early := head[scriptStart+len("<script>") : scriptEnd]

	start := strings.Index(footer, `var themeKey = "trustprune-theme";`)
	if start < 0 {
		t.Fatal("footer has no appearance script")
	}
	open := strings.LastIndex(footer[:start], "(function () {")
	end := strings.Index(footer[start:], "})();")
	if open < 0 || end < 0 {
		t.Fatal("cannot find the appearance script bounds")
	}
	script := footer[open : start+end+len("})();")]

	// #nosec G204 -- node runs the page's own scripts from this package
	out, err := exec.Command(node, "-e", twoPortHarness, early, script).CombinedOutput()
	if err != nil {
		t.Fatalf("node: %v\n%s", err, out)
	}
	want := strings.Join([]string{
		"A|Appearance: system|||",
		"A|Appearance: dark|dark|dark|dark",
		"B|Appearance: dark|dark||dark",
		"B|Appearance: system|||system",
		"A|Appearance: system||dark|system",
	}, "\n")
	if got := strings.TrimSpace(string(out)); got != want {
		t.Fatalf("two-port appearance\ngot:\n%s\nwant:\n%s", got, want)
	}
}
