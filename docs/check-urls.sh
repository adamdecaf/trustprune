#!/usr/bin/env bash
# Verify every published doc URL resolves.
# Usage:
#   ./docs/check-urls.sh              # check _site after a local Jekyll build
#   BASE_URL=https://trustprune.com ./docs/check-urls.sh
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
base="${BASE_URL:-}"
site="${root}/docs/_site"

# Trailing-slash aliases such as /usage/ are redirect stubs from
# jekyll-redirect-from. They must keep working alongside /usage and /usage.html.
paths=(
  /
  /index.html
  /install /install/ /install.html
  /basics /basics/ /basics.html
  /usage /usage/ /usage.html
  /usage-allowlist /usage-allowlist/ /usage-allowlist.html
  /usage-gen-allowlist /usage-gen-allowlist/ /usage-gen-allowlist.html
  /usage-list-create-chain /usage-list-create-chain/ /usage-list-create-chain.html
  /allowlists /allowlists/ /allowlists.html
  /backup-restore /backup-restore/ /backup-restore.html
  /platforms /platforms/ /platforms.html
  /guides /guides/ /guides.html
  /check-trust-stores-after-ca-distrust /check-trust-stores-after-ca-distrust.html
  /java-cacerts-distrust-ca /java-cacerts-distrust-ca.html
  /python-certifi-distrust-ca /python-certifi-distrust-ca.html
  /why /why/ /why.html
  /blog /blog/ /blog.html
  /whitelists /whitelists/ /whitelists.html
  /research /research/ /research/index.html
  /research/pdf-readers /research/pdf-readers/ /research/pdf-readers.html
  /research/ios /research/ios/ /research/ios.html
  /research/android /research/android/ /research/android.html
  /papers /papers/ /papers/index.html
  /papers/on-removing-unused-certs.pdf
  /papers/cage-fc13.pdf
  /papers/https-imc13.pdf
  /images/brand/logo.png
  /images/brand/og-card.jpg
  /images/brand/og-card.png
  /llms.txt
  /2026/10/28/apple-pem-hand-edit-emudhra.html
  /2026/11/11/limited-pem-bundle-few-hostnames.html
  /2026/12/02/why-safari-blocked-that-ca-but-git-and-curl-still-trust-it.html
  /2026/12/02/how-to-distrust-a-root-ca-on-linux-debian-ubuntu-rhel-arch.html
  /2026/12/04/chrome-p256-ca-keys.html
)

fail=0
for path in "${paths[@]}"; do
  if [[ -n "$base" ]]; then
    code=$(curl -sS --connect-timeout 10 --max-time 30 -o /dev/null -w '%{http_code}' "${base}${path}" || echo err)
    if [[ "$code" != "200" ]]; then
      echo "FAIL $code ${base}${path}"
      fail=1
    else
      echo "OK   $code ${base}${path}"
    fi
  else
    # Map URL path to a file under _site.
    if [[ "$path" == "/" ]]; then
      file="${site}/index.html"
    elif [[ "$path" == */ ]]; then
      # trailing slash: directory index (page or redirect stub)
      file="${site}${path}index.html"
    elif [[ "$path" == *.html || "$path" == *.pdf || "$path" == *.txt || "$path" == *.png || "$path" == *.jpg ]]; then
      file="${site}${path}"
    else
      # extensionless: accept either path.html or path/index.html
      if [[ -f "${site}${path}.html" ]]; then
        file="${site}${path}.html"
      else
        file="${site}${path}/index.html"
      fi
    fi
    if [[ -f "$file" ]]; then
      echo "OK   file $file"
    else
      echo "FAIL missing $file (for $path)"
      fail=1
    fi
  fi
done

# Redirect stub must meta-refresh to allowlists.html
stub="${site}/whitelists.html"
check_refresh() {
  local body="$1" label="$2"
  # Require the meta refresh target, not just the word "allowlists".
  if ! grep -Fqi 'url=allowlists.html' <<<"$body"; then
    echo "FAIL $label missing meta refresh to allowlists.html"
    return 1
  fi
  if ! grep -Fqi 'http-equiv="refresh"' <<<"$body" && ! grep -Fqi "http-equiv='refresh'" <<<"$body" && ! grep -Fqi 'http-equiv=refresh' <<<"$body"; then
    echo "FAIL $label missing http-equiv=refresh"
    return 1
  fi
  echo "OK   $label meta refresh → allowlists.html"
  return 0
}
if [[ -n "$base" ]]; then
  body=$(curl -sS --connect-timeout 10 --max-time 30 "${base}/whitelists.html" || true)
  check_refresh "$body" "whitelists stub" || fail=1
elif [[ -f "$stub" ]]; then
  check_refresh "$(cat "$stub")" "$stub" || fail=1
else
  echo "FAIL missing $stub"
  fail=1
fi

# Source pages that are served as foo.html must declare a trailing-slash
# alias so /foo/ does not 404 on GitHub Pages.
slash_aliases=(
  /install/
  /basics/
  /usage/
  /usage-allowlist/
  /usage-gen-allowlist/
  /usage-list-create-chain/
  /allowlists/
  /backup-restore/
  /platforms/
  /guides/
  /why/
  /blog/
  /research/android/
  /research/ios/
  /research/pdf-readers/
)
for alias in "${slash_aliases[@]}"; do
  src="${root}/docs${alias%/}.md"
  if [[ ! -f "$src" ]]; then
    echo "FAIL missing $src (for $alias)"
    fail=1
    continue
  fi
  fm=$(awk 'NR==1 && /^---$/ {p=1; next} p && /^---$/ {exit} p' "$src")
  if ! grep -q '^redirect_from:' <<<"$fm" || ! grep -Fq -- "$alias" <<<"$fm"; then
    echo "FAIL $src missing redirect_from $alias"
    fail=1
  else
    echo "OK   front matter $src → $alias"
  fi
done

# /whitelists/ is declared on the Allowlists page and redirects straight to it.
if ! awk 'NR==1 && /^---$/ {p=1; next} p && /^---$/ {exit} p' "${root}/docs/allowlists.md" | grep -Fxq '  - /whitelists/'; then
  echo "FAIL docs/allowlists.md missing redirect_from /whitelists/"
  fail=1
else
  echo "OK   front matter docs/allowlists.md → /whitelists/"
fi

fetch_site() {
  if [[ -n "$base" ]]; then
    curl -sS --connect-timeout 10 --max-time 30 "${base}$1" || true
  else
    local file="${site}$1"
    if [[ "$1" == */ ]]; then file="${file}index.html"; fi
    if [[ -f "$file" ]]; then cat "$file"; fi
  fi
}

alias_body=$(fetch_site /whitelists/)
if grep -Fqi 'url=https://trustprune.com/allowlists.html' <<<"$alias_body"; then
  echo "OK   /whitelists/ redirects to allowlists.html"
else
  echo "FAIL /whitelists/ missing redirect to allowlists.html"
  fail=1
fi

whitelist_body=$(fetch_site /whitelists.html)
if grep -Fqi '<link rel="canonical" href="https://trustprune.com/allowlists.html"' <<<"$whitelist_body"; then
  echo "OK   /whitelists.html canonical → allowlists.html"
else
  echo "FAIL /whitelists.html missing canonical to allowlists.html"
  fail=1
fi

sitemap_body=$(fetch_site /sitemap.xml)
for kept in /allowlists.html /papers/on-removing-unused-certs.pdf; do
  if grep -Fq "<loc>https://trustprune.com${kept}</loc>" <<<"$sitemap_body"; then
    echo "OK   sitemap contains ${kept}"
  else
    echo "FAIL sitemap missing ${kept}"
    fail=1
  fi
done
for omitted in /whitelists.html /papers/cage-fc13.pdf /papers/https-imc13.pdf; do
  if grep -Fq "<loc>https://trustprune.com${omitted}</loc>" <<<"$sitemap_body"; then
    echo "FAIL sitemap contains ${omitted}"
    fail=1
  else
    echo "OK   sitemap omits ${omitted}"
  fi
done

exit "$fail"
