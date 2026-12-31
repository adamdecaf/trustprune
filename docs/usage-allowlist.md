---
layout: default
title: trustprune allowlist flags and examples
description: "Reference for the trustprune allowlist command: backup requirements, dry runs, signed allowlist files, pending-change checks, and verification flags."
parent: Usage
nav_order: 1
redirect_from:
  - /usage-allowlist/
---

# allowlist
{: .no_toc }

Distrust certificates that are **not** on the allowlist. Requires `--file` and a prior backup. With no backup, `allowlist` (and `allowlist --dry-run`) refuses before writing anything and exits 1, for example `ERROR: no backup for openssl in ~/.trustprune/openssl; run: trustprune backup --app openssl` (platform stores suggest `trustprune backup`). With `--app openssl --bundle <pem>`, that hint names the bundle and the suggested command is `trustprune backup --app openssl --bundle <pem>`. When a latest openssl backup was recorded for a different PEM, the error also says so and mentions `--backup <dir> --force`. For firefox, poppler, okular, and Linux chrome, a newest backup recorded for a different NSS directory does not count as a backup of this directory. The error tells you to run `trustprune backup` for this store. `--force` allows the allowlist anyway. Always applies Chromium's certificate blocklist, Mozilla's `certdata.txt` blocklist, Mozilla OneCRL, Apple's published blocked-certificate list, the CCADB Mozilla Removed CA Certificate Report (except removals that are only expiry or a voluntary / CA-requested withdrawal), the CCADB Microsoft Included CA Certificate Report (roots whose Microsoft Status is Disabled), and a built-in denylist of known-distrusted roots and their public keys, including the compromised eMudhra G3 intermediates, so those CAs are never kept (cannot be disabled). `gen-allowlist` skips denylisted CAs and prints a `NOTE:` for each one. `--drop-p256-ca` (default off; alias `--strict`) also drops CA certificates that use an ECDSA P-256 key, based on the certificate's key type, even when this allowlist names them. A leaf (site) certificate with a P-256 key is not dropped for this reason. This is ahead of Chrome's planned distrust of those CA keys at 00:00 UTC on 15 March 2027. `--drop-rsa2048-ca` (default off; alias `--strict-keys`) does the same for CA certificates that use an RSA-2048 key. That mode is a fire drill only; Chrome has not scheduled distrust of RSA-2048 CA keys. A leaf (site) certificate with an RSA-2048 key is not dropped for this reason.

Allowlist files are YAML or JSON with optional `fingerprints` (SHA-256; matching ignores case, colons, and spaces) and `countries` (ISO 3166-1 alpha-2). `--file` may be a local path or an https URL. `http://` and any other scheme are rejected. The download is capped at 1 MiB and uses a 30 second timeout. Redirects are followed only when they stay on https. `--sha256` is optional and is the SHA-256 of the allowlist file bytes (64 hex digits, any case, or `sha256sum` output). A mismatch is an error (`<source>: sha256 mismatch: want <expected> got <actual>`, where source is the allowlist path or the redacted URL) and the allowlist is not parsed. `--signature` is an optional detached minisign signature of those same bytes, as a local path or an https URL, and requires `--pubkey`, a local minisign public key file or the key itself (not a URL). A missing, mismatched, or invalid signature is an error and the allowlist is not parsed. Signature downloads use the same https rules, 30 second timeout, redaction, and 1 MiB cap as `--file`. `--signature` and `--pubkey` must both be set or both omitted.

```bash
trustprune allowlist --file allowlist.yaml
trustprune allowlist --file https://trustprune.com/downloads/allowlists/mozilla-included.yaml --dry-run
trustprune allowlist --file https://trustprune.com/downloads/allowlists/mozilla-included.yaml
trustprune allowlist --file https://trustprune.com/downloads/allowlists/web.yaml --dry-run
trustprune allowlist --file allowlist.yaml --signature allowlist.yaml.minisig --pubkey minisign.pub
trustprune allowlist --file allowlist.json --app java
trustprune allowlist --app java --store /path/to/cacerts --file allowlist.yaml
trustprune allowlist --file allowlist.yaml --app openssl --bundle /path/to/ca-bundle.pem
trustprune allowlist --file allowlist.yaml --backup
trustprune allowlist --file allowlist.yaml --dry-run
trustprune allowlist --file allowlist.yaml --dry-run -v
trustprune allowlist --file allowlist.yaml --count
trustprune allowlist --file allowlist.yaml --dry-run --count
trustprune allowlist --file allowlist.yaml --drop-p256-ca --dry-run
trustprune allowlist --file allowlist.yaml --drop-rsa2048-ca --dry-run
```

`--dry-run` prints the plan and does not change the store. Kept certificates are listed in an aligned SUBJECT/SHA256 table, sorted by subject (case-insensitive) then SHA-256, the same way as `list`. Unparsable PEM blocks that would be kept are listed after that table, as `unparsable PEM block (N bytes)`, and are not included in the counts. The output ends with `dry-run: no changes made` and `dry-run: N kept, M removed`, plus `, K unmatched` when fingerprints in the allowlist equal no certificate in the store, and `, P allowlisted but blocked (<source>=<n>, ...)` when the allowlist named certificates that a built-in denylist or blocklist still removed (for example `(mozilla=4)` or `(deny=1, mozilla=3)`). Only sources that blocked at least one certificate are listed, each with how many it blocked; a certificate blocked by several sources counts once in P and once under each source. `-v` / `--verbose` replaces the Kept table with one table of all certificates, with ACTION, SUBJECT, SHA256, and REASON columns, sorted like `list`. ACTION is `keep` for a kept certificate and `remove` or `distrust` for a removed one, plus a note such as `from <path>`, `(alias …)`, or `(nick …)` depending on the store. When the note's path, alias, or nick has whitespace other than single spaces between words, such as repeated spaces, leading or trailing whitespace, tabs, or newlines, or starts with a double quote, it is shown in Go-quoted form with each space written as `\x20` (for example `from "/etc/ssl/two\x20\x20spaces.pem"`), which keeps the table on one line per certificate, keeps spaces from looking like the gap between columns, and can be read back exactly with `strconv.Unquote`. REASON lists why a removed certificate was removed (`not in allowlist`, `blocklist:mozilla`, `deny`, or a comma-separated combination) and is empty for a kept certificate. SUBJECT is capped at 40 characters, the same as the `list` table, with a mid-ellipsis when cut. The Kept table in the default (non-verbose) plan uses the same 40-character cap. `-v` also lists those unmatched fingerprints under `Unmatched allowlist entries:`, in file order, once each. Those detail lines and the unmatched list are omitted by default. Every command accepts `-v`/`--verbose`; among dry-run commands, only `allowlist` uses it for extra details. `add`, `backup`, and `restore` keep their existing dry-run output.

Fingerprints in the allowlist that equal no certificate in the store are counted in that summary as `, K unmatched`. The count is omitted when every fingerprint matches. Certificates the allowlist named but a built-in denylist or blocklist still removed are counted as `, P allowlisted but blocked (<source>=<n>, ...)`. That count is omitted when there are none. `-v` / `--verbose` also lists unmatched fingerprints under `Unmatched allowlist entries:`, in file order, once each, and, on a dry-run, prints kept and removed certificates in one ACTION SUBJECT SHA256 REASON table with the reason for each removed certificate in REASON. On a dry-run the unmatched list and the table are printed above the closing lines, so the summary stays last. A real run prints `Allowlist completed successfully`, then that list when `-v` is set, then a final line `N removed, M kept`, plus the unmatched and blocked clauses when they apply. `N` is how many certificates were removed or distrusted. `M` is how many were kept. Unparsable PEM blocks are in neither number.

`--count` prints only `N`, one integer on stdout. It does not print the plan, the unmatched list, or the success line. The allowlist is still applied unless `--dry-run` is set. Exit codes are unchanged. `--format table` (the default) is the text plan. `--format json` writes a pretty-printed dry-run plan with `store`, `path`, `dry_run`, `kept`, `removed`, and (when present) `blocked`, `unmatched`, `unparsable_kept`, `extras`, `blocked_sources`, and `blocked_counts` (source name to how many allowlisted certificates it blocked). Each certificate object has `sha256` and `subject`; removed and blocked objects also have `reason` and, when applicable, `blocklists` (built-in blocklist hits) and `policies` (the enabled key policies, `p256-ca` and `rsa2048-ca`, that apply to the certificate). `blocklists` and `policies` are omitted when they are empty, for example for an unlisted P-384 certificate removed without strict flags. Reasons are always included in JSON; `-v` has no effect with `--format json`. `--count --format json` prints `{"count": N}`. A real run with `--format json` writes a compact object with `dry_run`, `removed`, `kept`, and the unmatched/blocked fields when they apply. An unknown format is a usage error.

With `--verify-hosts` or `--verify-file`, a real run waits until verification and any rollback finish before printing its result. If verification passes, the result is the same as without verification, followed by the `verified` lines. If verification fails and the store is restored, the result is `0 removed, N kept (rolled back)`, where `N` is the number of trusted certificates in the restored store; `--count` prints `0`. JSON output reports `"removed": 0` and the restored `kept` count, or `"count": 0` with `--count`, and adds `"rolled_back": true`. JSON omits the blocked fields after a rollback.

If the restore itself fails, stdout prints `rollback failed; restore the backup manually` and `--count` prints nothing on stdout. JSON output sets `removed` and `kept`, or `count`, to `null` and includes `"rolled_back": false` and `"rollback_failed": true`. The error on stderr names the backup to restore manually, and the exit status is 1.

### Checking for pending changes

`allowlist --check` answers "would allowlist change this store?" with the exit status, so a scheduled job or configuration-management tool can detect drift without touching the store. It plans exactly like `--dry-run` (the plan, `--format json`, and `--count` print the same way, and `--check` wins if both flags are given), writes nothing, and needs no backup.

```bash
trustprune allowlist --file allowlist.yaml --check            # 0: nothing pending, 3: changes pending
trustprune allowlist --file allowlist.yaml --check --count    # also prints how many
```

Exit status `0` means no change is pending. Exit status `3` means at least one trusted certificate is not on the allowlist, so a real run would remove or untrust it. Only those certificates count. A certificate the store already distrusts, an unparsable entry that is left in place, and an allowlist fingerprint that matches nothing in the store do not. A store that is missing or cannot be read is an error and exits 1, not 3. After a successful real run, the same `--check` exits 0. Exit status `4` is used by `allowlist --verify-hosts` and `--verify-file` when verification failed and the store was rolled back.

Configuration-management tools can use the status to decide whether to apply the allowlist. Treat `0` as clean and `3` as drift, and treat `1` and `2` as errors that must stop the run instead of applying changes.

Ansible, where the check decides whether the apply reports a change:

```yaml
- name: Check whether the trust store matches the allowlist
  ansible.builtin.command: trustprune allowlist --file /etc/trustprune/allowlist.yaml --check
  check_mode: false
  register: trustprune_check
  changed_when: trustprune_check.rc == 3
  failed_when: trustprune_check.rc not in [0, 3]

- name: Apply the allowlist
  ansible.builtin.command: trustprune allowlist --file /etc/trustprune/allowlist.yaml
  when: trustprune_check.rc == 3
```

Chef, where one `execute` has a `not_if` guard that runs `allowlist --check` once and records its exit status, and a command that reads the recorded status instead of checking again:

<!-- chef-allowlist-check:start -->
```ruby
execute "trustprune allowlist" do
  command "/bin/sh -c 'trustprune=/usr/local/bin/trustprune; file=/etc/trustprune/allowlist.yaml; state=/var/lib/trustprune/allowlist-check.status; status=$(cat \"$state\" 2>/dev/null); if ! rm -f \"$state\" || [ -e \"$state\" ]; then echo \"trustprune: cannot remove $state, so the recorded check status is not used\" >&2; exit 1; fi; case $status in 3) exec \"$trustprune\" allowlist --file \"$file\" ;; *) echo \"trustprune allowlist --check did not report pending changes (recorded status: ${status:-none})\" >&2; exit 1 ;; esac'"
  not_if "/bin/sh -c 'trustprune=/usr/local/bin/trustprune; file=/etc/trustprune/allowlist.yaml; state=/var/lib/trustprune/allowlist-check.status; mkdir -p /var/lib/trustprune && { rm -f \"$state\" || : > \"$state\"; } || exit 1; \"$trustprune\" allowlist --file \"$file\" --check; status=$?; tmp=$(mktemp \"$state.XXXXXX\") && echo \"$status\" > \"$tmp\" && mv -f \"$tmp\" \"$state\" || exit 1; test \"$status\" -eq 0'"
end
```
<!-- chef-allowlist-check:end -->

Puppet, with the same guard as `unless` and the same command:

<!-- puppet-allowlist-check:start -->
```puppet
exec { 'trustprune allowlist':
  command => '/bin/sh -c \'trustprune=/usr/local/bin/trustprune; file=/etc/trustprune/allowlist.yaml; state=/var/lib/trustprune/allowlist-check.status; status=$(cat "$state" 2>/dev/null); if ! rm -f "$state" || [ -e "$state" ]; then echo "trustprune: cannot remove $state, so the recorded check status is not used" >&2; exit 1; fi; case $status in 3) exec "$trustprune" allowlist --file "$file" ;; *) echo "trustprune allowlist --check did not report pending changes (recorded status: ${status:-none})" >&2; exit 1 ;; esac\'',
  unless  => '/bin/sh -c \'trustprune=/usr/local/bin/trustprune; file=/etc/trustprune/allowlist.yaml; state=/var/lib/trustprune/allowlist-check.status; mkdir -p /var/lib/trustprune && { rm -f "$state" || : > "$state"; } || exit 1; "$trustprune" allowlist --file "$file" --check; status=$?; tmp=$(mktemp "$state.XXXXXX") && echo "$status" > "$tmp" && mv -f "$tmp" "$state" || exit 1; test "$status" -eq 0\'',
  returns => 0,
}
```
<!-- puppet-allowlist-check:end -->

In all three examples, exit 0 does nothing, exit 3 applies the allowlist, and exit 1 or 2 fails the run without applying. The Ansible check task sets `check_mode: false`, so it still runs when the playbook runs with `--check`. It registers its result, fails on any status other than 0 or 3, and the apply task runs only when the registered status is 3.

In the Chef and Puppet examples, `allowlist --check` runs exactly once per run, in the guard. The guard first removes any status file left by an earlier run, or empties it if it cannot be removed, and stops recording if it can do neither. It then runs the check and writes its exit status to `/var/lib/trustprune/allowlist-check.status`, creating the directory if needed and writing a temporary file that it renames into place. The guard exits 0 only when the check exits 0. In that case the command does not run, and the resource reports no change.

When the guard exits nonzero, the command runs and reads the recorded status without running the check again, then removes the status file, and if it cannot remove the file or the file is still there, it prints an error and exits 1 without applying, so a stale status left in a directory that has become read-only cannot cause an apply. If the status is 3, the command runs the apply and exits with the apply's status, so the resource reports a change only when the apply ran. For any other recorded status, or when the status file is missing, the command prints an error and exits 1. A check that exits 1 or 2 therefore fails the run, and a later change in the store cannot turn that error into an apply or a success. These examples run as root, because writing `/var/lib/trustprune` needs root and the apply changes a system store.

On Firefox and other NSS stores, a certificate already marked `p,p,p` is not planned again. A certificate prohibited only for SSL, such as `p,C,C`, is still planned, because allowlist sets `p,p,p`. On macOS, a root that already has an unrestricted Never Trust setting for SSL, for that same certificate, in the admin or system trust settings is not planned again. A Never Trust setting that applies only to another use, such as S/MIME, a per-user setting, a setting for a different certificate with the same name, or an `sslClient` setting, does not count. When a certificate has several settings, the first one that applies to SSL decides, even when its result is Unspecified, which neither trusts nor distrusts. If the admin or system trust settings cannot be read, `allowlist` fails with an error instead of planning. Both fixes change the `--dry-run` counts for those stores: the removed count no longer includes certificates that are already distrusted, so a second run reports 0.


```text
dry-run: would remove certificates from certifi at /tmp/cacert.pem
Kept:
SUBJECT       SHA256
CN=Also Keep  efgh...
CN=Keep Me    abcd...
  unparsable PEM block (12 bytes)
dry-run: no changes made
dry-run: 2 kept, 3 removed, 1 unmatched
```

```text
3 removed, 2 kept, 1 unmatched
```

```text
3
```

| Flag | Meaning |
|------|---------|
| `--file <path>` | **Required.** Local allowlist YAML or JSON, or an https URL |
| `--sha256 <hex>` | SHA-256 of the allowlist file bytes (64 hex digits, any case, or `sha256sum` output). Checked before the allowlist is parsed. A mismatch is `<source>: sha256 mismatch: want <expected> got <actual>` (the allowlist path or the redacted URL). Requires `--file` |
| `--signature <url or path>` | Detached minisign signature of the allowlist file bytes, a local path or an https URL. Checked before the allowlist is parsed. Requires `--file` and `--pubkey` |
| `--pubkey <path or key>` | Minisign public key for `--signature`: a local file or the key itself, not a URL. Requires `--signature` |
| `--store <path>` | With `--app java`, `--app certifi`, or `--app poppler`: operate on that keystore, `cacert.pem`, or NSS directory. Independent of `--file` |
| `--app <name>` | Apply against an application store |
| `--bundle <path>` | With `--app openssl`: PEM CA bundle to edit instead of discovery. Requires a backup recorded for that file. If none exists, the error names the bundle and suggests `trustprune backup --app openssl --bundle <path>` |
| `--dry-run` | Print the plan without writing. Lists kept certificates in a sorted SUBJECT/SHA256 table, then ends with `dry-run: no changes made` and `dry-run: N kept, M removed`, plus `, K unmatched` when fingerprints in the file matched nothing, and `, P allowlisted but blocked (<source>=<n>, ...)` when a built-in denylist or blocklist removed a named certificate, or when `--drop-p256-ca` (alias `--strict`) dropped a named P-256 CA |
| `--drop-p256-ca` | Drop CA certificates that use an ECDSA P-256 key, even when the allowlist names them. A leaf (site) certificate with a P-256 key is not dropped for this reason. Default is off. `--strict` is an alias |
| `--drop-rsa2048-ca` | Drop CA certificates that use an RSA-2048 key, even when the allowlist names them. A leaf (site) certificate with an RSA-2048 key is not dropped for this reason. Default is off. This is a fire drill only; Chrome has not scheduled distrust of RSA-2048 CA keys. `--strict-keys` is an alias |
| `--count` | Print only the number of certificates removed or untrusted. With `--format json`, prints `{"count": N}` |
| `--format` | `table` (default) or `json`. `json` writes a pretty-printed dry-run plan, a compact real-run summary, or `{"count": N}` with `--count`. An unknown format is a usage error |
| `--check` | Plan like `--dry-run`, change nothing, and exit 3 when a real run would remove or untrust a certificate (exit 0 when nothing is pending). Needs no backup. Wins over `--dry-run`; honors `--format` and `--count`. See [Checking for pending changes](#checking-for-pending-changes) |
| `--backup` | Back up the store first, unless the newest backup of this store already has the same content hash (the `backup --if-changed` check). With no backup at all it always takes one. Backup messages go to stderr, so `--format json` output is unchanged. By default, stderr shows only the new backup path, or nothing when an existing backup is reused, apart from warnings such as when the store cannot be hashed; `-v` prints the full backup messages. With `--dry-run` nothing is written, stderr reports a backup that would be taken as `dry-run: would back up the <store> store first`, and the missing-backup refusal is skipped, since the real run would take the backup first. Without `--backup` the prior-backup rule is unchanged |
| `--verify-hosts <hosts>` | After a real `allowlist` run, check each comma-separated host (`host`, `host:port`, or an IPv6 literal; default port 443) with a TLS handshake that trusts only the updated store's trusted certificates. Requires `--backup`. v1 supports the Linux platform store, `certifi`, `openssl`, `ssl`, `java`, and `freebsd`; other stores are a usage error (exit 2). If any host fails certificate verification, the failing hosts are listed, the store is restored from the backup `--backup` took or reused, and the exit status is 4. If that restore fails, the exit status is 1 and the error names the backup to restore manually. Automatic rollback never honors `--force`: for `certifi`, `openssl`, and `java`, a rollback into a different bundle or keystore than the backup was taken from is refused. Hosts that cannot be reached (DNS, refused connection, timeout) are reported as warnings and do not roll back. With `--dry-run` or `--check` it prints `would verify N hosts` and dials nothing |
| `--verify-file <path>` | Like `--verify-hosts`, reading one host per line from a file. Blank lines and lines starting with `#` are skipped. Hosts from both flags are combined and duplicates dropped |
| `--force` | Allow an NSS allowlist when the latest backup was taken from a different directory and this directory has no backup of its own |
| `-v`, `--verbose` | With `--dry-run`, print kept and removed certificates in one ACTION SUBJECT SHA256 REASON table instead of the Kept table, with the reason for each removed certificate in REASON (`not in allowlist`, `blocklist:mozilla`, `deny`, and `p256-ca` or `rsa2048-ca` only when `--drop-p256-ca` or `--drop-rsa2048-ca` is set), and list unmatched fingerprints under `Unmatched allowlist entries:`. A real run lists unmatched fingerprints the same way. No effect with `--count` or `--format json` |

Example YAML:

```yaml
fingerprints:
  - "050cf9fa95e40e9bddedaeda6961f6168c1279c4660172479cdd51ab03cea62c"
countries:
  - "US"
  - "JP"
```

Each fingerprint must be 64 hex digits after colons, spaces, and case are ignored. A typo or a SHA-1 value is an error (`<file>: fingerprints[N] "<value>": want 64 hex digits (SHA-256)`; 40 hex digits add `; looks like SHA-1`), not an unmatched entry.

See [Usage](usage.md) for global flags and other commands, and [Exit codes](usage.md#exit-codes) for exit statuses. See [Allowlists](allowlists.md) for the allowlist file format and [gen-allowlist](usage-gen-allowlist.md#gen-allowlist) to build an allowlist.
