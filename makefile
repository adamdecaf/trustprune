SHELL := /bin/bash
GOARCH ?= $(shell go env GOARCH)

.PHONY: build check test dist linux osx win lint coverage-floor leaks leaks-git generate allowlists denylists web-allowlist top1m-allowlist chrome-root-store

linux:
	CGO_ENABLED=0 GOOS=linux GOARCH=$(GOARCH) go build -trimpath -o bin/trustprune-linux-$(GOARCH) github.com/adamdecaf/trustprune
linux_amd64:
	$(MAKE) linux GOARCH=amd64

osx:
	CGO_ENABLED=0 GOOS=darwin GOARCH=$(GOARCH) go build -trimpath -o bin/trustprune-osx-$(GOARCH) github.com/adamdecaf/trustprune
osx_amd64:
	$(MAKE) osx GOARCH=amd64

win:
	CGO_ENABLED=0 GOOS=windows GOARCH=$(GOARCH) go build -trimpath -o bin/trustprune-$(GOARCH).exe github.com/adamdecaf/trustprune
win_64:
	$(MAKE) win GOARCH=amd64

dist: linux osx win


.PHONY: check
check:
	go vet ./...
	go test -count=1 -timeout 3m $(GOTEST_FLAGS) ./pkg/... .

# coverage-floor enforces pkg/store >= 40% and pkg/cmd >= 35% (issue #234).
coverage-floor:
	./scripts/check-coverage.sh


GOLANGCI_LINT_VERSION ?= v2.15.0
GOLANGCI_LINT_BIN := $(CURDIR)/bin/golangci-lint-$(GOLANGCI_LINT_VERSION)

lint: $(GOLANGCI_LINT_BIN)
	$(GOLANGCI_LINT_BIN) run ./...

$(GOLANGCI_LINT_BIN):
	@mkdir -p $(dir $@)
	@set -eu; \
	os=$$(uname -s | tr '[:upper:]' '[:lower:]'); \
	arch=$$(uname -m); \
	case "$$arch" in x86_64|amd64) arch=amd64 ;; aarch64|arm64) arch=arm64 ;; *) echo "unsupported arch: $$arch" >&2; exit 1 ;; esac; \
	ver=$(GOLANGCI_LINT_VERSION:v%=%); \
	url="https://github.com/golangci/golangci-lint/releases/download/$(GOLANGCI_LINT_VERSION)/golangci-lint-$$ver-$$os-$$arch.tar.gz"; \
	tmp=$$(mktemp -d); \
	curl -fsSL "$$url" -o "$$tmp/gli.tar.gz"; \
	tar -xzf "$$tmp/gli.tar.gz" -C "$$tmp"; \
	cp "$$tmp"/golangci-lint-*/golangci-lint "$@"; \
	chmod +x "$@"; \
	rm -rf "$$tmp"

# Betterleaks v1.10.0 (not latest, and not the v2 RC). Release archives use
# x64, not amd64. Pass --config explicitly: v1.10.0 does not auto-load
# .betterleaks.toml. leaks-git opts into local git config because v1.10.0
# isolates it unless this trusted repository says otherwise.
BETTERLEAKS_VERSION ?= v1.10.0
BETTERLEAKS_BIN := $(CURDIR)/bin/betterleaks-$(BETTERLEAKS_VERSION)

leaks: $(BETTERLEAKS_BIN)
	$(BETTERLEAKS_BIN) dir . --config .betterleaks.toml --no-banner

leaks-git: $(BETTERLEAKS_BIN)
	$(BETTERLEAKS_BIN) git . --config .betterleaks.toml --no-banner --trust-local-git-config

$(BETTERLEAKS_BIN):
	@mkdir -p $(dir $@)
	@set -euo pipefail; \
	os=$$(uname -s | tr '[:upper:]' '[:lower:]'); \
	arch=$$(uname -m); \
	case "$$arch" in \
		x86_64|amd64) arch=x64 ;; \
		aarch64|arm64) arch=arm64 ;; \
		*) echo "unsupported arch: $$arch" >&2; exit 1 ;; \
	esac; \
	case "$$os" in \
		linux|darwin) ;; \
		*) echo "unsupported os: $$os" >&2; exit 1 ;; \
	esac; \
	case "$${os}_$${arch}" in \
		linux_x64) sum=9d9ad503cd5d80d18a939352266c3fcca52f10da9b83cd5cfe646989b13940fe ;; \
		linux_arm64) sum=3d7585cbe4f947aef6e31662f65beb5b43b104381a691b6b81b157ebfbb0c02d ;; \
		darwin_x64) sum=71b3f30602856e622008c248b1b47b2ba15b227f4a033e8bfdfa05a21ec7d531 ;; \
		darwin_arm64) sum=91eaea97709d3308c7712574a56260539c65fbd0672711537aa68d566ea630b3 ;; \
		*) echo "no checksum for $${os}/$${arch}" >&2; exit 1 ;; \
	esac; \
	ver=$(BETTERLEAKS_VERSION:v%=%); \
	archive="betterleaks_$${ver}_$${os}_$${arch}.tar.gz"; \
	url="https://github.com/betterleaks/betterleaks/releases/download/$(BETTERLEAKS_VERSION)/$$archive"; \
	tmp=$$(mktemp -d); \
	trap 'rm -rf "$$tmp"' EXIT; \
	curl -fsSL "$$url" -o "$$tmp/$$archive"; \
	if command -v sha256sum >/dev/null 2>&1; then \
		got=$$(sha256sum "$$tmp/$$archive" | awk '{print $$1}'); \
	elif command -v shasum >/dev/null 2>&1; then \
		got=$$(shasum -a 256 "$$tmp/$$archive" | awk '{print $$1}'); \
	else \
		echo "sha256sum or shasum is required to verify $$archive" >&2; \
		exit 1; \
	fi; \
	if [ "$$got" != "$$sum" ]; then \
		echo "checksum mismatch for $$archive" >&2; \
		echo "got:  $$got" >&2; \
		echo "want: $$sum" >&2; \
		exit 1; \
	fi; \
	tar -xzf "$$tmp/$$archive" -C "$$tmp" betterleaks; \
	cp "$$tmp/betterleaks" "$@"; \
	chmod +x "$@"

.PHONY: generate allowlists denylists web-allowlist top1m-allowlist update-ccadb ccadb-roots
generate:
	CGO_ENABLED=0 go run pkg/allowlist/blocklist_gen.go -file pkg/allowlist/testdata/chromium-ssl-blocklist.tar.gz -commit 1acdbf06cfb80e82bfc7371c508c85088425b9d7 -date 2026-10-21T17:46:56Z
	CGO_ENABLED=0 go run pkg/allowlist/mozilla_blocklist_gen.go
	CGO_ENABLED=0 go run pkg/allowlist/apple_blocklist_gen.go -file pkg/allowlist/testdata/apple-blocked-certificates.html
	CGO_ENABLED=0 go run pkg/allowlist/onecrl_gen.go -file pkg/allowlist/testdata/onecrl-records.json.gz -etag 1795116559417 -date 2026-11-19T19:29:19Z
	CGO_ENABLED=0 go run pkg/store/chrome_root_store_gen.go -commit 03b9cad96af1bffa513852cb4274dc701c0ae263 -date 2026-12-04T17:08:57Z -certs-blob d074dff60cee494c6c345eb17d78d038db79e0d4 -textproto-blob a01872f9a137448d26065c32e1035373610fb0f4
	$(MAKE) denylists
	$(MAKE) allowlists

# chrome-root-store downloads the current Chrome Root Store from Chromium main
# (net/data/ssl/chrome_root_store) into pkg/store/testdata/chrome_root_store,
# verifies every certificate against the store's SHA-256 list and the files
# against Gitiles' git blob ids, and rewrites the embedded snapshot. It prints
# the -commit, -date, -certs-blob and -textproto-blob flags on success. Copy
# all four into the generate target above, which rebuilds the same snapshot
# offline. It is not part of make generate.
chrome-root-store:
	CGO_ENABLED=0 go run pkg/store/chrome_root_store_gen.go -fetch

# generate refreshes embedded blocklists and allowlists from checked-in
# testdata. It does not download. The Chromium target uses
# pkg/allowlist/testdata/chromium-ssl-blocklist.tar.gz (net/data/ssl/blocklist
# at Chromium src commit 1acdbf06cfb80e82bfc7371c508c85088425b9d7).
# The OneCRL target uses pkg/allowlist/testdata/onecrl-records.json.gz
# (Firefox Remote Settings onecrl collection, timestamp 1795116559417,
# 2026-11-19T19:29:19Z). The Microsoft disabled list uses
# pkg/allowlist/testdata/microsoft-included-ca-certificates.csv
# (CCADB Microsoft Included CA Certificate Report, as of 2026-11-28).
# The Chrome Root Store snapshot uses pkg/store/testdata/chrome_root_store
# (Chromium src commit 03b9cad96af1bffa513852cb4274dc701c0ae263, version 45).

# denylists writes CCADB Mozilla Removed CA Certificate Report fingerprints
# and Microsoft Trusted Root Program Disabled CA fingerprints (from the
# CCADB Microsoft Included CA Certificate Report) from the checked-in CSVs.
# It does not download.
denylists:
	CGO_ENABLED=0 go run pkg/allowlist/ccadb_removed_gen.go -file pkg/allowlist/testdata/ccadb-removed-ca-certificates.csv -out pkg/allowlist/ccadb_removed_blocklist.go
	CGO_ENABLED=0 go run pkg/allowlist/microsoft_disabled_gen.go -file pkg/allowlist/testdata/microsoft-included-ca-certificates.csv -date 2026-11-28 -out pkg/allowlist/microsoft_disabled_blocklist.go

# allowlists writes the Mozilla included-root baseline from testdata/certdata.txt.gz.
# It does not download.
allowlists:
	CGO_ENABLED=0 go run pkg/allowlist/mozilla_allowlist_gen.go -file testdata/certdata.txt.gz -out docs/downloads/allowlists/mozilla-included.yaml

# ccadb-roots rewrites pkg/ccadb/zz_generated_roots.go, the CCADB
# included-root metadata table (owner and Geographic Focus per root SHA-256),
# from the checked-in snapshot
# pkg/ccadb/testdata/ccadb-included-ca-certificates.csv
# (CCADB Mozilla Included CA Certificate Report). It does not download.
ccadb-roots:
	CGO_ENABLED=0 go run pkg/ccadb/gen/roots_gen.go -file pkg/ccadb/testdata/ccadb-included-ca-certificates.csv -out pkg/ccadb/zz_generated_roots.go

# update-ccadb downloads the current CCADB Mozilla Included CA Certificate
# Report, replaces the checked-in snapshot, and rewrites the embedded table.
# It dials the network and is not part of make generate, which stays offline.
update-ccadb:
	CGO_ENABLED=0 go run pkg/ccadb/gen/roots_gen.go -fetch -out pkg/ccadb/zz_generated_roots.go

# web-allowlist writes the top-sites web baseline. It dials the network and
# is not part of make allowlists or make generate, which stay offline.
# Default CI must not scan a million names.
#
# Each name is one TLS handshake (no HTTP body). The generator writes a
# checkpoint (default: $(WEB_ALLOWLIST_OUT).checkpoint) every 1000 hosts and
# on SIGINT or SIGTERM, then exits 130. Resume with RESUME=1 to skip hosts
# already in the checkpoint; the finished YAML is the same as an
# uninterrupted run of the same list. A successful run removes the checkpoint.
# Passing a different list or N than the checkpoint is an error.
#
# A 1,000-name sample from Tranco 947L2 with WORKERS=16 and TIMEOUT=8s took
# about 42 seconds (about 24 names/s) and about 10 KB of traffic per name,
# with a 70% verification rate. A linear 1,000,000-name extrapolation is
# about 11-12 hours and about 10 GB; the tail of a million-name list may be
# slower if more names time out. 16 workers is a conservative starting point
# on a residential connection; the default is 64.
#
# LIST is required. Example (current 50k sample):
#   make web-allowlist LIST=/tmp/tranco-947L2-100000.csv LIST_ID=947L2 N=50000 \
#     LIST_URL=https://tranco-list.eu/download/947L2/100000 \
#     LIST_DATE='2026-11-27 (daily list, window 2026-10-29 to 2026-11-27)'
#
# N=0 does not cap the scan: it scans every name in the LIST file. For a
# complete top-1-million scan, use a top-million CSV with N=0, or a full
# Tranco CSV with N=1000000. A full daily Tranco list can hold several
# million names, so an uncapped (N=0) run over one takes longer and uses
# more traffic than a million-name scan:
#   make web-allowlist LIST=/path/to/tranco-1m.csv LIST_ID=<id> N=0 WORKERS=16 \
#     LIST_URL=https://tranco-list.eu/download/<id>/1000000 \
#     LIST_DATE='<date window>'
#
# Resume an interrupted run:
#   make web-allowlist LIST=/path/to/tranco-1m.csv LIST_ID=<id> N=0 WORKERS=16 \
#     RESUME=1 LIST_URL=https://tranco-list.eu/download/<id>/1000000 \
#     LIST_DATE='<date window>'
LIST ?=
N ?= 0
THRESHOLD ?= 1
LIST_NAME ?= Tranco
LIST_ID ?=
LIST_URL ?=
LIST_DATE ?=
WORKERS ?= 64
TIMEOUT ?= 8s
CERTDATA ?= testdata/certdata.txt.gz
WEB_ALLOWLIST_OUT ?= docs/downloads/allowlists/web.yaml
CHECKPOINT ?=
RESUME ?= 0
CHECKPOINT_EVERY ?= 1000
RATE ?= 0

web-allowlist:
	@if [ -z "$(LIST)" ]; then echo "LIST is required (local Tranco CSV)" >&2; exit 1; fi
	CGO_ENABLED=0 go run pkg/allowlist/web_allowlist_gen.go -list "$(LIST)" -n "$(N)" -threshold "$(THRESHOLD)" -certdata "$(CERTDATA)" -out "$(WEB_ALLOWLIST_OUT)" -list-name "$(LIST_NAME)" -list-id "$(LIST_ID)" -list-url "$(LIST_URL)" -list-date "$(LIST_DATE)" -workers "$(WORKERS)" -timeout "$(TIMEOUT)" -checkpoint "$(CHECKPOINT)" -checkpoint-every "$(CHECKPOINT_EVERY)" -rate "$(RATE)" $(if $(filter 1 yes true,$(RESUME)),-resume,)

# top1m-allowlist writes the complete top-1-million baseline. Like
# web-allowlist it dials the network, is never a dependency of check, test,
# generate or allowlists, and is run only by hand. Default CI does not run it.
#
# It is slow and polite on purpose: TOP1M_RATE new names per second (default
# 10) with at most TOP1M_WORKERS handshakes in flight (default 32), one TLS
# handshake per name and no HTTP body. At 10 names/s a million names take about
# 28 hours (100,000 seconds), plus time for names that time out near the end;
# traffic is about 10 GB. It checkpoints every CHECKPOINT_EVERY hosts and on
# SIGINT or SIGTERM, exits 130 when interrupted, and continues with RESUME=1
# (same list, same N, same certdata). A finished run removes the checkpoint.
#
# It refuses to start unless LIST, LIST_ID and LIST_DATE are set and the list
# has at least TOP1M_N names, so the header can name the list, its date window,
# how many names were attempted and how many handshakes completed.
# Roots on a built-in denylist or blocklist are omitted. Example:
#   curl -fsSL https://tranco-list.eu/download/<id>/1000000 -o /tmp/tranco-1m.csv
#   make top1m-allowlist LIST=/tmp/tranco-1m.csv LIST_ID=<id> \
#     LIST_URL=https://tranco-list.eu/download/<id>/1000000 \
#     LIST_DATE='<date> (daily list, window <start> to <end>)'
# Resume an interrupted run with the same arguments plus RESUME=1.
TOP1M_N ?= 1000000
TOP1M_RATE ?= 10
TOP1M_WORKERS ?= 32
TOP1M_OUT ?= docs/downloads/allowlists/top1m.yaml

top1m-allowlist:
	@if [ -z "$(LIST)" ]; then echo "LIST is required (local Tranco top-1M CSV)" >&2; exit 1; fi
	@if [ -z "$(LIST_ID)" ]; then echo "LIST_ID is required (the Tranco list ID)" >&2; exit 1; fi
	@if [ -z "$(LIST_DATE)" ]; then echo "LIST_DATE is required (the list date and window)" >&2; exit 1; fi
	CGO_ENABLED=0 go run pkg/allowlist/web_allowlist_gen.go -list "$(LIST)" -n "$(TOP1M_N)" -min-sites "$(TOP1M_N)" -threshold "$(THRESHOLD)" -certdata "$(CERTDATA)" -out "$(TOP1M_OUT)" -list-name "$(LIST_NAME)" -list-id "$(LIST_ID)" -list-url "$(LIST_URL)" -list-date "$(LIST_DATE)" -workers "$(TOP1M_WORKERS)" -rate "$(TOP1M_RATE)" -timeout "$(TIMEOUT)" -checkpoint "$(CHECKPOINT)" -checkpoint-every "$(CHECKPOINT_EVERY)" -regen-target top1m-allowlist $(if $(filter 1 yes true,$(RESUME)),-resume,)

test: check
	$(MAKE) linux
	go test -count=1 -timeout 5m $(GOTEST_FLAGS) ./test/

build: check
	go build -trimpath -o trustprune github.com/adamdecaf/trustprune
	@chmod +x trustprune

