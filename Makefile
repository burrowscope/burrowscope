# BurrowScope build. Run `make help` for targets.

BINARY   := burrowscope
PKG      := github.com/burrowscope/burrowscope
# Only [A-Za-z0-9._+-]: a tag name is otherwise shell text in the recipes.
VERSION  ?= $(or $(shell git describe --tags --always --dirty 2>/dev/null | tr -cd 'A-Za-z0-9._+-'),dev)
COMMIT   ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
LDFLAGS  := -s -w -X $(PKG)/internal/version.Version=$(VERSION) -X $(PKG)/internal/version.Commit=$(COMMIT)
DIST     := dist
BIN      := $(CURDIR)/bin

# Pinned tool versions, installed into ./bin by `make tools` with this
# module's Go toolchain (tools built with an older Go cannot analyze it).
GOSEC_VERSION         := v2.30.0
GOVULNCHECK_VERSION   := v1.9.0
GOLANGCI_LINT_VERSION := v2.15.0
ACTIONLINT_VERSION    := v1.7.12
GOWINRES_VERSION      := v0.3.3

export CGO_ENABLED := 0

.PHONY: help build run docker docker-images spdx-check notices notices-check demo demo-site demo-serve test cover e2e e2e-setup lint fmt fmt-check vet js-check sec vuln check tools icons winres-version linux mac windows cross dmg dmg-background release-files clean tidy

help: ## Show this help
	@awk 'BEGIN {FS = ":.*## "} /^[a-zA-Z_-]+:.*## / {printf "  \033[36m%-11s\033[0m %s\n", $$1, $$2}' $(MAKEFILE_LIST)

build: ## Build for this machine into ./dist
	go build -trimpath -ldflags '$(LDFLAGS)' -o $(DIST)/$(BINARY)$(shell go env GOEXE) ./cmd/$(BINARY)

docker: ## Build the locked-down container image burrowscope:$(VERSION) (see docs/container.md)
	docker build --build-arg VERSION=$(VERSION) --build-arg COMMIT=$(COMMIT) -t $(BINARY):$(VERSION) -t $(BINARY):latest .

# Both architectures in one multi-platform image, written as an OCI archive
# (no registry yet): load it with `docker load -i`, or push it with a
# registry tool such as skopeo or crane.
docker-images: ## Build the image for Intel and Arm (linux/amd64, linux/arm64) into dist/burrowscope-$(VERSION).oci.tar
	docker buildx build --platform linux/amd64,linux/arm64 --build-arg VERSION=$(VERSION) --build-arg COMMIT=$(COMMIT) \
	  -t $(BINARY):$(VERSION) -o type=oci,dest=$(DIST)/$(BINARY)-$(VERSION).oci.tar .

run: build ## Build and run (opens your browser)
	$(DIST)/$(BINARY)$(shell go env GOEXE)

demo: build ## Build and run with demo data loaded
	$(DIST)/$(BINARY)$(shell go env GOEXE) -demo

# The demo site is generated, not committed: rerun this after UI or report
# changes. Set DEMO_LINK for the banner's "Get BurrowScope" link.
DEMO_LINK ?= https://github.com/burrowscope/burrowscope
# Where the Pro demo is, relative to this one (e.g. pro/): adds a Free | Pro
# switch to the banner. Empty: no switch.
PRO_DEMO ?=
demo-site: ## Build the static demo site (sample data, no backend) into ./dist/demo-site
	TZ=UTC go run -trimpath -ldflags '$(LDFLAGS)' ./tools/mkdemo -out $(DIST)/demo-site -link '$(DEMO_LINK)' -pro-demo '$(PRO_DEMO)'

demo-serve: ## Build the demo site and serve it at http://127.0.0.1:7650/ (it won't run from file://)
	TZ=UTC go run -trimpath -ldflags '$(LDFLAGS)' ./tools/mkdemo -out $(DIST)/demo-site -link '$(DEMO_LINK)' -pro-demo '$(PRO_DEMO)' -serve 127.0.0.1:7650

test: ## Run tests with the race detector
	CGO_ENABLED=1 go test -race -count=1 ./...

e2e-setup: ## Install the browser test dependencies and Chromium (once)
	cd test/e2e && npm ci --no-audit --no-fund && npx playwright-core install chromium

e2e: build demo-site ## Browser end-to-end tests: the real binary and the demo site (needs node)
	cd test/e2e && npm test

cover: ## Run tests and print coverage per package
	go test -count=1 -cover ./...

fmt: ## Format Go code
	gofmt -s -w .

fmt-check: ## Fail if Go code is not formatted
	@out=$$(gofmt -s -l .); if [ -n "$$out" ]; then echo "not gofmt'd:"; echo "$$out"; exit 1; fi

vet: ## go vet
	go vet ./...

js-check: ## Syntax-check the web app (needs node)
	@for f in web/static/*.js; do node --check $$f || exit 1; done
	@! grep -nE 'innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval\(|new Function' web/static/*.js || \
		(echo "unsafe DOM API found in web/static (see docs/security.md)"; exit 1)

lint: ## golangci-lint, and actionlint for the CI workflow
	$(BIN)/golangci-lint run ./...
	$(BIN)/actionlint

sec: ## gosec static security scan
	$(BIN)/gosec -quiet ./...

vuln: ## govulncheck: known vulnerabilities in code paths we use
	$(BIN)/govulncheck ./...

spdx-check: ## Fail if a source file has no SPDX license header
	@missing=$$(git ls-files '*.go' '*.js' '*.mjs' '*.css' '*.sh' '*.html' | xargs grep -L 'SPDX-License-Identifier'); \
		if [ -n "$$missing" ]; then echo "missing SPDX header (see CONTRIBUTING.md):"; echo "$$missing"; exit 1; fi

# The third-party notices (notices/THIRD_PARTY_NOTICES.txt) list the license of
# every module compiled into the program, and Go's. Committed, built into
# the program (-notices, /third-party-notices.txt) and packed beside it.
NOTICES_ARGS := -pkg ./cmd/$(BINARY) -header notices/header.txt -out notices/THIRD_PARTY_NOTICES.txt
notices: ## Rewrite notices/THIRD_PARTY_NOTICES.txt (after a dependency or Go update)
	go run ./tools/mknotices $(NOTICES_ARGS)

notices-check: ## Fail if notices/THIRD_PARTY_NOTICES.txt is out of date
	go run ./tools/mknotices $(NOTICES_ARGS) -check

check: fmt-check vet js-check spdx-check notices-check lint sec vuln test ## Everything CI runs

tools: ## Install pinned analysis tools into ./bin
	GOBIN=$(BIN) go install github.com/securego/gosec/v2/cmd/gosec@$(GOSEC_VERSION)
	GOBIN=$(BIN) go install golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION)
	GOBIN=$(BIN) go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION)
	GOBIN=$(BIN) go install github.com/rhysd/actionlint/cmd/actionlint@$(ACTIONLINT_VERSION)
	GOBIN=$(BIN) go install github.com/tc-hib/go-winres@$(GOWINRES_VERSION)

# The generated icons and Windows resources are committed, so a plain
# `go build` needs no tools. Rerun this only when the icon changes.
WINRES_ARGS = simply --icon assets/icon/burrowscope.ico --arch amd64,arm64 --manifest cli \
	--product-name BurrowScope --file-description "BurrowScope - read-only vSphere inventory" \
	--original-filename burrowscope.exe --copyright "Copyright 2026 HNY Labs LLC" --out cmd/$(BINARY)/rsrc
icons: ## Redraw the app icon and regenerate the Windows .syso resources
	go run ./tools/mkicons -out assets/icon
	$(BIN)/go-winres $(WINRES_ARGS)

# A release's Windows programs show its version in Properties > Details. The
# committed .syso files have none (a plain go build needs no tools); the
# release job runs this, then builds with VERSION=<the tag>, as rewriting
# tracked files would make git describe add -dirty.
winres-version: ## Release job only: put VERSION (a vX.Y.Z tag) into the Windows resources
	@echo '$(VERSION)' | grep -qE '^v[0-9]+\.[0-9]+\.[0-9]+(-rc\.[0-9]+)?$$' || (echo "VERSION $(VERSION) is not a release tag"; exit 1)
	go run github.com/tc-hib/go-winres@$(GOWINRES_VERSION) $(WINRES_ARGS) --file-version $(MAC_VERSION) --product-version $(MAC_VERSION)

# $(call cross_build,GOOS,GOARCH) builds dist/burrowscope-GOOS-GOARCH[.exe].
# CGO is off, so every platform builds from any machine. Windows builds are
# GUI programs (no console window on double-click); run from cmd or
# PowerShell they reattach to that console (cmd/burrowscope/console_windows.go).
define cross_build
	GOOS=$(1) GOARCH=$(2) go build -trimpath -ldflags '$(LDFLAGS)$(if $(filter windows,$(1)), -H=windowsgui)' -o $(DIST)/$(BINARY)-$(1)-$(2)$(if $(filter windows,$(1)),.exe) ./cmd/$(BINARY)
endef

# The release files, as the website's download links name them (the
# website's build checks its links against this list). `make cross`
# builds all but the Mac .dmg installers, which `make dmg` makes on macOS.
RELEASE_FILES := $(foreach a,amd64 arm64,$(BINARY)-darwin-$(a).dmg $(BINARY)-windows-$(a).exe $(BINARY)-linux-$(a).tar.gz)

# macOS wants a numeric x.y[.z] bundle version: the tag's (v1.2.3-4-gabc
# gives 1.2.3), or 0.0.0 for an untagged build such as c577c0f-dirty.
MAC_VERSION = $(or $(shell echo '$(VERSION)' | sed -nE 's/^v?([0-9]+\.[0-9]+(\.[0-9]+)?)([-+].*)?$$/\1/p'),0.0.0)

# $(call linux_pkg,GOARCH) packs the binary, a desktop launcher and icons
# into dist/burrowscope-linux-GOARCH.tar.gz (see packaging/linux/INSTALL.txt).
define linux_pkg
	rm -rf $(DIST)/pkg/burrowscope-linux-$(1)
	mkdir -p $(DIST)/pkg/burrowscope-linux-$(1)
	cp $(DIST)/$(BINARY)-linux-$(1) $(DIST)/pkg/burrowscope-linux-$(1)/$(BINARY)
	cp packaging/linux/burrowscope.desktop packaging/linux/INSTALL.txt LICENSE.md notices/THIRD_PARTY_NOTICES.txt $(DIST)/pkg/burrowscope-linux-$(1)/
	for s in 16 24 32 48 64 128 256 512; do \
		install -Dm644 assets/icon/burrowscope-$$s.png $(DIST)/pkg/burrowscope-linux-$(1)/icons/$${s}x$$s/burrowscope.png; \
	done
	tar -C $(DIST)/pkg -czf $(DIST)/burrowscope-linux-$(1).tar.gz burrowscope-linux-$(1)
endef

# $(call mac_app,GOARCH) wraps the binary in BurrowScope.app (icon; the
# binary is the app's executable and reopens itself in Terminal when opened
# from Finder) as dist/burrowscope-darwin-GOARCH-app.zip, for trying a
# build; releases ship the .dmg (make dmg).
define mac_app
	rm -rf $(DIST)/pkg/darwin-$(1)
	mkdir -p $(DIST)/pkg/darwin-$(1)/BurrowScope.app/Contents/MacOS $(DIST)/pkg/darwin-$(1)/BurrowScope.app/Contents/Resources
	install -m755 $(DIST)/$(BINARY)-darwin-$(1) $(DIST)/pkg/darwin-$(1)/BurrowScope.app/Contents/MacOS/BurrowScope
	cp assets/icon/burrowscope.icns LICENSE.md notices/THIRD_PARTY_NOTICES.txt $(DIST)/pkg/darwin-$(1)/BurrowScope.app/Contents/Resources/
	sed -e 's/@VERSION@/$(MAC_VERSION)/g' -e 's/@NAME@/BurrowScope/g' -e 's/@BUNDLE_ID@/net.hnylabs.burrowscope/g' packaging/macos/Info.plist > $(DIST)/pkg/darwin-$(1)/BurrowScope.app/Contents/Info.plist
	rm -f $(DIST)/burrowscope-darwin-$(1)-app.zip
	cd $(DIST)/pkg/darwin-$(1) && zip -qry ../../burrowscope-darwin-$(1)-app.zip BurrowScope.app
endef

linux: ## Build Linux binaries (amd64, arm64) and desktop tarballs into ./dist
	$(call cross_build,linux,amd64)
	$(call cross_build,linux,arm64)
	$(call linux_pkg,amd64)
	$(call linux_pkg,arm64)

mac: ## Build macOS binaries (Intel amd64, Apple silicon arm64) and .app zips into ./dist
	$(call cross_build,darwin,amd64)
	$(call cross_build,darwin,arm64)
	$(call mac_app,amd64)
	$(call mac_app,arm64)

windows: ## Build Windows binaries (amd64, arm64) into ./dist
	$(call cross_build,windows,amd64)
	$(call cross_build,windows,arm64)

cross: linux mac windows ## Build for Linux, macOS and Windows
	@cd $(DIST) && ls $(filter-out %.dmg,$(RELEASE_FILES)) >/dev/null

release-files: ## Print the release file names (what the website links to)
	@echo $(RELEASE_FILES)

tidy: ## go mod tidy
	go mod tidy

# The drag-to-Applications installers, from `make mac`'s apps. macOS only:
# dmgbuild runs hdiutil. Its Python (3.11+, e.g. `brew install python`)
# gets a venv in ./bin with dmgbuild pinned by hash. The release job signs
# and notarizes the app first, then makes the .dmg the same way.
DMG_PYTHON ?= python3
DMG_VENV   := $(BIN)/dmgbuild-venv
$(DMG_VENV)/bin/dmgbuild: packaging/macos/dmg/requirements.txt
	@test "$$(uname)" = Darwin || { echo "make dmg needs macOS (dmgbuild runs hdiutil)"; exit 1; }
	@$(DMG_PYTHON) -c 'import sys; sys.exit(sys.version_info < (3, 11))' || { echo "make dmg needs Python 3.11 or later: brew install python, or DMG_PYTHON=/path/to/python3.12"; exit 1; }
	rm -rf $(DMG_VENV)
	$(DMG_PYTHON) -m venv $(DMG_VENV)
	$(DMG_VENV)/bin/pip install -q --require-hashes --no-deps --only-binary=:all: -r packaging/macos/dmg/requirements.txt

# $(call dmg,GOARCH) makes dist/burrowscope-darwin-GOARCH.dmg from the app
# `make mac` left in dist/pkg (the release job signs it there first).
define dmg
	rm -f $(DIST)/$(BINARY)-darwin-$(1).dmg
	$(DMG_VENV)/bin/dmgbuild -s packaging/macos/dmg/dmgbuild.py \
		-D app=$(DIST)/pkg/darwin-$(1)/BurrowScope.app \
		-D icon=assets/icon/burrowscope.icns -D background=packaging/macos/dmg/background.png \
		BurrowScope $(DIST)/$(BINARY)-darwin-$(1).dmg
endef

dmg: $(DMG_VENV)/bin/dmgbuild ## macOS only: the drag-to-Applications .dmg installers into ./dist (after make mac)
	@test -d $(DIST)/pkg/darwin-arm64/BurrowScope.app || { echo "run make mac first"; exit 1; }
	$(call dmg,amd64)
	$(call dmg,arm64)

dmg-background: ## Render the .dmg window's background from its SVG (needs make e2e-setup)
	ln -sfn ../../../test/e2e/node_modules packaging/macos/dmg/node_modules
	cd packaging/macos/dmg && node render-background.mjs; status=$$?; rm -f node_modules; exit $$status

clean: ## Remove build output
	rm -rf $(DIST)
