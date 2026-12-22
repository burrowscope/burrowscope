# Development

## Prerequisites

- Go 1.27.5 (`go.mod` pins the toolchain; `GOTOOLCHAIN=auto` downloads it)
- `make`, and `node` (22+) for the JavaScript check and browser tests

```sh
make tools   # gosec, govulncheck, golangci-lint → ./bin, built with Go 1.27
make help    # list targets
```

Tools live in `./bin`, pinned in the Makefile, because analysis tools built
with an older Go cannot load Go 1.27 code.

## Everyday targets

| Target | What it does |
|---|---|
| `make build` | Build for this machine into `dist/` |
| `make run` / `make demo` | Build and start (with demo data) |
| `make test` | Tests with the race detector |
| `make e2e` | Browser end-to-end tests against the real binary and the demo site (`make e2e-setup` once first) |
| `make demo-site` | The static demo site (sample data, no backend) into `dist/demo-site`; `DEMO_LINK=…` sets the banner's link, `PRO_DEMO=pro/` adds the Free \| Pro switch |
| `make demo-serve` | Build the demo site and serve it at `http://127.0.0.1:7650/`. Browsers won't run it from `file://` |
| `make check` | `fmt-check vet js-check lint sec vuln test` — run before every commit |
| `make linux` | `dist/burrowscope-linux-amd64`, `-linux-arm64`, plus `burrowscope-linux-<arch>.tar.gz` (binary, `.desktop` launcher, icons, `INSTALL.txt`) |
| `make mac` | `dist/burrowscope-darwin-amd64` (Intel), `-darwin-arm64` (Apple silicon), plus `burrowscope-darwin-<arch>-app.zip` (`BurrowScope.app`, for trying a build; releases ship the `.dmg`) |
| `make windows` | `dist/burrowscope-windows-amd64.exe`, `-windows-arm64.exe`, with the icon embedded |
| `make cross` | All of the above |
| `make dmg` | macOS only, after `make mac`: `dist/burrowscope-darwin-<arch>.dmg`, the drag-to-Applications installer (dmgbuild, pinned by hash in a venv in `bin/`; needs Python 3.11+, e.g. `brew install python`, or `DMG_PYTHON=`) |
| `make dmg-background` | Render the .dmg window's background (`packaging/macos/dmg/background.svg`) to PNG at 1× and 2× (needs `make e2e-setup`) |
| `make release-files` | Print the release file names; the website's download links are checked against them |
| `make icons` | Redraw the app icon and regenerate the Windows resources (needs `make tools`) |

`CGO_ENABLED=0` is the default, so binaries are static and every platform
builds from any machine: you can build the Windows `.exe` on a Mac or on
Linux.

### App icon

- The logo sources are SVGs in `assets/`: `burrowscope-app-icon.svg`
  (full size), `burrowscope-app-icon-small.svg` (16–48 px; also
  `web/static/favicon.svg`), and the transparent mascot
  `burrowscope-gopher.svg` with `burrowscope-gopher-dark.svg` for dark
  pages. Each SVG has a PNG copy beside it for places that won't show SVG:
  the README uses the gopher PNGs. `burrowscope-avatar.png` is the GitHub profile picture.
  The PNGs are rendered with headless Chrome; re-render them when an SVG
  changes. The app header draws the mascot inline (`logo()` in
  `web/static/dom.js`), coloured by the `.logo-*` rules in `app.css` so it
  follows the theme.
- `tools/mkicons` draws the app icon (the gopher on teal) with the standard
  library only, using the same geometry as `burrowscope-app-icon.svg`. Edit
  both together. It writes `assets/icon/`: PNGs from 16 to 1024 px,
  `burrowscope.ico` and `burrowscope.icns`. Its output is deterministic.
- Windows: `go-winres` (pinned, installed by `make tools`) turns the `.ico`
  into `cmd/burrowscope/rsrc_windows_{amd64,arm64}.syso`. `go build` links
  those automatically for Windows targets.
  They carry the product name, description and copyright; the committed
  ones have no version. A release's version goes in at release time: the
  separate `winres` job (no secrets) runs `make winres-version
  VERSION=<tag>` (go-winres through `go run`), and the signing job checks
  the `.syso` files hold only resources, then builds with that `VERSION`,
  so Properties > Details shows it.
- The generated files are committed, so builds need no extra tools. Run
  `make icons` only after changing the drawing.
- Windows builds from `make windows` are GUI programs (`-H windowsgui`), so
  no console opens. A plain `go build` on Windows still makes a console
  program, which is handy while developing.
- macOS: `BurrowScope.app` has the `.icns`, and its executable is the
  program itself (one Mach-O, signed and notarized as a whole). Opened
  from Finder, with no terminal, it reopens itself in Terminal
  (`open -a Terminal`), so the private link and Ctrl+C still work; run
  with flags or from a terminal, it just runs. A local build isn't signed
  or notarized: the first time, macOS refuses it; open **System
  Settings** → **Privacy & Security** and choose **Open Anyway**.
  `Info.plist` gets a numeric version (`1.2.3` from tag `v1.2.3`, else
  `0.0.0`), as macOS requires.
- Linux: `packaging/linux/` holds the `.desktop` file (it runs in a
  terminal) and the install steps.

The Makefile uses POSIX shell syntax. On Windows, run `make` from Git Bash
or WSL. Plain `go build ./cmd/burrowscope` also works anywhere without
`make`.

## Container image

`make docker` builds `burrowscope:<version>` and `burrowscope:latest` from
the `Dockerfile` (static binary on `scratch`). CI builds it and runs it
with the documented lockdown flags. See [container.md](container.md).

## Tests

- `report` — every view filled from demo data, cell/column shape,
  detail richer than the table, finding thresholds, and scale tests
  (20,000 objects; 200,000 VMs sharing one finding).
- `internal/vsphere` — the collector against govmomi's in-process vCenter
  simulator (vcsim), server-string validation, password not in errors.
- `internal/server` — security headers, token, Host/Origin/Sec-Fetch-Site
  guards, JSON-only bodies, body size limits, demo → export → import
  round trip, row details on demand, full connect + refresh against vcsim,
  untrusted-certificate message, launch-link expiry, and an edition
  extension's hooks (routes behind the guards, `Augment`, state, assets,
  reset).
- `app` — `-container` is refused outside a container; other addresses
  than loopback are refused.
- `export` — CSV formula neutralization (numbers stay numbers),
  XLSX well-formed with no formula elements, Excel's cell and row limits,
  sheet names.
- `internal/browser` — only loopback http(s) URLs reach the OS launcher,
  which is run by absolute path.
- `test/e2e` — headless Chromium against the built binary (Node's test
  runner and `playwright-core`, pinned). A fake `xdg-open`/`open` on `PATH`
  captures the real launch URL. Covers:
  - the token is never in launcher argv; locked without a link
  - Overview first; sidebar groups collapsed by default and toggling
  - row detail richer than the table; filter, sort, Esc
  - hostile inventory rendered as text, with no console errors or dialogs
  - cross-origin reads blocked; launch-link reuse revokes access
  - Quit and Close ask in an in-page dialog (Cancel and Esc keep the scan)
  - the demo site (`demo.test.mjs`), served from a subpath with no server:
    Overview and banner, row details, a real CSV download, the live log,
    refused actions, no file picker anywhere, and the message shown when it
    is opened from disk

  Screenshots go to `test/e2e/artifacts/` (gitignored). POSIX only. Set
  `CHROME_PATH` to use an existing Chrome.

## Security checks

`make check` runs gosec, govulncheck, golangci-lint (with gosec, noctx,
errorlint and others enabled) and actionlint (for the CI workflow), plus `js-check`, which fails the build if any
of `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval(`
or `new Function` appears in `web/static`. See [security.md](security.md).

## Continuous integration

`.github/workflows/ci.yml` runs on every push to `main` and every pull
request, except those that only change Markdown files or `docs/`
(Actions minutes are limited on the free plan):

| Job | Runs |
|---|---|
| Lint, security scans, tests | `make tools check` on Linux, and the container image built and run locked down |
| Browser end-to-end | `make e2e` with headless Chromium on Linux; screenshots uploaded on failure |
| Test on Windows | `go vet` + `go test` natively, including the Windows exclusive-bind test |
| Release binaries (unsigned) | By hand only (Actions → CI → Run workflow): `make cross`, uploaded as the `burrowscope-binaries` artifact (14 days) |
| Release (Windows resources) | A `v*` tag: `make winres-version` (go-winres) puts the tag's version in the `.syso` files, with no secrets, no OIDC token and no environment |
| Release (Linux, Windows) | A `v*` tag, in the `release` environment (your approval, then signing): the tag must be `vX.Y.Z[-rc.N]`, on `main` and this commit's; the `.syso` files are checked to hold only resources; `make linux windows`, the `.exe` signed (Azure Artifact Signing) |
| Release (macOS .dmg) | A `v*` tag, `release` environment: the apps signed, notarized and stapled; `make dmg` with no secrets in reach; the `.dmg` signed, notarized and stapled |
| Release (SHA256SUMS, upload) | After both: the two artifacts by name, SHA256SUMS and VERSION, uploaded to downloads.burrowscope.com (`free/vX.Y.Z/`, and `free/latest/` unless `-rc.N`) |

`.github/workflows/macos.yml` runs `go vet` + `go test` on macOS every
Monday and by hand. Not on every push: macOS minutes count ten times.

Hardening:
- the workflow token is read-only (`contents: read`);
- checkout does not persist credentials;
- every action is pinned to a full commit SHA.

Bump the SHAs deliberately, with the matching version tag in the comment.

Cost note: this repo is public, so its Actions minutes are free; on a
private one macOS minutes count 10× and Windows 2×.

## Conventions

- Standard layout: `cmd/` for the binary, public packages for what another
  edition imports (`app`, `edition`, `inventory`, `report`, `export`, `demo`),
  `internal/` for everything else,
  `web/` for embedded assets, `tools/` for build-time programs, `assets/` and
  `packaging/` for icons and per-OS packaging.
- `report` stays pure (no I/O); `vsphere` only reads.
- No Pro code here, not even behind a build tag: Pro plugs in through
  `edition` (see docs/architecture.md, *Editions*).
- New views: add a `spec` in `report/views.go`, data in
  `inventory`, collection in `vsphere`, demo data in `demo`. The test suite
  fails if a view has no demo rows or mismatched columns.
- Every source file (`.go`, `.js`, `.mjs`, `.css`, `.sh`, `.html`) starts
  with the SPDX header (`SPDX-FileCopyrightText` and
  `SPDX-License-Identifier: FSL-1.1-ALv2`); `make spdx-check`, part of
  `make check`, fails without it.
- Third-party notices: `notices/THIRD_PARTY_NOTICES.txt` holds the license of
  every module compiled into the program (on Linux, macOS and Windows) and
  Go's, written by `tools/mknotices`. After adding or updating a dependency,
  or a new Go version, run `make notices`; `make notices-check`, part of
  `make check`, fails while it is out of date. It is built into the program
  (`-notices`, `/third-party-notices.txt`, the footer's Licenses) and packed
  into the Linux tarball and the Mac app beside `LICENSE.md`.
- Commit messages use [scoped commits](https://scopedcommits.com/):
  `server: reject cross-site requests`.

## Roadmap

What's next is on [burrowscope.com/roadmap](https://burrowscope.com/roadmap/).
