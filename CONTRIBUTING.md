# Contributing to BurrowScope

Thanks for helping. Bug reports, ideas and pull requests are welcome.

## Before you start

- **Security problems:** don't open an issue. See [SECURITY.md](SECURITY.md).
- **Bigger changes:** open an issue first, so we can agree on the approach
  before you spend time on it.
- **Paid-edition features:** BurrowScope Pro features live in a separate
  repository. Pull requests that add them here can't be accepted. Generic
  plug-in points in `edition` are fine (see docs/architecture.md, *Editions*).

## Contributor License Agreement

Every contributor signs the [CLA](CLA.md) once. A check on your first pull
request asks you to. You keep the copyright in your work. The CLA lets the
project offer BurrowScope under its license, change the license later, and
include your work in BurrowScope Pro. A sign-off (DCO) alone isn't enough
for that, which is why the project uses a CLA.

## Development

```sh
make tools        # once: pinned linters into ./bin
make e2e-setup    # once: Playwright and Chromium for the browser tests
make check        # fmt, vet, js-check, SPDX headers, lint, gosec, govulncheck, race tests
make e2e          # browser tests (UI and server changes)
```

See [docs/development.md](docs/development.md) for the layout, tests and
conventions.

Rules for every change:

- **Security.** Inventory data and saved scans are untrusted. The web app
  builds DOM only through `h()` in `web/static/dom.js`, never with
  `innerHTML` or similar. Read [docs/security.md](docs/security.md) before
  you touch the server, auth or the page.
- **`report` stays pure** (no I/O), and **`internal/vsphere` only reads**.
- **Docs.** Update `docs/` when behaviour changes.
- **License header.** Every source file starts with:

  ```go
  // SPDX-FileCopyrightText: 2026 Brandon Honeycutt
  // SPDX-License-Identifier: FSL-1.1-ALv2
  ```

  `make check` fails without it.
- **Commit messages** use [scoped commits](https://scopedcommits.com/):
  `server: reject cross-site requests`.
