# Contributing to BurrowScope

Thanks for helping. Bug reports and ideas are welcome as
[issues](https://github.com/burrowscope/burrowscope/issues).

BurrowScope doesn't accept code from outside the project: pull requests
from outside contributors are closed without merging. All the code comes
from its copyright holder, which keeps it free to ship under its license
and in BurrowScope Pro. If you've found a bug and know the fix, describe
it in the issue.

**Security problems:** don't open an issue. See [SECURITY.md](SECURITY.md).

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
  // SPDX-FileCopyrightText: 2026 HNY Labs LLC
  // SPDX-License-Identifier: FSL-1.1-ALv2
  ```

  `make check` fails without it.
- **Commit messages** use [scoped commits](https://scopedcommits.com/):
  `server: reject cross-site requests`.
