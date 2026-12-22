<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/burrowscope-gopher-dark.png">
    <img src="assets/burrowscope-gopher.png" alt="BurrowScope gopher peeking out of its burrow" width="240">
  </picture>
</p>

# BurrowScope

[![CI](https://github.com/burrowscope/burrowscope/actions/workflows/ci.yml/badge.svg)](https://github.com/burrowscope/burrowscope/actions/workflows/ci.yml)

A fast, read-only vSphere inventory and health tool — an alternative to
RVTools that runs on **macOS, Linux and Windows** as a single binary and opens
in your web browser.

- **30 views** covering the most common RVTools uses: VMs, vCPU, memory,
  disks, partitions, snapshots, VMware Tools, hosts, clusters, resource pools,
  datastores, HBAs, multipathing, networking, licenses, builds and more.
- **Overview first**: headline numbers, a worst-first "Needs attention"
  list, cluster capacity, and task shortcuts (plan a migration, reclaim
  storage, audit hygiene, check compliance).
- **Click any row** for the full record — far more than the table shows (a
  VM row opens its configuration, CPU/memory settings, disks, NICs, guest
  partitions, snapshots, media and Tools state).
- **Export** any view to CSV, everything to one Excel workbook, or the whole
  scan to JSON to reopen later or on another machine.
- **Demo data** built in, so you can explore without a vCenter. There is
  also a static **demo site** (`make demo-site`) with the same sample data
  and no backend, to show what BurrowScope looks like before installing it.
  Host the folder anywhere, or run `make demo-serve` to look at it locally.
- **Local only**: no cloud, no telemetry, no external requests (unless you
  turn on the optional weekly update check).

## Quick start

```sh
make build            # → dist/burrowscope (this machine)
./dist/burrowscope    # starts and opens your default browser
```

Binaries for other systems: `make linux`, `make mac`, `make windows`, or
`make cross` for all six (amd64 + arm64 each) into `dist/`. Each platform
gets the app icon:
- the Windows `.exe` has it built in;
- `make mac` also builds `BurrowScope.app` zips, and on a Mac `make dmg`
  turns them into the drag-to-Applications `.dmg` installers;
- `make linux` also builds tarballs with a desktop launcher. Each unpacks
  into a folder, `burrowscope-linux-<arch>/`: `cd` into it, then run
  `./burrowscope` (`INSTALL.txt` there adds it to the application menu).

Then enter your vCenter (or ESXi) address and a read-only account — or click
**Explore with demo data**.

| Flag | Meaning |
|---|---|
| *(none)* | Start and open the default browser |
| `-no-browser` | Don't open a browser; print the private link instead (for SSH sessions, or if no browser launcher is found) |
| `-demo` | Start with demo data loaded |
| `-addr 127.0.0.1:PORT` | Loopback address and port. Non-loopback addresses are refused. Without it, BurrowScope picks a random free port, different each run (7600 with `-container`) |
| `-verbose` | Debug logging, including each HTTP request |
| `-version` | Print the version |
| `-update-check` | Check once a week for a newer version: ask downloads.burrowscope.com for the latest version number (the request carries only your IP address and BurrowScope's version). Off by default; on a desktop it can also be turned on in **Help & feedback**; with the flag it is on at every start |
| `-notices` | Print the third-party notices: the licenses of the software built into BurrowScope (also the footer's **Licenses**) |
| `-container` | Inside a container only: listen on the container's network at the `-addr` port (7600 by default), no browser (the image sets it) |

### In a container

```sh
make docker
docker run --rm --name burrowscope -p 127.0.0.1:7600:7600 \
  --read-only --cap-drop ALL --security-opt no-new-privileges \
  --pids-limit 128 --memory 2g burrowscope:latest
docker logs burrowscope 2>&1 | grep token=   # your private link
```

An image of about 22 MB with only the binary, run as a non-root user with nothing
writable. Details: [docs/container.md](docs/container.md).

## Requirements

- Go **1.27.5** to build (pinned in `go.mod`; `GOTOOLCHAIN=auto` fetches it).
- vCenter Server or ESXi 6.7+ and an account with the **Read-only** role.
  Two optional privileges fill two more views:
  - *Global → Licenses* for **Licenses**
  - *Datastore → Browse datastore* for **Datastore files** and **Orphaned files**

## Documentation

- [Usage](docs/usage.md) — the UI, views, exports and saved scans
- [Architecture](docs/architecture.md) — how the code is laid out
- [Security](docs/security.md) — threat model and the controls in place
- [Development](docs/development.md) — building, testing, linting, releasing
- [Container](docs/container.md) — the locked-down Docker image
- [Contributing](CONTRIBUTING.md) (issues welcome; no outside pull
  requests) and the [security policy](SECURITY.md)

## Status

Released: v1.0.0 (December 2026), signed and notarized, at
[burrowscope.com/download](https://burrowscope.com/download/). All 30 views
are collected from live vCenter, tested on a 405-VM environment. What's
next: [burrowscope.com/roadmap](https://burrowscope.com/roadmap/).

## License

[FSL-1.1-ALv2](LICENSE.md) (Functional Source License, Apache 2.0 future
license). Use it for anything except building a competing commercial
product; each release becomes Apache 2.0 two years after it ships.
BurrowScope Pro is a separate, paid edition under its own terms. The
third-party software built into BurrowScope, and its licenses, are listed in
[notices/THIRD_PARTY_NOTICES.txt](notices/THIRD_PARTY_NOTICES.txt).

VMware, vSphere, vCenter and ESXi are trademarks of Broadcom. RVTools is a
trademark of its owner. BurrowScope is not affiliated with either.
