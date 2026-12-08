# Architecture

```
browser (SPA)  ──fetch + Bearer token──▶  internal/server  ──▶  report
     ▲                                       │    │                  ▲
     │ embedded static files (web/)          │    └─ export          │
     └───────────────────────────────────────┘                       │
                                            inventory.Inventory ─────┘
                                                  ▲        ▲        ▲
                                    internal/vsphere   demo   saved-scan JSON
                                      (govmomi)
```

One data model, three sources. Every source produces an
`inventory.Inventory`; every view, row detail and finding is derived from it
by `report.Build`. So live scans, demo data and imported scans behave the
same, and the report logic is tested without a vCenter.

Saved scans are read with `inventory.Decode`, which enforces the
object-count caps while it decodes (see `docs/security.md`). A report is
built as of the scan, `Inventory.AsOf`: snapshot ages, uptime and license
expiry are measured from when the scan was collected, not from now, so a
saved scan opened months later reads as it did then.

## Layout

| Path | Responsibility |
|---|---|
| `cmd/burrowscope` | The free edition's `main`: `app.Main(edition.Free())` |
| `app` | The program: flags, loopback (or container) listener, token, browser launch, graceful shutdown |
| `edition` | Plug-in points for other editions (see *Editions*) |
| `inventory` | Plain data model of one scan; JSON shape of saved scans (`SchemaVersion`) |
| `internal/vsphere` | Read-only collector: login (TLS with optional SHA-256 certificate pinning), one container view, property retrieval per object type |
| `demo` | Deterministic demo inventory that exercises every view and finding |
| `report` | Pure functions: inventory → 30 views, row details, findings, overview |
| `export` | CSV (formula-safe) and a minimal XLSX writer |
| `internal/server` | HTTP API, static file serving, security middleware |
| `internal/browser` | Opens the default browser per OS without a shell |
| `internal/logbuf` | slog handler that keeps the last 5,000 log lines (all levels) for the live log, and passes lines on to the terminal at its own level |
| `internal/version` | Build metadata set by `-ldflags` |
| `web` | Embeds `web/static` (HTML, CSS, vanilla JS modules; no build step) |
| `tools/mkicons` | Build-time only: draws the app icon into `assets/icon` (PNG, ICO, ICNS) |
| `demosite`, `tools/mkdemo` | Build-time only: the static demo site, for any edition (see *Demo site*) |
| `packaging` | macOS `.app` Info.plist and launcher, Linux `.desktop` file and install notes |

## Collection

`vsphere.Session.Collect` creates one recursive container view from the root
folder and retrieves only the properties it needs, type by type, in
dependency order (names and parents → clusters → datastores → distributed
switches → hosts → resource pools → VMs → licenses). Later steps resolve
references collected earlier (host → cluster, LUN → datastore, port-group
key → name). Optional sections (licenses, pools, distributed switches) that
fail for lack of privileges are recorded in `NotCollected` and shown as
"not collected" instead of failing the scan.

Datastore files are listed **after the scan is loaded**, because large
datastores can take many minutes:
- `Collect` returns the inventory with the *files* and *orphans* views
  marked pending, plus a `vsphere.FileScan`.
- The server runs it in the background (`startFileScan`, 30 min budget),
  while the user already works with everything else. `/api/state` lists
  the pending views, and the SPA polls it, shows "Listing datastore
  files…", and gives a notice when they arrive.
- `FileScan.Run` returns a *copy* of the inventory, and the server swaps it
  in only if that scan is still loaded. A newer scan, Disconnect or
  shutdown cancels it.

Each accessible datastore is searched with the datastore browser (4 in
parallel, 5 min timeout each), with one log line per datastore. Files are
compared with the set of paths every VM's `layoutEx` and config
reference, and unreferenced disks and configs are marked orphaned. A VM
without a config (inaccessible or orphaned) claims its `.vmx` (from
`summary.config.vmPathName`) and the files directly in that folder (not
its subfolders, so a `.vmx` in a shared folder hides nothing below it),
since its disks are unknown. A VM with a config but no `layoutEx` claims
the folders of its `.vmx` and disks the same way, since snapshot parent
disks are unknown. Content library folders (`contentlib-*` at the
datastore root) are never judged. A stopped or timed-out search also cancels its browser task on
vCenter, so it does not keep running on the host. When a
section is skipped, `NotCollectedReasons` records why (e.g. the missing
privilege), and the view shows that text.

Snapshot size is estimated from `layoutEx`, as vCenter counts it: each
snapshot's state/memory files plus the delta disks written after it was
taken (in its children's disk chains but not its own; the current
snapshot also gets the live delta). Chains are compared per disk, and
only for disks in the snapshot's own layout, so a disk added later is not
charged to it. The base disk is never counted. `Snapshot.Memory` records
whether the layout has a memory file (`memoryKey` ≥ 0); it is nil without
a layout or in older scans, and the report then guesses from the
snapshot's power state.

## Reports

`report.specs` is the single list of views (ID, group, label, RVTools tab,
description, columns, builder). Builders return rows of `Cell`s (text, tone,
optional numeric sort key) and a detail of sections — field lists or small
tables — so the UI renders any view generically. Findings come from
`index.findings()` and are grouped by rule for the Overview.

Row details are built **on demand**. A row keeps a function that builds its
detail, and `/api/views/{id}` sends cells only. The SPA fetches
`/api/views/{id}/rows/{n}?rev=…` (`n` is the row's position in the view)
the first time a row is opened, and keeps it. `rev` comes with the view:
the server bumps it whenever it replaces the report (a scan, datastore
files arriving, an edition extension changing it). A stale `rev` gets 412, and the SPA reloads the
view instead of showing another row's detail. Details are most of a view's
size, and one VM's detail used to be built for every view that lists the
VM. With 20,000 VMs this took the report build from 1.7 s to 0.15 s, and
the VMs view from 44 MB to 3 MB. A detail that lists other objects by
name (a datastore's VMs, a cluster's hosts) must be built inside that
function too: names need not be unique in a scan, and n same-named
datastores with n VMs would otherwise build n² cells.

The Overview is a dashboard. `Overview.KPIs` carry `Parts` (the split bar
under each tile), and `Overview.Dashboard` (`dashboard.go`) holds:
- per-host load;
- findings by area;
- the 8 fullest datastores;
- snapshot age buckets;
- the top guest OSes, with the rest folded into "Other";
- the VMware Tools split.

All of it is a snapshot of one scan; there are no trends, because scans
aren't kept. Status colours on the charts (`--st-ok`, `--st-warn`,
`--st-crit` in `app.css`) were checked for colour-blind separation in both
themes. Gauges turn amber at 75% and red at 90%.

## Editions

The free edition is this repository. A paid edition (BurrowScope Pro) is a
separate program in its own private repository: it imports this module
and calls `app.Main` with an `edition.Edition` whose `Ext` adds features.
This repository never contains Pro code.

`inventory`, `report`, `demo`, `edition` and `app` are public packages for
that reason; everything else stays in `internal/`. An `edition.Extension`:
- registers API routes under `/api/ext/`, behind the same Host, Origin and
  token checks as the built-in API;
- `Augment`s every report the server builds, e.g. adding a view with
  `report.AddView` (`report/extend.go` exposes row and cell builders and
  the views' own formatting);
- reports its state to the page in `/api/state` (`ext`), and resets it
  when the scan is closed;
- serves its browser modules at `/ext/`; `/api/state` lists them in
  `edition.scripts`, and the page imports them at startup. They register
  sidebar groups, top-bar actions and an Overview banner through
  `web/static/plugins.js`, and build DOM with `h()` like the rest of the
  app.

The server calls the extension through `edition.Host`: the loaded scan,
`Load` (open a scan the extension has, e.g. from a history), `Rebuild`, the
busy check, and `DecodeScan` (the import checks). An extension that also
implements `edition.Flagger` adds command-line flags.

Three more optional interfaces let an extension hold scans of its own (Pro's
several vCenters):
- `edition.Combiner`: the server reports on what `Combine` makes of the
  loaded scan. Exports, Save scan and the source shown use that too.
- `edition.Rescanner`: Refresh calls `Rescan` after rescanning the loaded
  scan, before the report is rebuilt, while the server is busy.
- `edition.Closer`: `Close` runs at shutdown (e.g. to log out).

An extension can also add command-line commands (`edition.Commander`):
`burrowscope <name> …` runs the command instead of the app, with
`edition.Tools` (a `Connect` like the server's, and a logger); `-help` lists
them. `edition.KeepAliver` keeps the app from its idle quit (e.g. while
schedules exist). The `export` package (CSV, XLSX) is public so commands can
write the app's exports.

An extension can also run BurrowScope as a network service
(`edition.Network`): when its `NetworkMode` returns a `NetworkConfig`, the
program serves on that HTTPS listener instead of loopback, with no private
link, browser or Quit. People sign in with a username and password
(`POST /api/login`, checked by `Authenticate`) and get a session token used
like the link's; `GET /api/auth` tells the page which screen to show
("link" or "login") and the edition's name. Everyone signed in shares one
workspace (the open scan); `/api/state` lists who is signed in. Sessions end
after 12 h, after 1 h idle, at sign-out, or when the account's `Stamp`
changes (password changed or account removed). `app.Run` runs the program
under a service manager, which stops it by cancelling the context.

`Host.Connect` signs in with the connect form's checks and returns an
`edition.Session` (`Scan`, `Logout`); `Host.WriteConnectError` answers like
the connect form (400 for bad input, certificate details for pinning);
`Host.TryBusy` holds the busy flag a scan holds. A combined scan lists its
vCenters in `Inventory.Sources`, and each top-level object names its own in
`Origin`. In the page, plug-ins
can also add a `connect` node (the connect screen); the app host gives them
`h`, `svg` (chart SVG), `call`, `download` and the app's dialogs.

An extension's `actions` are either top-bar buttons (`{key, node}`) or menu
items (`{key, place, label, sub, icon, run}`, `place` being `export`, the
Export menu, or `more`, the "⋯" menu). The free app builds the menus
(`menuButton()` in `app.js`: keyboard, Escape, click outside), so items
render like its own. Without an extension, the top bar and menus show Pro
features as placeholders with a **Pro** tag in the same places
(`PRO_FEATURES` in `app.js`); an extension's action with the same key
replaces one.

## Container

`Dockerfile` builds a static binary into an empty (`scratch`) image that
runs as UID 65532 with `-container`. That flag listens on every interface of
the container's own network, at the `-addr` port, and doesn't open a
browser. It needs the image's `BURROWSCOPE_CONTAINER=1` and a runtime
marker (`/.dockerenv` or `/run/.containerenv`); otherwise it is refused,
because outside a container it would put BurrowScope on the network. The documented run command
publishes the port to the host's loopback only. See `docs/container.md`.

## Frontend

Vanilla ES modules, no framework and no bundler, embedded with `go:embed`.

- `dom.js` — the only way the app creates DOM: `h()` writes text nodes and
  whitelisted attributes; `icon()` draws a fixed SVG set.
- `api.js` — token bootstrap and `fetch` wrapper; downloads go through
  `fetch` so the token stays in a header.
- `app.js` — state, hash routing (`#/overview`, `#/view/<id>`), screens.

The app always lands on Overview after loading a scan.

## Demo site

`make demo-site` builds `dist/demo-site`: a static copy of the app that
needs no BurrowScope server, so it can be hosted anywhere (e.g. GitHub
Pages) to show would-be users what the app looks like. The `demosite`
package does the work (`tools/mkdemo` is its command line):
- starts the real server in-process with demo data loaded, and records
  every read-only API response: state, overview, every view, every row's
  detail, the live log, and every export file (`downloads/`);
- copies the embedded app and adds `demo.js` and `demo.css` to
  `index.html` (with `noindex`).

It works for any edition: `demosite.Options` takes the edition, its own
endpoints to record (`Gets`, `Downloads`), and a `Prepare` step that can
call the server first (e.g. open a comparison). `Scenes` are actions that
should work in the demo although they change what the app shows (Pro:
opening or comparing a kept scan). Each is recorded as a snapshot of its
own: from the prepared state (the scan is closed, which resets the edition,
and loaded and prepared again), the request is made and everything is
recorded again, into `demo-scene-N.json` and `downloads/scene-N/`. `Edit`
may change a recorded response first (Pro marks those scans "try it"). An edition's browser
modules are copied under `ext/`; the app imports them relative to the
page, so a demo also works from a folder such as `/demo/pro/`. Pro builds
its own demo with it, in its own repository.

`demo.js` is a classic script, so it runs before the app's module. It
replaces `fetch` for `/api/*` and answers from `demo-data.json`. A scene's
request switches it to that scene's snapshot. Anything else that would
scan, import or change something is refused with a message, which the app
shows as a notice. Every file picker (the app's hidden file inputs, and
any visible one) shows a notice that the demo can't open files instead.
Quit and Close go back to the site's home page. It also puts a
"Demo" banner with a "Get BurrowScope" link (`DEMO_LINK`) at the bottom of
the page, and, when built with `-pro-demo`, a "Free | Pro" switch to the
other edition's demo. The site uses relative paths, so it works from a
subpath. It is generated, not committed: rebuild it after UI or report
changes.

It must be served over HTTP: from `file://`, browsers block the app's
module script and `fetch`. Opened that way, `demo.js` says so instead of
leaving a blank page. `make demo-serve` builds it and serves it on
loopback (`127.0.0.1:7650`) for a local look.
