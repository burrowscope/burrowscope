# Security

BurrowScope handles vCenter credentials and a full description of your
infrastructure, and it runs a web server on your machine. This page lists
what it defends against and how.

## Threat model

| Threat | Example |
|---|---|
| Malicious websites in the same browser | A page you visit tries to call `http://127.0.0.1:7600/api/…` (CSRF), re-points its own domain at 127.0.0.1 (DNS rebinding), or frames the app (clickjacking) |
| Other users or processes on the same machine | Another account on a shared jump host connects to your BurrowScope port to read your scan or use your live vCenter session |
| Hostile inventory data | Anyone allowed to edit a VM sets its name or annotation to `<img onerror=…>` or `=HYPERLINK(…)` |
| Hostile saved scans | Someone sends you a crafted `.json` scan |
| Credential exposure | The password ends up in a log, error message, URL or browser storage |
| Network attackers | Interception between BurrowScope and vCenter |
| Pages once served on BurrowScope's port (**high**) | While BurrowScope isn't running, another program (or user) serves a page on the port BurrowScope will use. That origin is then theirs too: a **service worker** registered there sees every later page load (the private link included) and can stand in for the app to collect vCenter passwords; a script left in the browser's cache, or a value in `localStorage` (e.g. a certificate pin for its own fake vCenter), works the same way. See *Pages once served on BurrowScope's port* below |

## Controls

### Reachability
- **Loopback only.** `-addr` must be `127.0.0.1`, `::1` or `localhost`
  (`localhost` is pinned to 127.0.0.1, not resolved). There is no option to
  listen on the network.
- **Exclusive bind on Windows** (`SO_EXCLUSIVEADDRUSE`). Without it, another
  user could bind the same port with `SO_REUSEADDR` and serve a fake login
  page. Unix kernels already prevent this across users.
- **A random port per run.** Without `-addr`, BurrowScope listens on a
  port drawn at random (`crypto/rand`) from 49152–65535, new each run
  (the system's own choice of port is sequential on some systems). A
  fixed port would let anyone prepare that origin while BurrowScope isn't
  running (see below). With `-container` the port is fixed (7600) so it
  can be published; the container isn't a shared desktop.
- **Host header check** — only `127.0.0.1:<port>`, `localhost:<port>` and
  `[::1]:<port>` are accepted (HTTP 421 otherwise). This stops DNS
  rebinding.

### Pages once served on BurrowScope's port
A browser treats `http://127.0.0.1:<port>` as one origin, whatever program
answers there, and it is a secure context, so a page any program served
there earlier could register a service worker for it, cache responses
for it, or write to its storage. BurrowScope's page meets all of that
when it is served on the same port later.
- **Random port** (above): without `-addr` no one can know the next port
  in advance. Someone who sees the port while BurrowScope runs can serve
  it after it stops, but the next run uses another.
- **Workers are removed.** BurrowScope has no service worker, so a
  request for a worker script (`Service-Worker: script`, sent by the
  browser when it registers a worker or checks one for updates, for
  whatever path its script had) gets, instead of a 404 (which makes the
  browser keep the old worker), a fixed script that takes over at once,
  unregisters itself and reloads the tabs it controlled, which then load
  the real app. It is sent with `Service-Worker-Allowed: /` (the worker's
  scope may be above its script) and `Clear-Site-Data: "cache"`, which
  drops pages and scripts left in the browser's cache for this origin
  (BurrowScope's own responses are `no-store`). Not `"storage"`: in
  Chrome that deletes the worker's registration before the replacement
  can run, so the tab the old worker controls would stay under it. This
  answer is the same constant script for any path, token or not, and the
  Host check still applies; a page on another origin can't send that
  header without a CORS preflight, which fails. A `POST` with the header
  is handled like any other request.
- **Limits.** The browser checks a worker when a page it controls loads,
  so the first page load after the worker was planted still goes through
  it (and it sees that load's link) until the replacement takes over,
  about a second later. Use the terminal's link if that happens, as the
  launch code may already be used. With a fixed `-addr` (or
  `-container`), some things left there can't be reached from the
  server, because the browser never asks it: a worker registered with
  `updateViaCache: 'all'` whose script was cached for a day is checked
  against that cached copy and survives until it expires, and a page or
  script left in the cache with no worker is served from there. Neither
  is cleaned up, and nor is
  `localStorage` (with a fixed `-addr` nothing reads it: the theme and
  Recent are kept by BurrowScope, see *Preferences*; in a container only
  those two are kept there, never certificate pins, see *vCenter
  connection*).

### Authentication: per-run bearer token, no cookies
- A 256-bit random API token is generated at each start.
- **The browser is never launched with the token.** Launcher arguments are
  visible to other users (`ps`, `/proc/<pid>/cmdline`, Task Manager), so
  the browser gets a separate **one-time code** (`#boot=…`). It is valid for
  2 minutes and can be redeemed once through `POST /api/session` for the
  token.
  - If the code is redeemed a **second** time within those 2 minutes,
    someone raced you for it. The token is rotated, which revokes whoever
    got it. An error is logged, and a fresh link is printed in the terminal.
    That happens once per code: later redemptions are refused without
    rotating again, so replaying the code can't keep revoking your session
    or (in the Windows app) open a message box each time.
    After 2 minutes the code is simply expired. It may still be visible on
    the browser's command line, but it can't revoke your session.
  - If the code expires before any browser used it (a browser that took
    minutes to start), the Windows app, which has no terminal, shows the
    token link in a message box once. A code that was used and then
    leaked never triggers it.
- The terminal shows the token link (`#token=…`) for `-no-browser` use and
  recovery. Only people who can read your terminal see it.
- Secrets travel in the URL **fragment**. Fragments are never sent over
  HTTP, so they don't appear in logs, proxies or `Referer` headers. The app
  removes them from the address bar and keeps the token in
  `sessionStorage`: scoped to the exact origin (port included), and gone
  when the tab closes.
- Every `/api/` call needs `Authorization: Bearer <token>`, compared in
  constant time.
- **Why not a cookie:** browsers send cookies for `127.0.0.1` to *every* port
  on that host. Any other local web server (including one run by another
  user) would receive the session cookie and could replay it. A header
  token is only sent by our own page.
- Static files (HTML/CSS/JS) hold no data and are served without the token.

### Cross-origin protection
- A cross-site page can't attach the `Authorization` header without a CORS
  preflight, and the server sends no CORS headers, so CSRF fails. On top of
  that:
- requests marked `Sec-Fetch-Site: cross-site` or `same-site` (another port
  on this host) are refused;
- an `Origin` header has to be one of this server's loopback origins
  (`127.0.0.1`, `localhost` or `[::1]` on this port);
- request bodies have to be `application/json`, which HTML forms can't send.

### Browser hardening (every response)
`Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; font-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`,
`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`,
`Referrer-Policy: no-referrer`, `Cross-Origin-Opener-Policy`,
`Cross-Origin-Resource-Policy`, `Cross-Origin-Embedder-Policy`,
`Permissions-Policy`, `Cache-Control: no-store`.

### Compression (BREACH)
Scan data (overview, views, row details, CSV and JSON exports) is gzipped
when the browser accepts it: a large scan's views are tens of megabytes of
JSON. Responses that carry a secret are never compressed: `/api/session`
and `/api/login` (the token). Nor are the small ones (`/api/auth`,
`/api/state`, the live log) and an edition's own routes. BREACH needs a
secret and attacker-chosen text in the same compressed body, plus a way to
watch its size over many requests. The token is sent in the request's
`Authorization` header, never in a compressed response, so there is
nothing to recover from their sizes. The compressed responses do mix
untrusted text (VM names, annotations) with the rest of the scan; using
that to recover, say, a password written in an annotation would need
someone who can rename VMs, trigger a rescan for every guess, and watch
the encrypted traffic (in local mode it never leaves the machine). That
is accepted. XLSX is already a zip and isn't compressed again.

### XSS
- The app builds all DOM through `h()` in `web/static/dom.js`. Inventory
  values only ever become **text nodes**. Attributes come from a whitelist,
  `href` can only be an in-page `#anchor`, and status colors map through a
  fixed tone → class table.
- Charts (the Overview gauges) are built with `s()` in the same file. It
  allows only a few SVG elements (`svg`, `path`, `text`, `g`, `title`) and
  geometry attributes. Their values are computed numbers, and labels are
  text nodes.
- No inline scripts or styles anywhere; the CSP would block injected ones
  anyway. Bar widths and heat shades are set through CSSOM
  (`el.style.width`), which CSP allows; no `style=` attributes are
  written.
- `make js-check` fails the build if `innerHTML`, `outerHTML`,
  `insertAdjacentHTML`, `document.write`, `eval(` or `new Function` show up.
- Covered by a browser test that imports a scan full of HTML/script payloads
  and checks they render as literal text with no new elements and no
  dialogs.

### Spreadsheet injection
- **CSV:** cells beginning with `=`, `+`, `-`, `@`, tab or CR get a leading
  `'`. The exception is a numeric cell whose text is exactly a number (such
  as `-5`), which is written as is so spreadsheets read it as a number.
- **XLSX:** BurrowScope's own writer emits only inline-string cells and
  numeric cells. A numeric cell's content is a Go `float64` formatted by
  `strconv`, and non-finite values fall back to text. There is no code path
  that writes a formula, and inventory text never lands in a numeric cell.
  Text is clipped to Excel's 32,767-character cell limit, and a view
  longer than Excel's 1,048,576 rows ends with a row saying how many rows
  were left out (export that view as CSV for all of them). Past either
  limit Excel would call the file corrupt.

### Input limits
- Connect body ≤ 16 KiB; saved-scan import ≤ 2 GiB
  (`inventory.MaxScanBytes`: a scan at the object caps is ~700–900 MiB),
  at most 2 read at once (a third answers 503 with Retry-After, so uploads
  can't run the server out of memory); header ≤ 64 KiB; read-header
  timeout 10 s. The page sends a scan file straight from disk, never as
  one string.
- The server field accepts only `host` or `host:port` (hostname or IP; no
  scheme, path, query, userinfo or whitespace). The connection always goes
  to `https://<host>/sdk`.
- Imports have to match `SchemaVersion` and stay under object-count caps
  (VMs, hosts, clusters, other, vCenters; `filesUnlisted` counts as
  other). The note that lists unlisted datastores shows at most 5 reasons
  and 3 names each, every one cut to 200 characters, so a crafted list
  can't make it huge or slow to build. Their content is rendered as
  text like any other inventory.
- The caps are enforced while a scan is decoded (`inventory.Decode`), not
  after: JSON is far smaller than what it decodes to (an empty VM is 3
  bytes of JSON, ~800 bytes in memory), so a 256 MiB file of empty objects
  would take tens of GB before a check afterwards could refuse it. The
  object lists are read one object at a time, and decoding stops with
  "larger than BurrowScope supports" as soon as one is over its cap. The
  lists inside objects (a VM's disks, NICs and IPs, a host's NICs and
  paths, ...) and `notCollected` share a budget of 5,000,000 elements,
  counted in each object's JSON before it is decoded. A test checks that a
  million empty VMs cost no more to refuse than one past the cap.
- The scan object may have at most 64 members (it has ~20): each member
  that isn't a list is decoded on its own, so millions of tiny repeated
  or unknown members would otherwise cost minutes of CPU. A list given
  twice is refused too (each would be read in full), under any spelling
  `encoding/json` would match to it (case, and folds such as `ſ` for `s`).
- Accepted: strings cost what they take in the file, so a 2 GiB scan
  holds ~2 GiB of text, and two imports may run at once. In the free
  edition that is the user's own file; a shared network-mode server may
  want a memory limit (`GOMEMLIMIT`) or fewer import slots.
- Each value read (one object of a list, one other member, one key) may
  be at most 16 MiB of JSON. The limit is in the reader under the JSON
  decoder, so a huge string is refused before the decoder buffers it
  (a 64 MiB key used to allocate ~900 MB as it was decoded; refusing it
  now allocates ~64 MB). So decoding holds at most ~32 MiB beyond what it keeps, and
  what it keeps is bounded by the object caps plus the file's own text:
  a hostile 2 GiB file of 15 MiB strings peaked at 2.1 GB, a real
  160,000-VM scan (720 MiB) at 2.9 GB. Go 1.27.5 or later is required
  (`go.mod`'s toolchain): it fixes GO-2026-7038, where hostile JSON made
  `encoding/json` build error values out of proportion to its size.
- Report building is linear in the size of the scan. Cross-references
  (files per datastore, port groups per switch, VMs and datastores per
  cluster) are indexed once, so a crafted file can't make it multiply two
  large lists. A datastore names its hosts, and a host name stands for one
  cluster (the first host of that name in its vCenter, as names are unique
  there): thousands of same-named hosts in thousands of clusters can't make
  the datastores-per-cluster index datastores × clusters (a 774 KB file
  once took 790 MB and 21 s; now 41 MB and 35 ms). A test builds a 20,000-object inventory with 200,000 files
  in about 2 s. Overview findings are grouped with a set per rule, and a
  test builds 200,000 VMs that all raise the same finding.
- Row details are built only when a row is opened, so a view sends cells
  only. A crafted scan with a million files still makes a ~100 MB *files*
  view, and the server needs ~1.5 GB to hold its report. That is bounded by
  the caps enforced while decoding (above), and accepted: opening a
  hostile scan is what you chose to do, and a real scan that size is rare.
- Only one scan runs at a time (409 otherwise). Scans time out after 15 min.
  Datastore file listing then runs in the background for up to 30 min. A
  new scan, Disconnect or shutdown cancels it, and a result for a scan that
  is no longer loaded is discarded. Logging out of vCenter after
  Disconnect or a failed scan waits at most 10 s, so an unreachable
  vCenter can't hold the request, or the busy flag, for minutes.
- While a scan runs, Disconnect, Import and Demo are refused, and so are an
  edition extension's changes (`Host.NotBusy`). That way a
  finishing scan can't bring back a session you just closed.

### Editions
- An edition extension (BurrowScope Pro) is compiled into its own binary;
  nothing is loaded at run time from outside the binary.
- Its routes are registered on the guarded API mux under `/api/ext/`, so
  they get the Host, Origin, `Sec-Fetch-Site`, JSON-body and token checks
  like every other route. Scan files it reads go through
  `Host.DecodeScan`: the same size, `SchemaVersion` and object-count caps
  as an import (`inventory.Decode`). A scan it loads from elsewhere (Pro's
  history on disk) goes through `Host.Load`, which applies
  `inventory.Check`; a scan file it reads itself should be read with
  `inventory.Decode`, so the caps hold while it is decoded.
- `Host.Connect` gives an extension the connect form's checks: server
  address validation, certificate verification with SHA-256 pinning, no way
  to turn TLS checks off. Its sessions are read-only like the loaded scan's.
  An extension that keeps sessions (`edition.Closer`) logs out at shutdown.
- An extension's command-line commands (`edition.Commander`) run only when
  the first argument is exactly a command's name, with `edition.Tools`
  (the same `vsphere.Open` as the server). The free edition has none.
- Network mode (`edition.Network`, Pro only) replaces the loopback listener
  and the private link with the extension's HTTPS listener and a sign-in:
  - Only `/api/auth`, `/api/login` and the static files answer before
    sign-in; `/api/session` (the launch code) isn't routed, and `/api/quit`
    is refused. The Host and Origin checks use the configured names.
  - Session tokens are 256-bit, compared in constant time, and end after
    12 h, 1 h idle, sign-out, or a change to the account (`Stamp`: password
    changed or account removed). At most 20 per user and 1000 in all.
  - Failed sign-ins are counted before the password is checked (so a burst
    of parallel guesses can't slip past) and limited per address (an IPv6
    /64 counts as one), per name and address (5 in 15 min) and per name from
    anywhere (50), so a stranger can't easily lock someone out. A check that
    times out in the queue answers 503 and doesn't count. The failure table
    evicts its oldest entry rather than stop recording.
  - Names are printable ASCII (no case-folding aliases); the log names an
    account only if it exists, since people type passwords into the name
    field. The sign-in body has a 10 s read deadline, and an unauthenticated
    request's connection is closed rather than drained.
  - HSTS is sent unless the certificate is self-signed (so a renewed one can
    still be accepted). Proxy headers are not trusted for the client address.
  - Anyone signed in can make the server connect out, so it shouldn't
    become a network scanner. A failed connect answers only "Could not
    connect or sign in" (the detail, such as "connection refused" or a TLS
    error, goes to the server's own log: stdout, the journal or
    `service.log`); a timeout, a cancel and the
    certificate to pin still show. With `edition.NetworkConfig.Servers`
    (Pro's `-vcenters`) only those servers can be connected, by the
    connect form and by an extension's `Host.Connect` alike (403 for any
    other). Servers match by host, case-insensitively, and port (443 when
    left out). A bad entry stops the server at start, and a list of only
    bad entries would allow nothing. Pro redacts the same way in a
    scheduled scan's result and a failed refresh, and lets the allowlist's
    refusal through (`edition.ErrServerNotAllowed`). Without an allowlist,
    the time a connect takes (refused at once, or timing out) and the
    certificate prompt can still hint at what listens where: the allowlist
    is what closes that.
  - The browser's live log view is off: `/api/logs` answers an empty list
    and `serverLog: true`, and the page says the log is in the service
    log. The log holds that connect detail, other users' addresses and
    their vCenter usernames, which no signed-in user should read.
  - Scan-file uploads hold one of two slots while they are read; the
    server's 5-minute read timeout ends a slow one.
- `edition.KeepAliver` can keep the Windows app from its idle quit; only the
  extension decides, and an extension's state can only be changed with the
  token.
- Its browser modules are served from `/ext/` (GET only, no data, like the
  app's own files) under the same CSP. The page only imports `/ext/…js`
  paths that `/api/state` lists. The modules build DOM with `h()`.
- The free edition's Pro placeholders show the website name as text; the
  app still has no external links (`h()` only allows in-page `href`s).

### Container (`-container`)
- `-container` listens on every interface **of the container's network
  namespace** at a fixed port. It needs both the image's opt-in
  (`BURROWSCOPE_CONTAINER=1`) and a runtime marker (`/.dockerenv` or
  `/run/.containerenv`). A marker alone isn't enough: toolbox and distrobox
  sessions have one but share the host's network.
- **Unsupported:** `--network host`, or publishing without the `127.0.0.1:`
  prefix. Either puts the API on the LAN over plain HTTP, guarded only by
  the token; BurrowScope can't detect it from inside.
- The documented command publishes the port to the host's loopback only
  (`-p 127.0.0.1:7600:7600`). Publishing it on all interfaces would expose
  the API over plain HTTP, guarded only by the token; don't. The Host check
  still requires `127.0.0.1`, `localhost` or `[::1]` with that port, so the
  host port must match the container port.
- The image is `scratch` plus the binary and CA certificates: no shell, no
  package manager. It runs as UID 65532. The documented run uses
  `--read-only`, `--cap-drop ALL`, `--security-opt no-new-privileges`, a
  PID limit and a memory limit. In a container BurrowScope writes nothing
  to disk (trusted certificates are kept in memory for the run), so the
  read-only root needs no exceptions.
- The token is printed to the container's log. Anyone who can read
  `docker logs` (usually anyone in the `docker` group, who is root-equivalent
  anyway) can sign in.

### App endpoints
- `/api/logs` (the live log), `/api/ping` (the page's heartbeat) and
  `/api/quit` sit behind the same token, Origin and Host checks as every
  other API route. `/api/quit` only stops this process. A cross-site page
  can't trigger it, because it can't send the token.
- The log buffer always records debug detail, whatever the terminal's
  level. It holds the last 5,000 lines in memory, each line clipped to
  2,000 characters. Requests without a token are logged too, so a local
  process could push older lines out of the live log. The terminal copy
  is unaffected. It holds the same information the terminal shows at
  `-verbose`: server, username, object names, errors. It never holds
  passwords or tokens. Log text from vCenter or a scan file is rendered as
  text like all inventory. Polling `/api/logs` and `/api/ping` is not
  itself logged.
- Windows builds have no console. Without one, BurrowScope quits when no
  signed-in page has pinged for 5 minutes (two checks in a row, so waking
  from sleep doesn't trigger it) and no scan or datastore listing is
  running. A reissued private link is shown in a message box. Then it
  can't be left running unseen after the last tab closes.
- `/third-party-notices.txt` (the footer's **Licenses**) needs no token,
  like the app's own files: it is public, constant text (`notices.Text`,
  embedded at build; Pro sets its own before the server starts), served
  GET/HEAD only as `text/plain` with `nosniff`, behind the Host check and
  the security headers. The button opens it with `window.open` on that
  relative path.

### Credentials
- The password is sent once, in the connect request body, and used for the
  vSphere login. It stays in memory until that scan request ends, then it
  is dropped. The long-lived client is built from a URL **without**
  userinfo, so the password isn't kept with it.
- Never logged; `url.Error` values are rewritten so URLs can't leak into
  messages. A test asserts the password isn't in connection errors.
- Not stored by the browser app or BurrowScope; only server name and
  username go to **Recent** (see *Preferences*).
- License keys are masked (last group only) at collection time. The full key
  never enters memory structures, exports or saved scans.

### vCenter connection
- TLS is verified against the system trust store by default. A failure
  produces a clear message.
- Verification can't be switched off. For a certificate this computer
  doesn't trust, the user can pin that exact certificate by **SHA-256**
  fingerprint (SHA-1 thumbprints are refused). BurrowScope uses its own TLS
  dialer (`internal/vsphere/tls.go`) instead of govmomi's thumbprint
  fallback:
  - It verifies the certificate normally first.
  - Only if that fails does it compare the leaf certificate with the pin.
  - The check runs inside the TLS handshake (`VerifyConnection`), so the
    password is never sent to an unpinned certificate.
  - The fingerprint the user is shown comes from that same handshake.
- A pinned certificate that no longer matches is reported as *changed*,
  with an interception warning. Subject and issuer come from the server
  and are rendered as text.
- **Pins are kept by BurrowScope, on disk, not by the browser.** The
  file is `burrowscope/pins.json` in the user's config folder
  (`os.UserConfigDir`: `~/.config` on Linux, `~/Library/Application
  Support` on macOS, `%AppData%` on Windows): folder 0700, file 0600,
  written to a temporary file and renamed over the old one. It is read at
  every connect, at most 1 MB and 1,000 servers, keyed by host (lower
  case) and port, and only if it is a regular file (a FIFO would block the
  connect). A corrupt, oversized or non-regular file is ignored (and
  logged) and replaced at the next pin. Delete the file to forget the pins (or remove
  one server's entry, keeping the JSON valid); it takes effect at the next
  connect. Pins are not secret,
  but they decide which certificate gets the password.
  - **Why not the browser:** `localStorage` belongs to the origin
    `http://127.0.0.1:<port>`, not to BurrowScope. Any page ever served on
    that port, by a program squatting it while BurrowScope wasn't running,
    could plant a pin for its own server there, and the connect form would
    then send the password to that server's certificate without a prompt.
    Older versions kept pins there; such entries are ignored.
  - **A fingerprint from the browser is only a confirmation.** The server
    remembers (in memory) the untrusted certificate it last showed for a
    server, and accepts a fingerprint in `POST /api/connect` only when it
    matches that certificate, once: that is the user's *Trust and
    connect*. Then it is saved. Any other fingerprint is ignored (and
    logged), and the saved pin, if any, is used.
  - **Network mode keeps no pins.** Each connect to an untrusted
    certificate shows it and needs the user's confirmation, and what one
    signed-in user was shown can't be confirmed by another. One user's
    trust never applies to someone else's connect.
  - In a container (`-container`), whose file system is read-only, pins
    are kept in memory until it stops.
- Pinning needs a direct connection. With `HTTPS_PROXY` set, Go does the
  vCenter handshake through the proxy without BurrowScope's dialer. That
  fails closed: an untrusted certificate is refused and can't be pinned.
- Only read operations are used (property collector, license listing). Use
  an account with the **Read-only** role.
- The session is logged out on disconnect, on replacing a scan, and on
  shutdown. Shutdown also cancels a scan still in progress and waits for
  it to log out its own session.
- A scan runs as a server job, not in its request, so it survives a
  reverse proxy's timeout. Following it (`GET /api/scan?id=`) and
  cancelling it (`POST /api/scan/cancel?id=`) are API calls like the others: Host,
  Origin and token checks (and network mode's sign-in and `Guard`). In
  network mode everyone signed in shares the workspace, so anyone may
  follow or cancel the running scan, as anyone may close the scan; the
  answer kept for followers is the error or "done" (the state is built
  for whoever asks), never the password. A page follows the scan by the
  id it was given, so it never takes a later scan's answer for its own
  (cancelling without an id, before the page has one, stops whichever
  scan runs). A scan that panics logs out the session it opened.
  A panic in a scan (an answer the collector didn't expect) ends that
  scan with an error, not the process. At shutdown that logout gets at most 10 s, so
  an unreachable vCenter can't use up the edition extension's time to
  close.
- While connected, the session is kept alive with a `GetCurrentTime` call
  every 5 minutes (the password is not kept, so an expired session can't
  be renewed). This keeps a read-only session open for as long as
  BurrowScope stays connected; Disconnect, a new scan, Quit or shutdown
  ends it. If vCenter ends it anyway, Refresh drops it and says to connect
  again.

### Process and supply chain
- Opening the browser never uses a shell. It runs `/usr/bin/open` (macOS),
  `%SystemRoot%\System32\rundll32.exe url.dll,FileProtocolHandler`
  (Windows; avoids `cmd /c start`, which interprets `&` and `^`), or
  `xdg-open` / `wslview` (Linux/WSL, falling back to Windows' `rundll32.exe`
  by its full path). Where the OS fixes a program's location it is run by
  absolute path, so a lookalike earlier on `PATH` can't receive the
  one-time code; `xdg-open` and `wslview` vary by distribution and are
  still found on `PATH`. Only http(s) URLs to a loopback host are passed.
- The Windows `.exe` is a GUI-subsystem program (`-H windowsgui`). It
  calls `AttachConsole` and `MessageBoxW` from `kernel32` and `user32`.
  Both are KnownDLLs, so they always load from System32 and can't be
  hijacked by a DLL search-path attack.
- On Linux and macOS a warning is logged when running as root. It is never
  needed. There is no equivalent check for Administrator on Windows.
- Dependencies: govmomi only (plus its uuid/yaml). Spreadsheet export was
  written in-house instead of using a large library whose parser kept
  getting advisories, which also dropped x/net, x/crypto and x/text.
- `make check` runs gosec, govulncheck and golangci-lint with security
  linters.
- The demo site (`make demo-site`) holds only the built-in sample data,
  never a real scan. Its server stand-in (`demosite/demo.js`) builds
  DOM with `createElement`/`textContent` only; the banner link must be
  `https`, and the Free | Pro switch links relative paths or `https` only.
- App icon: the Windows resource (`.syso`) is generated by `go-winres`,
  which is pinned and used at build time only. Its output is committed and
  reproducible with `make icons`. The manifest requests no elevation
  (`asInvoker`). The macOS `.app` launcher only runs `open -a Terminal` on
  the binary inside the bundle.
- Releases (`ci.yml`, a `v*` tag, the `release` environment): every job
  checks that the tag is `vX.Y.Z[-rc.N]`, on `main`, and the checked-out
  commit's. Third-party tools never run where a signing secret can be
  reached: the release's version goes into the Windows resources in a
  separate `winres` job (go-winres) with no secrets, no OIDC token and no
  environment, and the signing job takes only its `.syso` files; on macOS
  the Apple secrets are only in the two signing steps, and the `.dmg`
  tools (dmgbuild, pinned wheels with hashes, `--only-binary`) run between
  them without them. The Makefile keeps only `[A-Za-z0-9._+-]` of `git
  describe`, so a tag name can't become shell text in a recipe.

### Preferences
- Local mode keeps the theme and **Recent** (the last 5 servers and
  usernames) in `burrowscope/prefs.json` in the user's config folder, as
  the pins file is kept: folder 0700, file 0600, a temporary file renamed
  over the old one, read afresh at each request, at most 64 KB, and only
  if it is a regular file (a FIFO would block). A corrupt, oversized or
  non-regular file is ignored (and logged) and replaced at the next
  change; one that can't be read is left alone. Delete it to forget them.
  Two copies running at once can overwrite each other's change (each
  writes whole fields); that costs a Recent entry or a theme, not
  security.
  Why: the random port gives each run a new origin, and `localStorage`
  with it.
- `GET`/`POST /api/prefs` and the `prefs` field of `/api/state` sit behind
  the token, Origin, `Sec-Fetch-Site`, Host and JSON-body checks. A write
  is checked strictly: the theme is one of `system`, `light`, `dark`; at
  most 5 entries, each a server the connect form accepts
  (`vsphere.ParseServer`, no surrounding space) and a username of 1–256
  bytes without surrounding space, control, formatting, line/paragraph
  separator or private-use characters; any
  other field is refused (400), so a password or fingerprint can't be
  stored. Entries read from the file are checked the same way; bad ones
  are dropped.
- The page (`/`, which needs no token) carries only the theme, as
  `data-theme` on `<html>` from that fixed set, plus `data-prefs="server"`,
  so the first paint is in the saved theme. Attributes only: the CSP is
  unchanged. Recent is never in the page.
- What's on disk is not secret, but it is a list of the user's vCenters
  and account names, readable by the user (and administrators). Nothing
  reads it to decide trust: Recent only fills in the connect form.
- **Network mode keeps none.** One shared list would show each signed-in
  user's servers and usernames to the others, so the server ignores a
  store there (`/api/prefs` is 404) and each browser keeps its own in
  `localStorage` (the service's origin is fixed).
- **A container, or no config folder**, also leaves them to the browser:
  a container's port is fixed, so `localStorage` lasts, and its file
  system is read-only. Without a config folder they last one run.
  `localStorage` on the loopback origin can be written by a page once
  served on that port (see *Pages once served on BurrowScope's port*);
  there it holds only the theme and Recent, which fill in the form and
  decide nothing.

### Update check (opt-in)
- Off unless the user ticks **Check weekly for new versions** (kept in the
  preferences file) or starts BurrowScope with `-update-check`. Only a
  release build (`vX.Y.Z` or `vX.Y.Z-rc.N`) checks; a development build,
  or a local build after a tag, never does.
- At most once a week (a day after a failure) it sends one `GET` to
  `<edition downloads>/<edition>/latest/VERSION` (the free edition's
  `https://downloads.burrowscope.com/free/latest/VERSION`; Pro's own host,
  `edition.Edition.Downloads`; fixed in the build, never from input): no cookie,
  no query, the User-Agent `BurrowScope/<version>`. That, and the IP
  address, is all the request tells the server (and a proxy, if
  `HTTPS_PROXY` sets one: Go's default transport uses it).
- Its state is guarded and its single goroutine ends with the app. A
  check still in flight when the user turns it off keeps nothing. A saved
  result dated in the future (a wrong clock, a hand edit) is dropped, so it
  can't stop the checks. Servers keep no result, so each start checks once
  (with `-update-check`).
- The answer is untrusted: status 200 only, no redirects, a 15-second
  timeout, at most 64 bytes, and only a plain `vX.Y.Z[-rc.N]` (numbers of
  at most 4 digits) is accepted; anything else is logged and ignored. The
  version is shown as text (`h()`), and the page never follows anything
  from the answer: **Check for updates** opens a fixed address.
- `POST /api/prefs` takes only `updateCheck` (a boolean) for it, behind the
  usual guards; the last result is written by the server, never the page,
  and a saved version that isn't valid is dropped on reading. In network
  mode the page can't change it (no preferences there; `-update-check`).

## Known limits

- Anyone who can read your terminal output, or your open browser tab's
  storage, can use the running instance. That is equivalent to access to
  your user account.
- Saved scans aren't encrypted. Store them like any other infrastructure
  documentation.
- Browsers record the full address, fragment included, in their history
  (and Chrome Sync can copy it). The **launch** link's code is dead after
  first use or 2 minutes. The **terminal** link's `#token=` works until
  BurrowScope quits, so if you open it by hand, it sits in your history
  until then.
- Another process running as **your own user** can always reach your
  loopback server and read your browser profile. That is outside what a
  local app can defend against.

## Review history

- 2026-10-30: an independent review of the first milestone found the token
  in the browser launcher's arguments (fixed by the one-time code), the
  token persisted in `localStorage` (now `sessionStorage`), a scan/disconnect
  race, Windows port sharing, and unbounded import sizes. All are fixed and
  covered by tests.
- Later reviews (certificate pinning, Compare, background file listing,
  the live log and quit, network mode, scale, resource use and several full
  audits) are kept in the maintainers' security review log; what they
  changed is described in this document. The 2026-11-04 audit found no
  critical or high issues and its fixes are described above.

## Reporting

Please report vulnerabilities privately to the maintainer rather than in a
public issue.
