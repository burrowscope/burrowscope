# Using BurrowScope

## Starting

Run `burrowscope`, or:
- **Windows:** double-click `burrowscope.exe`. If SmartScreen says it
  protected your PC (likely while a new release builds its reputation),
  choose **More info** → **Run anyway**.
- **macOS:** open the `.dmg`, drag **BurrowScope** to **Applications**, and
  open it from there. If macOS says it can't check the app (a build that
  isn't notarized, such as your own), open **System Settings** →
  **Privacy & Security** and choose **Open Anyway**, once.
- **Linux:** unpack the tarball, `cd` into the folder it makes
  (`burrowscope-linux-amd64` or `-arm64`) and run `./burrowscope`, or use
  the desktop launcher (see `INSTALL.txt` in that folder).

On macOS and Linux this opens a terminal window. On Windows no window opens:
BurrowScope goes straight to your browser, and you stop it with **Quit** in
the app's footer. If you close every BurrowScope tab instead, it quits on
its own after 5 minutes (never during a scan or datastore listing). A scan
you haven't saved is gone then, so use **Save scan** first. Started from cmd or PowerShell, the Windows app
prints to that window instead.

BurrowScope prints a private link and opens it in your default browser:

```
BurrowScope v0.1.0 is running at http://127.0.0.1:52817/
Your private link (keep it to yourself):

  http://127.0.0.1:52817/#token=…

Press Ctrl+C to quit.
```

The browser is opened with a separate one-time code. The link in the
terminal is for opening BurrowScope yourself (with `-no-browser`, over SSH,
or in another tab). A new link is made every time BurrowScope starts.

The port is picked at random each time (from 49152–65535), so no other
program can serve a page there beforehand and wait for BurrowScope's (see
[security.md](security.md)). The browser's own storage belongs to the
address, so it starts empty every run; BurrowScope therefore keeps
**Recent** and the theme itself, in `burrowscope/prefs.json` in your
config folder (`~/.config` on Linux, `~/Library/Application Support` on
macOS, `%AppData%` on Windows), next to the certificates you trusted. The
file holds the theme and, for each recent connection, the server and
username: never a password or a certificate. Delete it to forget them.
Without a config folder they are kept by the browser, for that run only.

If you open the address without the link you'll see a "locked"
page: paste the link from the terminal instead. If BurrowScope ever says
"access was reset", the launch code was used twice. That is harmless if you
opened it twice yourself. Use the new link it prints.

The launch code works for 2 minutes. If your browser takes longer than that
to open, the page says the link has expired; use the link from the
terminal. The Windows app has no terminal, so it shows that link in a
message box instead.

## Connecting

Enter the **server** (`vcsa01.example.com` or `vcsa01.example.com:443` — no
`https://`), **username** and **password**, then **Connect and scan**.

- Use an account with the vCenter **Read-only** role. BurrowScope never
  changes anything. Two optional privileges add views:
  - *Global → Licenses*: **Licenses**
  - *Datastore → Browse datastore*: **Datastore files** and **Orphaned files**
    (this lists files; it can't change them)

  Without them, those views say exactly which privilege is missing.
- **Untrusted certificates.** If this computer doesn't trust the server's
  certificate (self-signed, private CA, wrong name or expired), BurrowScope
  stops before sending your password. It shows the certificate's **SHA-256
  fingerprint**, subject, issuer and expiry.
  - Compare the fingerprint with the real one, then choose **Trust and
    connect**. To get the real one, look at the vCenter appliance's
    certificate in its management UI, or run this on the vCenter shell:
    `openssl x509 -in /etc/vmware-vpx/ssl/rui.crt -noout -fingerprint -sha256`.
  - Trusting pins that exact certificate for that server. BurrowScope
    remembers it on this computer, in `burrowscope/pins.json` in your
    config folder (`~/.config` on Linux, `~/Library/Application Support`
    on macOS, `%AppData%` on Windows). Delete that file to forget the
    certificates you trusted. A BurrowScope server in network mode keeps
    none: it asks at every connect.
  - If the server later presents a different certificate, you get a
    **The certificate has changed** warning. That's expected after a
    certificate renewal. Otherwise, someone may be intercepting the
    connection. Choose **Replace trusted certificate** only if you know
    the certificate was renewed.
  - Certificate checks can't be switched off. To avoid the prompt, install
    your vCenter's root CA on this computer.
  - Pinning needs a direct connection. If `HTTPS_PROXY` is set, a
    certificate this computer doesn't trust is refused outright, with no
    prompt to pin it.
- The password is not stored anywhere. The last 5 servers and usernames
  are remembered under **Recent**: in `burrowscope/prefs.json` in your
  config folder (see above; delete it to forget them). A BurrowScope
  server in network mode, or in a container, leaves them to your browser.
- A scan of a large vCenter can take minutes. **Cancel** under the
  progress message stops it. The scan runs in BurrowScope, not in the
  browser's request, so closing the page or a proxy timing out doesn't
  stop it; the page keeps checking on it until it's done.
- While you are connected, BurrowScope keeps the vCenter session alive
  (a light request every 5 minutes), so vCenter's idle timeout doesn't end
  it between scans. If vCenter ends it anyway (an administrator, a
  restart), **Refresh** says the session has expired: the scan stays open,
  no longer live, and you connect again to scan anew.

Alternatively **Open a saved scan (.json)** (up to 2 GB) or **Explore with
demo data**.

## The screen

- **Top bar** — the row filter (in a view), a **Refresh** icon (live
  connections), **Compare…**, and two buttons with menus:
  - **Export to Excel** downloads every view as one workbook at once; its
    arrow opens the other downloads: the **CSV of this view** (in a view)
    and **Save scan** (JSON, to open later).
  - **⋯** holds Refresh and **Close scan** (or **Disconnect**); Quit is in
    the footer.

  Pro features appear in these places with a **Pro** tag (see
  *BurrowScope Pro*). On a phone the buttons show icons only, and the
  filter gets its own row in a view.
- **Sidebar** — **Overview**, then collapsible groups (collapsed by
  default): Compute, Storage, Network, Health & hygiene, Compliance, and
  **BurrowScope** (the live log, and help & feedback). The group you're working in opens
  automatically. Type in **Find a view…** to search all views by name or
  RVTools tab name.
- **Sidebar foot** — what's loaded (server, source and collection time),
  with **Listing datastore files…** above it while that runs. It stays in
  view however far you scroll.
- **Back to top** — a button at the bottom right once you've scrolled down.
- **Overview** — always the starting page, laid out as a dashboard:
  - **Tiles:** VMs, hosts, datastores, snapshots and findings, each with a
    split bar (e.g. VMs on/off).
  - **Capacity:** CPU, memory and storage gauges per cluster (amber from
    75%, red from 90%) and a host load grid (top: CPU, bottom: memory).
    The cluster buttons narrow both to one cluster.
  - **Inventory health:**
    - **Needs attention** and **Findings by area**;
    - the fullest datastores;
    - snapshot age;
    - guest operating systems;
    - VMware Tools state.
  - **Start from a task.**

  Click any tile, bar, host or finding to jump to the rows behind it.
- **Views** — each shows its matching RVTools tab, a one-line explanation,
  and a sortable table (click a header: ascending → descending → off).
  The filter box matches any cell.
- **Row detail** — click a row (or focus it and press Enter) to open the
  full record on the right. ↑/↓ move between rows, Esc closes. Details load
  when a row is opened, which keeps even very large views quick to open.
- **Theme** — the footer switch picks **System** (the default, which follows
  your OS light/dark setting), **Light** or **Dark**. The choice is
  remembered with **Recent** (in `prefs.json`, or by the browser in
  network mode and in a container).
- **Quit** — in the footer. Stops BurrowScope, the same as Ctrl+C in its
  terminal.
- **Licenses** — in the footer: the licenses of the third-party software
  built into BurrowScope (also `burrowscope -notices`).
- **Quit** and **Disconnect/Close** ask first, in a dialog inside the page,
  because unsaved scan data is lost. **Cancel** (the default) or Esc keeps
  everything as it was.

## Live log

**BurrowScope › Live log** shows what BurrowScope is doing as it happens:
connecting, each collection step, each datastore as it is listed, and
every page request. It shows everything, including verbose debug detail,
even if BurrowScope was started without `-verbose`; that flag only affects
the terminal. Raise the level (Info, Warn, Error) to see less, use the top
bar to filter lines, and **Pause** to stop it scrolling. The last 5,000
lines are kept, in memory only.

On a network service (Pro) the live log is not shown in the browser: it
holds other users' details. It is in the service's own log
(`journalctl` or `service.log`) on the server.

## Help & feedback

**BurrowScope › Help & feedback** is how to reach us. **Email support**
and **Suggest a feature** open your email app with a message to
support@burrowscope.com, the subject set and your BurrowScope version
filled in; you choose what to send. **Copy address** copies the address
instead, and **See the roadmap** opens what's planned in your browser.
BurrowScope itself sends nothing.

The **Updates** card shows your version. **Check for updates** opens the
download page in your browser. **Check weekly for new versions** is off
until you tick it: then, at most once a week, BurrowScope asks
downloads.burrowscope.com for the latest version number (that request
carries your IP address and BurrowScope's version, nothing else) and says
when a newer one is out. The choice and the last answer are kept in the
preferences file. On a server or in a container it is set with
`-update-check` instead (on a desktop the flag turns it on at every start,
whatever the box says). Only release builds check. A proxy set in
`HTTPS_PROXY` is used, so it sees the request too.

Tables show 500 rows at a time; use **Show more** at the bottom.

## Views

| Group | View | RVTools tab |
|---|---|---|
| Compute | Virtual machines | vInfo |
| | vCPU allocation | vCPU |
| | Memory allocation | vMemory |
| | ESXi hosts | vHost |
| | Clusters | vCluster |
| | Resource pools | vRP |
| Storage | Virtual disks | vDisk |
| | Guest partitions | vPartition |
| | Datastores | vDatastore |
| | Host HBAs | vHBA |
| | Multipathing | vMultiPath |
| | Datastore files | vFileInfo |
| Network | VM network adapters | vNetwork |
| | Standard switches | vSwitch |
| | Port groups & VLANs | vPort |
| | Distributed switches | dvSwitch |
| | Distributed port groups | dvPort |
| | VMkernel adapters | vSC_VMK |
| | Host physical NICs | vNIC |
| Health & hygiene | Snapshots | vSnapshot |
| | VMware Tools | vTools |
| | Orphaned files | vHealth |
| | Health checks | vHealth |
| | Connected CD/DVD & USB | vCD · vUSB |
| | VM hardware versions | vInfo |
| | Overcommitment | derived |
| | Powered-off VMs | vInfo |
| Compliance | Licenses | vLicense |
| | ESXi versions & builds | vHost |
| | vCenter details | vSource |

## Health checks

Findings are grouped on the Overview and listed one by one under
**Health checks**. Thresholds:

| Check | Warning | Critical |
|---|---|---|
| Snapshot age | > 7 days | > 30 days |
| Datastore free space | < 15% | < 10% |
| Datastore inaccessible | | yes |
| Guest partition free space | < 10% | < 5% |
| Datastore provisioned > capacity | yes | |
| VMware Tools | outdated / upgrade available / too new for the host | not running on a powered-on VM |
| Memory | ballooning | swapping |
| Dead storage paths | | any |
| ESXi version | | older than 8.0 (out of general support) |
| Host uptime | > 365 days | |
| Host disconnected / maintenance | yes | |
| Cluster vCPU : pCore | > 4 : 1 | |
| Cluster vRAM : pRAM | > 1.5 : 1 | |
| Connected CD/DVD or USB | yes | |
| Promiscuous mode allowed on a vSwitch | yes | |
| License expiry | < 90 days | expired / over capacity |
| Info only | E1000 NICs, VM hardware 4+ versions behind, orphaned files | |

Free-space percentages are rounded down to one decimal (9.96% free shows
as 9.9%), so a value never reads at a threshold it is under. Standalone
hosts, outside any cluster, are checked together as **(standalone
hosts)** in the cluster ratios, Clusters and Overcommitment. Clusters are
told apart by vCenter, so same-named clusters in a combined scan are
counted separately.

Datastores and guest partitions that report no capacity (e.g. an
inaccessible datastore) are not judged on free space; their free % shows
as *Unknown*. The Overview's datastore tile counts inaccessible datastores
apart from healthy ones, whatever capacity they last reported.

## Orphaned files

When the scan account can browse datastores, file listing runs **after**
the scan opens, because it can take several minutes on large datastores.
Everything else is usable right away. The top bar shows **Listing datastore
files…**, and a notice appears when **Datastore files** and **Orphaned
files** are ready. The terminal log shows one line per datastore. A saved
scan or export taken before then has these two views as "not collected".

Each datastore gets 5 minutes, and the whole listing 30 minutes. A
datastore that can't be listed (permission denied, an error, over its 5
minutes, or not reached before the 30 minutes ran out) doesn't throw away
the others: the views keep what was listed and say they are
**incomplete**, naming the datastores left out and why. So do *Health
checks* (its orphan findings), the Overview (*Datastore files
incomplete*), the Excel sheets of those views (a last row), and the CSV's
file name (`…-files-partial-…`). A saved scan lists every datastore left
out, with why, under `filesUnlisted`. Only when no datastore could be
listed are the views "not collected".

A virtual disk, snapshot delta or `.vmx` counts as orphaned when no VM or
template in this vCenter uses it. BurrowScope compares every file on the
datastore against each VM's full file layout. For an inaccessible or
orphaned VM, whose layout vCenter cannot read, nothing directly in its
folder is flagged (subfolders still are). A VM whose layout the scan
account cannot read is treated the same way for the folders of its `.vmx`
and disks. Content library folders (`contentlib-…`) are listed but not
checked: their items belong to the library, not to a VM. Check before
deleting:

- Another vCenter, or a standalone ESXi host, may use the same datastore.
- A VM being created or migrated at scan time can briefly look orphaned.
- vSAN and vVols datastores are listed but not checked: their folder names
  don't match the paths VMs report, so everything would look orphaned.

vSphere housekeeping folders (`.vSphere-HA`, `.sdd.sf`, …) are left out.

## Exports and saved scans

- **Export CSV** (per view) — cells starting with `= + - @`, a tab or a carriage return are prefixed
  with `'` so spreadsheet apps do not run them as formulas. Plain numbers,
  negative ones included, stay numbers. The file is UTF-8 with a byte
  order mark, so Excel shows names and symbols such as "—" correctly.
  Fields are separated by commas. Excel opens a CSV with the list
  separator of Windows' region settings, which is `;` in many European
  locales (German, French, …): there the whole row lands in one column.
  Use **Export to Excel** instead (an `.xlsx` has no separator), or in
  Excel use *Data → From Text/CSV* and pick *Comma* as the delimiter.
- **Export all to Excel** — one sheet per view, header row frozen, filters on.
  Numbers are real numbers you can sum, filter and chart:
  - sizes in **GiB** (header says so, e.g. *Capacity (GiB)*)
  - CPU in **MHz**, link speed in **Mb/s**, ages in **days**
  - percentages as Excel percents, dates as Excel dates

  Cells that are words in the app ("Unlimited", "—", "Link down") stay text.
  Excel limits a sheet to 1,048,576 rows and a cell to 32,767 characters.
  Longer text is cut off with "…", and a bigger view ends with a row saying
  how many rows were left out: export that view as CSV to get them all.
  An incomplete view (see *Orphaned files*) ends with a row saying so.
- **File names** — `burrowscope-<server>-<view>-<date>-<time>`, with the
  time the scan was collected in this computer's local time.
- **Save scan** — the complete scan as JSON. Open it later with **Open a
  saved scan**, on any machine, without vCenter access. License keys are
  masked before they are ever stored; still treat scan files as sensitive
  (they describe your infrastructure). A saved scan shows its ages
  (snapshots, uptime, license expiry) as of when it was collected, not
  today, and the sidebar says so.

## BurrowScope Pro

Some features are part of **BurrowScope Pro**, a separate paid edition.
The free edition shows them in the top bar with a **Pro** tag; clicking one
explains what it does. Comparing scans (**Compare…**) is the first of them.
See burrowscope.com.
