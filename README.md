# i-Soft – Access Manager

A small web server that keeps a list of HSF access-control gateways (iAC1100, "nodes"),
shows which ones are online, where they stand on the site plan, and what they report
(cards, doors, vehicles) — all from one page instead of signing in to each node.

It is its own program, `hsf_node_manager`. It only **reads** from the nodes: nothing on
a node can be changed from here.

## What it does

- **Nodes** — add by IP or find them by scanning an IP range (Discover); rename, delete,
  put into groups; one page per node with its system status, Lua runtimes and plugins.
- **Dashboard** — totals, alerts, latest events, firmware versions, and a **site plan**
  on which each node is dragged onto a numbered position and follows its state live.
  A switch swaps the plan for charts.
- **Alerts** — a node offline, a node that rejected its stored login, a node on a
  different version from most.
- **Events** — what the nodes themselves logged, in columns with filters (node, result,
  event, type, time range), search and sorting; plus the manager's own log.
- **Operators** — several accounts with a role: Viewer, Operator or Administrator.

## Build

Needs CMake 3.20+, a C++17 compiler and [vcpkg](https://github.com/microsoft/vcpkg)
(the dependencies are listed in `vcpkg.json`: Crow, libcurl, SQLite, libsodium,
nlohmann-json).

```
cmake -S . -B build -DCMAKE_TOOLCHAIN_FILE=<vcpkg>/scripts/buildsystems/vcpkg.cmake
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

The output folder holds the executable, the shared libraries it needs, and
`node-manager-web/` (the UI, copied from `web/` after every build).

After adding a source file, run the first command again before building: sources are
globbed.

Only the Windows x86 build has been run and tested. A Linux ARM64 build compiles and
links, but has not been run on a device.

## Run

```
NM_ADMIN_PASSWORD=<choose one> hsf_node_manager
```

Then open `http://<server>:8200/` and sign in as `admin`.

| Variable | Default | Meaning |
|---|---|---|
| `NM_PORT` | `8200` | Port the web UI and API listen on |
| `NM_BIND` | `0.0.0.0` | Address to listen on; `127.0.0.1` keeps it local |
| `NM_DATA` | `<exe folder>/node-manager-data` | Database, key file and logs |
| `NM_WEB` | `<exe folder>/node-manager-web` | The UI files |
| `NM_ADMIN_PASSWORD` | *(empty)* | Creates the `admin` account, or resets its password |
| `NM_POLL_SEC` | `10` | Seconds between health checks of every node (2–3600) |

`NM_ADMIN_PASSWORD` is required on the very first start, because there is no default
password. After that, leave it unset: the account is stored. Set it again only to
change the password, or when locked out.

## Install on another machine

Copy three things, keeping them side by side: the executable, the shared libraries
next to it (on Windows: `libcurl.dll`, `sqlite3.dll`, `libsodium.dll`, `z.dll`), and
the `node-manager-web/` folder. The machine must be able to reach the nodes' web port
(8080 by default).

## Data

Everything lives in `NM_DATA`:

- `nodes.db` — nodes, groups, operators, history, and node passwords in encrypted form.
- `secret.key` — the 32-byte key those passwords are encrypted with. **If this file is
  lost, the stored node logins cannot be read and have to be entered again.** Back it
  up together with `nodes.db`.
- `logs/` — the server's own log.

## How a node is found and named

- **Discover** scans an IP range you type (`192.168.1.16/28`, `192.168.1.20-40`, or one
  address): every address receives one `GET http://<ip>:8080/api/health`, and whatever
  answers like a gateway is listed. At most 1024 addresses per scan — on a production
  network, keep the range narrow.
- **The name comes from the node.** A gateway publishes its own name in
  `/js/device_id.js` as `window.HSF_DEVICE_ID = "…";`. A node added without a typed
  name takes it; **Rename** changes the name in the manager only.
- **Naming convention:** `[GW<number>]-<site code>-<position>`, for example
  `[GW007]-NM2-07`. The name has to *end* with the site code and the position: that is
  how a node is offered its place on the plan (`NM2-07` → the plan whose `match` is
  `NM2`, position 7). The part in brackets is for people only.
- A node turns Offline after two missed health checks in a row.
- **Details and Events** need an account on that node, entered once on the node's page
  (for Events: one that may read logs). If the node rejects the login, the manager does
  not try again until it is entered anew — a gateway locks an account after repeated
  failures.

## Site plans

The plans are files of the web UI, described in `web/maps/maps.json`: for each plan an
`id`, a `name`, the `match` code used in node names, the `image`, its `width` and
`height`, optionally `crop` (the part of the picture shown, in percent), and `slots` —
each position's number and centre in percent of the image.

The repository ships two **sample** plans. A site's own plans go into
`web/maps/local/` (its own `maps.json` plus the pictures, with image paths like
`maps/local/plant.png`); that folder is used instead of the samples when it exists and
is kept out of version control.

The server stores only the pair plan + position for each node.

## Events

On every health-check interval the manager reads from each node the log entries it does
not have yet (`GET /api/logs/structured`, page after page, up to 2000 per node and
pass; a node read for the first time gives its newest 200) and keeps the newest 20000.
Whatever the node writes in its log (card numbers, names) is copied as it is. A node
that refuses the route is asked again after five minutes.

## Roles

**Viewer** sees everything and changes nothing but the own password. **Operator** also
adds, removes, renames and groups nodes, saves node logins and runs Discover.
**Administrator** also manages operators and settings. The server checks the role on
every request. The last enabled administrator cannot be removed, disabled or demoted.

## Trying it with many nodes

`tools/demo-nodes.js` (Node.js 18+) pretends to be many gateways on this machine and
adds them to a manager, with groups and positions on the plans; the pretend nodes drop
out and come back at random and log made-up door events. Use it only with a manager
that has its **own** data folder:

```
NM_PORT=8201 NM_BIND=127.0.0.1 NM_DATA=<empty folder> NM_POLL_SEC=5 NM_ADMIN_PASSWORD=<demo password> hsf_node_manager
DEMO_PASSWORD=<demo password> node tools/demo-nodes.js 45 http://127.0.0.1:8201
```

`DEMO_CHAOS=0` keeps all nodes up; `DEMO_RATE` is passages per node and minute.

Load check — does the manager lose events under heavy traffic? Against a fresh manager:

```
DEMO_BASE_PORT=19500 DEMO_CHAOS=0 DEMO_RATE=600 DEMO_SECONDS=40 node tools/demo-nodes.js 10 http://127.0.0.1:8202
```

It makes events for 40 s, then prints how many were made and how many were stored
(exit code 2 when any is missing).

## Known limits

- **No UDP discovery.** Discover is a TCP range scan the operator has to aim.
- **Nodes are keyed by `ip:port`.** A node whose address changes shows up as a new node.
- **Plain HTTP**, both the manager's own pages and its requests to the nodes. Put the
  manager behind a VPN or a reverse proxy.
- **Sessions are held in memory**: restarting the server signs everyone out.
- **Read-only.** No door control, no configuration or firmware push.

## Layout

```
src/        Config, Secret, NodeStore, HttpClient, NodeClient, Scan, Poller, Activity, Auth, App, main
shared/     logging, SQLite wrapper and password hashing, shared with the gateway project
tests/      check.h (tiny test harness), FakeNode (a stand-in gateway), one test file per module
web/        the UI: login, Dashboard, Nodes, Alerts, Events, Groups, Operators, Settings; css/, js/, maps/
tools/      demo-nodes.js (pretend gateways)
```
