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
  different version from most. **Acknowledge** marks one as "someone is on it".
- **Notifications** — a message to a Telegram chat and/or a webhook when a node stays
  offline, and when it is back.
- **Events** — what the nodes themselves logged, in columns with filters (node, result,
  event, type, time range), search and sorting; the manager's own log; and, for
  administrators, the operator log (who signed in, who changed what). **Export CSV**
  downloads what the filters show.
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
| `NM_TELEGRAM_API` | `https://api.telegram.org` | Only for tests and the demo tool |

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

- `nodes.db` — nodes, groups, operators, history, node passwords in encrypted form, and
  the open sign-ins (as a hash), so restarting the server signs nobody out.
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

## Alerts and notifications

Alerts are the conditions that are true right now; one clears itself when the problem
is gone. **Acknowledge** (operators and above) marks an alert as being handled, with an
optional note: it stays in the list, greyed, with who and when, and no longer counts in
the red number of the sidebar and the Dashboard. The mark goes away with the alert, so
the same node failing tomorrow is a new alert.

**Notifications** are set up by an administrator on the Settings page:

1. In Telegram, talk to `@BotFather`, send `/newbot` and keep the token it gives.
2. Add the bot to the group that should receive the messages (or write to it yourself).
3. Find the chat id: open `https://api.telegram.org/bot<token>/getUpdates` after a
   message was written in that chat and read `chat.id` (a group's id is negative).
4. On Settings → Notifications enter token and chat id, switch it on, and press
   **Send test message**. The answer says whether it was sent, and why not.

A webhook address can be given as well, or instead: every message is then also sent as
`POST` with JSON `{"kind", "text", "nodes": [{"name", "address"}], "at"}`, where kind
is `node_offline`, `node_online`, `login_failed`, `summary` or `test`.

How it behaves:

- A node must stay offline for a while (120 s unless changed) before anyone is told; a
  node that is back before that causes no message.
- "Back online" is sent only for a node whose failure was sent.
- More than 5 nodes at once become one message — a dead switch is one event.
- At most 20 messages in ten minutes; what is held back is counted in one later line.
- A message that cannot be sent is kept and tried again (30 s, then longer, up to
  10 min); the last problem is shown on the Settings page.

What leaves the server: node names and addresses in the message text, to Telegram
and/or the webhook. The bot token and the webhook address are stored encrypted and are
never shown again. The server needs a way out to `api.telegram.org` (HTTPS).

## Export

**Export CSV** on the Events page downloads every line that matches the search and the
filters set on the page (not only the page on show), at most 20 000 lines, in the order
chosen. The file is UTF-8 with a byte-order mark, so a spreadsheet shows Vietnamese
names correctly; a cell that begins with `=`, `+`, `-` or `@` gets a `'` in front
so it cannot run as a formula. Every signed-in operator may export; each export is a
line in the operator log.

## Operator log

Administrators see, as the third list on the Events page, what people did: sign-ins
(also failed ones), sign-outs, and every change — nodes, groups, operators, settings,
Discover runs, exports, acknowledgements — with who, when and from which address.
Passwords, the bot token and the webhook address are never written to it. It is as long
as the history is set to be (Settings → Events kept).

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

To try notifications without a real bot, add `DEMO_NOTIFY=1` and start the manager
with `NM_TELEGRAM_API=http://127.0.0.1:19000`: the tool then prints every message the
manager sends, and `http://127.0.0.1:19000/down/3` (`/up/3`) switches pretend node 3
off (on).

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
- **Read-only.** No door control, no configuration or firmware push.

## Layout

```
src/        Config, Secret, NodeStore, HttpClient, NodeClient, Scan, Poller, Activity, Notifier, Csv, Auth, App, main
shared/     logging, SQLite wrapper and password hashing, shared with the gateway project
tests/      check.h (tiny test harness), FakeNode (a stand-in gateway), one test file per module
web/        the UI: login, Dashboard, Nodes, Alerts, Events, Groups, Operators, Settings; css/, js/, maps/
tools/      demo-nodes.js (pretend gateways)
```
