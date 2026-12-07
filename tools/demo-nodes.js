// Demo / soak helper: pretends to be many gateways on this machine and puts them
// into a Node Manager, so the UI can be watched with a full plant instead of one node.
//
//   node demo-nodes.js [count] [manager-url]
//
//   count        how many pretend nodes (default 45)
//   manager-url  the manager to fill (default http://127.0.0.1:8201)
//   DEMO_PASSWORD  the manager's admin password (default nm-demo-2026!)
//   DEMO_CHAOS=0   keep every node up (default: nodes drop out and come back at random)
//   DEMO_RATE      door passages per node and minute (default 2; 0 = no door events)
//   DEMO_BASE_PORT first port minus one (default 19000)
//   DEMO_NOTIFY=1  also stand in for Telegram and a webhook on the first port
//                  (default 19000): start the manager with
//                  NM_TELEGRAM_API=http://127.0.0.1:19000, enter any bot token and
//                  chat id (or the webhook http://127.0.0.1:19000/hook) on Settings,
//                  and every message the manager sends is printed here;
//                  GET http://127.0.0.1:19000/down/3 (or /up/3) switches pretend
//                  node 3 off (on)
//   DEMO_SECONDS   load check: make events for this many seconds, then compare how
//                  many were made with how many the manager stored, and exit
//                  (use a fresh manager, and stay below the 20000 rows it keeps)
//
// Run it against a manager started with its OWN data folder, never the real one:
//
//   NM_PORT=8201 NM_BIND=127.0.0.1 NM_DATA=<some empty folder> NM_POLL_SEC=5 \
//     NM_ADMIN_PASSWORD='nm-demo-2026!' hsf_node_manager
//
// Each pretend node listens on 127.0.0.1:<19000 + n> and answers what the manager
// asks a gateway: GET /api/health, GET /js/device_id.js, POST /api/auth/login and
// GET /api/logs/structured. The log holds made-up door events (card read, door
// opened, door closed, now and then a refusal or a door held open), so the Events
// page has something to follow. Nothing here talks to a real gateway. Stop with Ctrl+C; the nodes then show as Offline in the manager.
'use strict';

const http = require('http');

const COUNT = Math.max(1, Math.min(2000, Number(process.argv[2]) || 45));
const MANAGER = (process.argv[3] || 'http://127.0.0.1:8201').replace(/\/$/, '');
const PASSWORD = process.env.DEMO_PASSWORD || 'nm-demo-2026!';
const CHAOS = process.env.DEMO_CHAOS !== '0';
const RATE = process.env.DEMO_RATE === undefined ? 2 : Math.max(0, Number(process.env.DEMO_RATE) || 0);
const BASE_PORT = Number(process.env.DEMO_BASE_PORT) || 19000;
const SECONDS = Number(process.env.DEMO_SECONDS) || 0;
const NOTIFY = process.env.DEMO_NOTIFY === '1';
let made = 0;
const NODE_USER = 'viewer';
const NODE_PASSWORD = 'demo';
const TOKEN = 'demo-token';

// Names follow the plant's own scheme, so the manager offers the matching position:
// 25 doors in NM1, 12 in NM2, the rest in a warehouse with no plan.
function nameOf(n) {
  const id = '[GW' + String(n).padStart(3, '0') + ']-';
  if (n <= 25) return { name: id + 'NM1-' + String(n).padStart(2, '0'), group: 'NM1', map: 'nm1', slot: n };
  if (n <= 37) return { name: id + 'NM2-' + String(n - 25).padStart(2, '0'), group: 'NM2', map: 'nm2', slot: n - 25 };
  return { name: id + 'KHO-' + String(n - 37).padStart(2, '0'), group: 'KHO', map: '', slot: 0 };
}

const nodes = [];
for (let n = 1; n <= COUNT; n++) {
  nodes.push(Object.assign(nameOf(n), {
    port: BASE_PORT + n,
    version: n % 9 === 0 ? '1.2.4' : '1.2.5',   // a few on an older version
    up: true,
    logs: [],        // newest last
    nextLog: 1
  }));
}

function serve(node) {
  return new Promise((resolve, reject) => {
    const server = http.createServer((req, res) => {
      if (!node.up) return req.socket.destroy();          // looks like a dead node
      if (req.url === '/api/health') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ status: 'ok', version: node.version, uptime_seconds: Math.floor(process.uptime()) }));
      }
      if (req.url === '/js/device_id.js') {
        res.writeHead(200, { 'Content-Type': 'application/javascript' });
        return res.end('window.HSF_DEVICE_ID = ' + JSON.stringify(node.name) + ';\n');
      }
      if (req.url === '/api/auth/login' && req.method === 'POST') {
        let text = '';
        req.on('data', chunk => { text += chunk; });
        req.on('end', () => {
          let body = {};
          try { body = JSON.parse(text); } catch (e) { /* not JSON */ }
          const ok = body.username === NODE_USER && body.password === NODE_PASSWORD;
          res.writeHead(ok ? 200 : 401, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify(ok ? { success: true, token: TOKEN, token_type: 'Bearer', expires_in: 1800 }
            : { success: false, error: 'INVALID_CREDENTIALS' }));
        });
        return;
      }
      if (req.url.startsWith('/api/logs/structured')) {
        if (req.headers.authorization !== 'Bearer ' + TOKEN) { res.writeHead(401); return res.end('{}'); }
        const params = new URL(req.url, 'http://x').searchParams;
        const offset = Math.max(0, Number(params.get('offset')) || 0);
        const limit = Math.min(500, Number(new URL(req.url, 'http://x').searchParams.get('limit')) || 50);
        res.writeHead(200, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ total: node.logs.length, entries: node.logs.slice().reverse().slice(offset, offset + limit) }));
      }
      res.writeHead(404);
      res.end();
    });
    server.on('error', reject);
    server.listen(node.port, '127.0.0.1', resolve);
  });
}

let cookie = '';
// Stands in for Telegram's bot API and for a webhook: prints what arrives.
function serveChannel() {
  return new Promise(function (resolve) {
    http.createServer((req, res) => {
      // GET /down/3 and /up/3 switch pretend node 3 off and on, to try a failure by hand.
      const sw = /^\/(down|up)\/(\d+)$/.exec(req.url);
      if (sw && nodes[Number(sw[2]) - 1]) {
        nodes[Number(sw[2]) - 1].up = sw[1] === 'up';
        res.writeHead(200, { 'Content-Type': 'text/plain' });
        return res.end(nodes[Number(sw[2]) - 1].name + ' is ' + sw[1] + '\n');
      }
      let body = '';
      req.on('data', chunk => { body += chunk; });
      req.on('end', () => {
        let text = body;
        try { text = JSON.parse(body).text || body; } catch (e) { /* print as it came */ }
        console.log('[message ' + new Date().toLocaleTimeString() + (req.url === '/hook' ? ' webhook' : ' telegram') + '] ' + text);
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end('{"ok":true}');
      });
    }).listen(BASE_PORT, '127.0.0.1', resolve);
  });
}

async function api(method, path, body) {
  const res = await fetch(MANAGER + path, {
    method,
    headers: Object.assign({ 'Content-Type': 'application/json' }, cookie ? { Cookie: cookie } : {}),
    body: body === undefined ? undefined : JSON.stringify(body)
  });
  const set = res.headers.get('set-cookie');
  if (set) cookie = set.split(';')[0];
  const text = await res.text();
  let data = {};
  try { data = text ? JSON.parse(text) : {}; } catch (e) { /* not JSON */ }
  return { status: res.status, data };
}

async function seed() {
  const login = await api('POST', '/api/login', { username: 'admin', password: PASSWORD });
  if (login.status !== 200) throw new Error('sign-in to ' + MANAGER + ' failed (' + login.status + ')');

  // What is already there (a second run only adds what is missing).
  const known = {};
  for (let skip = 0; ; skip += 200) {
    const page = (await api('GET', '/api/nodes?take=200&skip=' + skip)).data;
    page.nodes.forEach(node => { known[node.ip + ':' + node.port] = node; });
    if (page.nodes.length < 200) break;
  }
  const groups = {};
  (await api('GET', '/api/groups')).data.groups.forEach(group => { groups[group.name] = group.id; });

  let added = 0, placed = 0;
  const members = {};
  for (const node of nodes) {
    let row = known['127.0.0.1:' + node.port];
    if (!row) {
      const made = await api('POST', '/api/nodes', { ip: '127.0.0.1', port: node.port, name: '' });
      if (made.status !== 201) { console.log('  could not add ' + node.name + ': ' + made.status + ' ' + (made.data.error || '')); continue; }
      row = made.data;
      added++;
      // Leave every 7th plant node unplaced, so the "Not placed" list has work to show.
      if (node.map && node.slot % 7 !== 0) {
        const put = await api('PUT', '/api/nodes/' + row.id + '/place', { map: node.map, slot: node.slot });
        if (put.status === 200) placed++;
      }
      (members[node.group] = members[node.group] || []).push(row.id);
    }
    // The login the manager reads the node's log with (asked again on every run: harmless).
    if (!row.has_credentials) {
      await api('PUT', '/api/nodes/' + row.id + '/credentials', { username: NODE_USER, password: NODE_PASSWORD });
    }
  }
  for (const name of Object.keys(members)) {
    if (!groups[name]) {
      const made = await api('POST', '/api/groups', { name, note: 'demo' });
      groups[name] = made.data.id;
    }
    if (groups[name]) await api('POST', '/api/group-members', { group_id: groups[name], node_ids: members[name] });
  }
  console.log('manager ' + MANAGER + ': ' + added + ' nodes added, ' + placed + ' placed on a plan');
}

// Every 10 s a node that is up may drop (2%), a node that is down may return (25%):
// about one node in thirteen is down at any moment.
function chaos() {
  let changed = [];
  nodes.forEach(node => {
    if (node.up && Math.random() < 0.02) { node.up = false; changed.push(node.name + ' down'); }
    else if (!node.up && Math.random() < 0.25) { node.up = true; changed.push(node.name + ' up'); }
  });
  if (changed.length) console.log(new Date().toLocaleTimeString() + '  ' + changed.join(', '));
}

// ---- made-up door events -------------------------------------------------------
function stamp() {
  const d = new Date();
  const two = n => String(n).padStart(2, '0');
  return d.getFullYear() + '-' + two(d.getMonth() + 1) + '-' + two(d.getDate()) + ' ' +
    two(d.getHours()) + ':' + two(d.getMinutes()) + ':' + two(d.getSeconds());
}

function log(node, type, level, fields) {
  node.logs.push({ id: node.nextLog++, timestamp: stamp(), log_type: type, script_name: 'demo', level, fields });
  made++;
  if (node.logs.length > 5000) node.logs.shift();
}

// One person at one door: the card is read, and if it is accepted the door opens
// and closes again a few seconds later.
function passage(node) {
  const door = node.name.slice(-2);
  const staff = 1000 + Math.floor(Math.random() * 300);
  const who = { door, card: (0xA0000000 + staff * 7919).toString(16).toUpperCase(), holder: 'Staff ' + staff };
  if (Math.random() < 0.08) {
    return log(node, 'card_event', 'WARN', Object.assign({ event: 'card_denied', result: 'denied', reason: 'not on the list' }, who));
  }
  log(node, 'card_event', 'INFO', Object.assign({ event: 'card_granted', result: 'granted' }, who));
  setTimeout(() => log(node, 'door_event', 'INFO', { event: 'door_opened', door }), 1000);
  if (Math.random() < 0.04) {
    setTimeout(() => log(node, 'door_event', 'WARN', { event: 'door_held_open', door, result: 'alarm', seconds: '30' }), 9000);
    setTimeout(() => log(node, 'door_event', 'INFO', { event: 'door_closed', door }), 14000);
  } else {
    setTimeout(() => log(node, 'door_event', 'INFO', { event: 'door_closed', door }), 3000 + Math.random() * 3000);
  }
}

// Called ten times a second; RATE passages per node and minute on average.
function traffic() {
  nodes.forEach(node => {
    if (!node.up) return;
    let due = RATE / 600;
    while (due > 0) { if (Math.random() < due) passage(node); due -= 1; }
  });
}

// Load check: stop making events, give the manager time to fetch the rest, compare.
async function verdict(timer) {
  clearInterval(timer);
  console.log('made ' + made + ' events in ' + SECONDS + ' s (' + Math.round(made / SECONDS) + ' per second); waiting for the manager');
  let stored = -1;
  for (let i = 0; i < 12; i++) {
    await new Promise(resolve => setTimeout(resolve, 5000));
    const now = (await api('GET', '/api/activity?take=1')).data.total;
    if (now === stored && now >= made) break;
    stored = now;
  }
  console.log('manager stored ' + stored + ' of ' + made + (stored === made ? ': nothing lost' : ': ' + (made - stored) + ' MISSING'));
  process.exit(stored === made ? 0 : 2);
}

(async () => {
  await Promise.all(nodes.map(serve));
  if (NOTIFY) await serveChannel();
  console.log(COUNT + ' pretend nodes on 127.0.0.1:' + (BASE_PORT + 1) + '-' + (BASE_PORT + COUNT));
  await seed();
  if (CHAOS) setInterval(chaos, 10000);
  if (RATE > 0) {
    // Load check: first let the manager read every (still empty) log once - a node
    // it has never read gives only its newest page.
    if (SECONDS > 0) await new Promise(resolve => setTimeout(resolve, 15000));
    const timer = setInterval(traffic, 100);
    // Events of a passage trail it by up to 14 s: stop new passages, then wait those out.
    if (SECONDS > 0) setTimeout(() => { clearInterval(timer); setTimeout(() => verdict(timer), 15000); }, SECONDS * 1000);
  }
  console.log(CHAOS ? 'running; nodes will drop out and come back at random. Ctrl+C to stop.' : 'running; Ctrl+C to stop.');
})().catch(error => { console.error(String(error.message || error)); process.exit(1); });
