// Dashboard charts: the right-hand side of the Dashboard shows either the site
// plan or these charts (the "Plan | Charts" switch in the page head; the choice
// is remembered in this browser).
//
//   Node status          one bar split into online / offline / not checked
//   Went offline         how often per day, last 14 days
//   Nodes by group       one split bar per group
//   Most often offline   the nodes that dropped most, last 14 days
//
// Everything is drawn from what the server already has (/api/summary,
// /api/groups, /api/events); nothing is estimated. A state is always named in
// words beside its colour.
(function () {
  'use strict';

  var Nm = window.Nm;
  var STORE = 'nm.dash';
  var DAYS = 14;
  var RELOAD_MS = 5000;
  var HISTORY_EVERY = 6;      // reload the history every 6th tick (30 s)
  var MAX_PAGES = 10;         // at most 2000 history lines per load
  var MAX_ROWS = 6;
  var MAX_NODES = 10;     // lines in "Most often offline"
  var playTimer = null;
  var STATES = [
    { key: 'online', label: 'Online' },
    { key: 'offline', label: 'Offline' },
    { key: 'unknown', label: 'Not checked yet' }
  ];
  var view = 'plan';
  var tick = 0;
  var history = null;         // { days: [{date, count}], nodes: [{name, count}], total, partial }
  function $(id) { return document.getElementById(id); }

  function plural(count, word) { return count + ' ' + word + (count === 1 ? '' : 's'); }

  // ---- hover / focus tooltip ---------------------------------------------------
  var tip = null;
  function showTip(target, x, y) {
    if (!tip) { tip = Nm.el('div', 'nm-tip'); tip.setAttribute('role', 'tooltip'); document.body.appendChild(tip); }
    tip.textContent = target.getAttribute('data-tip');
    tip.hidden = false;
    var box = tip.getBoundingClientRect();
    tip.style.left = Math.max(8, Math.min(x + 12, window.innerWidth - box.width - 8)) + 'px';
    tip.style.top = Math.max(8, y - box.height - 10) + 'px';
  }
  function hideTip() { if (tip) tip.hidden = true; }
  function mark(element, text) {
    element.setAttribute('data-tip', text);
    element.setAttribute('aria-label', text);
    element.tabIndex = 0;
    return element;
  }
  function wireTips(card) {
    card.addEventListener('mousemove', function (event) {
      var target = event.target.closest('[data-tip]');
      if (target) showTip(target, event.clientX, event.clientY); else hideTip();
    });
    card.addEventListener('mouseleave', hideTip);
    card.addEventListener('focusin', function (event) {
      var target = event.target.closest('[data-tip]');
      if (!target) return;
      var box = target.getBoundingClientRect();
      showTip(target, box.left + box.width / 2, box.top);
    });
    card.addEventListener('focusout', hideTip);
  }

  // ---- pieces ------------------------------------------------------------------
  // One whole split into states. counts = {online, offline, unknown}.
  function splitBar(counts, tall, name) {
    var total = STATES.reduce(function (sum, state) { return sum + (counts[state.key] || 0); }, 0);
    var bar = Nm.el('div', 'nm-split' + (tall ? ' tall' : ''));
    STATES.forEach(function (state) {
      var count = counts[state.key] || 0;
      if (count === 0) return;
      var share = Math.round(count / total * 100);
      var part = Nm.el('span', 'nm-split-part ' + state.key);
      part.style.flexGrow = String(count);
      if (tall && share >= 8) part.textContent = String(count);
      mark(part, (name ? name + ' — ' : '') + state.label + ': ' + count + ' of ' + plural(total, 'node') + ' (' + share + '%)');
      bar.appendChild(part);
    });
    return bar;
  }

  function note(box, text) { box.replaceChildren(Nm.el('p', 'nm-panel-empty', text)); }

  // ---- charts ------------------------------------------------------------------
  function drawStatus(summary) {
    var box = $('chartStatus');
    if (summary.total === 0) return note(box, 'No nodes yet.');
    var counts = { online: summary.online, offline: summary.offline, unknown: summary.unknown };
    var legend = Nm.el('div', 'nm-chart-legend');
    STATES.forEach(function (state) {
      var item = Nm.el('span');
      item.appendChild(Nm.el('i', 'nm-swatch ' + state.key));
      item.appendChild(document.createTextNode(state.label + ' '));
      item.appendChild(Nm.el('b', '', String(counts[state.key])));
      legend.appendChild(item);
    });
    box.replaceChildren(splitBar(counts, true, ''), legend);
  }

  function drawGroups(data) {
    var box = $('chartGroups');
    var rows = data.groups.slice();
    if (data.ungrouped && data.ungrouped.total > 0) {
      rows.push({ name: 'No group', total: data.ungrouped.total, online: data.ungrouped.online, offline: data.ungrouped.offline });
    }
    rows = rows.filter(function (row) { return row.total > 0; })
      .sort(function (a, b) { return b.total - a.total; });
    if (rows.length === 0) return note(box, 'No nodes yet.');
    var most = rows[0].total;
    box.replaceChildren();
    rows.slice(0, MAX_ROWS).forEach(function (row) {
      var line = Nm.el('div', 'nm-bar-row');
      line.appendChild(Nm.el('span', 'nm-bar-name', row.name));
      var lane = Nm.el('span', 'nm-bar-lane');
      var bar = splitBar({ online: row.online, offline: row.offline, unknown: row.total - row.online - row.offline }, false, row.name);
      bar.style.width = Math.max(4, row.total / most * 100) + '%';   // length = the group's size
      lane.appendChild(bar);
      line.appendChild(lane);
      line.appendChild(Nm.el('span', 'nm-bar-value', row.online + '/' + row.total + ' online'));
      box.appendChild(line);
    });
    if (rows.length > MAX_ROWS) box.appendChild(Nm.el('p', 'nm-panel-empty', '+ ' + plural(rows.length - MAX_ROWS, 'smaller group')));
  }

  function drawHistory() {
    var days = $('chartDays');
    var nodes = $('chartNodes');
    if (!history) return;
    $('chartDaysTotal').textContent = plural(history.total, 'time') + (history.partial ? ' (history is shorter than 14 days)' : '');

    if (history.total === 0) {
      note(days, 'No node went offline in the last ' + DAYS + ' days.');
      note(nodes, 'No node went offline in the last ' + DAYS + ' days.');
      return;
    }
    var peak = history.days.reduce(function (max, day) { return Math.max(max, day.count); }, 0);
    var plot = Nm.el('div', 'nm-cols');
    var axis = Nm.el('div', 'nm-cols-axis');
    history.days.forEach(function (day, index) {
      var column = Nm.el('div', 'nm-col');
      var bar = Nm.el('span', 'nm-col-bar');
      bar.style.height = (day.count / peak * 100) + '%';
      bar.style.setProperty('--i', index);
      column.appendChild(bar);
      mark(column, day.date.toLocaleDateString(undefined, { weekday: 'short', day: 'numeric', month: 'short' }) +
        ': went offline ' + plural(day.count, 'time'));
      plot.appendChild(column);
      var show = index === 0 || index === history.days.length - 1 || index === Math.floor(history.days.length / 2);
      axis.appendChild(Nm.el('span', '', show ? day.date.toLocaleDateString(undefined, { day: 'numeric', month: 'short' }) : ''));
    });
    var frame = Nm.el('div', 'nm-cols-frame');
    frame.appendChild(Nm.el('span', 'nm-cols-peak', String(peak)));
    frame.appendChild(plot);
    days.replaceChildren(frame, axis);

    var most = history.nodes[0].count;
    nodes.replaceChildren();
    history.nodes.slice(0, MAX_NODES).forEach(function (node, index) {
      var line = Nm.el('div', 'nm-bar-row');
      line.appendChild(Nm.el('span', 'nm-bar-name', node.name));
      var lane = Nm.el('span', 'nm-bar-lane');
      var bar = Nm.el('span', 'nm-bar-fill');
      bar.style.width = Math.max(2, node.count / most * 100) + '%';
      bar.style.setProperty('--i', index);
      mark(bar, node.name + ': went offline ' + plural(node.count, 'time') + ' in ' + DAYS + ' days');
      lane.appendChild(bar);
      line.appendChild(lane);
      line.appendChild(Nm.el('span', 'nm-bar-value', plural(node.count, 'time')));
      nodes.appendChild(line);
    });
  }

  // ---- data --------------------------------------------------------------------
  // Every "went offline" line of the last DAYS days (the server keeps a limited history).
  async function loadHistory() {
    var first = new Date();
    first.setHours(0, 0, 0, 0);
    first.setDate(first.getDate() - (DAYS - 1));
    var from = first.getTime() / 1000;
    var days = [];
    for (var i = 0; i < DAYS; i++) {
      var date = new Date(first);
      date.setDate(first.getDate() + i);
      days.push({ date: date, count: 0 });
    }
    var perNode = {};
    var total = 0;
    var reachedStart = false;
    var exhausted = false;
    for (var page = 0; page < MAX_PAGES && !reachedStart && !exhausted; page++) {
      var data = await Nm.api('GET', '/api/events?kind=node_offline&take=200&skip=' + page * 200);
      data.events.forEach(function (event) {
        if (event.at < from) { reachedStart = true; return; }
        var index = Math.floor((new Date(event.at * 1000).setHours(0, 0, 0, 0) - first.getTime()) / 86400000 + 0.5);
        if (index < 0 || index >= DAYS) return;
        days[index].count++;
        total++;
        var name = event.node_name || event.address;
        perNode[name] = (perNode[name] || 0) + 1;
      });
      exhausted = data.events.length < 200;
    }
    var nodes = Object.keys(perNode).map(function (name) { return { name: name, count: perNode[name] }; })
      .sort(function (a, b) { return b.count - a.count || a.name.localeCompare(b.name); });
    // Stopped by the page cap before reaching day one: older days are missing.
    history = { days: days, nodes: nodes, total: total, partial: !reachedStart && !exhausted };
  }

  async function load() {
    if (view !== 'charts') return;
    try {
      var results = await Promise.all([Nm.api('GET', '/api/summary'), Nm.api('GET', '/api/groups')]);
      drawStatus(results[0]);
      drawGroups(results[1]);
      if (tick++ % HISTORY_EVERY === 0) { await loadHistory(); drawHistory(); }
    } catch (e) { /* keep the last picture; the next tick retries */ }
  }

  function show(next) {
    view = next === 'charts' ? 'charts' : 'plan';
    try { localStorage.setItem(STORE, view); } catch (e) { /* private mode */ }
    $('dashMain').classList.toggle('view-charts', view === 'charts');
    Array.prototype.forEach.call(document.querySelectorAll('#dashView .nm-segment'), function (button) {
      var on = button.getAttribute('data-view') === view;
      button.classList.toggle('active', on);
      button.setAttribute('aria-pressed', on ? 'true' : 'false');
    });
    hideTip();
    // The marks grow in when the charts come on show, not at every reload:
    // "play" is on while the first drawing happens and is taken off after it.
    clearTimeout(playTimer);
    $('chartCard').classList.toggle('play', view === 'charts');
    if (view === 'charts') {
      $('chartStatus').replaceChildren();
      $('chartGroups').replaceChildren();
      $('chartDays').replaceChildren();
      $('chartNodes').replaceChildren();
      playTimer = setTimeout(function () { $('chartCard').classList.remove('play'); }, 1600);
    }
    tick = 0;
    load();
  }

  Nm.ready.then(function () {
    wireTips($('chartCard'));
    Array.prototype.forEach.call(document.querySelectorAll('#dashView .nm-segment'), function (button) {
      button.addEventListener('click', function () { show(button.getAttribute('data-view')); });
    });
    var saved = null;
    try { saved = localStorage.getItem(STORE); } catch (e) { /* private mode */ }
    show(saved);
    setInterval(load, RELOAD_MS);
  });
})();
