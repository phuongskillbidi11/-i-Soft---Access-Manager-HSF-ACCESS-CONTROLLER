// Events, two lists with the same search box, time range and paging:
//
//   Node activity  what the nodes themselves logged (a vehicle passed, a card was
//                  refused, ...), copied from each node's own log. Needs a login
//                  saved for the node, with the right to read its logs.
//                  One line per entry, sorted into columns: result, event, node,
//                  door, side, and the node's own sentence. A click on a line
//                  shows every field of the entry. A click on a column head
//                  sorts by it (the server sorts, so it holds across pages).
//   Manager log    what happened to the nodes as seen from here: added, removed,
//                  renamed, went offline, back online, version changed.
//   Operator log   what people did here: sign-ins and every change, with who and
//                  from where. For administrators only.
//
// "Export CSV" downloads every line that matches the filters (not only the
// page on show) of the first two lists.
//
// The first page follows live; other pages stay still while they are read.
(function () {
  'use strict';

  var Nm = window.Nm;
  var STORE = 'nm.events';
  var RELOAD_MS = { activity: 3000, manager: 10000, audit: 10000 };
  var ACTIONS = {
    login: 'Signed in', login_failed: 'Sign-in failed', logout: 'Signed out', password_changed: 'Own password changed',
    node_added: 'Node added', node_removed: 'Node removed', node_renamed: 'Node renamed', node_placed: 'Node placed on plan',
    node_login_saved: 'Node login saved', group_added: 'Group added', group_changed: 'Group changed',
    group_removed: 'Group removed', nodes_grouped: 'Nodes moved to group', operator_added: 'Operator added',
    operator_changed: 'Operator changed', operator_removed: 'Operator removed', settings_changed: 'Settings changed',
    notify_test: 'Test message sent', scan: 'Discover run', export: 'Exported to CSV',
    alert_acknowledged: 'Alert acknowledged', alert_ack_removed: 'Acknowledgement taken back'
  };
  var MANAGER_KINDS = [
    ['node_offline', 'Went offline'], ['node_online', 'Back online'], ['node_added', 'Node added'],
    ['node_removed', 'Node removed'], ['node_renamed', 'Node renamed'], ['version_changed', 'Version changed'],
    ['login_failed', 'Login failed']
  ];
  var BAD = /^(error|warn|warning|critical|denied|deny|fail|failed|failure|rejected|timeout|forced|alarm)$/i;
  var GOOD = /^(ok|success|granted|allowed|opened|open|passed)$/i;
  // Fields that have a column of their own, or only repeat others.
  var SHOWN = { summary: 1, door: 1, side: 1, result: 1, reason: 1, event: 1, search_text: 1 };
  var mode = 'activity';
  var pageSize = 25;
  var page = 0;
  var total = 0;
  var search = '';
  var timer = null;
  var isAdmin = false;
  var sort = '';          // '' = newest first; else a column of the activity list
  var descending = true;
  var open = {};          // ids of the lines whose fields are shown
  var lists = {};         // select id -> the options it was last filled with
  function $(id) { return document.getElementById(id); }

  // "UNKNOWN_CARD" -> "Unknown card", "door_opened" -> "Door opened"
  function words(text) {
    var plain = String(text).replace(/[_-]+/g, ' ').trim();
    if (plain.length > 3 && plain === plain.toUpperCase()) plain = plain.toLowerCase();
    return plain.charAt(0).toUpperCase() + plain.slice(1);
  }

  function toneOf(entry) {
    if (BAD.test(entry.level) || BAD.test(entry.result)) return 'bad';
    if (GOOD.test(entry.result)) return 'ok';
    return 'plain';
  }

  // A column head: [label, icon, css class, sort key]. With a sort key the head
  // is a button: first click A to Z (for Time: oldest first), second Z to A,
  // third back to newest first.
  function head(titles) {
    var row = Nm.el('tr');
    titles.forEach(function (title) {
      var th = Nm.el('th', title[2] || '');
      var inner = Nm.el(title[3] ? 'button' : 'span', title[3] ? 'nm-sort nm-th' : 'nm-th');
      inner.appendChild(Nm.icon(title[1]));
      inner.appendChild(document.createTextNode(title[0]));
      if (title[3]) {
        inner.type = 'button';
        if (sort === title[3]) {
          inner.classList.add(descending ? 'desc' : 'asc');
          th.setAttribute('aria-sort', descending ? 'descending' : 'ascending');
        }
        inner.addEventListener('click', function () {
          if (sort !== title[3]) { sort = title[3]; descending = false; }
          else if (!descending && sort !== 'time') descending = true;
          else { sort = ''; descending = true; }
          goToPage(0);
        });
      }
      th.appendChild(inner);
      row.appendChild(th);
    });
    $('eventHead').replaceChildren(row);
  }

  var TONE_ICONS = { ok: 'circle-check', bad: 'circle-x', plain: 'info' };
  function tag(tone, text) {
    var span = Nm.el('span', 'nm-tag ' + tone);
    span.appendChild(Nm.icon(TONE_ICONS[tone] || 'info'));
    span.appendChild(document.createTextNode(text));
    return span;
  }

  // A picture for the kind of event, guessed from its name.
  function eventIcon(name) {
    if (/timeout|obstacle|alarm|held|forced|error/i.test(name)) return 'circle-alert';
    if (/card|tag|uhf/i.test(name)) return 'id-card';
    if (/detect|sensor|radar|ignored|entry/i.test(name)) return 'radar';
    if (/door|open|close|passed/i.test(name)) return 'door-open';
    if (/^ok$|grant|vehicle/i.test(name)) return 'truck';
    return 'circle-dot';
  }

  function withIcon(cell, iconName, text) {
    var box = Nm.el('span', 'nm-cell-icon');
    box.appendChild(Nm.icon(iconName));
    box.appendChild(document.createTextNode(text));
    cell.appendChild(box);
    return cell;
  }

  // Fills a filter list, keeping what is chosen. Rebuilt only when its values change.
  function fill(id, first, options) {
    var key = first + '|' + options.map(function (option) { return option[0]; }).join('|');
    if (lists[id] === key) return;
    lists[id] = key;
    var select = $(id);
    var chosen = select.value;
    select.replaceChildren(new Option(first, ''));
    options.forEach(function (option) { select.appendChild(new Option(option[1], option[0])); });
    select.value = chosen;
    if (select.value !== chosen) select.value = '';
  }

  function chips(entry) {
    var box = Nm.el('div', 'nm-fields');
    box.appendChild(Nm.el('span', 'nm-fact type', words(entry.type)));
    Object.keys(entry.fields).forEach(function (name) {
      if (name === 'search_text' || name === 'summary' || entry.fields[name] === '') return;
      var chip = Nm.el('span', 'nm-fact');
      chip.appendChild(Nm.el('i', '', words(name) + ' '));
      chip.appendChild(document.createTextNode(String(entry.fields[name])));
      box.appendChild(chip);
    });
    return box;
  }

  function renderActivity(entries) {
    head([['Time', 'clock', '', 'time'], ['Result', 'circle-check', '', 'result'], ['Event', 'scan-line', '', 'event'],
      ['Node', 'router', '', 'node'], ['Door', 'door-open', 'hide-narrow', 'door'],
      ['Side', 'arrow-left-right', 'hide-narrow', 'side'], ['Detail', 'text', 'hide-narrow']]);
    var body = $('eventRows');
    body.replaceChildren();
    entries.forEach(function (entry) {
      var tr = Nm.el('tr', 'nm-row-open');
      tr.tabIndex = 0;
      tr.title = 'Show every field';
      tr.appendChild(Nm.el('td', 'nm-nowrap', entry.at));
      var result = Nm.el('td');
      result.appendChild(tag(toneOf(entry), words(entry.result || entry.level || '—')));
      tr.appendChild(result);
      tr.appendChild(withIcon(Nm.el('td', 'nm-event-name'), eventIcon(entry.event || entry.type), words(entry.event || entry.type)));
      var node = Nm.el('td', 'nm-nowrap');
      var link = Nm.el('a', '', entry.node_name || '(unnamed)');
      link.href = 'node.html?id=' + encodeURIComponent(entry.node_id);
      link.addEventListener('click', function (event) { event.stopPropagation(); });
      node.appendChild(link);
      tr.appendChild(node);
      tr.appendChild(Nm.el('td', 'hide-narrow nm-nowrap', entry.door || '—'));
      var side = Nm.el('td', 'hide-narrow nm-nowrap');
      if (entry.side) withIcon(side, /exit|out/i.test(entry.side) ? 'log-out' : 'log-in', words(entry.side));
      else side.textContent = '—';
      tr.appendChild(side);
      // The node's own sentence; without one, the fields that have no column.
      var rest = Object.keys(entry.fields).filter(function (name) { return !SHOWN[name] && entry.fields[name] !== ''; })
        .map(function (name) { return words(name) + ': ' + entry.fields[name]; }).join(' · ');
      tr.appendChild(Nm.el('td', 'hide-narrow nm-detail', entry.fields.summary || rest || '—'));
      body.appendChild(tr);

      var more = Nm.el('tr', 'nm-row-more');
      var cell = Nm.el('td');
      cell.colSpan = 7;
      cell.appendChild(chips(entry));
      more.appendChild(cell);
      more.hidden = !open[entry.id];
      body.appendChild(more);
      function toggle() {
        open[entry.id] = !open[entry.id];
        more.hidden = !open[entry.id];
      }
      tr.addEventListener('click', toggle);
      tr.addEventListener('keydown', function (event) {
        if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); toggle(); }
      });
    });
  }

  function renderManager(events) {
    head([['Time', 'clock'], ['Event', 'scan-line'], ['Node', 'router'], ['Address', 'network'], ['Detail', 'text', 'hide-narrow']]);
    var body = $('eventRows');
    body.replaceChildren();
    events.forEach(function (event) {
      var tr = Nm.el('tr');
      tr.appendChild(Nm.el('td', 'nm-nowrap', Nm.dateTime(event.at)));
      var label = Nm.el('td');
      label.appendChild(tag(Nm.eventTone(event.kind), Nm.eventLabel(event.kind)));
      tr.appendChild(label);
      tr.appendChild(Nm.el('td', '', event.node_name || '(unnamed)'));
      tr.appendChild(Nm.el('td', '', event.address));
      tr.appendChild(Nm.el('td', 'hide-narrow nm-muted', event.detail || '—'));
      body.appendChild(tr);
    });
  }

  function renderAudit(entries) {
    head([['Time', 'clock'], ['Operator', 'user'], ['Action', 'scan-line'], ['Target', 'router'],
      ['Detail', 'text', 'hide-narrow'], ['From', 'network', 'hide-narrow']]);
    var body = $('eventRows');
    body.replaceChildren();
    entries.forEach(function (entry) {
      var tr = Nm.el('tr');
      tr.appendChild(Nm.el('td', 'nm-nowrap', Nm.dateTime(entry.at)));
      tr.appendChild(Nm.el('td', 'nm-event-name', entry.operator || '—'));
      var action = Nm.el('td');
      action.appendChild(tag(entry.action === 'login_failed' ? 'bad' : 'plain', ACTIONS[entry.action] || words(entry.action)));
      tr.appendChild(action);
      tr.appendChild(Nm.el('td', '', entry.target || '—'));
      tr.appendChild(Nm.el('td', 'hide-narrow nm-muted', entry.detail || '—'));
      tr.appendChild(Nm.el('td', 'hide-narrow nm-nowrap nm-muted', entry.address || '—'));
      body.appendChild(tr);
    });
  }

  function filtered() {
    if (mode === 'audit') return !!search;
    return !!(search || $('kindFilter').value || $('fromBox').value || $('toBox').value ||
      (mode === 'activity' && ($('nodeFilter').value || $('resultFilter').value || $('eventFilter').value)));
  }

  function footer() {
    $('emptyNote').hidden = total > 0;
    $('emptyNote').textContent = filtered() ? 'Nothing matches the filter.'
      : (mode === 'activity'
        ? 'No node has sent anything yet. A node is read once it is online and a login is saved for it on its page (an account that may read logs).'
        : (mode === 'audit' ? 'Nobody has changed anything yet.' : 'Nothing has happened yet.'));
    var pages = Math.max(1, Math.ceil(total / pageSize));
    var first = total === 0 ? 0 : page * pageSize + 1;
    var last = Math.min(total, (page + 1) * pageSize);
    $('pageInfo').textContent = 'Showing ' + first + ' to ' + last + ' of ' + total + ' entries';
    $('pageNumber').textContent = String(page + 1);
    $('firstButton').disabled = $('prevButton').disabled = page === 0;
    $('nextButton').disabled = $('lastButton').disabled = page >= pages - 1;
    $('liveNote').hidden = page !== 0;
    $('clearButton').disabled = !filtered();
  }

  function unix(value, endOfMinute) {
    if (!value) return 0;
    var time = new Date(value).getTime();
    return isNaN(time) ? 0 : Math.floor(time / 1000) + (endOfMinute ? 59 : 0);
  }

  // byHand: someone changed the tab, a filter, the order or the page - the list
  // dims while it loads and the new lines fade in. The live reload passes
  // nothing, so the list does not flicker every few seconds.
  // The search and filters now on the page, as the query of a request. The
  // same text serves the list and the export.
  function filters() {
    var query = 'search=' + encodeURIComponent(search);
    if (mode === 'activity') {
      return query + '&type=' + encodeURIComponent($('kindFilter').value) +
        '&node=' + encodeURIComponent($('nodeFilter').value || '0') +
        '&result=' + encodeURIComponent($('resultFilter').value) +
        '&event=' + encodeURIComponent($('eventFilter').value) +
        '&from=' + encodeURIComponent($('fromBox').value) + '&to=' + encodeURIComponent($('toBox').value) +
        (sort ? '&sort=' + sort + '&dir=' + (descending ? 'desc' : 'asc') : '');
    }
    if (mode === 'manager') {
      return query + '&kind=' + encodeURIComponent($('kindFilter').value) +
        '&from=' + unix($('fromBox').value, false) + '&to=' + unix($('toBox').value, true);
    }
    return query;
  }

  async function load(byHand) {
    var asked = mode;
    var card = $('eventRows').closest('.nm-card');
    if (byHand === true) card.classList.add('loading');
    var query = '?skip=' + page * pageSize + '&take=' + pageSize + '&' + filters();
    try {
      if (asked === 'activity') {
        var data = await Nm.api('GET', '/api/activity' + query);
        if (mode !== asked) return;
        total = data.total;
        fill('kindFilter', 'All types', data.types.map(function (value) { return [value, words(value)]; }));
        fill('resultFilter', 'All results', data.results.map(function (value) { return [value, words(value)]; }));
        fill('eventFilter', 'All events', data.events.map(function (value) { return [value, words(value)]; }));
        renderActivity(data.entries);
      } else if (asked === 'audit') {
        var audit = await Nm.api('GET', '/api/audit' + query);
        if (mode !== asked) return;
        total = audit.total;
        renderAudit(audit.entries);
      } else {
        var log = await Nm.api('GET', '/api/events' + query);
        if (mode !== asked) return;
        total = log.total;
        renderManager(log.events);
      }
      footer();
      if (byHand === true) Nm.fade(card.querySelector('table'));
    } catch (e) { /* keep the last list; the next tick retries */ }
    if (byHand === true && mode === asked) card.classList.remove('loading');
  }

  function goToPage(target) {
    var pages = Math.max(1, Math.ceil(total / pageSize));
    page = Math.min(Math.max(0, target), pages - 1);
    load(true);
  }

  async function loadNodes() {
    var options = [];
    try {
      for (var skip = 0; ; skip += 200) {
        var data = await Nm.api('GET', '/api/nodes?take=200&sort=name&skip=' + skip);
        data.nodes.forEach(function (node) { options.push([String(node.id), node.name || node.ip]); });
        if (options.length >= data.total || data.nodes.length === 0) break;
      }
    } catch (e) { /* the list stays as it is */ }
    fill('nodeFilter', 'All nodes', options);
  }

  function show(next) {
    mode = next === 'manager' || (next === 'audit' && isAdmin) ? next : 'activity';
    try { localStorage.setItem(STORE, mode); } catch (e) { /* private mode */ }
    Array.prototype.forEach.call(document.querySelectorAll('#eventMode .nm-segment'), function (button) {
      var on = button.getAttribute('data-mode') === mode;
      button.classList.toggle('active', on);
      button.setAttribute('aria-pressed', on ? 'true' : 'false');
    });
    $('eventLead').textContent = mode === 'activity'
      ? 'What the nodes report: vehicles, cards, doors — newest first'
      : (mode === 'audit' ? 'What people did here: sign-ins and changes, newest first'
        : 'What happened to the nodes, newest first');
    document.querySelector('.nm-filters').hidden = mode === 'audit';
    $('exportButton').hidden = mode === 'audit';
    Array.prototype.forEach.call(document.querySelectorAll('.nm-only-activity'), function (element) {
      element.hidden = mode !== 'activity';
    });
    $('kindFilter').value = '';
    lists.kindFilter = null;
    fill('kindFilter', mode === 'activity' ? 'All types' : 'All events', mode === 'manager' ? MANAGER_KINDS : []);
    page = 0;
    total = 0;
    sort = '';
    descending = true;
    open = {};
    $('eventRows').replaceChildren();
    clearInterval(timer);
    // Only the first page moves when something new happens.
    timer = setInterval(function () { if (page === 0) load(); }, RELOAD_MS[mode]);
    if (mode === 'activity') loadNodes();
    load(true);
  }

  $('firstButton').addEventListener('click', function () { goToPage(0); });
  $('prevButton').addEventListener('click', function () { goToPage(page - 1); });
  $('nextButton').addEventListener('click', function () { goToPage(page + 1); });
  $('lastButton').addEventListener('click', function () { goToPage(Math.ceil(total / pageSize) - 1); });
  $('pageSize').addEventListener('change', function () {
    pageSize = Number($('pageSize').value);
    goToPage(0);
  });
  ['kindFilter', 'nodeFilter', 'resultFilter', 'eventFilter', 'fromBox', 'toBox'].forEach(function (id) {
    $(id).addEventListener('change', function () { goToPage(0); });
  });
  $('clearButton').addEventListener('click', function () {
    ['kindFilter', 'nodeFilter', 'resultFilter', 'eventFilter', 'fromBox', 'toBox', 'searchBox'].forEach(function (id) {
      $(id).value = '';
    });
    search = '';
    goToPage(0);
  });
  $('refreshButton').addEventListener('click', function () { load(true); });
  // The server answers with a file to download; the page stays where it is.
  $('exportButton').addEventListener('click', function () {
    window.location.href = (mode === 'activity' ? '/api/activity.csv?' : '/api/events.csv?') + filters();
  });
  Array.prototype.forEach.call(document.querySelectorAll('#eventMode .nm-segment'), function (button) {
    button.addEventListener('click', function () { show(button.getAttribute('data-mode')); });
  });

  var searchTimer = null;
  $('searchBox').addEventListener('input', function () {
    clearTimeout(searchTimer);
    searchTimer = setTimeout(function () {
      search = $('searchBox').value.trim();
      goToPage(0);
    }, 250);
  });

  Nm.ready.then(function (me) {
    isAdmin = me.role === 'admin';
    var saved = null;
    try { saved = localStorage.getItem(STORE); } catch (e) { /* private mode */ }
    show(saved);
  });
})();
