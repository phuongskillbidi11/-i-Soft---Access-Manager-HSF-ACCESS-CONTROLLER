// Dashboard: how many nodes, how many are up, what needs attention, what
// happened last. Everything is read-only and refreshed every few seconds.
// (The site plan and the "Not placed" list are drawn by map.js.)
//
// Numbers are written in the text colour; a state is shown by an icon with its
// label, never by colour alone.
(function () {
  'use strict';

  var Nm = window.Nm;
  var RELOAD_MS = 5000;
  function $(id) { return document.getElementById(id); }

  var ALERT_LABELS = { offline: 'Offline', login_failed: 'Login failed', version_differs: 'Different version' };
  var ALERT_ICONS = { critical: 'circle-x', warning: 'circle-alert', info: 'info' };
  var EVENT_ICONS = {
    node_added: 'plus',
    node_removed: 'trash-2',
    node_renamed: 'pencil',
    node_online: 'circle-check',
    node_offline: 'circle-x',
    version_changed: 'hard-drive-download',
    login_failed: 'key-round'
  };

  function empty(list, text) {
    list.replaceChildren(Nm.el(list.tagName === 'UL' ? 'li' : 'p', 'nm-panel-empty', text));
  }

  // One line of a feed: [icon] title / subtitle ............ aside
  function feedLine(iconName, tone, title, subtitle, aside, href) {
    var li = Nm.el('li', 'nm-feed-line');
    var badge = Nm.el('span', 'nm-feed-icon ' + tone);
    badge.appendChild(Nm.icon(iconName));
    li.appendChild(badge);
    var text = Nm.el(href ? 'a' : 'span', 'nm-feed-text');
    if (href) text.href = href;
    text.appendChild(Nm.el('span', 'nm-feed-title', title));
    if (subtitle) text.appendChild(Nm.el('span', 'nm-feed-sub', subtitle));
    li.appendChild(text);
    if (aside) li.appendChild(Nm.el('span', 'nm-feed-aside', aside));
    return li;
  }

  function tone(tile, value) {
    tile.classList.remove('good', 'critical', 'warning');
    if (value) tile.classList.add(value);
  }

  function renderSummary(summary) {
    var total = summary.total;
    $('statTotal').textContent = String(total);
    $('statOnline').textContent = String(summary.online);
    $('statOffline').textContent = String(summary.offline);
    $('statAlerts').textContent = String(summary.alerts);

    $('statTotalNote').textContent = total === 0 ? 'None added yet'
      : (summary.unknown > 0 ? summary.unknown + ' not checked yet' : 'All checked');
    var share = total > 0 ? Math.round(summary.online / total * 100) : 0;
    $('statOnlineNote').textContent = total > 0 ? share + '% of nodes' : 'No nodes';
    $('onlineMeterFill').style.width = share + '%';
    $('onlineMeter').hidden = total === 0;
    $('statOfflineNote').textContent = summary.offline > 0 ? 'Not answering' : 'None';
    $('statAlertsNote').textContent = summary.alerts > 0 ? 'Need a look'
      : (summary.alerts_acked > 0 ? summary.alerts_acked + ' acknowledged' : 'All clear');

    tone($('tileOnline'), total > 0 && summary.online === total ? 'good' : '');
    tone($('tileOffline'), summary.offline > 0 ? 'critical' : '');
    tone($('tileAlerts'), summary.alerts > 0 ? 'warning' : '');

    // Firmware: one line per version with its share of the nodes.
    var box = $('versionRows');
    if (summary.versions.length === 0) return empty(box, 'No nodes yet.');
    var counted = summary.versions.reduce(function (sum, item) { return sum + item.count; }, 0);
    box.replaceChildren();
    summary.versions
      .slice()
      .sort(function (a, b) { return b.count - a.count; })
      .forEach(function (item) {
        var row = Nm.el('div', 'nm-meter-row');
        row.appendChild(Nm.el('span', 'nm-meter-name', 'v' + item.version));
        var track = Nm.el('span', 'nm-meter accent');
        var fill = Nm.el('span');
        fill.style.width = Math.round(item.count / counted * 100) + '%';
        track.appendChild(fill);
        row.appendChild(track);
        row.appendChild(Nm.el('span', 'nm-meter-value', item.count === 1 ? '1 node' : item.count + ' nodes'));
        row.title = 'v' + item.version + ': ' + item.count + ' of ' + counted + ' nodes';
        box.appendChild(row);
      });
  }

  function renderAlerts(alerts) {
    var list = $('alertRows');
    if (alerts.length === 0) return empty(list, 'Nothing needs attention.');
    list.replaceChildren();
    alerts.slice(0, 5).forEach(function (alert) {
      list.appendChild(feedLine(
        ALERT_ICONS[alert.severity] || 'info', alert.severity,
        ALERT_LABELS[alert.kind] || alert.kind,
        alert.node_name || alert.address,
        alert.kind === 'offline' ? Nm.timeAgo(alert.since) : '',
        'node.html?id=' + encodeURIComponent(alert.node_id)));
    });
    if (alerts.length > 5) list.appendChild(Nm.el('li', 'nm-panel-empty', '+ ' + (alerts.length - 5) + ' more'));
  }

  function renderEvents(events) {
    var list = $('eventRows');
    if (events.length === 0) return empty(list, 'Nothing has happened yet.');
    list.replaceChildren();
    events.forEach(function (event) {
      var kindTone = Nm.eventTone(event.kind);
      list.appendChild(feedLine(
        EVENT_ICONS[event.kind] || 'info', kindTone === 'bad' ? 'critical' : (kindTone === 'ok' ? 'good' : 'plain'),
        Nm.eventLabel(event.kind),
        event.node_name || event.address,
        Nm.timeAgo(event.at)));
    });
  }

  async function load() {
    try {
      var results = await Promise.all([
        Nm.api('GET', '/api/summary'),
        Nm.api('GET', '/api/alerts'),
        Nm.api('GET', '/api/events?take=5')
      ]);
      renderSummary(results[0]);
      renderAlerts(results[1].alerts.filter(function (alert) { return !alert.acked; }));
      renderEvents(results[2].events);
      $('updatedAt').textContent = 'Updated ' + new Date().toLocaleTimeString();
      $('updatedAt').classList.remove('stale');
    } catch (e) {
      $('updatedAt').classList.add('stale');   // keep the last picture; the next tick retries
    }
  }

  Nm.ready.then(function () {
    load();
    setInterval(load, RELOAD_MS);
  });
})();
