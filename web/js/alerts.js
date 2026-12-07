// Alerts: the conditions that are true right now (a node offline, a node that
// rejected its stored login, a node on a different version). An alert goes
// away by itself when the condition does.
//
// "Acknowledge" says someone is on it: the alert stays in the list, greyed,
// with who, when and a note, and no longer counts as open. The mark goes away
// with the alert.
(function () {
  'use strict';

  var Nm = window.Nm;
  var RELOAD_MS = 5000;
  function $(id) { return document.getElementById(id); }

  var LABELS = { offline: 'Offline', login_failed: 'Login failed', version_differs: 'Different version' };
  var SEVERITY = { critical: 'Critical', warning: 'Warning', info: 'Info' };

  async function acknowledge(alert) {
    var note = await Nm.input({
      title: 'Acknowledge: ' + (LABELS[alert.kind] || alert.kind) + ' — ' + (alert.node_name || alert.address),
      text: 'A note for the others (optional), for example who is looking at it.',
      value: '',
      ok: 'Acknowledge',
      max: 200
    });
    if (note === null) return;
    try {
      await Nm.api('POST', '/api/alerts/ack', { key: alert.key, note: note.trim() });
    } catch (e) {
      await Nm.tell(e.message === 'NOT_FOUND' ? 'This alert has cleared meanwhile.' : 'Could not acknowledge (' + e.message + ').');
    }
    load();
    Nm.refreshCounts();
  }

  async function takeBack(alert) {
    try {
      await Nm.api('DELETE', '/api/alerts/ack', { key: alert.key });
    } catch (e) { /* cleared meanwhile: the reload shows it */ }
    load();
    Nm.refreshCounts();
  }

  function render(alerts) {
    var body = $('alertRows');
    body.replaceChildren();
    $('emptyNote').hidden = alerts.length > 0;
    var open = alerts.filter(function (alert) { return !alert.acked; });
    var acked = alerts.filter(function (alert) { return alert.acked; });
    $('alertInfo').textContent = (open.length === 1 ? '1 open alert' : open.length + ' open alerts') +
      (acked.length ? ' · ' + acked.length + ' acknowledged' : '');
    open.concat(acked).forEach(function (alert) {
      var tr = Nm.el('tr', alert.acked ? 'nm-row-acked' : '');
      var severity = Nm.el('td');
      severity.appendChild(Nm.el('span', 'nm-tag ' + alert.severity, SEVERITY[alert.severity] || alert.severity));
      tr.appendChild(severity);
      tr.appendChild(Nm.el('td', '', LABELS[alert.kind] || alert.kind));
      tr.appendChild(Nm.el('td', '', alert.node_name || '(unnamed)'));
      tr.appendChild(Nm.el('td', '', alert.address));
      var detail = Nm.el('td', 'hide-narrow', alert.detail);
      if (alert.acked) {
        var mark = Nm.el('div', 'nm-ack');
        mark.appendChild(Nm.icon('circle-check'));
        mark.appendChild(document.createTextNode('Acknowledged by ' + alert.acked_by + ' · ' + Nm.timeAgo(alert.acked_at) +
          (alert.note ? ' · “' + alert.note + '”' : '')));
        detail.appendChild(mark);
      }
      tr.appendChild(detail);
      tr.appendChild(Nm.el('td', 'hide-narrow', alert.since ? Nm.timeAgo(alert.since) : 'Never'));
      var actions = Nm.el('td', 'actions');
      var button = Nm.el('button', 'btn-nm small nm-write', alert.acked ? 'Take back' : 'Acknowledge');
      button.type = 'button';
      button.addEventListener('click', function () { (alert.acked ? takeBack : acknowledge)(alert); });
      actions.appendChild(button);
      var details = Nm.el('a', 'btn-nm small', 'Details');
      details.href = 'node.html?id=' + encodeURIComponent(alert.node_id);
      actions.appendChild(details);
      tr.appendChild(actions);
      body.appendChild(tr);
    });
  }

  async function load() {
    try {
      render((await Nm.api('GET', '/api/alerts')).alerts);
    } catch (e) { /* keep the last list; the next tick retries */ }
  }

  $('refreshButton').addEventListener('click', load);
  Nm.ready.then(function () {
    load();
    setInterval(load, RELOAD_MS);
  });
})();
