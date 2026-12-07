// Alerts: the conditions that are true right now (a node offline, a node that
// rejected its stored login, a node on a different version). An alert goes
// away by itself when the condition does.
(function () {
  'use strict';

  var Nm = window.Nm;
  var RELOAD_MS = 5000;
  function $(id) { return document.getElementById(id); }

  var LABELS = { offline: 'Offline', login_failed: 'Login failed', version_differs: 'Different version' };
  var SEVERITY = { critical: 'Critical', warning: 'Warning', info: 'Info' };

  function render(alerts) {
    var body = $('alertRows');
    body.replaceChildren();
    $('emptyNote').hidden = alerts.length > 0;
    $('alertInfo').textContent = alerts.length === 1 ? '1 open alert' : alerts.length + ' open alerts';
    alerts.forEach(function (alert) {
      var tr = Nm.el('tr');
      var severity = Nm.el('td');
      severity.appendChild(Nm.el('span', 'nm-tag ' + alert.severity, SEVERITY[alert.severity] || alert.severity));
      tr.appendChild(severity);
      tr.appendChild(Nm.el('td', '', LABELS[alert.kind] || alert.kind));
      tr.appendChild(Nm.el('td', '', alert.node_name || '(unnamed)'));
      tr.appendChild(Nm.el('td', '', alert.address));
      tr.appendChild(Nm.el('td', 'hide-narrow', alert.detail));
      tr.appendChild(Nm.el('td', 'hide-narrow', alert.since ? Nm.timeAgo(alert.since) : 'Never'));
      var actions = Nm.el('td', 'actions');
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
