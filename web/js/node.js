// Node detail page: read-only view of one gateway, plus the login the manager
// uses to read it. Node-supplied text is always written with textContent.
(function () {
  'use strict';

  var id = new URLSearchParams(location.search).get('id');
  var currentName = '';

  var PART_MESSAGES = {
    NO_CREDENTIALS: 'Enter a login for this node',
    LOGIN_FAILED: 'Login failed — re-enter the credentials',
    FORBIDDEN: 'This account may not read this'
  };

  function $(elementId) { return document.getElementById(elementId); }

  async function api(method, path, body) {
    var options = { method: method, headers: {} };
    if (method !== 'GET') {
      options.headers['Content-Type'] = 'application/json';
      options.body = JSON.stringify(body || {});
    }
    var response = await fetch(path, options);
    if (response.status === 401) {
      location.href = 'login.html';
      throw new Error('UNAUTHENTICATED');
    }
    var data = null;
    try { data = await response.json(); } catch (e) { /* not JSON */ }
    if (!response.ok) throw new Error((data && data.error) || 'HTTP_' + response.status);
    return data;
  }

  function note(container, text) {
    var p = document.createElement('p');
    p.className = 'nm-note';
    p.textContent = text;
    container.replaceChildren(p);
  }

  function partMessage(part) {
    return PART_MESSAGES[part.code] || 'Node unreachable';
  }

  function formatUptime(seconds) {
    if (typeof seconds !== 'number') return '—';
    var days = Math.floor(seconds / 86400);
    var hours = Math.floor((seconds % 86400) / 3600);
    var minutes = Math.floor((seconds % 3600) / 60);
    if (days > 0) return days + ' d ' + hours + ' h';
    if (hours > 0) return hours + ' h ' + minutes + ' min';
    return minutes + ' min';
  }

  function show(value, suffix) {
    if (value === undefined || value === null || value === '') return '—';
    return String(typeof value === 'number' ? Math.round(value * 10) / 10 : value) + (suffix || '');
  }

  function keyValues(container, pairs) {
    var dl = document.createElement('dl');
    dl.className = 'nm-kv';
    pairs.forEach(function (pair) {
      var dt = document.createElement('dt');
      dt.textContent = pair[0];
      var dd = document.createElement('dd');
      dd.textContent = pair[1];
      dl.appendChild(dt);
      dl.appendChild(dd);
    });
    container.replaceChildren(dl);
  }

  function table(container, headers, rows) {
    var tableElement = document.createElement('table');
    tableElement.className = 'nm-table';
    var head = document.createElement('tr');
    headers.forEach(function (text) {
      var th = document.createElement('th');
      th.textContent = text;
      head.appendChild(th);
    });
    var thead = document.createElement('thead');
    thead.appendChild(head);
    tableElement.appendChild(thead);
    var tbody = document.createElement('tbody');
    rows.forEach(function (cells) {
      var tr = document.createElement('tr');
      cells.forEach(function (text) {
        var td = document.createElement('td');
        td.textContent = text;
        tr.appendChild(td);
      });
      tbody.appendChild(tr);
    });
    tableElement.appendChild(tbody);
    container.replaceChildren(tableElement);
  }

  function renderSystem(part) {
    var body = $('systemBody');
    if (!part.ok) return note(body, partMessage(part));
    var s = part.data || {};
    var build = s.build || {};
    keyValues(body, [
      ['CPU', show(s.cpu_percent, ' %')],
      ['Memory', show(s.ram_used_mb) + ' / ' + show(s.ram_total_mb, ' MB')],
      ['Disk', show(s.disk_used_gb) + ' / ' + show(s.disk_total_gb, ' GB')],
      ['Uptime', formatUptime(s.uptime_seconds)],
      ['Version', show(build.version)],
      ['Platform', show(build.platform)]
    ]);
  }

  function renderRuntimes(part) {
    var body = $('runtimesBody');
    if (!part.ok) return note(body, partMessage(part));
    var list = (part.data && part.data.runtimes) || [];
    if (!Array.isArray(list) || list.length === 0) return note(body, 'No Lua runtime on this node.');
    table(body, ['Name', 'State', 'Uptime', 'Last error'], list.map(function (r) {
      return [show(r.name), show(r.state), formatUptime(r.uptime_seconds), r.last_error || '—'];
    }));
  }

  // The plugin list's shape is not part of the documented API, so accept an
  // array directly or under a few likely keys and show what is there.
  function renderPlugins(part) {
    var body = $('pluginsBody');
    if (!part.ok) return note(body, partMessage(part));
    var data = part.data;
    var list = Array.isArray(data) ? data : (data && (data.plugins || data.items || data.list)) || [];
    if (!Array.isArray(list) || list.length === 0) return note(body, 'No plugin reported by this node.');
    table(body, ['Plugin', 'Name', 'State'], list.map(function (p) {
      var state = p.state !== undefined ? p.state : (p.status !== undefined ? p.status : p.enabled);
      return [show(p.id), show(p.name), show(typeof state === 'object' ? JSON.stringify(state) : state)];
    }));
  }

  function renderNode(node) {
    var address = node.ip + ':' + node.port;
    document.title = 'i-Soft - Access Manager';
    $('nodeName').textContent = node.name || node.ip;
    $('nodeMeta').textContent = address + (node.version ? ' · version ' + node.version : '');
    var state = ['online', 'offline'].indexOf(node.state) >= 0 ? node.state : 'unknown';
    $('nodeState').className = 'nm-badge ' + state;
    $('nodeState').textContent = state.charAt(0).toUpperCase() + state.slice(1);
    $('openLink').href = 'http://' + address + '/';
    $('openLink').hidden = false;
    currentName = node.name || '';
    $('renameButton').hidden = false;
    if (!$('credUser').value) $('credUser').value = node.username || '';
  }

  async function load() {
    $('pageError').textContent = '';
    try {
      var detail = await api('GET', '/api/nodes/' + encodeURIComponent(id) + '/detail');
      renderNode(detail.node);
      renderSystem(detail.status);
      renderRuntimes(detail.runtimes);
      renderPlugins(detail.plugins);
    } catch (e) {
      $('pageError').textContent = e.message === 'NOT_FOUND'
        ? 'This node is no longer in the list.'
        : 'Could not load the node (' + e.message + ').';
      ['systemBody', 'runtimesBody', 'pluginsBody'].forEach(function (elementId) { note($(elementId), '—'); });
    }
  }

  $('credentialsForm').addEventListener('submit', async function (event) {
    event.preventDefault();
    var submit = $('credSubmit');
    $('credError').textContent = '';
    submit.disabled = true;
    try {
      await api('PUT', '/api/nodes/' + encodeURIComponent(id) + '/credentials', {
        username: $('credUser').value,
        password: $('credPass').value
      });
      $('credPass').value = '';
      await load();
    } catch (e) {
      $('credError').textContent = 'Could not save the login (' + e.message + ').';
    }
    submit.disabled = false;
  });

  $('renameButton').addEventListener('click', async function () {
    var name = await window.Nm.input({
      title: 'Rename this node',
      text: 'Leave empty to use the name the node reports.',
      value: currentName,
      ok: 'Rename'
    });
    if (name === null) return;
    try {
      renderNode(await api('PUT', '/api/nodes/' + encodeURIComponent(id), { name: name.trim() }));
    } catch (e) {
      $('pageError').textContent = 'Could not rename the node (' + e.message + ').';
    }
  });

  load();
})();
