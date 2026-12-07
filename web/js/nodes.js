// Nodes page: the list, Discover (TCP range scan) and Add.
// Layout and operations follow a device-management table: tick rows, act on
// the selection from the toolbar, sort by column, page at the bottom.
// Text that comes from a node or from the operator is always written with
// textContent, never as HTML.
(function () {
  'use strict';

  var RELOAD_MS = 5000;
  var NODE_TYPE = 'iAC1100 Gateway';
  var pageSize = 25;
  var page = 0;
  var total = 0;
  var search = '';
  var sort = '';
  var descending = false;
  var selected = {};      // node id -> node, kept across reloads
  var visible = [];       // nodes on the page now
  var scanFound = [];     // last Discover result
  var groups = [];        // every group, for the column, the filter and Move
  var groupFilter = new URLSearchParams(location.search).get('group') || '';   // '' = all, '0' = in no group

  var ERRORS = {
    BAD_REQUEST: 'Check the IP address, port and name (at most 64 characters).',
    BAD_RANGE: 'Enter a range like 10.0.0.176/29, 10.0.0.170-180 or a single address (at most 1024 addresses).',
    DUPLICATE: 'This node is already in the list.',
    NOT_A_NODE: 'No gateway answered at that address.',
    SCAN_BUSY: 'Another scan is still running. Try again in a moment.',
    NOT_FOUND: 'That group no longer exists.',
    FORBIDDEN: 'Your role does not allow changes.'
  };

  function $(id) { return document.getElementById(id); }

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

  function messageFor(error) {
    return ERRORS[error.message] || 'Something went wrong (' + error.message + ').';
  }

  function cell(row, text, className) {
    var td = document.createElement('td');
    if (className) td.className = className;
    td.textContent = text;
    row.appendChild(td);
    return td;
  }

  function checkbox(label, checked, disabled, onChange) {
    var input = document.createElement('input');
    input.type = 'checkbox';
    input.className = 'form-check-input';
    input.checked = checked;
    input.disabled = disabled;
    input.setAttribute('aria-label', label);
    input.addEventListener('change', function () { onChange(input.checked); });
    return input;
  }

  function button(label, className, onClick) {
    var b = document.createElement('button');
    b.type = 'button';
    b.className = 'btn-nm small' + (className ? ' ' + className : '');
    b.textContent = label;
    b.addEventListener('click', onClick);
    return b;
  }

  function link(label, href, newTab) {
    var a = document.createElement('a');
    a.className = 'btn-nm small';
    a.textContent = label;
    a.href = href;
    if (newTab) {
      a.target = '_blank';
      a.rel = 'noopener';
    }
    return a;
  }

  function badge(state) {
    var known = ['online', 'offline'].indexOf(state) >= 0 ? state : 'unknown';
    var span = document.createElement('span');
    span.className = 'nm-badge ' + known;
    span.textContent = known.charAt(0).toUpperCase() + known.slice(1);
    return span;
  }

  function formatSeen(unixSeconds) {
    if (!unixSeconds) return 'Never';
    var seconds = Math.max(0, Math.round(Date.now() / 1000 - unixSeconds));
    if (seconds < 60) return seconds + ' s ago';
    if (seconds < 3600) return Math.round(seconds / 60) + ' min ago';
    return new Date(unixSeconds * 1000).toLocaleString();
  }

  function loginLabel(node) {
    if (node.auth_state === 'ok') return 'OK';
    if (node.auth_state === 'failed') return 'Failed';
    return node.has_credentials ? 'Not checked' : 'Not set';
  }

  // ---- list -----------------------------------------------------------------
  function selectedIds() { return Object.keys(selected); }

  function updateSelectionUi() {
    var count = selectedIds().length;
    $('deleteButton').disabled = count === 0;
    $('deleteButton').textContent = count > 0 ? 'Delete (' + count + ')' : 'Delete';
    $('moveButton').disabled = count === 0;
    var onPage = visible.filter(function (node) { return selected[node.id]; }).length;
    $('selectAll').checked = visible.length > 0 && onPage === visible.length;
    $('selectAll').indeterminate = onPage > 0 && onPage < visible.length;
  }

  function renderNodes(nodes) {
    visible = nodes;
    var rows = $('nodeRows');
    rows.replaceChildren();
    nodes.forEach(function (node) {
      var tr = document.createElement('tr');
      if (selected[node.id]) tr.className = 'selected';
      var check = cell(tr, '', 'check');
      check.appendChild(checkbox('Select ' + (node.name || node.ip), !!selected[node.id], false, function (on) {
        if (on) selected[node.id] = node; else delete selected[node.id];
        tr.className = on ? 'selected' : '';
        updateSelectionUi();
      }));
      cell(tr, node.name || '(unnamed)');
      cell(tr, node.ip);
      cell(tr, String(node.port), 'hide-narrow');
      cell(tr, groupName(node.group_id), 'hide-narrow');
      cell(tr, NODE_TYPE, 'hide-narrow');
      cell(tr, node.version || '—');
      cell(tr, loginLabel(node), 'hide-narrow');
      cell(tr, '').appendChild(badge(node.state));
      cell(tr, formatSeen(node.last_seen_at), 'hide-narrow');

      var actions = cell(tr, '', 'actions');
      actions.appendChild(link('Open', 'http://' + node.ip + ':' + node.port + '/', true));
      actions.appendChild(link('Details', 'node.html?id=' + encodeURIComponent(node.id), false));
      actions.appendChild(button('Rename', 'nm-write', function () { renameNode(node); }));
      rows.appendChild(tr);
    });

    $('emptyNote').hidden = total > 0;
    $('emptyNote').textContent = search
      ? 'No node matches "' + search + '".'
      : (groupFilter !== '' ? 'No nodes in this group. Tick nodes in the full list and use Move to group.'
                            : 'No nodes yet. Use Discover to scan an IP range, or Add.');
    var pages = Math.max(1, Math.ceil(total / pageSize));
    var first = total === 0 ? 0 : page * pageSize + 1;
    var last = Math.min(total, (page + 1) * pageSize);
    $('pageInfo').textContent = 'Showing ' + first + ' to ' + last + ' of ' + total + ' entries';
    $('pageNumber').textContent = String(page + 1);
    $('firstButton').disabled = $('prevButton').disabled = page === 0;
    $('nextButton').disabled = $('lastButton').disabled = page >= pages - 1;
    updateSelectionUi();
  }

  async function loadNodes() {
    var query = '?skip=' + page * pageSize + '&take=' + pageSize + '&search=' + encodeURIComponent(search);
    if (sort) query += '&sort=' + sort + '&dir=' + (descending ? 'desc' : 'asc');
    if (groupFilter !== '') query += '&group=' + encodeURIComponent(groupFilter);
    try {
      var data = await api('GET', '/api/nodes' + query);
      total = data.total;
      if (page > 0 && data.nodes.length === 0) {  // the last page emptied out
        page = Math.max(0, Math.ceil(total / pageSize) - 1);
        return loadNodes();
      }
      renderNodes(data.nodes);
    } catch (e) { /* keep showing the last known list; the next reload retries */ }
  }

  function goToPage(target) {
    var pages = Math.max(1, Math.ceil(total / pageSize));
    page = Math.min(Math.max(0, target), pages - 1);
    loadNodes();
  }

  // ---- groups ---------------------------------------------------------------
  function groupName(id) {
    for (var i = 0; i < groups.length; i++) {
      if (groups[i].id === id) return groups[i].name;
    }
    return '—';
  }

  function option(value, label) {
    var o = document.createElement('option');
    o.value = value;
    o.textContent = label;
    return o;
  }

  async function loadGroups() {
    try {
      groups = (await api('GET', '/api/groups')).groups;
    } catch (e) { return; }
    var filter = $('groupFilter');
    filter.replaceChildren(option('', 'All groups'));
    groups.forEach(function (group) { filter.appendChild(option(String(group.id), group.name)); });
    filter.appendChild(option('0', 'Not in a group'));
    filter.value = groupFilter;
    if (filter.value !== groupFilter) {   // the group in the address no longer exists
      groupFilter = '';
      filter.value = '';
    }
  }

  function openMove() {
    var ids = selectedIds();
    if (ids.length === 0) return;
    $('moveInfo').textContent = ids.length === 1
      ? 'Move ' + (selected[ids[0]].name || selected[ids[0]].ip) + ' to:'
      : 'Move ' + ids.length + ' nodes to:';
    var select = $('moveGroup');
    select.replaceChildren();
    groups.forEach(function (group) { select.appendChild(option(String(group.id), group.name)); });
    select.appendChild(option('0', 'No group'));
    $('moveError').textContent = '';
    bootstrap.Modal.getOrCreateInstance($('moveModal')).show();
  }

  $('moveForm').addEventListener('submit', async function (event) {
    event.preventDefault();
    $('moveSubmit').disabled = true;
    try {
      await api('POST', '/api/group-members', {
        group_id: Number($('moveGroup').value),
        node_ids: selectedIds().map(Number)
      });
      selected = {};
      bootstrap.Modal.getInstance($('moveModal')).hide();
      loadNodes();
    } catch (e) {
      $('moveError').textContent = messageFor(e);
    }
    $('moveSubmit').disabled = false;
  });

  async function renameNode(node) {
    var name = await window.Nm.input({
      title: 'Rename ' + (node.name || node.ip),
      text: 'Leave empty to use the name the node reports.',
      value: node.name || '',
      ok: 'Rename'
    });
    if (name === null) return;
    try {
      await api('PUT', '/api/nodes/' + node.id, { name: name.trim() });
    } catch (e) {
      await window.Nm.tell(messageFor(e), 'Could not rename');
    }
    loadNodes();
  }

  async function deleteSelected() {
    var ids = selectedIds();
    if (ids.length === 0) return;
    var what = ids.length === 1
      ? (selected[ids[0]].name || selected[ids[0]].ip)
      : ids.length + ' nodes';
    var ok = await window.Nm.ask({
      title: 'Delete ' + what + ' from the list?',
      text: ids.length === 1 ? 'The node itself is not changed.' : 'The nodes themselves are not changed.',
      ok: 'Delete',
      danger: true
    });
    if (!ok) return;
    $('deleteButton').disabled = true;
    for (var i = 0; i < ids.length; i++) {
      try {
        await api('DELETE', '/api/nodes/' + ids[i]);
      } catch (e) { /* already gone: nothing left to delete */ }
      delete selected[ids[i]];
    }
    loadNodes();
  }

  // ---- Discover -------------------------------------------------------------
  function scanChosen() {
    return scanFound.filter(function (item) { return item.chosen && !item.already_added; });
  }

  function updateScanUi() {
    var addable = scanFound.filter(function (item) { return !item.already_added; });
    var chosen = scanChosen().length;
    $('scanAddSelected').disabled = chosen === 0;
    $('scanAddSelected').textContent = chosen > 0 ? 'Add selected (' + chosen + ')' : 'Add selected';
    $('scanSelectAll').disabled = addable.length === 0;
    $('scanSelectAll').checked = addable.length > 0 && chosen === addable.length;
    $('scanSelectAll').indeterminate = chosen > 0 && chosen < addable.length;
  }

  function renderScan() {
    var rows = $('scanRows');
    rows.replaceChildren();
    $('scanTable').hidden = scanFound.length === 0;
    scanFound.forEach(function (item) {
      var tr = document.createElement('tr');
      cell(tr, '', 'check').appendChild(
        checkbox('Select ' + (item.name || item.ip), !!item.chosen, item.already_added, function (on) {
          item.chosen = on;
          updateScanUi();
        }));
      cell(tr, item.name || '(unnamed)');
      cell(tr, item.ip);
      cell(tr, String(item.port));
      cell(tr, NODE_TYPE);
      cell(tr, item.version);
      cell(tr, item.already_added ? 'Already added' : 'New', item.already_added ? 'nm-muted' : '');
      rows.appendChild(tr);
    });
    updateScanUi();
  }

  $('discoverForm').addEventListener('submit', async function (event) {
    event.preventDefault();
    var submit = $('scanSubmit');
    $('scanError').textContent = '';
    $('scanInfo').textContent = '';
    scanFound = [];
    renderScan();
    submit.disabled = true;
    submit.textContent = 'Discovering…';
    try {
      var data = await api('POST', '/api/scan', {
        range: $('scanRange').value.trim(),
        port: Number($('scanPort').value)
      });
      scanFound = data.found;
      // New nodes start ticked, so "Discover, then Add selected" is two clicks.
      scanFound.forEach(function (item) { item.chosen = !item.already_added; });
      renderScan();
      $('scanInfo').textContent = scanFound.length === 0
        ? 'No gateway answered in that range (' + data.scanned + ' addresses checked).'
        : 'Found ' + scanFound.length + ' of ' + data.scanned + ' addresses checked.';
    } catch (e) {
      $('scanError').textContent = messageFor(e);
    }
    submit.disabled = false;
    submit.textContent = 'Discover';
  });

  $('scanSelectAll').addEventListener('change', function () {
    var on = $('scanSelectAll').checked;
    scanFound.forEach(function (item) { item.chosen = on && !item.already_added; });
    renderScan();
  });

  $('scanAddSelected').addEventListener('click', async function () {
    var chosen = scanChosen();
    var failed = 0;
    $('scanAddSelected').disabled = true;
    $('scanError').textContent = '';
    for (var i = 0; i < chosen.length; i++) {
      try {
        await api('POST', '/api/nodes', { ip: chosen[i].ip, port: chosen[i].port });
        chosen[i].already_added = true;
      } catch (e) {
        if (e.message === 'DUPLICATE') chosen[i].already_added = true; else failed += 1;
      }
      chosen[i].chosen = false;
    }
    renderScan();
    loadNodes();
    if (failed > 0) {
      $('scanError').textContent = failed + ' node(s) could not be added. Discover again and retry.';
    } else {
      bootstrap.Modal.getInstance($('discoverModal')).hide();
    }
  });

  // ---- Add ------------------------------------------------------------------
  $('addForm').addEventListener('submit', async function (event) {
    event.preventDefault();
    var submit = $('addSubmit');
    $('addError').textContent = '';
    submit.disabled = true;
    try {
      var body = { ip: $('addIp').value.trim(), port: Number($('addPort').value), name: $('addName').value.trim() };
      if ($('addUser').value && $('addPass').value) {
        body.username = $('addUser').value;
        body.password = $('addPass').value;
      }
      await api('POST', '/api/nodes', body);
      bootstrap.Modal.getInstance($('addModal')).hide();
      $('addForm').reset();
      loadNodes();
    } catch (e) {
      $('addError').textContent = messageFor(e);
    }
    submit.disabled = false;
  });

  // ---- wiring ---------------------------------------------------------------
  $('discoverButton').addEventListener('click', function () {
    bootstrap.Modal.getOrCreateInstance($('discoverModal')).show();
  });
  $('addButton').addEventListener('click', function () {
    bootstrap.Modal.getOrCreateInstance($('addModal')).show();
  });
  $('deleteButton').addEventListener('click', deleteSelected);
  $('moveButton').addEventListener('click', async function () {
    await loadGroups();   // a group made in another tab a moment ago is offered too
    openMove();
  });
  $('groupFilter').addEventListener('change', function () {
    groupFilter = $('groupFilter').value;
    selected = {};
    goToPage(0);
  });
  $('refreshButton').addEventListener('click', loadNodes);
  $('selectAll').addEventListener('change', function () {
    var on = $('selectAll').checked;
    visible.forEach(function (node) {
      if (on) selected[node.id] = node; else delete selected[node.id];
    });
    renderNodes(visible);
  });

  $('firstButton').addEventListener('click', function () { goToPage(0); });
  $('prevButton').addEventListener('click', function () { goToPage(page - 1); });
  $('nextButton').addEventListener('click', function () { goToPage(page + 1); });
  $('lastButton').addEventListener('click', function () { goToPage(Math.ceil(total / pageSize) - 1); });
  $('pageSize').addEventListener('change', function () {
    pageSize = Number($('pageSize').value);
    goToPage(0);
  });

  Array.prototype.forEach.call(document.querySelectorAll('.nm-sort'), function (header) {
    header.addEventListener('click', function () {
      var key = header.getAttribute('data-sort');
      if (sort !== key) { sort = key; descending = false; }
      else if (!descending) { descending = true; }
      else { sort = ''; descending = false; }   // third click: back to the order added
      Array.prototype.forEach.call(document.querySelectorAll('.nm-sort'), function (other) {
        other.classList.remove('asc', 'desc');
      });
      if (sort) header.classList.add(descending ? 'desc' : 'asc');
      goToPage(0);
    });
  });

  var searchTimer = null;
  $('searchBox').addEventListener('input', function () {
    clearTimeout(searchTimer);
    searchTimer = setTimeout(function () {
      search = $('searchBox').value.trim();
      goToPage(0);
    }, 250);
  });

  // The sidebar (shell.js) owns the user name and Sign out.
  window.Nm.ready.then(async function () {
    await loadGroups();   // first, so the Group column has its names
    loadNodes();
    setInterval(loadNodes, RELOAD_MS);
  });
})();
