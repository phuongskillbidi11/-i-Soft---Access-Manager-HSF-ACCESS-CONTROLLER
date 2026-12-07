// Groups: named sets of nodes (a site, a building, a line). A node is in one
// group or in none; nodes are moved between groups on the Nodes page.
(function () {
  'use strict';

  var Nm = window.Nm;
  var RELOAD_MS = 5000;
  var editing = null;   // the group in the dialog, null while adding
  function $(id) { return document.getElementById(id); }

  var ERRORS = {
    BAD_REQUEST: 'Give the group a name (at most 64 characters; note at most 200).',
    DUPLICATE: 'Another group already has that name.',
    NOT_FOUND: 'That group no longer exists.',
    FORBIDDEN: 'Your role does not allow changes.'
  };
  function messageFor(error) { return ERRORS[error.message] || 'Something went wrong (' + error.message + ').'; }

  function button(label, className, onClick) {
    var b = Nm.el('button', 'btn-nm small' + (className ? ' ' + className : ''), label);
    b.type = 'button';
    b.addEventListener('click', onClick);
    return b;
  }

  function row(group, real) {
    var tr = Nm.el('tr');
    tr.appendChild(Nm.el('td', real ? '' : 'nm-muted', real ? group.name : 'Not in a group'));
    tr.appendChild(Nm.el('td', 'hide-narrow nm-muted', real ? (group.note || '—') : 'Nodes that were not put in any group'));
    tr.appendChild(Nm.el('td', 'num', String(group.total)));
    tr.appendChild(Nm.el('td', 'num', String(group.online)));
    tr.appendChild(Nm.el('td', 'num' + (group.offline > 0 ? ' nm-bad-text' : ''), String(group.offline)));
    var actions = Nm.el('td', 'actions');
    var view = Nm.el('a', 'btn-nm small', 'View nodes');
    view.href = 'nodes.html?group=' + encodeURIComponent(real ? group.id : 0);
    actions.appendChild(view);
    if (real) {
      actions.appendChild(button('Edit', 'nm-write', function () { openDialog(group); }));
      actions.appendChild(button('Delete', 'nm-write', function () { remove(group); }));
    }
    tr.appendChild(actions);
    return tr;
  }

  function render(data) {
    var body = $('groupRows');
    body.replaceChildren();
    data.groups.forEach(function (group) { body.appendChild(row(group, true)); });
    if (data.ungrouped.total > 0 || data.groups.length > 0) body.appendChild(row(data.ungrouped, false));
    $('emptyNote').hidden = data.groups.length > 0 || data.ungrouped.total > 0;
    $('groupInfo').textContent = data.groups.length === 1 ? '1 group' : data.groups.length + ' groups';
  }

  async function load() {
    try {
      render(await Nm.api('GET', '/api/groups'));
    } catch (e) { /* keep the last list; the next tick retries */ }
  }

  function openDialog(group) {
    editing = group;
    $('groupTitle').textContent = group ? 'Edit group' : 'Add a group';
    $('groupSubmit').textContent = group ? 'Save' : 'Add group';
    $('groupName').value = group ? group.name : '';
    $('groupNote').value = group ? group.note : '';
    $('groupError').textContent = '';
    bootstrap.Modal.getOrCreateInstance($('groupModal')).show();
  }

  async function remove(group) {
    var ok = await Nm.ask({
      title: 'Delete the group "' + group.name + '"?',
      text: group.total > 0
        ? (group.total === 1 ? 'Its 1 node stays' : 'Its ' + group.total + ' nodes stay') + ' in the list, in no group.'
        : 'No nodes are in this group.',
      ok: 'Delete group',
      danger: true
    });
    if (!ok) return;
    try {
      await Nm.api('DELETE', '/api/groups/' + group.id);
    } catch (e) {
      if (e.message !== 'NOT_FOUND') await Nm.tell(messageFor(e), 'Could not delete');
    }
    load();
  }

  $('groupForm').addEventListener('submit', async function (event) {
    event.preventDefault();
    $('groupError').textContent = '';
    $('groupSubmit').disabled = true;
    var body = { name: $('groupName').value.trim(), note: $('groupNote').value.trim() };
    try {
      if (editing) await Nm.api('PUT', '/api/groups/' + editing.id, body);
      else await Nm.api('POST', '/api/groups', body);
      bootstrap.Modal.getInstance($('groupModal')).hide();
      load();
    } catch (e) {
      $('groupError').textContent = messageFor(e);
    }
    $('groupSubmit').disabled = false;
  });

  $('addButton').addEventListener('click', function () { openDialog(null); });
  $('refreshButton').addEventListener('click', load);
  $('groupModal').addEventListener('shown.bs.modal', function () { $('groupName').focus(); });

  Nm.ready.then(function () {
    load();
    setInterval(load, RELOAD_MS);
  });
})();
