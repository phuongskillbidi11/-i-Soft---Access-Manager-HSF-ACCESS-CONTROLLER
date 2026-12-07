// Operators: who may sign in to this server, and with which role.
// Administrators only; the server refuses everyone else.
(function () {
  'use strict';

  var Nm = window.Nm;
  var me = null;
  var editing = null;   // the operator in the dialog, null while adding
  function $(id) { return document.getElementById(id); }

  var ROLES = { admin: 'Administrator', operator: 'Operator', viewer: 'Viewer' };
  var ERRORS = {
    BAD_REQUEST: 'The username must be 3 to 32 characters: lower-case letters, digits, dot, dash or underscore.',
    WEAK_PASSWORD: 'The password must be 8 to 128 characters.',
    DUPLICATE: 'That username is already taken.',
    LAST_ADMIN: 'This is the only enabled administrator. Make someone else an administrator first.',
    SELF: 'You cannot change or delete the account you are signed in with here.',
    NOT_FOUND: 'That operator no longer exists.',
    FORBIDDEN: 'Only an administrator can manage operators.'
  };
  function messageFor(error) { return ERRORS[error.message] || 'Something went wrong (' + error.message + ').'; }

  function button(label, onClick) {
    var b = Nm.el('button', 'btn-nm small', label);
    b.type = 'button';
    b.addEventListener('click', onClick);
    return b;
  }

  function render(operators) {
    var body = $('operatorRows');
    body.replaceChildren();
    operators.forEach(function (op) {
      var tr = Nm.el('tr');
      var name = Nm.el('td', '', op.username);
      if (me && op.id === me.id) name.appendChild(Nm.el('span', 'nm-tag info ms-2', 'You'));
      tr.appendChild(name);
      tr.appendChild(Nm.el('td', '', ROLES[op.role] || op.role));
      var status = Nm.el('td');
      status.appendChild(Nm.el('span', 'nm-tag ' + (op.enabled ? 'ok' : 'bad'), op.enabled ? 'Enabled' : 'Disabled'));
      tr.appendChild(status);
      tr.appendChild(Nm.el('td', 'hide-narrow nm-muted', op.last_login_at ? Nm.dateTime(op.last_login_at) : 'Never'));
      tr.appendChild(Nm.el('td', 'hide-narrow nm-muted', Nm.dateTime(op.created_at)));
      var actions = Nm.el('td', 'actions');
      if (me && op.id === me.id) {
        var own = Nm.el('a', 'btn-nm small', 'Change password');
        own.href = 'settings.html';
        actions.appendChild(own);
      } else {
        actions.appendChild(button('Edit', function () { openDialog(op); }));
        actions.appendChild(button('Delete', function () { remove(op); }));
      }
      tr.appendChild(actions);
      body.appendChild(tr);
    });
    $('operatorInfo').textContent = operators.length === 1 ? '1 operator' : operators.length + ' operators';
  }

  async function load() {
    try {
      render((await Nm.api('GET', '/api/operators')).operators);
      $('pageError').textContent = '';
    } catch (e) {
      $('pageError').textContent = messageFor(e);
    }
  }

  function openDialog(op) {
    editing = op;
    $('operatorTitle').textContent = op ? 'Edit ' + op.username : 'Add an operator';
    $('operatorSubmit').textContent = op ? 'Save' : 'Add operator';
    $('opUsername').value = op ? op.username : '';
    $('opUsername').disabled = !!op;
    $('opRole').value = op ? op.role : 'viewer';
    $('opEnabled').checked = op ? op.enabled : true;
    $('opEnabledRow').hidden = !op;
    $('opPassword').value = '';
    $('opPassword').required = !op;
    $('opPasswordLabel').textContent = op ? 'New password' : 'Password';
    $('opPassword').placeholder = op ? 'Leave empty to keep the current one' : 'At least 8 characters';
    $('operatorError').textContent = '';
    bootstrap.Modal.getOrCreateInstance($('operatorModal')).show();
  }

  async function remove(op) {
    var ok = await Nm.ask({
      title: 'Delete the operator "' + op.username + '"?',
      text: 'They are signed out at once and can no longer sign in.',
      ok: 'Delete operator',
      danger: true
    });
    if (!ok) return;
    try {
      await Nm.api('DELETE', '/api/operators/' + op.id);
    } catch (e) {
      if (e.message !== 'NOT_FOUND') await Nm.tell(messageFor(e), 'Could not delete');
    }
    load();
  }

  $('operatorForm').addEventListener('submit', async function (event) {
    event.preventDefault();
    $('operatorError').textContent = '';
    $('operatorSubmit').disabled = true;
    var password = $('opPassword').value;
    try {
      if (editing) {
        var change = { role: $('opRole').value, enabled: $('opEnabled').checked };
        if (password) change.password = password;
        await Nm.api('PUT', '/api/operators/' + editing.id, change);
      } else {
        await Nm.api('POST', '/api/operators', {
          username: $('opUsername').value.trim(),
          role: $('opRole').value,
          password: password
        });
      }
      bootstrap.Modal.getInstance($('operatorModal')).hide();
      load();
    } catch (e) {
      $('operatorError').textContent = messageFor(e);
    }
    $('operatorSubmit').disabled = false;
  });

  $('addButton').addEventListener('click', function () { openDialog(null); });
  $('refreshButton').addEventListener('click', load);

  Nm.ready.then(function (who) {
    me = who;
    if (who.role !== 'admin') {
      $('pageError').textContent = ERRORS.FORBIDDEN;
      $('addButton').hidden = true;
      return;
    }
    load();
  });
})();
