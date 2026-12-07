// Settings: the server's own settings (administrators), the password of the
// operator signed in (everyone), and what is running.
(function () {
  'use strict';

  var Nm = window.Nm;
  function $(id) { return document.getElementById(id); }

  var ROLES = { admin: 'Administrator', operator: 'Operator', viewer: 'Viewer' };
  var FIELDS = {
    pollInterval: 'poll_interval_sec',
    missesBeforeOffline: 'misses_before_offline',
    sessionMinutes: 'session_minutes',
    eventRetention: 'event_retention'
  };
  var ERRORS = {
    BAD_REQUEST: 'One of the values is outside its allowed range.',
    WEAK_PASSWORD: 'The new password must be 8 to 128 characters.',
    WRONG_PASSWORD: 'The current password is not right.',
    FORBIDDEN: 'Only an administrator can change these settings.'
  };
  function messageFor(error) { return ERRORS[error.message] || 'Something went wrong (' + error.message + ').'; }

  function show(settings) {
    Object.keys(FIELDS).forEach(function (id) { $(id).value = settings[FIELDS[id]]; });
    $('aboutAddress').textContent = settings.server.bind + ':' + settings.server.port;
    $('aboutAddressRow').hidden = false;
  }

  $('settingsForm').addEventListener('submit', async function (event) {
    event.preventDefault();
    $('settingsError').textContent = '';
    $('settingsSaved').hidden = true;
    $('settingsSubmit').disabled = true;
    var body = {};
    Object.keys(FIELDS).forEach(function (id) { body[FIELDS[id]] = Number($(id).value); });
    try {
      show(await Nm.api('PUT', '/api/settings', body));
      $('settingsSaved').hidden = false;
    } catch (e) {
      $('settingsError').textContent = messageFor(e);
    }
    $('settingsSubmit').disabled = false;
  });

  $('passwordForm').addEventListener('submit', async function (event) {
    event.preventDefault();
    $('passwordError').textContent = '';
    $('passwordSaved').hidden = true;
    if ($('newPassword').value !== $('repeatPassword').value) {
      $('passwordError').textContent = 'The two new passwords are not the same.';
      return;
    }
    $('passwordSubmit').disabled = true;
    try {
      await Nm.api('PUT', '/api/me/password', {
        current_password: $('currentPassword').value,
        new_password: $('newPassword').value
      });
      $('passwordForm').reset();
      $('passwordSaved').hidden = false;
    } catch (e) {
      $('passwordError').textContent = messageFor(e);
    }
    $('passwordSubmit').disabled = false;
  });

  Nm.ready.then(async function (me) {
    $('aboutVersion').textContent = me.version;
    $('aboutUser').textContent = me.username + ' (' + (ROLES[me.role] || me.role) + ')';
    if (me.role !== 'admin') return;   // the server settings card stays hidden
    try {
      show(await Nm.api('GET', '/api/settings'));
    } catch (e) {
      $('settingsError').textContent = messageFor(e);
    }
  });
})();
