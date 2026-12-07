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

  var CHECKS = {
    notifyEnabled: 'notify_enabled',
    notifyOnOnline: 'notify_on_online',
    notifyOnLoginFailed: 'notify_on_login_failed'
  };

  function show(settings) {
    Object.keys(FIELDS).forEach(function (id) { $(id).value = settings[FIELDS[id]]; });
    Object.keys(CHECKS).forEach(function (id) { $(id).checked = !!settings[CHECKS[id]]; });
    $('notifyAfterSec').value = settings.notify_after_sec;
    $('telegramChatId').value = settings.telegram_chat_id;
    // The secrets themselves never come back from the server.
    $('telegramToken').value = '';
    $('webhookUrl').value = '';
    $('telegramTokenSet').hidden = !settings.telegram_token_set;
    $('webhookUrlSet').hidden = !settings.webhook_url_set;
    $('notifyLastError').hidden = !settings.notify_last_error;
    $('notifyLastError').textContent = settings.notify_last_error
      ? 'Last problem (' + Nm.timeAgo(settings.notify_last_error_at) + '): ' + settings.notify_last_error : '';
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

  async function saveNotifications(extra) {
    $('notifyError').textContent = '';
    $('notifySaved').hidden = true;
    $('notifyTestResult').hidden = true;
    var body = { notify_after_sec: Number($('notifyAfterSec').value), telegram_chat_id: $('telegramChatId').value.trim() };
    Object.keys(CHECKS).forEach(function (id) { body[CHECKS[id]] = $(id).checked; });
    // An empty box keeps what is saved.
    if ($('telegramToken').value) body.telegram_token = $('telegramToken').value.trim();
    if ($('webhookUrl').value) body.webhook_url = $('webhookUrl').value.trim();
    Object.keys(extra || {}).forEach(function (key) { body[key] = extra[key]; });
    try {
      show(await Nm.api('PUT', '/api/settings', body));
      return true;
    } catch (e) {
      $('notifyError').textContent = e.message === 'BAD_REQUEST'
        ? 'One of the values is not accepted (the webhook address must start with http:// or https://).' : messageFor(e);
      return false;
    }
  }

  $('notifyForm').addEventListener('submit', async function (event) {
    event.preventDefault();
    $('notifySubmit').disabled = true;
    if (await saveNotifications()) $('notifySaved').hidden = false;
    $('notifySubmit').disabled = false;
  });

  // What is typed is saved first, so the test uses what the page shows.
  $('notifyTest').addEventListener('click', async function () {
    $('notifyTest').disabled = true;
    if (await saveNotifications()) {
      var result = $('notifyTestResult');
      try {
        var answer = await Nm.api('POST', '/api/settings/notify-test', {});
        result.className = 'nm-tag ' + (answer.ok && !answer.error ? 'ok' : 'bad');
        result.textContent = answer.ok ? (answer.error ? 'Sent, but: ' + answer.error : 'Sent') : 'Not sent: ' + answer.error;
      } catch (e) {
        result.className = 'nm-tag bad';
        result.textContent = 'Not sent (' + e.message + ')';
      }
      result.hidden = false;
    }
    $('notifyTest').disabled = false;
  });

  $('notifyForget').addEventListener('click', async function () {
    var sure = await Nm.ask({
      title: 'Forget the bot token and the webhook address?',
      text: 'No message can be sent until one is entered again.',
      ok: 'Forget both',
      danger: true
    });
    if (sure && await saveNotifications({ telegram_token: null, webhook_url: null })) $('notifySaved').hidden = false;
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
