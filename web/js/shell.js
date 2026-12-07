// Shared chrome for every signed-in page: the left sidebar (same form as the
// gateway's: brand head, grouped links, foot with the user and Sign out;
// collapsible to an icon rail with the button or Ctrl+B; a sheet on a phone),
// plus the few helpers the pages share. Load it after <div id="nmNav"></div>
// and before the page's own script.
(function () {
  'use strict';

  var NAV = [
    { items: [
      { href: '/', label: 'Dashboard', icon: 'layout-dashboard', also: ['/index.html'] }
    ] },
    { id: 'nodes', label: 'Nodes', items: [
      { href: '/nodes.html', label: 'Nodes', icon: 'router', also: ['/node.html'] },
      { href: '/groups.html', label: 'Groups', icon: 'folder' }
    ] },
    { id: 'monitor', label: 'Monitoring', items: [
      { href: '/alerts.html', label: 'Alerts', icon: 'circle-alert', count: 'alerts' },
      { href: '/events.html', label: 'Events', icon: 'scroll-text' }
    ] },
    { id: 'system', label: 'System', items: [
      { href: '/operators.html', label: 'Operators', icon: 'user', adminOnly: true },
      { href: '/settings.html', label: 'Settings', icon: 'settings' }
    ] }
  ];
  var ROLES = { admin: 'Administrator', operator: 'Operator', viewer: 'Viewer' };

  var STORE = 'nm.sidebar';
  var root = document.documentElement;
  var state = { collapsed: false, folded: {} };
  try {
    var saved = JSON.parse(localStorage.getItem(STORE) || '{}');
    state.collapsed = saved.collapsed === true;
    state.folded = saved.folded || {};
  } catch (e) { /* the sidebar works without storage */ }

  function save() {
    try { localStorage.setItem(STORE, JSON.stringify(state)); } catch (e) { /* private mode */ }
  }

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = text;
    return node;
  }

  var SVG = 'http://www.w3.org/2000/svg';
  function icon(name, extra) {
    var svg = document.createElementNS(SVG, 'svg');
    svg.setAttribute('class', 'nm-icon' + (extra ? ' ' + extra : ''));
    svg.setAttribute('aria-hidden', 'true');
    svg.setAttribute('focusable', 'false');
    var use = document.createElementNS(SVG, 'use');
    use.setAttribute('href', '/css/icons.svg#' + name);
    svg.appendChild(use);
    return svg;
  }

  async function api(method, path, body) {
    var options = { method: method, headers: {} };
    if (method !== 'GET') {
      options.headers['Content-Type'] = 'application/json';
      options.body = JSON.stringify(body || {});
    }
    var response = await fetch(path, options);
    if (response.status === 401) {
      location.href = '/login.html';
      throw new Error('UNAUTHENTICATED');
    }
    var data = null;
    try { data = await response.json(); } catch (e) { /* not JSON */ }
    if (!response.ok) throw new Error((data && data.error) || 'HTTP_' + response.status);
    return data;
  }

  function badge(state) {
    var known = ['online', 'offline'].indexOf(state) >= 0 ? state : 'unknown';
    return el('span', 'nm-badge ' + known, known.charAt(0).toUpperCase() + known.slice(1));
  }

  function timeAgo(unixSeconds) {
    if (!unixSeconds) return 'Never';
    var seconds = Math.max(0, Math.round(Date.now() / 1000 - unixSeconds));
    if (seconds < 60) return seconds + ' s ago';
    if (seconds < 3600) return Math.round(seconds / 60) + ' min ago';
    if (seconds < 86400) return Math.round(seconds / 3600) + ' h ago';
    return Math.round(seconds / 86400) + ' d ago';
  }

  function dateTime(unixSeconds) {
    return unixSeconds ? new Date(unixSeconds * 1000).toLocaleString() : '—';
  }

  var EVENT_LABELS = {
    node_added: 'Node added',
    node_removed: 'Node removed',
    node_renamed: 'Node renamed',
    node_online: 'Back online',
    node_offline: 'Went offline',
    version_changed: 'Version changed',
    login_failed: 'Login failed'
  };
  function eventLabel(kind) { return EVENT_LABELS[kind] || kind; }
  function eventTone(kind) {
    if (kind === 'node_offline' || kind === 'login_failed') return 'bad';
    if (kind === 'node_online' || kind === 'node_added') return 'ok';
    return 'plain';
  }

  // ---- dialogs ---------------------------------------------------------------
  // The app's own question, input and message boxes, used instead of the
  // browser's confirm(), prompt() and alert(). Each returns a promise:
  //   ask({title, text, ok, danger})          -> true | false
  //   input({title, text, value, ok, max})    -> the text typed | null when cancelled
  //   tell(text, title)                       -> when closed
  // Escape and a click outside cancel.
  function openDialog(options, withInput) {
    return new Promise(function (resolve) {
      var dialog = el('dialog', 'nm-dialog');
      var form = el('form', 'nm-card');
      form.method = 'dialog';
      form.appendChild(el('h2', 'nm-dialog-title', options.title || ''));
      if (options.text) form.appendChild(el('p', 'nm-dialog-text', options.text));
      var field = null;
      if (withInput) {
        field = el('input', 'form-control');
        field.value = options.value || '';
        field.maxLength = options.max || 64;
        field.setAttribute('aria-label', options.title || 'Value');
        form.appendChild(field);
      }
      var buttons = el('div', 'nm-dialog-buttons');
      var cancel = null;
      if (!options.only) {
        cancel = el('button', 'btn-nm', options.cancel || 'Cancel');
        cancel.type = 'button';
        buttons.appendChild(cancel);
      }
      var ok = el('button', 'btn-nm ' + (options.danger ? 'danger' : 'primary'), options.ok || 'OK');
      ok.type = 'submit';
      buttons.appendChild(ok);
      form.appendChild(buttons);
      dialog.appendChild(form);
      document.body.appendChild(dialog);

      var answer = withInput ? null : false;
      function finish() {
        dialog.remove();
        resolve(answer);
      }
      form.addEventListener('submit', function () { answer = withInput ? field.value : true; });
      if (cancel) cancel.addEventListener('click', function () { dialog.close(); });
      dialog.addEventListener('click', function (event) { if (event.target === dialog) dialog.close(); });
      dialog.addEventListener('close', finish);
      dialog.showModal();
      if (field) { field.focus(); field.select(); }
      else if (options.danger && cancel) cancel.focus();   // Enter must not delete by accident
      else ok.focus();
    });
  }
  function ask(options) { return openDialog(options, false); }
  function input(options) { return openDialog(options, true); }
  function tell(text, title) { return openDialog({ title: title || 'Access Manager', text: text, only: true }, false); }

  // ---- sidebar ---------------------------------------------------------------
  function isActive(item) {
    var path = location.pathname;
    return item.href === path || (item.also || []).indexOf(path) >= 0;
  }

  function applyState() {
    root.classList.toggle('nm-sb-collapsed', state.collapsed);
    var button = document.getElementById('nmCollapse');
    if (button) {
      button.replaceChildren(icon(state.collapsed ? 'panel-left-open' : 'panel-left-close'));
      var label = state.collapsed ? 'Expand sidebar (Ctrl+B)' : 'Collapse sidebar (Ctrl+B)';
      button.title = label;
      button.setAttribute('aria-label', label);
    }
  }

  function toggleSheet(open) {
    root.classList.toggle('nm-sb-open', typeof open === 'boolean' ? open : !root.classList.contains('nm-sb-open'));
  }

  function render() {
    var mount = document.getElementById('nmNav');
    if (!mount) return;
    root.classList.add('nm-shell');

    var pageName = 'Access Manager';
    var nav = el('nav', 'nm-sb-nav');
    NAV.forEach(function (group) {
      var list = el('ul', 'nm-sb-items');
      var hasActive = false;
      group.items.forEach(function (item) {
        var on = isActive(item);
        if (on) { hasActive = true; pageName = item.label; }
        var a = el('a', 'nm-sb-item' + (on ? ' active' : ''));
        a.href = item.href;
        a.title = item.label;
        if (on) a.setAttribute('aria-current', 'page');
        a.appendChild(icon(item.icon));
        a.appendChild(el('span', 'nm-sb-label', item.label));
        if (item.count) {
          var count = el('span', 'nm-sb-count');
          count.id = 'nmCount-' + item.count;
          count.hidden = true;
          a.appendChild(count);
        }
        var li = el('li', item.adminOnly ? 'nm-admin-only' : '');
        li.appendChild(a);
        list.appendChild(li);
      });
      if (!group.label) {
        nav.appendChild(list);
        return;
      }
      var folded = state.folded[group.id] === true && !hasActive;
      var box = el('div', 'nm-sb-group' + (folded ? ' folded' : ''));
      var head = el('button', 'nm-sb-group-label');
      head.type = 'button';
      head.setAttribute('aria-expanded', folded ? 'false' : 'true');
      head.appendChild(el('span', 'nm-sb-label', group.label));
      head.appendChild(icon('chevron-down', 'nm-sb-chevron'));
      head.addEventListener('click', function () {
        var nowFolded = !box.classList.contains('folded');
        box.classList.toggle('folded', nowFolded);
        head.setAttribute('aria-expanded', nowFolded ? 'false' : 'true');
        state.folded[group.id] = nowFolded;
        save();
      });
      box.appendChild(head);
      box.appendChild(list);
      nav.appendChild(box);
    });

    // Phone: a thin top bar with the menu button.
    var topbar = el('header', 'nm-sb-topbar');
    var menu = el('button', 'nm-sb-iconbtn');
    menu.type = 'button';
    menu.setAttribute('aria-label', 'Open navigation');
    menu.appendChild(icon('menu'));
    menu.addEventListener('click', function () { toggleSheet(true); });
    topbar.appendChild(menu);
    topbar.appendChild(el('span', 'nm-sb-topbar-title', pageName));

    var scrim = el('div', 'nm-sb-scrim');
    scrim.addEventListener('click', function () { toggleSheet(false); });

    var sidebar = el('aside', 'nm-sidebar');
    sidebar.setAttribute('aria-label', 'Main navigation');

    var head = el('div', 'nm-sb-head');
    var brand = el('a', 'nm-sb-brand');
    brand.href = '/';
    brand.appendChild(icon('network', 'nm-sb-mark'));
    var names = el('span', 'nm-sb-label');
    var name = el('span', 'nm-sb-name');
    name.textContent = 'Access Manager';
    names.appendChild(name);
    var meta = el('span', 'nm-sb-meta');
    meta.id = 'nmMeta';
    names.appendChild(meta);
    brand.appendChild(names);
    head.appendChild(brand);
    var collapse = el('button', 'nm-sb-iconbtn nm-sb-collapse');
    collapse.type = 'button';
    collapse.id = 'nmCollapse';
    collapse.addEventListener('click', function () {
      state.collapsed = !state.collapsed;
      save();
      applyState();
    });
    head.appendChild(collapse);
    var close = el('button', 'nm-sb-iconbtn nm-sb-close');
    close.type = 'button';
    close.setAttribute('aria-label', 'Close navigation');
    close.appendChild(icon('x'));
    close.addEventListener('click', function () { toggleSheet(false); });
    head.appendChild(close);

    var foot = el('div', 'nm-sb-foot');
    var who = el('span', 'nm-sb-role');
    who.id = 'nmWho';
    foot.appendChild(who);
    var signout = el('button', 'nm-sb-signout');
    signout.type = 'button';
    signout.title = 'Sign out';
    signout.appendChild(icon('log-out'));
    signout.appendChild(el('span', 'nm-sb-label', 'Sign out'));
    signout.addEventListener('click', async function () {
      try { await api('POST', '/api/logout'); } catch (e) { /* going to the login page either way */ }
      location.href = '/login.html';
    });
    foot.appendChild(signout);

    sidebar.appendChild(head);
    sidebar.appendChild(nav);
    sidebar.appendChild(foot);
    mount.replaceChildren(topbar, scrim, sidebar);
    applyState();

    document.addEventListener('keydown', function (event) {
      if ((event.ctrlKey || event.metaKey) && !event.shiftKey && !event.altKey && event.key.toLowerCase() === 'b') {
        event.preventDefault();
        collapse.click();
      }
      if (event.key === 'Escape') toggleSheet(false);
    });
  }

  // The Alerts link carries the number of alerts that are open right now.
  async function refreshCounts() {
    try {
      var summary = await api('GET', '/api/summary');
      var count = document.getElementById('nmCount-alerts');
      if (count) {
        count.textContent = String(summary.alerts);
        count.hidden = !summary.alerts;
      }
    } catch (e) { /* the next tick retries */ }
  }

  render();
  var ready = api('GET', '/api/me').then(function (me) {
    var who = document.getElementById('nmWho');
    var meta = document.getElementById('nmMeta');
    // The role decides what the page offers: .nm-write is hidden from viewers,
    // .nm-admin-only from everyone but administrators (see nm.css). The server
    // checks the role again on every request.
    root.classList.add('nm-role-' + me.role);
    if (who) {
      who.textContent = me.username;
      who.title = ROLES[me.role] || me.role;
    }
    if (meta) meta.textContent = 'i-Soft' + (me.version ? ' · v' + me.version : '');
    refreshCounts();
    setInterval(refreshCounts, 10000);
    return me;
  });
  ready.catch(function () { /* redirected to login */ });

  // Plays an entrance animation on an element again (see .nm-fade in nm.css).
  function fade(element, name) {
    var cls = name || 'nm-fade';
    element.classList.remove(cls);
    void element.offsetWidth;   // restart the animation
    element.classList.add(cls);
  }

  window.Nm = {
    api: api, el: el, icon: icon, badge: badge, timeAgo: timeAgo, dateTime: dateTime,
    eventLabel: eventLabel, eventTone: eventTone, ready: ready, refreshCounts: refreshCounts,
    ask: ask, input: input, tell: tell, fade: fade
  };
})();
