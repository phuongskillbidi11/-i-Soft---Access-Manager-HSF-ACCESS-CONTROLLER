// Site plans on the Dashboard: each plan is a picture with numbered positions
// (the doors); a node is dragged from the "Not placed" list onto a position,
// from one position to another, or back to the list. A position shows the
// state of its node and follows it live.
//
// The plans are described in maps/maps.json: id, name, image, and for each
// position its number and the centre of its marker in percent of the image.
// "crop" (x, y, w, h in percent of the image) is the part that is shown.
// "match" is how a node's own name points at a plan: a node named
// "[GW001]-NM2-05" is offered position 5 of the plan whose match is "NM2".
(function () {
  'use strict';

  var Nm = window.Nm;
  var RELOAD_MS = 5000;
  var STORE = 'nm.map';
  var maps = [];
  var nodes = [];
  var current = null;      // the plan on show
  var canEdit = false;
  var dragging = null;     // the node being dragged
  function $(id) { return document.getElementById(id); }

  function stateOf(node) {
    return node.state === 'online' || node.state === 'offline' ? node.state : 'unknown';
  }

  // The position the node's name points at, or null.
  function suggestion(node) {
    for (var i = 0; i < maps.length; i++) {
      if (!maps[i].match) continue;
      var found = new RegExp(maps[i].match + '\\D{0,3}0*(\\d+)\\s*$', 'i').exec(node.name || '');
      if (!found) continue;
      var number = Number(found[1]);
      var known = maps[i].slots.some(function (slot) { return slot.n === number; });
      if (known) return { map: maps[i], slot: number };
    }
    return null;
  }

  function nodeAt(map, slot) {
    for (var i = 0; i < nodes.length; i++) {
      if (nodes[i].map === map.id && nodes[i].slot === slot) return nodes[i];
    }
    return null;
  }

  function nodeById(id) {
    for (var i = 0; i < nodes.length; i++) {
      if (String(nodes[i].id) === String(id)) return nodes[i];
    }
    return null;
  }

  async function place(node, mapId, slot) {
    $('mapError').textContent = '';
    try {
      await Nm.api('PUT', '/api/nodes/' + node.id + '/place', mapId ? { map: mapId, slot: slot } : { map: '' });
    } catch (e) {
      $('mapError').textContent = e.message === 'FORBIDDEN'
        ? 'Your role does not allow moving nodes.'
        : 'Could not move the node (' + e.message + ').';
    }
    await load();
  }

  // ---- drag and drop ---------------------------------------------------------
  function makeDraggable(element, node) {
    if (!canEdit) return;
    element.draggable = true;
    element.addEventListener('dragstart', function (event) {
      dragging = node;
      event.dataTransfer.setData('text/plain', String(node.id));
      event.dataTransfer.effectAllowed = 'move';
      document.documentElement.classList.add('nm-dragging');
      var hint = suggestion(node);
      if (hint && hint.map === current) {
        var target = document.querySelector('.nm-slot[data-slot="' + hint.slot + '"]');
        if (target) target.classList.add('suggested');
      }
    });
    element.addEventListener('dragend', function () {
      dragging = null;
      document.documentElement.classList.remove('nm-dragging');
      Array.prototype.forEach.call(document.querySelectorAll('.nm-slot.suggested, .nm-drop-over'), function (other) {
        other.classList.remove('suggested', 'nm-drop-over');
      });
    });
  }

  function makeDropTarget(element, onDrop) {
    element.addEventListener('dragover', function (event) {
      if (!dragging) return;
      event.preventDefault();
      event.dataTransfer.dropEffect = 'move';
      element.classList.add('nm-drop-over');
    });
    element.addEventListener('dragleave', function () { element.classList.remove('nm-drop-over'); });
    element.addEventListener('drop', function (event) {
      event.preventDefault();
      element.classList.remove('nm-drop-over');
      var node = nodeById(event.dataTransfer.getData('text/plain'));
      if (node) onDrop(node);
    });
  }

  // ---- zoom and pan ------------------------------------------------------------
  // The plan is scaled and moved inside its frame: wheel or the buttons zoom,
  // dragging the background moves it. Positions keep working as drop targets.
  var ZOOM_MAX = 6;
  var zoom = 1, panX = 0, panY = 0;

  function applyZoom() {
    var view = $('mapView');
    var plan = $('mapPlan');
    zoom = Math.min(ZOOM_MAX, Math.max(1, zoom));
    // The plan sits centred in its frame. While it is smaller than the frame it
    // stays centred; once larger it may be moved, but never past an edge.
    function hold(pan, frame, size, offset) {
      if (size * zoom <= frame) return (frame - size * zoom) / 2 - offset;
      return Math.min(-offset, Math.max(frame - size * zoom - offset, pan));
    }
    panX = hold(panX, view.clientWidth, plan.offsetWidth, plan.offsetLeft);
    panY = hold(panY, view.clientHeight, plan.offsetHeight, plan.offsetTop);
    plan.style.transform = 'translate(' + panX + 'px,' + panY + 'px) scale(' + zoom + ')';
    plan.style.setProperty('--nm-zoom', String(zoom));
    plan.classList.toggle('close', zoom >= 2);
    view.classList.toggle('zoomed', zoom > 1);
    $('zoomLevel').textContent = Math.round(zoom * 100) + '%';
    $('zoomIn').disabled = zoom >= ZOOM_MAX;
    $('zoomOut').disabled = zoom <= 1;
    $('zoomFit').disabled = zoom <= 1;
  }

  // Zoom to "next", keeping the point (x, y) of the frame where it is.
  function zoomTo(next, x, y) {
    next = Math.min(ZOOM_MAX, Math.max(1, next));
    var plan = $('mapPlan');
    panX = (x - plan.offsetLeft) - (x - plan.offsetLeft - panX) * next / zoom;
    panY = (y - plan.offsetTop) - (y - plan.offsetTop - panY) * next / zoom;
    zoom = next;
    applyZoom();
  }

  function wireZoom() {
    var view = $('mapView');
    function centre(factor) { zoomTo(zoom * factor, view.clientWidth / 2, view.clientHeight / 2); }
    $('zoomIn').addEventListener('click', function () { centre(1.5); });
    $('zoomOut').addEventListener('click', function () { centre(1 / 1.5); });
    $('zoomFit').addEventListener('click', function () { zoomTo(1, 0, 0); });
    view.addEventListener('wheel', function (event) {
      if (event.deltaY > 0 && zoom <= 1) return;        // nothing to zoom out of: let the page scroll
      event.preventDefault();
      var box = view.getBoundingClientRect();
      zoomTo(zoom * (event.deltaY < 0 ? 1.2 : 1 / 1.2), event.clientX - box.left, event.clientY - box.top);
    }, { passive: false });

    var grab = null;
    view.addEventListener('pointerdown', function (event) {
      if (zoom <= 1 || event.button !== 0) return;
      if (event.target.closest('.nm-zoom, .nm-slot.taken')) return;   // buttons, and nodes (those are dragged)
      grab = { x: event.clientX - panX, y: event.clientY - panY };
      view.setPointerCapture(event.pointerId);
      view.classList.add('panning');
    });
    view.addEventListener('pointermove', function (event) {
      if (!grab) return;
      panX = event.clientX - grab.x;
      panY = event.clientY - grab.y;
      applyZoom();
    });
    function release() { grab = null; view.classList.remove('panning'); }
    view.addEventListener('pointerup', release);
    view.addEventListener('pointercancel', release);
    window.addEventListener('resize', applyZoom);
  }

  // ---- drawing ---------------------------------------------------------------
  function drawTabs() {
    var tabs = $('mapTabs');
    tabs.replaceChildren();
    maps.forEach(function (map) {
      var placed = nodes.filter(function (node) { return node.map === map.id; });
      var down = placed.filter(function (node) { return node.state === 'offline'; }).length;
      var tab = Nm.el('button', 'nm-segment' + (map === current ? ' active' : ''));
      tab.type = 'button';
      tab.setAttribute('role', 'tab');
      tab.setAttribute('aria-selected', map === current ? 'true' : 'false');
      tab.appendChild(document.createTextNode(map.name));
      tab.appendChild(Nm.el('span', 'nm-segment-count', placed.length + '/' + map.slots.length));
      if (down > 0) tab.appendChild(Nm.el('span', 'nm-tab-down', String(down)));
      tab.title = down > 0 ? down + ' offline' : '';
      tab.addEventListener('click', function () {
        current = map;
        try { localStorage.setItem(STORE, map.id); } catch (e) { /* private mode */ }
        draw();
        Nm.fade($('mapSheet'), 'nm-fade-soft');
      });
      tabs.appendChild(tab);
    });
  }

  function drawPlan() {
    var plan = $('mapSheet');
    var image = $('mapImage');
    if (image.getAttribute('src') !== current.image) {
      // Only the drawing is shown: "crop" (percent of the picture) leaves out
      // the picture's margins, title and key, so the plan fills the card.
      var crop = current.crop || { x: 0, y: 0, w: 100, h: 100 };
      plan.style.width = (10000 / crop.w) + '%';
      plan.style.marginLeft = (-crop.x * 100 / crop.w) + '%';
      plan.style.marginTop = (-crop.y * (current.height / current.width) * 100 / crop.w) + '%';
      current.ratio = (crop.w * current.width) / (crop.h * current.height);
      // The whole plan fits the window: as wide as its height allows.
      $('mapView').style.setProperty('--nm-plan-ratio', String(current.ratio));
      zoomTo(1, 0, 0);
      image.src = current.image;
      image.alt = 'Plan of ' + current.name;
      image.width = current.width;
      image.height = current.height;
    }
    Array.prototype.forEach.call(plan.querySelectorAll('.nm-slot'), function (old) { old.remove(); });
    // Many nodes on one plan: names would cover each other, so they show on hover,
    // when zoomed in, and for a node that is offline.
    $('mapPlan').classList.toggle('crowded', nodes.filter(function (node) { return node.map === current.id; }).length > 8);
    current.slots.forEach(function (slot) {
      var node = nodeAt(current, slot.n);
      var marker = Nm.el(node ? 'a' : 'div', 'nm-slot' + (node ? ' taken ' + stateOf(node) : ''));
      marker.style.left = slot.x + '%';
      marker.style.top = slot.y + '%';
      marker.setAttribute('data-slot', String(slot.n));
      if (node) {
        marker.href = 'node.html?id=' + encodeURIComponent(node.id);
        marker.title = (node.name || node.ip) + ' — ' + node.ip + ':' + node.port + ' — ' + stateOf(node) +
          (node.version ? ' — v' + node.version : '');
        marker.setAttribute('aria-label', 'Position ' + slot.n + ': ' + (node.name || node.ip) + ', ' + stateOf(node));
        // The name sits beside the marker, on the side with more room.
        marker.appendChild(Nm.el('span', 'nm-slot-label' + (slot.x > 70 ? ' left' : ''), node.name || node.ip));
        makeDraggable(marker, node);
      } else {
        marker.title = 'Position ' + slot.n + ' — empty';
      }
      if (canEdit) makeDropTarget(marker, function (dropped) { place(dropped, current.id, slot.n); });
      plan.appendChild(marker);
    });
  }

  function drawTray() {
    var tray = $('mapTray');
    tray.replaceChildren();
    var loose = nodes.filter(function (node) {
      return !maps.some(function (map) { return map.id === node.map; });
    });
    $('mapTrayCount').textContent = String(loose.length);
    $('mapTrayEmpty').hidden = loose.length > 0;
    $('mapTrayEmpty').textContent = nodes.length === 0
      ? 'No nodes yet. Find them with Discover on the Nodes page.'
      : 'Every node is on a plan.';
    loose.forEach(function (node) {
      var chip = Nm.el('div', 'nm-chip-node ' + stateOf(node));
      var line = Nm.el('div', 'nm-chip-line');
      line.appendChild(Nm.icon('router', 'nm-chip-icon'));
      line.appendChild(Nm.el('span', 'nm-chip-name', node.name || node.ip));
      chip.appendChild(line);
      var state = stateOf(node);
      chip.appendChild(Nm.el('div', 'nm-chip-sub',
        node.ip + ':' + node.port + ' · ' + (state === 'unknown' ? 'not checked yet' : state)));
      var hint = suggestion(node);
      if (hint) {
        var taken = nodeAt(hint.map, hint.slot);
        var put = Nm.el('button', 'nm-chip-put nm-write');
        put.type = 'button';
        put.appendChild(Nm.icon('arrow-right'));
        put.appendChild(document.createTextNode(hint.map.name + ' · position ' + hint.slot));
        put.title = taken ? 'Now held by ' + (taken.name || taken.ip) + ', which goes back to this list' : '';
        put.addEventListener('click', function () {
          current = hint.map;
          place(node, hint.map.id, hint.slot);
        });
        chip.appendChild(put);
      }
      chip.title = canEdit ? 'Drag onto a position on the plan' : '';
      makeDraggable(chip, node);
      tray.appendChild(chip);
    });
  }

  function draw() {
    if (!current) return;
    drawTabs();
    drawPlan();
    drawTray();
  }

  async function allNodes() {
    var list = [];
    for (var skip = 0; ; skip += 200) {
      var page = await Nm.api('GET', '/api/nodes?take=200&skip=' + skip);
      list = list.concat(page.nodes);
      if (list.length >= page.total || page.nodes.length === 0) return list;
    }
  }

  async function load() {
    if (dragging) return;   // redrawing would drop what is being dragged
    try {
      var fresh = await allNodes();
      if (dragging) return;   // a drag began while the answer was on its way
      nodes = fresh;
      draw();
    } catch (e) { /* keep the last picture; the next tick retries */ }
  }

  Nm.ready.then(async function (me) {
    canEdit = me.role !== 'viewer';
    // A site's own plans live in maps/local/ (kept out of version control);
    // without them the sample plans in maps/ are shown.
    var sources = ['maps/local/maps.json', 'maps/maps.json'];
    maps = [];
    for (var i = 0; i < sources.length && maps.length === 0; i++) {
      try {
        var answer = await fetch(sources[i]);
        if (answer.ok) maps = (await answer.json()).maps || [];
      } catch (e) { maps = []; }
    }
    if (maps.length === 0) return;   // no plans installed: the card stays hidden
    $('mapCard').hidden = false;
    $('mapTrayBox').hidden = false;
    $('dashMain').classList.remove('no-plan');
    $('mapHelp').hidden = !canEdit;
    wireZoom();
    if (canEdit) makeDropTarget($('mapTrayBox'), function (node) { if (node.map) place(node, '', 0); });

    nodes = await allNodes().catch(function () { return []; });
    var saved = null;
    try { saved = localStorage.getItem(STORE); } catch (e) { /* private mode */ }
    current = maps.filter(function (map) { return map.id === saved; })[0] ||
      // First visit: the plan that already has nodes, else the one a node's name points at.
      maps.filter(function (map) { return nodes.some(function (node) { return node.map === map.id; }); })[0] ||
      (nodes.map(suggestion).filter(Boolean)[0] || {}).map || maps[0];
    draw();
    setInterval(load, RELOAD_MS);
  });
})();
