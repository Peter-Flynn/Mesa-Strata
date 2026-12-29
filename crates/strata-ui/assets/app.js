'use strict';

(() => {
  const POLL_FAST_MS = 1500;
  const POLL_IDLE_MS = 4000;

  const HEALTH_META = {
    healthy: { label: 'Healthy', cls: 'badge badge-healthy' },
    running: { label: 'Running', cls: 'badge badge-running' },
    standby: { label: 'Standby', cls: 'badge badge-standby' },
    warning: { label: 'Warning', cls: 'badge badge-warning' },
    error: { label: 'Error', cls: 'badge badge-error' },
    stopped: { label: 'Service Offline', cls: 'badge badge-stopped' },
  };
  const UNKNOWN_HEALTH = { label: 'Unknown', cls: 'badge badge-muted' };

  let csrfToken = '';
  let elevated = false;
  let pollTimer = null;
  let pollInFlight = false;
  let pollGen = 0;
  let pendingPollDelay = null;
  let sessionExpired = false;
  let exportSubmitInFlight = false;
  let openAdminInFlight = false;
  let pendingAcceptedExport = null;
  let lastState = null;
  let emptySourcesMsg = null;
  let lastDriverKey = null;
  let lastEventsKey = null;

  const sourceCards = new Map();
  const snapshotDrawers = new Map();
  const snapshotSeq = new Map();
  const snapshotControllers = new Map();
  const inFlightBackups = new Set();
  const pendingAcceptedBackups = new Map();

  const el = {
    healthBadge: document.getElementById('health-badge'),
    modeBadge: document.getElementById('mode-badge'),
    clientMeta: document.getElementById('client-meta'),
    btnOpenAdmin: document.getElementById('btn-open-admin'),
    btnReload: document.getElementById('btn-reload'),
    toast: document.getElementById('toast'),
    toastText: document.getElementById('toast-text'),
    toastClose: document.getElementById('toast-close'),
    offlineBanner: document.getElementById('offline-banner'),
    offlineDetail: document.getElementById('offline-detail'),
    standbyBanner: document.getElementById('standby-banner'),
    standbyConfigPath: document.getElementById('standby-config-path'),
    sourcesCount: document.getElementById('sources-count'),
    sourcesList: document.getElementById('sources-list'),
    driverBadge: document.getElementById('driver-badge'),
    driverModel1bBadge: document.getElementById('driver-model1b-badge'),
    driverSummary: document.getElementById('driver-summary'),
    driverError: document.getElementById('driver-error'),
    driverVolumesBody: document.getElementById('driver-volumes-body'),
    exportForm: document.getElementById('export-form'),
    exportDir: document.getElementById('export-dir'),
    exportDrivers: document.getElementById('export-drivers'),
    btnExport: document.getElementById('btn-export'),
    exportStatus: document.getElementById('export-status'),
    eventsCount: document.getElementById('events-count'),
    eventsBody: document.getElementById('events-body'),
  };

  function makeEl(tag, className, text) {
    const node = document.createElement(tag);
    if (className) {
      node.className = className;
    }
    if (text !== undefined && text !== null) {
      node.textContent = String(text);
    }
    return node;
  }

  function renderEmptyRow(tbody, colSpan, msg) {
    const tr = makeEl('tr');
    const td = makeEl('td', 'empty-cell', msg);
    td.colSpan = colSpan;
    tr.appendChild(td);
    tbody.replaceChildren(tr);
  }

  function formatBytes(n) {
    if (typeof n !== 'number' || !Number.isFinite(n) || n < 0) {
      return '-';
    }
    const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
    let val = n;
    let idx = 0;
    while (val >= 1024 && idx < units.length - 1) {
      val /= 1024;
      idx += 1;
    }
    return idx === 0 ? `${val} B` : `${val.toFixed(1)} ${units[idx]}`;
  }

  function formatTime(unixSecs) {
    if (typeof unixSecs !== 'number' || !Number.isFinite(unixSecs) || unixSecs <= 0) {
      return '-';
    }
    return new Date(unixSecs * 1000).toLocaleString();
  }

  function healthMeta(health) {
    return Object.prototype.hasOwnProperty.call(HEALTH_META, health)
      ? HEALTH_META[health]
      : UNKNOWN_HEALTH;
  }

  function showToast(kind, message) {
    el.toast.className = `banner banner-${kind}`;
    el.toastText.textContent = message;
  }

  function hideToast() {
    el.toast.className = 'banner hidden';
    el.toastText.textContent = '';
  }

  function abortSnapshotRequest(sourceName) {
    const ctrl = snapshotControllers.get(sourceName);
    if (ctrl) {
      snapshotControllers.delete(sourceName);
      ctrl.abort();
    }
  }

  function markSessionExpired() {
    sessionExpired = true;
    pendingPollDelay = null;
    clearPollTimer();
    for (const ctrl of snapshotControllers.values()) {
      ctrl.abort();
    }
    snapshotControllers.clear();
    el.healthBadge.className = 'badge badge-error';
    el.healthBadge.textContent = 'Session Expired';
    showToast('error', 'Dashboard session expired. Re-open MesaStrata from the system tray icon.');
  }

  async function apiRequest(method, url, payload, signal) {
    const headers = { Accept: 'application/json' };
    const init = { method, credentials: 'same-origin', headers };
    if (signal) {
      init.signal = signal;
    }
    if (method === 'POST') {
      headers['Content-Type'] = 'application/json';
      headers['X-Strata-Csrf'] = csrfToken;
      init.body = JSON.stringify(payload || {});
    }
    const resp = await fetch(url, init);
    if (resp.status === 401) {
      markSessionExpired();
      throw new Error('unauthorized');
    }
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      throw new Error(data.error || `HTTP ${resp.status}`);
    }
    return data;
  }

  function handleActionResponse(data) {
    if (data.status === 'cancelled' || data.cancelled) {
      showToast('warn', data.message || 'Elevation prompt was cancelled.');
    } else if (data.status === 'accepted' || data.status === 'completed') {
      showToast('ok', data.message || 'Action completed.');
    } else if (data.error) {
      showToast('error', data.error);
    }
  }

  function renderHeader(state) {
    const meta = healthMeta(state.health || 'stopped');
    el.healthBadge.className = meta.cls;
    el.healthBadge.textContent = meta.label;

    elevated = Boolean(state.elevated);
    el.modeBadge.className = elevated ? 'badge badge-admin' : 'badge badge-muted';
    el.modeBadge.textContent = elevated ? 'Admin Mode' : 'Standard Mode';
    el.btnOpenAdmin.classList.toggle('hidden', elevated);

    const svc = state.dashboard && state.dashboard.service;
    if (svc && svc.configured) {
      const client = svc.client_name || 'client';
      const server = svc.server || 'unknown server';
      el.clientMeta.textContent = `${client} \u2192 ${server}`;
    } else if (state.dashboard && state.dashboard.service_reachable) {
      el.clientMeta.textContent = 'Service running in Standby mode';
    } else {
      el.clientMeta.textContent = 'Local Windows Backup Service unreachable';
    }
  }

  function renderBanners(dashboard) {
    const reachable = Boolean(dashboard.service_reachable);
    el.offlineBanner.classList.toggle('hidden', reachable);
    if (!reachable) {
      el.offlineDetail.textContent = dashboard.service_error || 'Unable to reach strata-svc status pipe.';
    }

    const showStandby = reachable && dashboard.service && !dashboard.service.configured;
    el.standbyBanner.classList.toggle('hidden', !showStandby);
    if (showStandby) {
      el.standbyConfigPath.textContent = dashboard.service.config_path || 'C:\\ProgramData\\Strata\\config.json';
    }
  }

  function nextSnapshotSeq(sourceName) {
    const next = (snapshotSeq.get(sourceName) || 0) + 1;
    snapshotSeq.set(sourceName, next);
    return next;
  }

  async function loadSnapshots(sourceName) {
    abortSnapshotRequest(sourceName);
    const seq = nextSnapshotSeq(sourceName);
    const controller = new AbortController();
    snapshotControllers.set(sourceName, controller);
    const entry = snapshotDrawers.get(sourceName) || { open: true };
    entry.open = true;
    entry.loading = true;
    entry.error = null;
    entry.elevationRequired = false;
    snapshotDrawers.set(sourceName, entry);
    const cachedCard = sourceCards.get(sourceName);
    if (cachedCard) {
      syncSnapshotDrawer(cachedCard, sourceName);
    }
    try {
      const data = await apiRequest(
        'GET',
        `api/snapshots?source=${encodeURIComponent(sourceName)}`,
        null,
        controller.signal,
      );
      if (snapshotSeq.get(sourceName) !== seq) {
        return;
      }
      entry.loading = false;
      entry.elevationRequired = Boolean(data.elevationRequired);
      entry.snapshots = Array.isArray(data.snapshots) ? data.snapshots : [];
    } catch (err) {
      if ((err && err.name === 'AbortError') || snapshotSeq.get(sourceName) !== seq) {
        return;
      }
      entry.loading = false;
      entry.error = err.message || 'Failed to query snapshots';
    } finally {
      if (snapshotControllers.get(sourceName) === controller) {
        snapshotControllers.delete(sourceName);
      }
    }
    const cardAfter = sourceCards.get(sourceName);
    if (cardAfter) {
      syncSnapshotDrawer(cardAfter, sourceName);
    }
  }

  function buildSnapshotsDrawer(sourceName, entry) {
    const drawer = makeEl('div', 'snapshots-drawer');
    const head = makeEl('div', 'snapshots-drawer-head');
    head.appendChild(makeEl('span', null, 'Server Snapshots'));
    const refreshBtn = makeEl('button', 'btn btn-sm', entry.loading ? 'Refreshing...' : 'Refresh');
    refreshBtn.type = 'button';
    refreshBtn.disabled = Boolean(entry.loading);
    refreshBtn.addEventListener('click', () => {
      loadSnapshots(sourceName);
    });
    head.appendChild(refreshBtn);
    drawer.appendChild(head);

    if (entry.loading) {
      drawer.appendChild(makeEl('p', 'muted', 'Fetching snapshots from server...'));
      return drawer;
    }
    if (entry.elevationRequired) {
      const box = makeEl('div', 'callout callout-info');
      box.appendChild(makeEl('span', null, 'Admin Mode is required to browse server snapshots. '));
      const adminBtn = makeEl('button', 'btn-link', 'Open Admin Mode');
      adminBtn.type = 'button';
      adminBtn.addEventListener('click', () => triggerOpenAdmin());
      box.appendChild(adminBtn);
      drawer.appendChild(box);
      return drawer;
    }
    if (entry.error) {
      drawer.appendChild(makeEl('div', 'callout callout-error', entry.error));
      return drawer;
    }
    const snaps = entry.snapshots || [];
    if (snaps.length === 0) {
      drawer.appendChild(makeEl('p', 'muted', 'No snapshots found on server.'));
      return drawer;
    }

    const wrap = makeEl('div', 'table-wrap');
    const table = makeEl('table', 'data-table');
    const thead = makeEl('thead');
    const htr = makeEl('tr');
    for (const col of ['Snapshot', 'Gen', 'Created', 'Used']) {
      htr.appendChild(makeEl('th', null, col));
    }
    thead.appendChild(htr);
    table.appendChild(thead);

    const tbody = makeEl('tbody');
    for (const snap of snaps) {
      const tr = makeEl('tr');
      tr.appendChild(makeEl('td', 'mono', snap.name || '-'));
      tr.appendChild(makeEl('td', null, snap.generation !== undefined ? `g${snap.generation}` : '-'));
      tr.appendChild(makeEl('td', null, formatTime(snap.unix_time)));
      tr.appendChild(makeEl('td', null, formatBytes(snap.used_bytes)));
      tbody.appendChild(tr);
    }
    table.appendChild(tbody);
    wrap.appendChild(table);
    drawer.appendChild(wrap);
    return drawer;
  }

  function syncSnapshotDrawer(card, sourceName) {
    const entry = snapshotDrawers.get(sourceName) || null;
    const isOpen = Boolean(entry && entry.open);
    const drawerKey = isOpen ? JSON.stringify(entry) : 'closed';
    if (drawerKey === card.lastDrawerKey) {
      return;
    }
    card.lastDrawerKey = drawerKey;
    card.snapBtn.textContent = isOpen ? 'Hide Snapshots' : 'Snapshots';
    card.drawerHost.classList.toggle('hidden', !isOpen);
    if (isOpen) {
      card.drawerHost.replaceChildren(buildSnapshotsDrawer(sourceName, entry));
    } else {
      card.drawerHost.replaceChildren();
    }
  }

  function createSourceCard(sourceName) {
    const root = makeEl('article', 'source-card');

    const head = makeEl('div', 'source-head');
    const titleBox = makeEl('div');
    titleBox.appendChild(makeEl('h3', 'source-name', sourceName));
    const targetEl = makeEl('div', 'source-target mono');
    titleBox.appendChild(targetEl);
    head.appendChild(titleBox);

    const badges = makeEl('div', 'source-badges');
    const stateBadge = makeEl('span', 'badge badge-healthy', 'idle');
    const modeBadge = makeEl('span', 'badge badge-muted hidden');
    badges.appendChild(stateBadge);
    badges.appendChild(modeBadge);
    head.appendChild(badges);
    root.appendChild(head);

    const progressBox = makeEl('div', 'progress-box hidden');
    const pTop = makeEl('div', 'progress-top');
    const phaseEl = makeEl('span');
    const pctEl = makeEl('span');
    pTop.appendChild(phaseEl);
    pTop.appendChild(pctEl);
    progressBox.appendChild(pTop);

    const progressBar = makeEl('progress', 'progress-bar');
    progressBar.max = 100;
    progressBox.appendChild(progressBar);

    const stats = makeEl('div', 'progress-stats');
    const bytesEl = makeEl('span');
    const sentEl = makeEl('span');
    const discardedEl = makeEl('span');
    stats.appendChild(bytesEl);
    stats.appendChild(sentEl);
    stats.appendChild(discardedEl);
    progressBox.appendChild(stats);
    root.appendChild(progressBox);

    const meta = makeEl('div', 'source-meta');
    const makeMetaItem = (label) => {
      const box = makeEl('div');
      box.appendChild(makeEl('span', 'source-meta-label', label));
      const valEl = makeEl('span', 'source-meta-val', '-');
      box.appendChild(valEl);
      meta.appendChild(box);
      return valEl;
    };
    const snapVal = makeMetaItem('Last Snapshot');
    const lastRunVal = makeMetaItem('Last Run');
    const nextRunVal = makeMetaItem('Next Run');
    root.appendChild(meta);

    const errorBox = makeEl('div', 'callout callout-error hidden');
    root.appendChild(errorBox);

    const actions = makeEl('div', 'source-actions');
    const backupBtn = makeEl('button', 'btn btn-primary btn-sm', 'Back Up Now');
    backupBtn.type = 'button';
    const snapBtn = makeEl('button', 'btn btn-secondary btn-sm', 'Snapshots');
    snapBtn.type = 'button';
    actions.appendChild(backupBtn);
    actions.appendChild(snapBtn);
    root.appendChild(actions);

    const drawerHost = makeEl('div', 'snapshots-drawer-host hidden');
    root.appendChild(drawerHost);

    const card = {
      root,
      targetEl,
      stateBadge,
      modeBadge,
      progressBox,
      phaseEl,
      pctEl,
      progressBar,
      bytesEl,
      sentEl,
      discardedEl,
      snapVal,
      lastRunVal,
      nextRunVal,
      errorBox,
      backupBtn,
      snapBtn,
      drawerHost,
      lastStatusKey: null,
      lastDrawerKey: null,
    };

    backupBtn.addEventListener('click', async () => {
      if (inFlightBackups.has(sourceName) || pendingAcceptedBackups.has(sourceName)) {
        return;
      }
      inFlightBackups.add(sourceName);
      if (lastState) {
        renderSources(lastState.dashboard);
      } else {
        backupBtn.disabled = true;
        backupBtn.textContent = 'Starting...';
      }
      try {
        const res = await apiRequest('POST', 'api/backup', { source: sourceName });
        if (res.status === 'accepted') {
          pendingAcceptedBackups.set(sourceName, pollGen);
        }
        handleActionResponse(res);
        if (res.status === 'accepted' || res.status === 'completed') {
          schedulePoll(300);
        }
      } catch (err) {
        if (err.message !== 'unauthorized') {
          showToast('error', `Backup failed: ${err.message}`);
        }
      } finally {
        inFlightBackups.delete(sourceName);
        if (lastState) {
          renderSources(lastState.dashboard);
        } else {
          const starting = pendingAcceptedBackups.has(sourceName);
          backupBtn.disabled = starting;
          backupBtn.textContent = starting ? 'Starting...' : 'Back Up Now';
        }
      }
    });

    snapBtn.addEventListener('click', () => {
      const cur = snapshotDrawers.get(sourceName);
      if (cur && cur.open) {
        abortSnapshotRequest(sourceName);
        nextSnapshotSeq(sourceName);
        cur.open = false;
        cur.loading = false;
        syncSnapshotDrawer(card, sourceName);
      } else {
        loadSnapshots(sourceName);
      }
    });

    return card;
  }

  function updateSourceCard(card, src) {
    const isStarting = inFlightBackups.has(src.name) || pendingAcceptedBackups.has(src.name);
    const statusKey = JSON.stringify({ src, isStarting });
    if (statusKey === card.lastStatusKey) {
      return;
    }
    card.lastStatusKey = statusKey;

    const stateKey = String(src.state || 'idle').toLowerCase();
    card.targetEl.textContent = src.volume || '';
    card.stateBadge.className = stateKey === 'running'
      ? 'badge badge-running'
      : stateKey === 'error'
        ? 'badge badge-error'
        : 'badge badge-healthy';
    card.stateBadge.textContent = stateKey;

    if (src.mode) {
      card.modeBadge.textContent = src.mode;
      card.modeBadge.classList.remove('hidden');
    } else {
      card.modeBadge.textContent = '';
      card.modeBadge.classList.add('hidden');
    }

    if (stateKey === 'running' && src.progress) {
      const p = src.progress;
      const phaseLabel = String(p.phase || 'running').toLowerCase();
      card.phaseEl.textContent = p.active_partition
        ? `${phaseLabel} (${p.active_partition})`
        : phaseLabel;
      const pct = p.bytes_total > 0
        ? Math.min(100, Math.floor((p.bytes_done * 100) / p.bytes_total))
        : 0;
      card.pctEl.textContent = p.bytes_total > 0 ? `${pct}%` : '...';
      if (p.bytes_total > 0) {
        card.progressBar.value = pct;
      } else {
        card.progressBar.removeAttribute('value');
      }
      card.bytesEl.textContent = `${formatBytes(p.bytes_done)} / ${formatBytes(p.bytes_total)}`;
      card.sentEl.textContent = `Sent: ${p.blocks_sent} blk`;
      card.discardedEl.textContent = `Discarded: ${p.blocks_discarded} blk`;
      card.progressBox.classList.remove('hidden');
    } else {
      card.progressBox.classList.add('hidden');
    }

    card.snapVal.textContent = src.last_snapshot || '-';
    card.lastRunVal.textContent = formatTime(src.last_run_unix);
    card.nextRunVal.textContent = formatTime(src.next_run_unix);

    if (src.last_error) {
      card.errorBox.textContent = src.last_error;
      card.errorBox.classList.remove('hidden');
    } else {
      card.errorBox.textContent = '';
      card.errorBox.classList.add('hidden');
    }

    card.backupBtn.disabled = stateKey === 'running' || isStarting;
    card.backupBtn.textContent = stateKey === 'running'
      ? 'Running...'
      : (isStarting ? 'Starting...' : 'Back Up Now');
  }

  function pruneRemovedSources(activeNames) {
    for (const [name, card] of sourceCards) {
      if (!activeNames.has(name)) {
        card.root.remove();
        sourceCards.delete(name);
      }
    }
    for (const name of snapshotControllers.keys()) {
      if (!activeNames.has(name)) {
        abortSnapshotRequest(name);
      }
    }
    for (const name of snapshotDrawers.keys()) {
      if (!activeNames.has(name)) {
        snapshotDrawers.delete(name);
      }
    }
    for (const name of snapshotSeq.keys()) {
      if (!activeNames.has(name)) {
        snapshotSeq.delete(name);
      }
    }
    for (const name of inFlightBackups) {
      if (!activeNames.has(name)) {
        inFlightBackups.delete(name);
      }
    }
    for (const name of pendingAcceptedBackups.keys()) {
      if (!activeNames.has(name)) {
        pendingAcceptedBackups.delete(name);
      }
    }
  }

  function renderSources(dashboard) {
    const sources = Array.isArray(dashboard.sources) ? dashboard.sources : [];
    const activeNames = new Set(sources.map((s) => s.name));
    pruneRemovedSources(activeNames);

    el.sourcesCount.textContent = `${sources.length} configured`;

    if (sources.length === 0) {
      const msg = dashboard.service_reachable
        ? 'No backup sources configured.'
        : 'Service offline — sources unavailable.';
      if (emptySourcesMsg !== msg) {
        emptySourcesMsg = msg;
        el.sourcesList.replaceChildren(makeEl('p', 'empty-state', msg));
      }
      return;
    }

    if (emptySourcesMsg !== null) {
      emptySourcesMsg = null;
      el.sourcesList.replaceChildren();
    } else if (el.sourcesList.firstElementChild && !el.sourcesList.firstElementChild.classList.contains('source-card')) {
      el.sourcesList.replaceChildren();
    }

    for (let i = 0; i < sources.length; i += 1) {
      const src = sources[i];
      let card = sourceCards.get(src.name);
      if (!card) {
        card = createSourceCard(src.name);
        sourceCards.set(src.name, card);
      }
      const existingAtIdx = el.sourcesList.children[i];
      if (existingAtIdx !== card.root) {
        el.sourcesList.insertBefore(card.root, existingAtIdx || null);
      }
      updateSourceCard(card, src);
      syncSnapshotDrawer(card, src.name);
    }
  }

  function renderDriver(dashboard) {
    const drv = dashboard.driver || null;
    const volumes = Array.isArray(dashboard.driver_volumes) ? dashboard.driver_volumes : [];
    const degradedVolumes = dashboard.service ? (dashboard.service.driver_degraded_volumes || 0) : 0;
    const driverKey = JSON.stringify({ drv, volumes, degradedVolumes });
    if (driverKey === lastDriverKey) {
      return;
    }
    lastDriverKey = driverKey;

    if (!drv) {
      el.driverBadge.className = 'badge badge-muted';
      el.driverBadge.textContent = 'Unavailable';
      el.driverModel1bBadge.className = 'badge badge-muted hidden';
      el.driverSummary.replaceChildren();
      el.driverError.classList.add('hidden');
      renderEmptyRow(el.driverVolumesBody, 9, 'No driver status available.');
      return;
    }

    const healthy = drv.available
      && !drv.disable_tracking
      && drv.strike_count === 0
      && !drv.error
      && !(dashboard.service && dashboard.service.driver_degraded_volumes > 0)
      && !volumes.some((v) => v.state !== 'tracking' && v.state !== 'resync-only');
    el.driverBadge.className = healthy ? 'badge badge-healthy' : (drv.available ? 'badge badge-warning' : 'badge badge-error');
    el.driverBadge.textContent = healthy ? 'Active' : (drv.available ? 'Degraded' : 'Unavailable');

    const m1bConfigured = Boolean(drv.model1b_configured);
    const m1bBound = Boolean(drv.model1b_bound);
    const m1bLoaded = Boolean(drv.model1b_loaded_on_boot);
    const m1bSlotSeq = drv.model1b_slot_seq ?? 0;
    const m1bPersistedVols = drv.model1b_persisted_volumes ?? 0;
    const inPassthrough = Boolean(
      drv.available && (drv.disable_tracking || drv.error || volumes.some((v) => v.state === 'passthrough'))
    );
    if (!drv.available) {
      el.driverModel1bBadge.className = 'badge badge-muted hidden';
    } else if (m1bConfigured && m1bBound && m1bLoaded) {
      el.driverModel1bBadge.className = 'badge badge-healthy';
      el.driverModel1bBadge.textContent = 'Model 1B (Loaded)';
    } else if (m1bConfigured && m1bBound) {
      el.driverModel1bBadge.className = 'badge badge-running';
      el.driverModel1bBadge.textContent = 'Model 1B (Bound)';
    } else if (m1bConfigured) {
      el.driverModel1bBadge.className = 'badge badge-warning';
      el.driverModel1bBadge.textContent = inPassthrough ? 'Model 1B (Passthrough)' : 'Model 1B (Unbound)';
    } else {
      el.driverModel1bBadge.className = 'badge badge-muted';
      el.driverModel1bBadge.textContent = 'Model 1A';
    }

    const model1bStateText = !m1bConfigured
      ? 'Off (Model 1A)'
      : m1bBound
        ? (m1bLoaded ? 'Bound \u00b7 Loaded on Boot' : 'Bound \u00b7 Fresh Boot')
        : (inPassthrough ? 'Configured \u00b7 Inactive (Passthrough)' : 'Configured \u00b7 Partition Offline');

    const kvs = [
      ['Available', drv.available ? 'Yes' : 'No'],
      ['ABI Version', drv.version ? `v${drv.version}` : '-'],
      ['BootId', drv.boot_id || '-'],
      ['Strike Count', String(drv.strike_count ?? 0)],
      ['DisableTracking', drv.disable_tracking ? 'Enabled (1)' : 'Off (0)'],
      ['Model 1B Store', model1bStateText],
    ];
    if (m1bConfigured) {
      kvs.push(['Store Slot Seq', String(m1bSlotSeq)]);
      kvs.push(['Persisted Volumes', String(m1bPersistedVols)]);
    }
    const kvNodes = kvs.map(([k, v]) => {
      const box = makeEl('div', 'kv-item');
      box.appendChild(makeEl('dt', null, k));
      box.appendChild(makeEl('dd', k === 'BootId' ? 'mono' : null, v));
      return box;
    });
    el.driverSummary.replaceChildren(...kvNodes);

    if (drv.error) {
      el.driverError.textContent = drv.error;
      el.driverError.classList.remove('hidden');
    } else {
      el.driverError.textContent = '';
      el.driverError.classList.add('hidden');
    }

    if (volumes.length === 0) {
      renderEmptyRow(el.driverVolumesBody, 9, 'No tracked volumes reported.');
      return;
    }

    const rows = volumes.map((v) => {
      const tr = makeEl('tr');
      tr.appendChild(makeEl('td', null, v.source || '-'));
      tr.appendChild(makeEl('td', 'mono', v.partition || '-'));
      tr.appendChild(makeEl('td', 'mono', v.volume || '-'));
      const stateTd = makeEl('td');
      const vState = String(v.state || 'unknown').toLowerCase();
      const cls = vState === 'tracking'
        ? 'badge badge-healthy'
        : vState === 'resync-only'
          ? 'badge badge-standby'
          : 'badge badge-warning';
      stateTd.appendChild(makeEl('span', cls, v.state || 'unknown'));
      tr.appendChild(stateTd);
      tr.appendChild(makeEl('td', 'mono', String(v.instance_id ?? 0)));
      tr.appendChild(makeEl('td', null, String(v.block_count ?? 0)));
      tr.appendChild(makeEl('td', null, String(v.epoch_id ?? 0)));
      tr.appendChild(makeEl('td', null, String(v.flush_seq ?? 0)));
      tr.appendChild(makeEl('td', null, formatBytes(v.size_bytes)));
      return tr;
    });
    el.driverVolumesBody.replaceChildren(...rows);
  }

  function renderExportJob(dashboard) {
    const job = dashboard.export_job || { status: 'idle' };
    const status = String(job.status || 'idle').toLowerCase();
    el.btnExport.disabled = status === 'running' || exportSubmitInFlight;
    el.btnExport.textContent = status === 'running'
      ? 'Exporting...'
      : (exportSubmitInFlight ? 'Starting...' : 'Export Recovery Media');

    if (status === 'idle') {
      el.exportStatus.className = 'callout hidden';
      el.exportStatus.textContent = '';
    } else if (status === 'running') {
      el.exportStatus.className = 'callout callout-info';
      el.exportStatus.textContent = `Exporting recovery bundle to ${job.targetDir || ''}...`;
    } else if (status === 'done') {
      el.exportStatus.className = 'callout callout-ok';
      el.exportStatus.textContent = `${job.summary || 'Export complete'} (${job.targetDir || ''})`;
    } else {
      el.exportStatus.className = 'callout callout-error';
      el.exportStatus.textContent = `Export failed (${job.targetDir || ''}): ${job.error || 'unknown error'}`;
    }
  }

  function renderEvents(dashboard) {
    const events = Array.isArray(dashboard.events) ? dashboard.events : [];
    const eventsKey = JSON.stringify(events);
    if (eventsKey === lastEventsKey) {
      return;
    }
    lastEventsKey = eventsKey;

    el.eventsCount.textContent = `${events.length} recent`;
    if (events.length === 0) {
      renderEmptyRow(el.eventsBody, 6, 'No recent activity recorded.');
      return;
    }

    const rows = events.map((ev) => {
      const tr = makeEl('tr');
      tr.appendChild(makeEl('td', null, formatTime(ev.timestamp_unix)));
      const levelTd = makeEl('td');
      const lvl = String(ev.level || 'info').toLowerCase();
      const cls = lvl === 'error'
        ? 'badge badge-error'
        : lvl === 'warn'
          ? 'badge badge-warning'
          : 'badge badge-standby';
      levelTd.appendChild(makeEl('span', cls, lvl));
      tr.appendChild(levelTd);
      tr.appendChild(makeEl('td', null, ev.source || '-'));
      tr.appendChild(makeEl('td', null, ev.mode || '-'));
      tr.appendChild(makeEl('td', null, ev.bytes_sent ? formatBytes(ev.bytes_sent) : '-'));
      tr.appendChild(makeEl('td', null, ev.summary || '-'));
      return tr;
    });
    el.eventsBody.replaceChildren(...rows);
  }

  function nextPollDelay(dashboard) {
    const anyRunning = Array.isArray(dashboard.sources)
      && dashboard.sources.some((s) => String(s.state || '').toLowerCase() === 'running');
    const exportRunning = dashboard.export_job && dashboard.export_job.status === 'running';
    return (anyRunning || exportRunning) ? POLL_FAST_MS : POLL_IDLE_MS;
  }

  function clearPollTimer() {
    if (pollTimer !== null) {
      window.clearTimeout(pollTimer);
      pollTimer = null;
    }
  }

  function schedulePoll(delayMs) {
    if (sessionExpired) {
      return;
    }
    if (pollInFlight) {
      if (pendingPollDelay === null || delayMs < pendingPollDelay) {
        pendingPollDelay = delayMs;
      }
      return;
    }
    clearPollTimer();
    if (document.hidden) {
      return;
    }
    pollTimer = window.setTimeout(() => {
      pollTimer = null;
      pollState();
    }, delayMs);
  }

  async function pollState() {
    if (sessionExpired || pollInFlight || document.hidden) {
      return;
    }
    clearPollTimer();
    pollInFlight = true;
    const myGen = ++pollGen;
    pendingPollDelay = null;
    let delay = POLL_IDLE_MS;
    try {
      const state = await apiRequest('GET', 'api/state');
      csrfToken = state.csrfToken || '';
      const dashboard = state.dashboard || {};
      for (const [name, acceptedGen] of pendingAcceptedBackups) {
        if (acceptedGen < myGen) {
          pendingAcceptedBackups.delete(name);
        }
      }
      if (pendingAcceptedExport) {
        if (pendingAcceptedExport.gen < myGen) {
          pendingAcceptedExport = null;
        } else {
          dashboard.export_job = { status: 'running', targetDir: pendingAcceptedExport.targetDir };
        }
      }
      lastState = state;
      renderHeader(state);
      renderBanners(dashboard);
      renderSources(dashboard);
      renderDriver(dashboard);
      renderExportJob(dashboard);
      renderEvents(dashboard);
      delay = nextPollDelay(dashboard);
    } catch (err) {
      if (err.message !== 'unauthorized') {
        el.healthBadge.className = 'badge badge-stopped';
        el.healthBadge.textContent = 'Disconnected';
      }
    } finally {
      pollInFlight = false;
      if (!sessionExpired) {
        const nextDelay = pendingPollDelay !== null ? Math.min(delay, pendingPollDelay) : delay;
        pendingPollDelay = null;
        schedulePoll(nextDelay);
      }
    }
  }

  async function triggerOpenAdmin() {
    if (openAdminInFlight) {
      return;
    }
    openAdminInFlight = true;
    el.btnOpenAdmin.disabled = true;
    try {
      const res = await apiRequest('POST', 'api/open-admin', {});
      handleActionResponse(res);
    } catch (err) {
      if (err.message !== 'unauthorized') {
        showToast('error', `Unable to open Admin Mode: ${err.message}`);
      }
    } finally {
      openAdminInFlight = false;
      el.btnOpenAdmin.disabled = false;
    }
  }

  el.toastClose.addEventListener('click', hideToast);

  el.btnOpenAdmin.addEventListener('click', () => {
    triggerOpenAdmin();
  });

  el.btnReload.addEventListener('click', async () => {
    el.btnReload.disabled = true;
    try {
      const res = await apiRequest('POST', 'api/reload', {});
      handleActionResponse(res);
      schedulePoll(250);
    } catch (err) {
      if (err.message !== 'unauthorized') {
        showToast('error', `Reload failed: ${err.message}`);
      }
    } finally {
      el.btnReload.disabled = false;
    }
  });

  el.exportForm.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    if (exportSubmitInFlight) {
      return;
    }
    const targetDir = el.exportDir.value.trim();
    if (!targetDir) {
      showToast('warn', 'Enter a target directory for recovery media export.');
      return;
    }
    exportSubmitInFlight = true;
    el.btnExport.disabled = true;
    el.btnExport.textContent = 'Starting...';
    let accepted = false;
    try {
      const res = await apiRequest('POST', 'api/export-recovery', {
        targetDir,
        includeDrivers: el.exportDrivers.checked,
      });
      accepted = res.status === 'accepted';
      if (accepted) {
        pendingAcceptedExport = { targetDir, gen: pollGen };
        if (lastState && lastState.dashboard) {
          lastState.dashboard.export_job = { status: 'running', targetDir };
        }
      }
      handleActionResponse(res);
      if (accepted || res.status === 'completed') {
        schedulePoll(300);
      }
    } catch (err) {
      if (err.message !== 'unauthorized') {
        showToast('error', `Recovery export failed: ${err.message}`);
        schedulePoll(300);
      }
    } finally {
      exportSubmitInFlight = false;
      if (lastState && lastState.dashboard) {
        renderExportJob(lastState.dashboard);
      } else {
        el.btnExport.disabled = accepted;
        el.btnExport.textContent = accepted ? 'Exporting...' : 'Export Recovery Media';
      }
    }
  });

  document.addEventListener('visibilitychange', () => {
    if (document.hidden) {
      clearPollTimer();
    } else if (!sessionExpired) {
      pollState();
    }
  });

  pollState();
})();
