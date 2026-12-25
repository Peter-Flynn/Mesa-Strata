'use strict';

(() => {
  const POLL_FAST_MS = 1500;
  const POLL_IDLE_MS = 4000;

  let csrfToken = '';
  let elevated = false;
  let pollTimer = null;
  let pollInFlight = false;
  let pendingPollDelay = null;
  let sessionExpired = false;
  let exportSubmitInFlight = false;
  let lastState = null;
  let lastSourcesKey = null;
  let lastDriverKey = null;
  let lastEventsKey = null;
  const snapshotDrawers = new Map();
  const snapshotSeq = new Map();
  const inFlightBackups = new Set();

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

  function healthLabel(health) {
    switch (health) {
      case 'healthy': return 'Healthy';
      case 'running': return 'Running';
      case 'standby': return 'Standby';
      case 'warning': return 'Warning';
      case 'error': return 'Error';
      case 'stopped': return 'Service Offline';
      default: return 'Unknown';
    }
  }

  function healthBadgeClass(health) {
    switch (health) {
      case 'healthy': return 'badge badge-healthy';
      case 'running': return 'badge badge-running';
      case 'standby': return 'badge badge-standby';
      case 'warning': return 'badge badge-warning';
      case 'error': return 'badge badge-error';
      case 'stopped': return 'badge badge-stopped';
      default: return 'badge badge-muted';
    }
  }

  function showToast(kind, message) {
    el.toast.className = `banner banner-${kind}`;
    el.toastText.textContent = message;
  }

  function hideToast() {
    el.toast.className = 'banner hidden';
    el.toastText.textContent = '';
  }

  function markSessionExpired() {
    sessionExpired = true;
    pendingPollDelay = null;
    clearPollTimer();
    el.healthBadge.className = 'badge badge-error';
    el.healthBadge.textContent = 'Session Expired';
    showToast('error', 'Dashboard session expired. Re-open MesaStrata from the system tray icon.');
  }

  async function apiGet(url) {
    const resp = await fetch(url, {
      method: 'GET',
      credentials: 'same-origin',
      headers: { Accept: 'application/json' },
    });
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

  async function apiPost(url, payload) {
    const resp = await fetch(url, {
      method: 'POST',
      credentials: 'same-origin',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json',
        'X-Strata-Csrf': csrfToken,
      },
      body: JSON.stringify(payload || {}),
    });
    const data = await resp.json().catch(() => ({}));
    if (resp.status === 401) {
      markSessionExpired();
      throw new Error('unauthorized');
    }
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
    const health = state.health || 'stopped';
    el.healthBadge.className = healthBadgeClass(health);
    el.healthBadge.textContent = healthLabel(health);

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
    const seq = nextSnapshotSeq(sourceName);
    const entry = snapshotDrawers.get(sourceName) || { open: true };
    entry.open = true;
    entry.loading = true;
    entry.error = null;
    entry.elevationRequired = false;
    snapshotDrawers.set(sourceName, entry);
    if (lastState) {
      renderSources(lastState.dashboard);
    }
    try {
      const data = await apiGet(`/api/snapshots?source=${encodeURIComponent(sourceName)}`);
      if (snapshotSeq.get(sourceName) !== seq) {
        return;
      }
      entry.loading = false;
      entry.elevationRequired = Boolean(data.elevationRequired);
      entry.snapshots = Array.isArray(data.snapshots) ? data.snapshots : [];
    } catch (err) {
      if (snapshotSeq.get(sourceName) !== seq) {
        return;
      }
      entry.loading = false;
      entry.error = err.message || 'Failed to query snapshots';
    }
    if (lastState) {
      renderSources(lastState.dashboard);
    }
  }

  function renderSnapshotsDrawer(sourceName) {
    const entry = snapshotDrawers.get(sourceName);
    if (!entry || !entry.open) {
      return null;
    }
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

  function renderSources(dashboard) {
    const sources = Array.isArray(dashboard.sources) ? dashboard.sources : [];
    const openDrawers = [];
    for (const src of sources) {
      const entry = snapshotDrawers.get(src.name);
      if (entry && entry.open) {
        openDrawers.push([src.name, entry]);
      }
    }
    const sourcesKey = JSON.stringify({
      reachable: Boolean(dashboard.service_reachable),
      sources,
      drawers: openDrawers,
      inFlight: Array.from(inFlightBackups).sort(),
    });
    if (sourcesKey === lastSourcesKey) {
      return;
    }
    lastSourcesKey = sourcesKey;

    el.sourcesCount.textContent = `${sources.length} configured`;

    if (sources.length === 0) {
      const msg = dashboard.service_reachable
        ? 'No backup sources configured.'
        : 'Service offline — sources unavailable.';
      el.sourcesList.replaceChildren(makeEl('p', 'empty-state', msg));
      return;
    }

    const cards = [];
    for (const src of sources) {
      const stateKey = String(src.state || 'idle').toLowerCase();
      const card = makeEl('article', 'source-card');

      const head = makeEl('div', 'source-head');
      const titleBox = makeEl('div');
      titleBox.appendChild(makeEl('h3', 'source-name', src.name));
      titleBox.appendChild(makeEl('div', 'source-target mono', src.volume));
      head.appendChild(titleBox);

      const badges = makeEl('div', 'source-badges');
      const stateClass = stateKey === 'running'
        ? 'badge badge-running'
        : stateKey === 'error'
          ? 'badge badge-error'
          : 'badge badge-healthy';
      badges.appendChild(makeEl('span', stateClass, stateKey));
      if (src.mode) {
        badges.appendChild(makeEl('span', 'badge badge-muted', src.mode));
      }
      head.appendChild(badges);
      card.appendChild(head);

      if (stateKey === 'running' && src.progress) {
        const p = src.progress;
        const pBox = makeEl('div', 'progress-box');
        const pTop = makeEl('div', 'progress-top');
        const phaseLabel = String(p.phase || 'running').toLowerCase();
        const phaseText = p.active_partition
          ? `${phaseLabel} (${p.active_partition})`
          : phaseLabel;
        pTop.appendChild(makeEl('span', null, phaseText));
        const pct = p.bytes_total > 0
          ? Math.min(100, Math.floor((p.bytes_done * 100) / p.bytes_total))
          : 0;
        pTop.appendChild(makeEl('span', null, p.bytes_total > 0 ? `${pct}%` : '...'));
        pBox.appendChild(pTop);

        const bar = makeEl('progress', 'progress-bar');
        bar.max = 100;
        if (p.bytes_total > 0) {
          bar.value = pct;
        }
        pBox.appendChild(bar);

        const stats = makeEl('div', 'progress-stats');
        stats.appendChild(makeEl('span', null, `${formatBytes(p.bytes_done)} / ${formatBytes(p.bytes_total)}`));
        stats.appendChild(makeEl('span', null, `Sent: ${p.blocks_sent} blk`));
        stats.appendChild(makeEl('span', null, `Discarded: ${p.blocks_discarded} blk`));
        pBox.appendChild(stats);
        card.appendChild(pBox);
      }

      const meta = makeEl('div', 'source-meta');
      const items = [
        ['Last Snapshot', src.last_snapshot || '-'],
        ['Last Run', formatTime(src.last_run_unix)],
        ['Next Run', formatTime(src.next_run_unix)],
      ];
      for (const [label, val] of items) {
        const box = makeEl('div');
        box.appendChild(makeEl('span', 'source-meta-label', label));
        box.appendChild(makeEl('span', 'source-meta-val', val));
        meta.appendChild(box);
      }
      card.appendChild(meta);

      if (src.last_error) {
        card.appendChild(makeEl('div', 'callout callout-error', src.last_error));
      }

      const actions = makeEl('div', 'source-actions');
      const isStarting = inFlightBackups.has(src.name);
      const backupBtn = makeEl(
        'button',
        'btn btn-primary btn-sm',
        stateKey === 'running' ? 'Running...' : (isStarting ? 'Starting...' : 'Back Up Now')
      );
      backupBtn.type = 'button';
      backupBtn.disabled = stateKey === 'running' || isStarting;
      backupBtn.addEventListener('click', async () => {
        if (inFlightBackups.has(src.name)) {
          return;
        }
        inFlightBackups.add(src.name);
        if (lastState) {
          renderSources(lastState.dashboard);
        } else {
          backupBtn.disabled = true;
        }
        try {
          const res = await apiPost('/api/backup', { source: src.name });
          handleActionResponse(res);
          schedulePoll(300);
        } catch (err) {
          if (err.message !== 'unauthorized') {
            showToast('error', `Backup failed: ${err.message}`);
          }
        } finally {
          inFlightBackups.delete(src.name);
          if (lastState) {
            renderSources(lastState.dashboard);
          }
        }
      });
      actions.appendChild(backupBtn);

      const drawerEntry = snapshotDrawers.get(src.name);
      const isOpen = Boolean(drawerEntry && drawerEntry.open);
      const snapBtn = makeEl('button', 'btn btn-secondary btn-sm', isOpen ? 'Hide Snapshots' : 'Snapshots');
      snapBtn.type = 'button';
      snapBtn.addEventListener('click', () => {
        const cur = snapshotDrawers.get(src.name);
        if (cur && cur.open) {
          nextSnapshotSeq(src.name);
          cur.open = false;
          cur.loading = false;
          renderSources(lastState ? lastState.dashboard : dashboard);
        } else {
          loadSnapshots(src.name);
        }
      });
      actions.appendChild(snapBtn);
      card.appendChild(actions);

      const drawerNode = renderSnapshotsDrawer(src.name);
      if (drawerNode) {
        card.appendChild(drawerNode);
      }

      cards.push(card);
    }
    el.sourcesList.replaceChildren(...cards);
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
      if (el.driverModel1bBadge) {
        el.driverModel1bBadge.className = 'badge badge-muted hidden';
      }
      el.driverSummary.replaceChildren();
      el.driverError.classList.add('hidden');
      el.driverVolumesBody.replaceChildren(
        (() => {
          const tr = makeEl('tr');
          const td = makeEl('td', 'empty-cell', 'No driver status available.');
          td.colSpan = 9;
          tr.appendChild(td);
          return tr;
        })()
      );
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
    if (el.driverModel1bBadge) {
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
    }

    const model1bStateText = !m1bConfigured
      ? 'Off (Model 1A)'
      : m1bBound
        ? (m1bLoaded ? 'Bound · Loaded on Boot' : 'Bound · Fresh Boot')
        : (inPassthrough ? 'Configured · Inactive (Passthrough)' : 'Configured · Partition Offline');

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
      const tr = makeEl('tr');
      const td = makeEl('td', 'empty-cell', 'No tracked volumes reported.');
      td.colSpan = 9;
      tr.appendChild(td);
      el.driverVolumesBody.replaceChildren(tr);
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
      const tr = makeEl('tr');
      const td = makeEl('td', 'empty-cell', 'No recent activity recorded.');
      td.colSpan = 6;
      tr.appendChild(td);
      el.eventsBody.replaceChildren(tr);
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
    pendingPollDelay = null;
    let delay = POLL_IDLE_MS;
    try {
      const state = await apiGet('/api/state');
      csrfToken = state.csrfToken || '';
      lastState = state;
      const dashboard = state.dashboard || {};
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
    try {
      const res = await apiPost('/api/open-admin', {});
      handleActionResponse(res);
    } catch (err) {
      if (err.message !== 'unauthorized') {
        showToast('error', `Unable to open Admin Mode: ${err.message}`);
      }
    }
  }

  el.toastClose.addEventListener('click', hideToast);

  el.btnOpenAdmin.addEventListener('click', () => {
    triggerOpenAdmin();
  });

  el.btnReload.addEventListener('click', async () => {
    el.btnReload.disabled = true;
    try {
      const res = await apiPost('/api/reload', {});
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
    let cancelled = false;
    try {
      const res = await apiPost('/api/export-recovery', {
        targetDir,
        includeDrivers: el.exportDrivers.checked,
      });
      cancelled = res.status === 'cancelled' || Boolean(res.cancelled);
      handleActionResponse(res);
      schedulePoll(300);
    } catch (err) {
      if (err.message !== 'unauthorized') {
        showToast('error', `Recovery export failed: ${err.message}`);
      }
    } finally {
      exportSubmitInFlight = false;
      if (cancelled) {
        el.btnExport.disabled = false;
        el.btnExport.textContent = 'Export Recovery Media';
      } else if (lastState) {
        renderExportJob(lastState.dashboard);
      } else {
        el.btnExport.disabled = false;
        el.btnExport.textContent = 'Export Recovery Media';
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
