// Global state
let currentTheme = localStorage.getItem('theme') || 'system';
let autoRefreshInterval = parseInt(localStorage.getItem('refreshInterval') || '10', 10);
if (isNaN(autoRefreshInterval) || autoRefreshInterval < 1) autoRefreshInterval = 10;
let autoRefreshEnabled = localStorage.getItem('autoRefreshEnabled') !== 'false';
let selectedDashboardRange = localStorage.getItem('dashboardTimeRange') || 'all';
let lastRetentionDays = null;
let historyRequestSeq = 0;
let refreshTimer = null;
let knownInterfaces = new Set();

// Sieve daemon details (updated dynamically from API responses)
let daemonCommit = '-';
let daemonVersion = '-';

// Chart.js Instances
let mdnsChart = null;
let ssdpChart = null;

// Enum & DNS Type Helpers
function dnsTypeToString(t) {
  switch (t) {
    case 1: return 'A';
    case 2: return 'NS';
    case 5: return 'CNAME';
    case 6: return 'SOA';
    case 12: return 'PTR';
    case 15: return 'MX';
    case 16: return 'TXT';
    case 28: return 'AAAA';
    case 33: return 'SRV';
    case 47: return 'NSEC';
    case 255: return 'ANY';
    default: return `TYPE(${t})`;
  }
}

function dnsClassToString(c) {
  switch (c) {
    case 1: return 'IN';
    case 255: return 'ANY';
    default: return `CLASS(${c})`;
  }
}

function sectionToString(s) {
  switch (s) {
    case 0: return 'Question';
    case 1: return 'Answer';
    case 2: return 'Authority';
    case 3: return 'Additional';
    default: return 'Unknown';
  }
}

function packetTypeInfo(pt) {
  if (pt === 1) {
    return { css: 'response', label: 'Response' };
  }
  return { css: 'query', label: 'Query' };
}

function dispositionInfo(disp, fwdStr, dropStr) {
  const fwd = (fwdStr || '').split(',').map(s => s.trim()).filter(Boolean);
  const drop = (dropStr || '').split(',').map(s => s.trim()).filter(Boolean);

  let label = 'Dropped';
  let cssClass = 'dropped';

  if (disp === 1) {
    label = 'Forwarded';
    cssClass = 'forwarded';
  } else if (disp === 2) {
    label = 'Partially Forwarded';
    cssClass = 'partially-forwarded';
  }

  let details = [];
  if (fwd.length > 0) {
    details.push(`forwarded: ${fwd.join(', ')}`);
  }
  if (drop.length > 0) {
    details.push(`dropped: ${drop.join(', ')}`);
  }

  const tooltip = details.length > 0 ? `${label} (${details.join(' | ')})` : label;
  return { label, cssClass, tooltip };
}

function renderDispositionDot(disp, fwdStr, dropStr, small = false) {
  const info = dispositionInfo(disp, fwdStr, dropStr);
  const sizeClass = small ? ' sm' : '';
  const escapedTooltip = escapeHtml(info.tooltip);
  return `<span class="disp-dot ${info.cssClass}${sizeClass}" title="${escapedTooltip}" data-tooltip="${escapedTooltip}"></span>`;
}

// Shorten long service names by ellipsizing leading parts while preserving last 3 components
function shortenServiceName(name) {
  if (!name) return name;
  const parts = name.split('.');
  if (parts.length <= 3) {
    return name;
  }
  const leading = parts.slice(0, -3);
  const trailing = parts.slice(-3);
  const shortenedLeading = leading.map(part => {
    if (part.length > 10) {
      return part.substring(0, 3) + '...' + part.substring(part.length - 3);
    }
    return part;
  });
  return shortenedLeading.concat(trailing).join('.');
}

// Initialize application on load
window.addEventListener('DOMContentLoaded', () => {
  lucide.createIcons();
  initTheme();
  initAutoRefreshControls();
  initHistoryMultiSelects();

  initCharts();
  refreshData();

  if (autoRefreshEnabled) {
    startAutoRefresh();
  }

  document.addEventListener('click', () => {
    closeAllMultiSelects();
    document.getElementById('themeMenu')?.classList.add('hidden');
    document.getElementById('refreshIntervalMenu')?.classList.add('hidden');
  });

  document.querySelectorAll('.modal-overlay').forEach(overlay => {
    overlay.addEventListener('click', (e) => {
      if (e.target === overlay) {
        toggleModal(overlay.id, false);
      }
    });
  });
});

/* ==========================================================================
   Theme Management (Light / Dark / System)
   ========================================================================== */
function initTheme() {
  const toggleBtn = document.getElementById('themeToggleBtn');
  const menu = document.getElementById('themeMenu');

  toggleBtn.addEventListener('click', (e) => {
    e.stopPropagation();
    document.getElementById('refreshIntervalMenu')?.classList.add('hidden');
    closeAllMultiSelects();
    menu.classList.toggle('hidden');
  });

  applyTheme(currentTheme);

  window.matchMedia('(prefers-color-scheme: dark)').addEventListener('change', () => {
    if (currentTheme === 'system') {
      applyTheme('system');
    }
  });
}

function setTheme(theme) {
  currentTheme = theme;
  localStorage.setItem('theme', theme);
  applyTheme(theme);
}

function applyTheme(theme) {
  let activeTheme = theme;
  if (theme === 'system') {
    activeTheme = window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
  }

  document.documentElement.setAttribute('data-theme', activeTheme);

  const icon = document.getElementById('themeIcon');
  if (activeTheme === 'dark') {
    icon.setAttribute('data-lucide', 'moon');
  } else {
    icon.setAttribute('data-lucide', 'sun');
  }
  lucide.createIcons({ attrs: { id: 'themeIcon' } });

  updateChartThemeColors(mdnsChart);
  updateChartThemeColors(ssdpChart);
}

/* ==========================================================================
   Modal Controls & Overlay Toggles
   ========================================================================== */
function toggleModal(modalId, show) {
  const modal = document.getElementById(modalId);
  if (!modal) return;
  if (show) {
    modal.classList.remove('hidden');
    if (modalId === 'infoModal') {
      document.getElementById('infoVersion').textContent = daemonVersion;
      document.getElementById('infoCommit').textContent = daemonCommit;
    }
  } else {
    modal.classList.add('hidden');
  }
}

async function copyToClipboard(btnOrText, btnOrEvent, maybeEvent) {
  let text = '';
  let btn = null;
  let event = null;

  if (typeof btnOrText === 'string') {
    text = btnOrText;
    btn = btnOrEvent;
    event = maybeEvent;
  } else if (btnOrText && btnOrText.dataset) {
    text = btnOrText.dataset.copy || '';
    btn = btnOrText;
    event = btnOrEvent;
  }

  if (event) {
    event.stopPropagation();
  }
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(text);
    } else {
      const textarea = document.createElement('textarea');
      textarea.value = text;
      textarea.style.position = 'fixed';
      textarea.style.top = '-9999px';
      textarea.style.left = '-9999px';
      document.body.appendChild(textarea);
      textarea.select();
      const successful = document.execCommand('copy');
      document.body.removeChild(textarea);
      if (!successful) {
        throw new Error('execCommand copy failed');
      }
    }

    const originalHtml = btn.innerHTML;
    btn.innerHTML = '<i data-lucide="check" style="color: var(--color-green);"></i>';
    if (typeof lucide !== 'undefined') {
      lucide.createIcons();
    }
    setTimeout(() => {
      btn.innerHTML = originalHtml;
      if (typeof lucide !== 'undefined') {
        lucide.createIcons();
      }
    }, 1500);
  } catch (err) {
    console.error('Failed to copy text: ', err);
  }
}

/* ==========================================================================
   Auto-Refresh & Polling Loop
   ========================================================================== */
function initAutoRefreshControls() {
  const intervalBtn = document.getElementById('refreshIntervalBtn');
  const intervalMenu = document.getElementById('refreshIntervalMenu');
  if (intervalBtn && intervalMenu) {
    intervalBtn.addEventListener('click', (e) => {
      e.stopPropagation();
      document.getElementById('themeMenu')?.classList.add('hidden');
      closeAllMultiSelects();
      intervalMenu.classList.toggle('hidden');
    });
  }
  updateAutoRefreshUI();
}

function updateAutoRefreshUI() {
  const btn = document.getElementById('autoRefreshBtn');
  const label = document.getElementById('refreshIntervalLabel');
  if (label) {
    label.textContent = `${autoRefreshInterval}s`;
  }
  if (btn) {
    btn.classList.toggle('auto-refresh-on', autoRefreshEnabled);
    btn.title = autoRefreshEnabled
      ? `Auto-Refresh: On (${autoRefreshInterval}s)`
      : 'Auto-Refresh: Off';
  }
  document.querySelectorAll('#refreshIntervalMenu .dropdown-item').forEach(item => {
    const val = parseInt(item.getAttribute('data-interval') || '0', 10);
    item.classList.toggle('active', val === autoRefreshInterval);
  });
}

function toggleAutoRefresh() {
  autoRefreshEnabled = !autoRefreshEnabled;
  localStorage.setItem('autoRefreshEnabled', String(autoRefreshEnabled));
  if (autoRefreshEnabled) {
    startAutoRefresh();
  } else {
    stopAutoRefresh();
  }
  updateAutoRefreshUI();
}

function setAutoRefreshInterval(secs) {
  const parsed = parseInt(secs, 10);
  if (isNaN(parsed) || parsed < 1) return;
  autoRefreshInterval = parsed;
  localStorage.setItem('refreshInterval', String(parsed));
  document.getElementById('refreshIntervalMenu')?.classList.add('hidden');
  if (autoRefreshEnabled) {
    startAutoRefresh();
  }
  updateAutoRefreshUI();
}

function startAutoRefresh() {
  stopAutoRefresh();
  refreshTimer = setInterval(refreshData, autoRefreshInterval * 1000);
}

function stopAutoRefresh() {
  if (refreshTimer) {
    clearInterval(refreshTimer);
    refreshTimer = null;
  }
}

/* ==========================================================================
   HTTP API Requests
   ========================================================================== */
async function fetchApi(endpoint, options = {}) {
  const res = await fetch(endpoint, options);
  if (!res.ok) {
    throw new Error(`HTTP ${res.status}: ${res.statusText}`);
  }
  const data = await res.json();
  if (data.status === 'error') {
    throw new Error(data.error || 'Server reported API error');
  }
  return data;
}

/* ==========================================================================
   Multi-Select Filter Controls
   ========================================================================== */
const multiSelectRegistry = {};

function initMultiSelect(containerId, defaultLabel, options, onChange) {
  const existing = multiSelectRegistry[containerId];
  const selected = existing ? existing.selected : new Set();
  multiSelectRegistry[containerId] = {
    containerId,
    defaultLabel,
    options,
    selected,
    onChange,
    open: false,
  };
  renderMultiSelect(containerId);
}

function setMultiSelectOptions(containerId, options) {
  const entry = multiSelectRegistry[containerId];
  if (!entry) return;
  entry.options = options;
  renderMultiSelect(containerId);
}

function getMultiSelectCsv(containerId) {
  const entry = multiSelectRegistry[containerId];
  if (!entry || entry.selected.size === 0) return '';
  return Array.from(entry.selected).join(',');
}

function clearMultiSelect(containerId) {
  const entry = multiSelectRegistry[containerId];
  if (!entry) return;
  entry.selected.clear();
  entry.open = false;
  renderMultiSelect(containerId);
}

function resetHistoryFiltersView({ inputIds, multiIds, presetId, customRowId, fromId, toId, loader }) {
  inputIds.forEach(id => {
    const el = document.getElementById(id);
    if (el) el.value = '';
  });
  multiIds.forEach(clearMultiSelect);

  const presetEl = document.getElementById(presetId);
  if (presetEl) presetEl.value = '7d';
  const fromEl = document.getElementById(fromId);
  if (fromEl) fromEl.value = '';
  const toEl = document.getElementById(toId);
  if (toEl) toEl.value = '';
  document.getElementById(customRowId)?.classList.add('hidden');

  loader(1);
}

function resetSsdpHistoryFilters() {
  resetHistoryFiltersView({
    inputIds: ['ssdpContentSearch', 'ssdpSrcIpFilter'],
    multiIds: ['ssdpDispositionMulti', 'ssdpInterfaceMulti', 'ssdpDstInterfaceMulti', 'ssdpMethodMulti'],
    presetId: 'ssdpTimePreset',
    customRowId: 'ssdpCustomTimeRow',
    fromId: 'ssdpTimeFrom',
    toId: 'ssdpTimeTo',
    loader: loadSsdpHistory,
  });
}

function resetHistoryFilters() {
  resetHistoryFiltersView({
    inputIds: ['historyContentSearch', 'historySrcIpFilter'],
    multiIds: ['historyDispositionMulti', 'historyInterfaceMulti', 'historyDstInterfaceMulti', 'historyTypeMulti'],
    presetId: 'historyTimePreset',
    customRowId: 'historyCustomTimeRow',
    fromId: 'historyTimeFrom',
    toId: 'historyTimeTo',
    loader: loadHistoryData,
  });
}

function closeAllMultiSelects(exceptId = null) {
  Object.keys(multiSelectRegistry).forEach(id => {
    if (id !== exceptId && multiSelectRegistry[id].open) {
      multiSelectRegistry[id].open = false;
      const menu = document.querySelector(`#${id} .multi-select-menu`);
      const btn = document.querySelector(`#${id} .multi-select-btn`);
      if (menu) menu.classList.add('hidden');
      if (btn) btn.classList.remove('open');
    }
  });
}

function renderMultiSelect(containerId) {
  const entry = multiSelectRegistry[containerId];
  const el = document.getElementById(containerId);
  if (!entry || !el) return;

  const count = entry.selected.size;
  let btnLabel = entry.defaultLabel;
  if (count === 1) {
    const val = Array.from(entry.selected)[0];
    const match = entry.options.find(o => o.value === val);
    btnLabel = match ? match.label : val;
  } else if (count > 1) {
    btnLabel = `${entry.defaultLabel.replace(/^All\s+/i, '')}: ${count}`;
  }

  const optionsHtml = entry.options.length === 0
    ? '<div class="multi-select-empty">No options available</div>'
    : entry.options.map(opt => {
        const checked = entry.selected.has(opt.value) ? 'checked' : '';
        return `
          <label class="multi-select-option" onclick="event.stopPropagation()">
            <input type="checkbox" value="${escapeHtml(opt.value)}" ${checked} onchange="toggleMultiSelectOption('${containerId}', this.value)">
            <span>${escapeHtml(opt.label)}</span>
          </label>
        `;
      }).join('');

  el.innerHTML = `
    <button type="button" class="multi-select-btn ${entry.open ? 'open' : ''} ${count > 0 ? 'has-selection' : ''}" onclick="toggleMultiSelectMenu('${containerId}', event)">
      <span>${escapeHtml(btnLabel)}</span>
      <i data-lucide="chevron-down" style="width: 14px; height: 14px; opacity: 0.7;"></i>
    </button>
    <div class="multi-select-menu ${entry.open ? '' : 'hidden'}" onclick="event.stopPropagation()">
      ${optionsHtml}
    </div>
  `;
  if (typeof lucide !== 'undefined') lucide.createIcons();
}

function toggleMultiSelectMenu(containerId, event) {
  if (event) event.stopPropagation();
  const entry = multiSelectRegistry[containerId];
  if (!entry) return;
  const nextOpen = !entry.open;
  closeAllMultiSelects(containerId);
  document.getElementById('themeMenu')?.classList.add('hidden');
  document.getElementById('refreshIntervalMenu')?.classList.add('hidden');
  entry.open = nextOpen;
  renderMultiSelect(containerId);
}

function toggleMultiSelectOption(containerId, value) {
  const entry = multiSelectRegistry[containerId];
  if (!entry) return;
  if (entry.selected.has(value)) {
    entry.selected.delete(value);
  } else {
    entry.selected.add(value);
  }
  renderMultiSelect(containerId);
  if (typeof entry.onChange === 'function') {
    entry.onChange();
  }
}

function initHistoryMultiSelects() {
  initMultiSelect('historyDispositionMulti', 'All Dispositions', [
    { value: '1', label: 'Forwarded' },
    { value: '2', label: 'Partially Forwarded' },
    { value: '0', label: 'Dropped' },
  ], () => loadHistoryData(1));
  initMultiSelect('historyInterfaceMulti', 'All Source Interfaces', [], () => loadHistoryData(1));
  initMultiSelect('historyDstInterfaceMulti', 'All Destination Interfaces', [], () => loadHistoryData(1));
  initMultiSelect('historyTypeMulti', 'All Packet Types', [
    { value: '0', label: 'Queries' },
    { value: '1', label: 'Responses' },
  ], () => loadHistoryData(1));

  initMultiSelect('ssdpDispositionMulti', 'All Dispositions', [
    { value: '0', label: 'Forwarded' },
    { value: '1', label: 'Partially Forwarded' },
    { value: '2', label: 'Dropped' },
  ], () => loadSsdpHistory(1));
  initMultiSelect('ssdpInterfaceMulti', 'All Source Interfaces', [], () => loadSsdpHistory(1));
  initMultiSelect('ssdpDstInterfaceMulti', 'All Destination Interfaces', [], () => loadSsdpHistory(1));
  initMultiSelect('ssdpMethodMulti', 'All Methods', [
    { value: 'M-SEARCH', label: 'M-SEARCH' },
    { value: 'NOTIFY', label: 'NOTIFY' },
    { value: 'RESPONSE', label: 'RESPONSE (200 OK)' },
  ], () => loadSsdpHistory(1));
}

function updateInterfaceDropdowns(interfacesList) {
  if (!Array.isArray(interfacesList)) return;
  interfacesList.forEach(iface => {
    if (iface && iface.trim()) knownInterfaces.add(iface.trim());
  });

  const sorted = Array.from(knownInterfaces).sort();
  const options = sorted.map(iface => ({ value: iface, label: iface }));

  setMultiSelectOptions('historyInterfaceMulti', options);
  setMultiSelectOptions('historyDstInterfaceMulti', options);
  setMultiSelectOptions('ssdpInterfaceMulti', options);
  setMultiSelectOptions('ssdpDstInterfaceMulti', options);
}

function buildStatsHistoryUrl() {
  const params = new URLSearchParams();
  params.set('tz_offset_minutes', String(new Date().getTimezoneOffset()));
  if (selectedDashboardRange && selectedDashboardRange !== 'all') {
    params.set('hours', String(selectedDashboardRange));
  }
  return `/api/stats/history?${params.toString()}`;
}

async function refreshData() {
  const refreshBtn = document.getElementById('refreshBtn');
  if (refreshBtn) refreshBtn.disabled = true;

  try {
    const requests = [fetchApi('/api/stats')];
    let reqSeq = null;
    if (currentMainView === 'live') {
      reqSeq = ++historyRequestSeq;
      requests.push(fetchApi(buildStatsHistoryUrl()));
    }
    const [statsRes, historyRes] = await Promise.all(requests);
    hideOfflineOverlay();

    if (statsRes.interfaces) {
      updateInterfaceDropdowns(statsRes.interfaces);
    }
    if (statsRes.commit) daemonCommit = statsRes.commit;
    if (statsRes.version) daemonVersion = statsRes.version;

    const ssdpBadge = document.getElementById('ssdpDashboardStatusBadge');
    if (ssdpBadge) {
      ssdpBadge.classList.toggle('hidden', Boolean(statsRes.ssdp_enabled));
    }

    updateAllTimeStatsUI(normalizeStatsCounts(statsRes.data), normalizeStatsCounts(statsRes.ssdp));

    const retentionDays = Math.max(1, parseInt(statsRes.retention_days || '7', 10) || 7);
    const trackingEnabled = statsRes.tracking_enabled !== false;
    renderDashboardRangeControls(retentionDays);
    updateInMemoryBadge(trackingEnabled);

    if (historyRes && historyRes.data && reqSeq === historyRequestSeq) {
      updateDashboardHistoryUI(historyRes.data);
    }

    if (currentMainView === 'history') {
      await loadHistoryData(currentHistoryPage, true);
    } else if (currentMainView === 'ssdp') {
      await loadSsdpHistory(currentSsdpPage, true);
    }

    const statusLabel = document.getElementById('infoDaemonStatus');
    statusLabel.textContent = 'Online';
    statusLabel.className = 'status-indicator online';
  } catch (err) {
    showOfflineOverlay(err.message);
    const statusLabel = document.getElementById('infoDaemonStatus');
    statusLabel.textContent = 'Offline';
    statusLabel.className = 'status-indicator offline';
  } finally {
    if (refreshBtn) refreshBtn.disabled = false;
  }
}

function showOfflineOverlay(errorMsg) {
  document.getElementById('offlineOverlay').classList.remove('hidden');
  document.getElementById('offlineDetails').textContent = errorMsg || 'Unknown connection error';
}

function hideOfflineOverlay() {
  document.getElementById('offlineOverlay').classList.add('hidden');
}

/* ==========================================================================
   Dashboard Data Updates & Stacked Bar Chart Renderers
   ========================================================================== */
const DASHBOARD_RANGE_PRESETS = [
  { key: '24', hours: 24, label: '24h' },
  { key: '72', hours: 72, label: '3d' },
  { key: '168', hours: 168, label: '7d' },
  { key: '336', hours: 336, label: '14d' },
  { key: '720', hours: 720, label: '30d' },
  { key: '2160', hours: 2160, label: '90d' },
];

function normalizeStatsCounts(data) {
  return {
    total: (data && data.total) || 0,
    forwarded: (data && data.forwarded) || 0,
    partially_forwarded: (data && data.partially_forwarded) || 0,
    dropped: (data && data.dropped) || 0,
  };
}

function updateInMemoryBadge(trackingEnabled) {
  const badge = document.getElementById('dashboardInMemoryBadge');
  if (badge) {
    badge.classList.toggle('hidden', Boolean(trackingEnabled));
  }
}

function renderDashboardRangeControls(retentionDays) {
  const container = document.getElementById('dashboardRangeButtons');
  if (!container) return;

  const maxHours = Math.max(24, retentionDays * 24);
  const options = DASHBOARD_RANGE_PRESETS.filter(p => p.hours < maxHours);
  options.push({
    key: 'all',
    hours: maxHours,
    label: retentionDays === 1 ? 'All (24h)' : `All (${retentionDays}d)`,
  });

  if (!options.some(opt => opt.key === selectedDashboardRange)) {
    selectedDashboardRange = 'all';
    localStorage.setItem('dashboardTimeRange', 'all');
  }

  if (lastRetentionDays === retentionDays && container.children.length > 0) {
    container.querySelectorAll('.range-btn').forEach(btn => {
      btn.classList.toggle('active', btn.dataset.range === selectedDashboardRange);
    });
    return;
  }

  lastRetentionDays = retentionDays;
  container.innerHTML = options
    .map(opt => {
      const active = opt.key === selectedDashboardRange ? ' active' : '';
      return `<button type="button" class="range-btn${active}" data-range="${opt.key}" onclick="selectDashboardRange('${opt.key}')">${escapeHtml(opt.label)}</button>`;
    })
    .join('');
}

async function selectDashboardRange(rangeKey) {
  if (rangeKey === selectedDashboardRange) return;
  selectedDashboardRange = rangeKey;
  localStorage.setItem('dashboardTimeRange', rangeKey);
  const container = document.getElementById('dashboardRangeButtons');
  if (container) {
    container.querySelectorAll('.range-btn').forEach(btn => {
      btn.classList.toggle('active', btn.dataset.range === selectedDashboardRange);
    });
  }
  await loadDashboardHistory();
}

async function loadDashboardHistory() {
  const reqSeq = ++historyRequestSeq;
  try {
    const historyRes = await fetchApi(buildStatsHistoryUrl());
    if (reqSeq !== historyRequestSeq) return;
    if (historyRes && historyRes.data) {
      updateDashboardHistoryUI(historyRes.data);
    }
  } catch (err) {
    if (reqSeq === historyRequestSeq) {
      showOfflineOverlay(err.message);
    }
  }
}

function updateAllTimeStatsUI(mdnsAll, ssdpAll) {
  const setText = (id, val) => {
    const el = document.getElementById(id);
    if (el) el.textContent = `All-time: ${val.toLocaleString()}`;
  };
  setText('valMdnsTotalAllTime', mdnsAll.total);
  setText('valMdnsForwardedAllTime', mdnsAll.forwarded);
  setText('valMdnsPartiallyForwardedAllTime', mdnsAll.partially_forwarded);
  setText('valMdnsDroppedAllTime', mdnsAll.dropped);
  setText('valSsdpTotalAllTime', ssdpAll.total);
  setText('valSsdpForwardedAllTime', ssdpAll.forwarded);
  setText('valSsdpPartiallyForwardedAllTime', ssdpAll.partially_forwarded);
  setText('valSsdpDroppedAllTime', ssdpAll.dropped);
}

function updateDashboardHistoryUI(historyData) {
  const bucketSeconds = historyData.bucket_seconds || 3600;
  const buckets = Array.isArray(historyData.buckets) ? historyData.buckets : [];
  const totals = historyData.totals || {};
  const mdnsTotals = normalizeStatsCounts(totals.mdns);
  const ssdpTotals = normalizeStatsCounts(totals.ssdp);

  if (typeof historyData.tracking_enabled === 'boolean') {
    updateInMemoryBadge(historyData.tracking_enabled);
  }
  if (historyData.retention_days) {
    renderDashboardRangeControls(Math.max(1, parseInt(historyData.retention_days, 10) || 7));
  }

  updateSectionSummary(mdnsTotals, {
    total: 'valMdnsTotal',
    forwarded: 'valMdnsForwarded',
    partial: 'valMdnsPartiallyForwarded',
    dropped: 'valMdnsDropped',
    bar: 'mdnsSegmentBar',
    segFwd: 'mdnsSegForwarded',
    segPart: 'mdnsSegPartial',
    segDrop: 'mdnsSegDropped',
  }, 'mDNS');

  updateSectionSummary(ssdpTotals, {
    total: 'valSsdpTotal',
    forwarded: 'valSsdpForwarded',
    partial: 'valSsdpPartiallyForwarded',
    dropped: 'valSsdpDropped',
    bar: 'ssdpSegmentBar',
    segFwd: 'ssdpSegForwarded',
    segPart: 'ssdpSegPartial',
    segDrop: 'ssdpSegDropped',
  }, 'SSDP');

  renderStackedBarChart(mdnsChart, buckets, bucketSeconds, 'mdns');
  renderStackedBarChart(ssdpChart, buckets, bucketSeconds, 'ssdp');
}

function updateSectionSummary(curr, ids, protocolLabel) {
  document.getElementById(ids.total).textContent = curr.total.toLocaleString();
  document.getElementById(ids.forwarded).textContent = curr.forwarded.toLocaleString();
  document.getElementById(ids.partial).textContent = curr.partially_forwarded.toLocaleString();
  document.getElementById(ids.dropped).textContent = curr.dropped.toLocaleString();

  const barEl = document.getElementById(ids.bar);
  const segFwd = document.getElementById(ids.segFwd);
  const segPart = document.getElementById(ids.segPart);
  const segDrop = document.getElementById(ids.segDrop);

  if (curr.total > 0) {
    const pctFwd = (curr.forwarded / curr.total) * 100;
    const pctPart = (curr.partially_forwarded / curr.total) * 100;
    const pctDrop = (curr.dropped / curr.total) * 100;
    if (segFwd) segFwd.style.width = `${pctFwd.toFixed(2)}%`;
    if (segPart) segPart.style.width = `${pctPart.toFixed(2)}%`;
    if (segDrop) segDrop.style.width = `${pctDrop.toFixed(2)}%`;
    if (barEl) {
      barEl.title = `Forwarded: ${curr.forwarded} (${pctFwd.toFixed(1)}%) | Partially Forwarded: ${curr.partially_forwarded} (${pctPart.toFixed(1)}%) | Dropped: ${curr.dropped} (${pctDrop.toFixed(1)}%)`;
    }
  } else {
    if (segFwd) segFwd.style.width = '0%';
    if (segPart) segPart.style.width = '0%';
    if (segDrop) segDrop.style.width = '0%';
    if (barEl) barEl.title = `No ${protocolLabel} traffic recorded in selected range`;
  }
}

function createHatchPattern(ctx, bgColor, stripeColor) {
  const pCanvas = document.createElement('canvas');
  pCanvas.width = 8;
  pCanvas.height = 8;
  const pCtx = pCanvas.getContext('2d');
  if (!pCtx) return bgColor;
  pCtx.fillStyle = bgColor;
  pCtx.fillRect(0, 0, 8, 8);
  pCtx.strokeStyle = stripeColor;
  pCtx.lineWidth = 2;
  pCtx.beginPath();
  pCtx.moveTo(-2, 6);
  pCtx.lineTo(6, -2);
  pCtx.moveTo(0, 8);
  pCtx.lineTo(8, 0);
  pCtx.moveTo(2, 10);
  pCtx.lineTo(10, 2);
  pCtx.stroke();
  return ctx.createPattern(pCanvas, 'repeat') || bgColor;
}

function formatHourMinute(date) {
  return `${String(date.getHours()).padStart(2, '0')}:${String(date.getMinutes()).padStart(2, '0')}`;
}

function formatShortDate(date) {
  return date.toLocaleDateString([], { month: 'short', day: 'numeric' });
}

function formatBucketLabel(bucket, bucketSeconds, totalSpanHours) {
  if (bucket.is_live) {
    return bucketSeconds >= 86400 ? 'Today' : 'Now';
  }
  if (bucketSeconds >= 86400) {
    const mid = new Date((bucket.timestamp + bucketSeconds / 2) * 1000);
    return formatShortDate(mid);
  }
  const d = new Date(bucket.timestamp * 1000);
  if (bucketSeconds >= 21600 || totalSpanHours > 24) {
    return `${formatShortDate(d)} ${formatHourMinute(d)}`;
  }
  return formatHourMinute(d);
}

function formatBucketTooltipTitle(bucket, bucketSeconds) {
  if (bucketSeconds >= 86400) {
    const mid = new Date((bucket.timestamp + bucketSeconds / 2) * 1000);
    const midDate = formatShortDate(mid);
    return bucket.is_live ? `${midDate} (Today, live)` : midDate;
  }
  const start = new Date(bucket.timestamp * 1000);
  const end = new Date(bucket.end_timestamp * 1000);
  const startDate = formatShortDate(start);
  const startTime = formatHourMinute(start);
  if (bucket.is_live) {
    return `${startDate}, ${startTime} – Now (in progress, live)`;
  }
  const endDate = formatShortDate(end);
  const endTime = formatHourMinute(end);
  if (endDate !== startDate) {
    return `${startDate} ${startTime} – ${endDate} ${endTime}`;
  }
  return `${startDate}, ${startTime} – ${endTime}`;
}

function createStackedChart(canvasId) {
  const canvas = document.getElementById(canvasId);
  if (!canvas) return null;
  const ctx = canvas.getContext('2d');
  const getGridColor = () => getComputedStyle(document.documentElement).getPropertyValue('--border-color').trim();
  const getTextColor = () => getComputedStyle(document.documentElement).getPropertyValue('--text-secondary').trim();

  const palette = [
    { solid: 'rgba(16, 185, 129, 0.85)', border: '#10b981', hatchBg: 'rgba(16, 185, 129, 0.25)', hatchStripe: 'rgba(16, 185, 129, 0.7)' },
    { solid: 'rgba(245, 158, 11, 0.85)', border: '#f59e0b', hatchBg: 'rgba(245, 158, 11, 0.25)', hatchStripe: 'rgba(245, 158, 11, 0.7)' },
    { solid: 'rgba(239, 68, 68, 0.85)', border: '#ef4444', hatchBg: 'rgba(239, 68, 68, 0.25)', hatchStripe: 'rgba(239, 68, 68, 0.7)' },
  ];

  const makeDataset = (label, idx) => {
    const colors = palette[idx];
    const hatchPattern = createHatchPattern(ctx, colors.hatchBg, colors.hatchStripe);
    return {
      label,
      data: [],
      stack: 'dispositions',
      borderSkipped: 'bottom',
      backgroundColor: (context) => {
        const buckets = context.chart.$buckets || [];
        const b = buckets[context.dataIndex];
        return b && b.is_live ? hatchPattern : colors.solid;
      },
      borderColor: (context) => {
        const buckets = context.chart.$buckets || [];
        const b = buckets[context.dataIndex];
        return b && b.is_live ? colors.border : 'transparent';
      },
      borderWidth: (context) => {
        const buckets = context.chart.$buckets || [];
        const b = buckets[context.dataIndex];
        return b && b.is_live ? 2 : 0;
      },
      borderRadius: (context) => {
        const chart = context.chart;
        const i = context.dataIndex;
        const val = context.dataset.data[i] || 0;
        if (val <= 0) return 0;
        for (let d = context.datasetIndex + 1; d < chart.data.datasets.length; d++) {
          if ((chart.data.datasets[d].data[i] || 0) > 0) {
            return 0;
          }
        }
        return { topLeft: 3, topRight: 3 };
      },
      maxBarThickness: 36,
    };
  };

  const chart = new Chart(ctx, {
    type: 'bar',
    data: {
      labels: [],
      datasets: [
        makeDataset('Forwarded', 0),
        makeDataset('Partially Forwarded', 1),
        makeDataset('Dropped', 2),
      ],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      interaction: {
        mode: 'index',
        intersect: false,
      },
      scales: {
        x: {
          stacked: true,
          grid: { display: false },
          ticks: {
            color: getTextColor(),
            font: { size: 10, family: 'Inter' },
            maxRotation: 0,
            autoSkip: true,
            maxTicksLimit: 12,
          },
        },
        y: {
          stacked: true,
          beginAtZero: true,
          grid: { color: getGridColor(), drawBorder: false },
          ticks: { color: getTextColor(), font: { size: 10, family: 'Inter' }, precision: 0 },
        },
      },
      plugins: {
        legend: {
          position: 'top',
          labels: {
            color: getTextColor(),
            font: { size: 11, weight: '500', family: 'Inter' },
            boxWidth: 10,
            boxHeight: 10,
            usePointStyle: true,
          },
        },
        tooltip: {
          mode: 'index',
          intersect: false,
          bodyFont: { family: 'Inter' },
          titleFont: { family: 'Inter' },
          footerFont: { family: 'Inter', weight: '600' },
          callbacks: {
            title: (items) => {
              if (!items.length) return '';
              const chartInst = items[0].chart;
              const b = (chartInst.$buckets || [])[items[0].dataIndex];
              if (!b) return items[0].label;
              return formatBucketTooltipTitle(b, chartInst.$bucketSeconds || 3600);
            },
            footer: (items) => {
              const total = items.reduce((sum, item) => sum + (Number(item.parsed.y) || 0), 0);
              return `Total: ${total.toLocaleString()}`;
            },
          },
        },
      },
    },
  });
  chart.$buckets = [];
  chart.$bucketSeconds = 3600;
  return chart;
}

function initCharts() {
  mdnsChart = createStackedChart('mdnsMetricsChart');
  ssdpChart = createStackedChart('ssdpMetricsChart');
}

function updateChartThemeColors(chart) {
  if (!chart) return;
  const getGridColor = () => getComputedStyle(document.documentElement).getPropertyValue('--border-color').trim();
  const getTextColor = () => getComputedStyle(document.documentElement).getPropertyValue('--text-secondary').trim();
  chart.options.scales.x.ticks.color = getTextColor();
  chart.options.scales.y.grid.color = getGridColor();
  chart.options.scales.y.ticks.color = getTextColor();
  chart.options.plugins.legend.labels.color = getTextColor();
  chart.update('none');
}

function renderStackedBarChart(chart, buckets, bucketSeconds, protocolKey) {
  if (!chart) return;
  const totalSpanHours = buckets.length > 0
    ? ((buckets[buckets.length - 1].end_timestamp - buckets[0].timestamp) / 3600)
    : 0;

  chart.$buckets = buckets;
  chart.$bucketSeconds = bucketSeconds;
  chart.data.labels = buckets.map(b => formatBucketLabel(b, bucketSeconds, totalSpanHours));
  chart.data.datasets[0].data = buckets.map(b => (b[protocolKey] && b[protocolKey].forwarded) || 0);
  chart.data.datasets[1].data = buckets.map(b => (b[protocolKey] && b[protocolKey].partially_forwarded) || 0);
  chart.data.datasets[2].data = buckets.map(b => (b[protocolKey] && b[protocolKey].dropped) || 0);

  updateChartThemeColors(chart);
}

/* ==========================================================================
   Clear Statistics Action Handler
   ========================================================================== */
function updateClearStatsButtonState() {
  const anyChecked =
    Boolean(document.getElementById('chkClearGlobal')?.checked) ||
    Boolean(document.getElementById('chkClearHourly')?.checked) ||
    Boolean(document.getElementById('chkClearTracking')?.checked);
  const btn = document.getElementById('btnConfirmClearStats');
  if (btn) btn.disabled = !anyChecked;
}

function confirmClearStats() {
  const chkGlobal = document.getElementById('chkClearGlobal');
  const chkHourly = document.getElementById('chkClearHourly');
  const chkTracking = document.getElementById('chkClearTracking');
  if (chkGlobal) chkGlobal.checked = true;
  if (chkHourly) chkHourly.checked = true;
  if (chkTracking) chkTracking.checked = false;
  updateClearStatsButtonState();
  toggleModal('clearStatsModal', true);
}

async function executeClearStats() {
  const clearGlobal = Boolean(document.getElementById('chkClearGlobal')?.checked);
  const clearHourly = Boolean(document.getElementById('chkClearHourly')?.checked);
  const clearTracking = Boolean(document.getElementById('chkClearTracking')?.checked);
  if (!clearGlobal && !clearHourly && !clearTracking) {
    return;
  }

  toggleModal('clearStatsModal', false);

  try {
    const res = await fetchApi('/api/clear', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        clear_global: clearGlobal,
        clear_hourly: clearHourly,
        clear_tracking: clearTracking,
      }),
    });
    if (res.status === 'ok') {
      if (clearHourly) {
        [mdnsChart, ssdpChart].forEach(chart => {
          if (chart) {
            chart.$buckets = [];
            chart.data.labels = [];
            chart.data.datasets.forEach(dataset => { dataset.data = []; });
            chart.update('none');
          }
        });
      }

      if (clearTracking && currentMainView === 'history') {
        loadHistoryData(1);
      } else if (clearTracking && currentMainView === 'ssdp') {
        loadSsdpHistory(1);
      }

      refreshData();
    }
  } catch (err) {
    alert(`Failed to clear statistics: ${err.message}`);
  }
}

/* ==========================================================================
   Main View Switcher (Live Dashboard / Message History / Configuration)
   ========================================================================== */
let currentMainView = 'live';

function switchMainView(view) {
  currentMainView = view;
  const btnLive = document.getElementById('viewBtnLive');
  const btnHistory = document.getElementById('viewBtnHistory');
  const btnSsdp = document.getElementById('viewBtnSsdp');
  const btnConfig = document.getElementById('viewBtnConfig');
  const viewLive = document.getElementById('liveDashboardView');
  const viewHistory = document.getElementById('messageHistoryView');
  const viewSsdp = document.getElementById('ssdpHistoryView');
  const viewConfig = document.getElementById('configurationView');

  btnLive.classList.toggle('active', view === 'live');
  btnHistory.classList.toggle('active', view === 'history');
  if (btnSsdp) btnSsdp.classList.toggle('active', view === 'ssdp');
  if (btnConfig) btnConfig.classList.toggle('active', view === 'config');

  viewLive.classList.toggle('hidden', view !== 'live');
  viewHistory.classList.toggle('hidden', view !== 'history');
  if (viewSsdp) viewSsdp.classList.toggle('hidden', view !== 'ssdp');
  if (viewConfig) viewConfig.classList.toggle('hidden', view !== 'config');

  if (view === 'live') {
    refreshData();
  } else if (view === 'history') {
    loadHistoryData(currentHistoryPage);
  } else if (view === 'ssdp') {
    loadSsdpHistory(currentSsdpPage);
  } else if (view === 'config') {
    ensureConfigViewInitialized();
  }

  lucide.createIcons();
}

/* ==========================================================================
   SSDP History Logic & Rendering
   ========================================================================== */
let currentSsdpPage = 1;
let totalSsdpPages = 1;
let expandedSsdpIds = new Set();
let currentSsdpRecords = [];

function formatTimestampCell(unixSeconds) {
  const d = new Date(unixSeconds * 1000);
  return `<div>${escapeHtml(d.toLocaleDateString())}</div><div style="color: var(--text-secondary); font-size: 12px; white-space: nowrap;">${escapeHtml(d.toLocaleTimeString())}</div>`;
}

function renderCopyableText(val, label, emptyHtml = '<span style="color: var(--text-muted);">-</span>') {
  if (!val) return emptyHtml;
  const escapedVal = escapeHtml(val);
  return `<div class="service-name-wrapper">
    <span title="${escapedVal}">${escapedVal}</span>
    <button class="copy-name-btn" title="Copy ${escapeHtml(label)}" data-copy="${escapedVal}" onclick="copyToClipboard(this, event)">
      <i data-lucide="copy"></i>
    </button>
  </div>`;
}

function handleTimePresetChange(presetId, customRowId, onApply) {
  const preset = document.getElementById(presetId).value;
  const customRow = document.getElementById(customRowId);
  if (preset === 'custom') {
    customRow.classList.remove('hidden');
  } else {
    customRow.classList.add('hidden');
    onApply();
  }
}

function computeTimeRange(presetId, fromId, toId) {
  const preset = document.getElementById(presetId).value;
  const now = Date.now() / 1000;
  const offsets = { '15m': 15 * 60, '1h': 3600, '24h': 86400, '7d': 7 * 86400 };
  if (preset === 'all') return { from: null, to: null };
  if (preset === 'custom') {
    const fromVal = document.getElementById(fromId).value;
    const toVal = document.getElementById(toId).value;
    return {
      from: fromVal ? new Date(fromVal).getTime() / 1000 : null,
      to: toVal ? new Date(toVal).getTime() / 1000 : null,
    };
  }
  return { from: now - (offsets[preset] || 7 * 86400), to: null };
}

function updatePaginationControls(ids, total, page, pageSize, totalPages) {
  const startIdx = total === 0 ? 0 : (page - 1) * pageSize + 1;
  const endIdx = Math.min(page * pageSize, total);
  document.getElementById(ids.info).textContent = `Showing ${startIdx.toLocaleString()} - ${endIdx.toLocaleString()} of ${total.toLocaleString()} messages`;
  document.getElementById(ids.indicator).textContent = `Page ${page} of ${totalPages}`;
  document.getElementById(ids.first).disabled = page <= 1;
  document.getElementById(ids.prev).disabled = page <= 1;
  document.getElementById(ids.next).disabled = page >= totalPages;
  document.getElementById(ids.last).disabled = page >= totalPages;
}

function ssdpDispToMdns(disp) {
  if (disp === 0) return 1; // Forwarded
  if (disp === 1) return 2; // Partially Forwarded
  return 0;                 // Dropped
}

function onSsdpPresetChange() {
  handleTimePresetChange('ssdpTimePreset', 'ssdpCustomTimeRow', () => loadSsdpHistory(1));
}

function getSsdpTimeRange() {
  return computeTimeRange('ssdpTimePreset', 'ssdpTimeFrom', 'ssdpTimeTo');
}

function ssdpGoToPage(page) {
  if (page < 1 || page > totalSsdpPages) return;
  loadSsdpHistory(page);
}

function toggleSsdpExpand(recordId, e) {
  if (e) e.stopPropagation();
  if (expandedSsdpIds.has(recordId)) {
    expandedSsdpIds.delete(recordId);
  } else {
    expandedSsdpIds.add(recordId);
  }
  renderSsdpTableRows();
}

async function loadSsdpHistory(page = 1, silent = false) {
  currentSsdpPage = page;
  const pageSize = parseInt(document.getElementById('ssdpPageSize')?.value || '50', 10);
  const contentSearch = document.getElementById('ssdpContentSearch')?.value.trim() || '';
  const srcIp = document.getElementById('ssdpSrcIpFilter')?.value.trim() || '';
  const srcIface = getMultiSelectCsv('ssdpInterfaceMulti');
  const dstIface = getMultiSelectCsv('ssdpDstInterfaceMulti');
  const disposition = getMultiSelectCsv('ssdpDispositionMulti');
  const method = getMultiSelectCsv('ssdpMethodMulti');
  const { from, to } = getSsdpTimeRange();

  const tbody = document.getElementById('ssdpHistoryTableBody');
  if (!tbody) return;
  if (!silent && currentSsdpRecords.length === 0) {
    tbody.innerHTML = '<tr><td colspan="6" class="table-empty">Loading SSDP message history...</td></tr>';
  }

  let url = `/api/ssdp/history?page=${page}&limit=${pageSize}`;
  if (contentSearch) url += `&content_search=${encodeURIComponent(contentSearch)}`;
  if (srcIp) url += `&src_ip=${encodeURIComponent(srcIp)}`;
  if (srcIface) url += `&src_interface=${encodeURIComponent(srcIface)}`;
  if (dstIface) url += `&dst_interface=${encodeURIComponent(dstIface)}`;
  if (disposition !== '') url += `&disposition=${encodeURIComponent(disposition)}`;
  if (method) url += `&method=${encodeURIComponent(method)}`;
  if (from !== null && !isNaN(from)) url += `&from_time=${from}`;
  if (to !== null && !isNaN(to)) url += `&to_time=${to}`;

  try {
    const res = await fetchApi(url);
    const data = res.data || {};
    if (data.interfaces) {
      updateInterfaceDropdowns(data.interfaces);
    }
    currentSsdpRecords = data.items || [];
    const total = data.total || 0;
    totalSsdpPages = data.total_pages || Math.max(1, Math.ceil(total / pageSize));

    renderSsdpTable(total, page, pageSize);
  } catch (e) {
    tbody.innerHTML = `<tr><td colspan="6" class="table-empty">Failed to load SSDP history: ${escapeHtml(e.message || e)}</td></tr>`;
  }
}

function renderSsdpTable(total, page, pageSize) {
  updatePaginationControls(
    { info: 'ssdpPaginationInfo', indicator: 'ssdpPageIndicator', first: 'btnSsdpFirst', prev: 'btnSsdpPrev', next: 'btnSsdpNext', last: 'btnSsdpLast' },
    total, page, pageSize, totalSsdpPages
  );
  renderSsdpTableRows();
}

function renderSsdpTableRows() {
  const tbody = document.getElementById('ssdpHistoryTableBody');
  if (!tbody) return;
  tbody.innerHTML = '';

  if (currentSsdpRecords.length === 0) {
    tbody.innerHTML = '<tr><td colspan="6" class="table-empty">No matching SSDP messages found.</td></tr>';
    return;
  }

  currentSsdpRecords.forEach((item, index) => {
    const recordId = item.id !== undefined && item.id !== null ? item.id : index;
    const isExpanded = expandedSsdpIds.has(recordId);
    const fwdArr = Array.isArray(item.forwarded_interfaces) ? item.forwarded_interfaces : [];
    const dropArr = Array.isArray(item.dropped_interfaces) ? item.dropped_interfaces : [];
    const fwdStr = fwdArr.join(',');
    const dropStr = dropArr.join(',');
    const mdnsDisp = ssdpDispToMdns(item.disposition);

    const timeFormatted = formatTimestampCell(item.timestamp);

    const msgDotHtml = renderDispositionDot(mdnsDisp, fwdStr, dropStr, false);
    const methodCss = item.method === 'M-SEARCH' ? 'query' : 'response';

    const dstBadges = fwdArr.length > 0
      ? fwdArr.map(x => `<span class="route-badge-fwd" title="Forwarded to ${escapeHtml(x)}">${escapeHtml(x)}</span>`).join(' ')
      : '<span style="color: var(--text-muted); font-size: 11px;">None</span>';

    const previewPills = [];
    if (item.st) {
      previewPills.push(`<span class="preview-item-pill"><span class="preview-item-text" title="ST / NT: ${escapeHtml(item.st)}">ST: ${escapeHtml(item.st)}</span></span>`);
    }
    if (item.usn) {
      previewPills.push(`<span class="preview-item-pill"><span class="preview-item-text" title="USN: ${escapeHtml(item.usn)}">USN: ${escapeHtml(item.usn)}</span></span>`);
    }
    const previewHtml = previewPills.length > 0
      ? `<div class="preview-items-wrap">${previewPills.join('')}</div>`
      : '<span style="color: var(--text-muted); font-size: 12px;">-</span>';

    const dispClass = mdnsDisp === 2 ? 'partially-forwarded' : (mdnsDisp === 0 ? 'dropped' : '');
    const tr = document.createElement('tr');
    tr.className = `history-row${dispClass ? ' ' + dispClass : ''}${isExpanded ? ' expanded' : ''}`;
    tr.onclick = (e) => toggleSsdpExpand(recordId, e);

    tr.innerHTML = `
      <td title="${item.timestamp} (UNIX)">${timeFormatted}</td>
      <td><strong>${escapeHtml(item.src_ip)}</strong></td>
      <td><span class="badge" style="font-size: 11px;">${escapeHtml(item.src_interface)}</span></td>
      <td><div style="display: flex; gap: 4px; flex-wrap: wrap;">${dstBadges}</div></td>
      <td><span class="badge-type ${methodCss}">${escapeHtml(item.method)}</span></td>
      <td>${previewHtml}</td>
    `;
    tbody.appendChild(tr);

    if (isExpanded) {
      const detailTr = document.createElement('tr');
      detailTr.className = 'history-detail-tr';
      const msgDispInfo = dispositionInfo(mdnsDisp, fwdStr, dropStr);

      const copyField = (val, label) => renderCopyableText(val, label);

      detailTr.innerHTML = `
        <td colspan="6">
          <div class="history-detail-content">
            <div class="routing-summary-box">
              <div class="routing-summary-item">
                <span class="routing-summary-label">Disposition:</span>
                ${msgDotHtml}
                <strong>${escapeHtml(msgDispInfo.label)}</strong>
              </div>
              <div class="routing-summary-item">
                <span class="routing-summary-label">Source:</span>
                <span><strong>${escapeHtml(item.src_ip)}</strong> on <code>${escapeHtml(item.src_interface)}</code></span>
              </div>
              <div class="routing-summary-item">
                <span class="routing-summary-label">Interface Routing:</span>
                <div style="display: flex; gap: 4px; flex-wrap: wrap;">${renderRoutingBadges(fwdStr, dropStr)}</div>
              </div>
              <div class="routing-summary-item">
                <span class="routing-summary-label">Exact Timestamp:</span>
                <code>${item.timestamp}</code>
              </div>
            </div>

            <div class="detail-card">
              <div class="detail-card-title">
                <i data-lucide="radio" style="width: 14px; height: 14px;"></i>
                <span>SSDP Packet Headers</span>
                <button class="btn-quick-rule" style="margin-left: auto;" title="Create SSDP filtering rule from this message"
                  data-src="${escapeHtml(item.src_interface)}"
                  data-disp="${item.disposition}"
                  data-method="${escapeHtml(item.method)}"
                  data-st="${escapeHtml(item.st || '')}"
                  data-usn="${escapeHtml(item.usn || '')}"
                  onclick="createQuickRuleFromSsdpHistory(this, event)">
                  <i data-lucide="plus"></i>
                  <span>Rule</span>
                </button>
              </div>
              <table class="detail-card-table">
                <thead>
                  <tr>
                    <th style="width: 140px;">Header</th>
                    <th>Value</th>
                  </tr>
                </thead>
                <tbody>
                  <tr>
                    <td><strong>Method</strong></td>
                    <td><span class="badge-type ${methodCss}">${escapeHtml(item.method)}</span></td>
                  </tr>
                  <tr>
                    <td><strong>ST / NT</strong></td>
                    <td>${copyField(item.st, 'ST / NT')}</td>
                  </tr>
                  <tr>
                    <td><strong>USN</strong></td>
                    <td>${copyField(item.usn, 'USN')}</td>
                  </tr>
                  <tr>
                    <td><strong>Location</strong></td>
                    <td>${copyField(item.location, 'Location')}</td>
                  </tr>
                </tbody>
              </table>
            </div>
          </div>
        </td>
      `;
      tbody.appendChild(detailTr);
    }
  });

  lucide.createIcons();
}

async function createQuickRuleFromSsdpHistory(btnEl, event) {
  if (event) event.stopPropagation();
  if (!btnEl) return;

  const srcIface = btnEl.getAttribute('data-src') || '';
  const disp = Number(btnEl.getAttribute('data-disp') || 0);
  const method = (btnEl.getAttribute('data-method') || '').trim();
  const st = (btnEl.getAttribute('data-st') || '').trim();
  const usn = (btnEl.getAttribute('data-usn') || '').trim();

  if (!configInitialized) {
    configInitialized = true;
    await Promise.all([loadConfigFromServer(), loadSystemInterfaces()]);
  }

  if (!draftConfigData) return;
  if (!draftConfigData.ssdp) {
    draftConfigData.ssdp = { enabled: false, interfaces: [], default_action: 'forward', rules: [] };
  }
  if (!Array.isArray(draftConfigData.ssdp.rules)) {
    draftConfigData.ssdp.rules = [];
  }

  // Toggle opposite action: 2 = Dropped -> allow, otherwise deny
  const targetAction = disp === 2 ? 'allow' : 'deny';
  const draftRule = {
    action: targetAction,
    disabled: false,
    method: method || null,
    from: srcIface ? [srcIface] : null,
    to: null,
    st: st || null,
    usn: usn || null,
  };

  draftConfigData.ssdp.rules.unshift(draftRule);
  highlightedSsdpRuleIndex = 0;
  renderSsdpConfigSection();
  updateDirtyStateUI();
  switchMainView('config');
  setTimeout(() => { highlightedSsdpRuleIndex = null; }, 2400);
  showConfigFeedback(
    'info',
    `Drafted a new SSDP ${targetAction.toUpperCase()} rule #1 for "${st || usn || method || '*'}" from ${srcIface || '*'}. Click "Save & Apply" to activate.`
  );

  setTimeout(() => {
    const container = document.getElementById('cfgSsdpRulesContainer');
    if (container) {
      container.scrollIntoView({ behavior: 'smooth', block: 'center' });
    }
  }, 100);
}

/* ==========================================================================
   Message History Logic & Rendering
   ========================================================================== */
let currentHistoryPage = 1;
let totalHistoryPages = 1;
let expandedHistoryIds = new Set();
let currentHistoryRecords = [];

function onHistoryPresetChange() {
  handleTimePresetChange('historyTimePreset', 'historyCustomTimeRow', () => loadHistoryData(1));
}

function getHistoryTimeRange() {
  return computeTimeRange('historyTimePreset', 'historyTimeFrom', 'historyTimeTo');
}

function historyGoToPage(page) {
  if (page < 1 || page > totalHistoryPages) return;
  loadHistoryData(page);
}

async function loadHistoryData(page = 1, silent = false) {
  currentHistoryPage = page;
  const pageSize = parseInt(document.getElementById('historyPageSize')?.value || '50', 10);
  const contentSearch = document.getElementById('historyContentSearch')?.value.trim() || '';
  const srcIp = document.getElementById('historySrcIpFilter')?.value.trim() || '';
  const srcIface = getMultiSelectCsv('historyInterfaceMulti');
  const dstIface = getMultiSelectCsv('historyDstInterfaceMulti');
  const disposition = getMultiSelectCsv('historyDispositionMulti');
  const packetType = getMultiSelectCsv('historyTypeMulti');
  const { from, to } = getHistoryTimeRange();

  const tbody = document.getElementById('historyTableBody');
  if (!silent && currentHistoryRecords.length === 0) {
    tbody.innerHTML = '<tr><td colspan="6" class="table-empty">Loading message history...</td></tr>';
  }

  let url = `/api/history?page=${page}&limit=${pageSize}`;
  if (contentSearch) url += `&content_search=${encodeURIComponent(contentSearch)}`;
  if (srcIp) url += `&src_ip=${encodeURIComponent(srcIp)}`;
  if (srcIface) url += `&src_interface=${encodeURIComponent(srcIface)}`;
  if (dstIface) url += `&dst_interface=${encodeURIComponent(dstIface)}`;
  if (disposition !== '') url += `&disposition=${encodeURIComponent(disposition)}`;
  if (packetType !== '') url += `&packet_type=${encodeURIComponent(packetType)}`;
  if (from !== null && !isNaN(from)) url += `&from_time=${from}`;
  if (to !== null && !isNaN(to)) url += `&to_time=${to}`;

  try {
    const res = await fetchApi(url);
    const data = res.data;
    if (data.interfaces) {
      updateInterfaceDropdowns(data.interfaces);
    }
    currentHistoryRecords = data.records || [];
    const total = data.total || 0;
    totalHistoryPages = data.total_pages || 1;

    renderHistoryTable(currentHistoryRecords, total, page, pageSize);
  } catch (err) {
    tbody.innerHTML = `<tr><td colspan="6" class="table-empty">Error loading history: ${escapeHtml(err.message)}</td></tr>`;
  }
}

function escapeHtml(str) {
  if (str === null || str === undefined) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#039;');
}

function toggleHistoryExpand(recordId, e) {
  if (e) e.stopPropagation();
  if (expandedHistoryIds.has(recordId)) {
    expandedHistoryIds.delete(recordId);
  } else {
    expandedHistoryIds.add(recordId);
  }
  renderHistoryTableRows();
}

function renderRoutingBadges(fwdStr, dropStr) {
  const fwd = (fwdStr || '').split(',').map(x => x.trim()).filter(Boolean);
  const drop = (dropStr || '').split(',').map(x => x.trim()).filter(Boolean);
  const badges = [];
  fwd.forEach(iface => {
    badges.push(`<span class="route-badge-fwd" title="Forwarded to ${escapeHtml(iface)}">${escapeHtml(iface)}</span>`);
  });
  drop.forEach(iface => {
    badges.push(`<span class="route-badge-drop" title="Dropped on ${escapeHtml(iface)}">${escapeHtml(iface)}</span>`);
  });
  if (badges.length === 0) {
    return '<span style="color: var(--text-muted); font-size: 11px;">None</span>';
  }
  return badges.join(' ');
}

function renderHistoryTable(records, total, page, pageSize) {
  updatePaginationControls(
    { info: 'historyPaginationInfo', indicator: 'historyPageIndicator', first: 'btnHistFirst', prev: 'btnHistPrev', next: 'btnHistNext', last: 'btnHistLast' },
    total, page, pageSize, totalHistoryPages
  );
  renderHistoryTableRows();
}

function renderHistoryTableRows() {
  const tbody = document.getElementById('historyTableBody');
  tbody.innerHTML = '';

  if (currentHistoryRecords.length === 0) {
    tbody.innerHTML = '<tr><td colspan="6" class="table-empty">No matching mDNS messages found.</td></tr>';
    return;
  }

  currentHistoryRecords.forEach((record, index) => {
    const recordId = record.id !== undefined && record.id !== null ? record.id : index;
    const isExpanded = expandedHistoryIds.has(recordId);
    const items = Array.isArray(record.items) ? record.items : [];
    const questions = items.filter(i => i.section === 0);
    const rrItems = items.filter(i => i.section !== 0);

    const timeFormatted = formatTimestampCell(record.timestamp);

    const ptype = packetTypeInfo(record.packet_type);
    const msgDotHtml = renderDispositionDot(record.disposition, record.forwarded_interfaces, record.dropped_interfaces, false);

    let dstBadges = '<span style="color: var(--text-muted); font-size: 11px;">None</span>';
    if (record.forwarded_interfaces) {
      dstBadges = record.forwarded_interfaces.split(',').map(x => x.trim()).filter(Boolean)
        .map(x => `<span class="route-badge-fwd" title="Forwarded to ${escapeHtml(x)}">${escapeHtml(x)}</span>`)
        .join(' ');
    }

    // Build inline item pills with tooltips
    const maxPreviewItems = 5;
    const previewPills = items.slice(0, maxPreviewItems).map(item => {
      const tName = dnsTypeToString(item.rr_type);
      const prefix = item.section === 0 ? 'Q' : 'R';
      const label = `${prefix}: ${shortenServiceName(item.name)} (${tName})`;
      const fullTitle = item.rdata_summary
        ? `${sectionToString(item.section)}: ${item.name} (${tName}) -> ${item.rdata_summary}`
        : `${sectionToString(item.section)}: ${item.name} (${tName})`;
      return `<span class="preview-item-pill"><span class="preview-item-text" title="${escapeHtml(fullTitle)}">${escapeHtml(label)}</span></span>`;
    });
    if (items.length > maxPreviewItems) {
      previewPills.push(`<span class="badge" style="font-size: 11px;">+${items.length - maxPreviewItems} more</span>`);
    }
    const previewHtml = previewPills.length > 0
      ? `<div class="preview-items-wrap">${previewPills.join('')}</div>`
      : '<span style="color: var(--text-muted); font-size: 12px;">None</span>';

    const dispClass = record.disposition === 2 ? 'partially-forwarded' : (record.disposition !== 1 ? 'dropped' : '');
    const tr = document.createElement('tr');
    tr.className = `history-row${dispClass ? ' ' + dispClass : ''}${isExpanded ? ' expanded' : ''}`;
    tr.onclick = (e) => toggleHistoryExpand(recordId, e);

    tr.innerHTML = `
      <td title="${record.timestamp} (UNIX)">${timeFormatted}</td>
      <td><strong>${escapeHtml(record.src_ip)}</strong></td>
      <td><span class="badge" style="font-size: 11px;">${escapeHtml(record.src_interface)}</span></td>
      <td><div style="display: flex; gap: 4px; flex-wrap: wrap;">${dstBadges}</div></td>
      <td><span class="badge-type ${ptype.css}">${ptype.label}</span></td>
      <td>${previewHtml}</td>
    `;
    tbody.appendChild(tr);

    if (isExpanded) {
      const detailTr = document.createElement('tr');
      detailTr.className = 'history-detail-tr';
      const msgDispInfo = dispositionInfo(record.disposition, record.forwarded_interfaces, record.dropped_interfaces);

      let questionsHtml = '<div class="table-empty" style="padding: 12px 0 !important;">No questions in packet.</div>';
      if (questions.length > 0) {
        questionsHtml = questions.map(q => {
          const qDot = renderDispositionDot(q.disposition, q.forwarded_interfaces, q.dropped_interfaces, false);
          const qDispInfo = dispositionInfo(q.disposition, q.forwarded_interfaces, q.dropped_interfaces);
          const qType = dnsTypeToString(q.rr_type);
          const qClass = dnsClassToString(q.rr_class);
          const qRoutes = renderRoutingBadges(q.forwarded_interfaces, q.dropped_interfaces);
          return `
            <div class="detail-item-card">
              <div class="detail-item-header">
                <div class="detail-item-status">
                  ${qDot}
                  <span>${escapeHtml(qDispInfo.label)}</span>
                </div>
                <button class="btn-quick-rule" title="Create filtering rule from this question"
                  data-src="${escapeHtml(record.src_interface)}"
                  data-disp="${q.disposition}"
                  data-section="questions"
                  data-name="${escapeHtml(q.name)}"
                  data-rrtype="${q.rr_type}"
                  onclick="createQuickRuleFromHistory(this, event)">
                  <i data-lucide="plus"></i>
                  <span>Rule</span>
                </button>
              </div>
              <div class="detail-kv-grid">
                <div class="detail-kv-label">Query Name</div>
                <div class="detail-kv-value">${renderCopyableText(q.name, 'name')}</div>
                <div class="detail-kv-label">Type</div>
                <div class="detail-kv-value">${escapeHtml(qType)}</div>
                <div class="detail-kv-label">Class</div>
                <div class="detail-kv-value">${escapeHtml(qClass)}</div>
                <div class="detail-kv-label">Routing</div>
                <div class="detail-kv-value"><div style="display: flex; gap: 4px; flex-wrap: wrap;">${qRoutes}</div></div>
              </div>
            </div>
          `;
        }).join('');
      }

      let answersHtml = '<div class="table-empty" style="padding: 12px 0 !important;">No resource records in packet.</div>';
      if (rrItems.length > 0) {
        answersHtml = rrItems.map(r => {
          const rDot = renderDispositionDot(r.disposition, r.forwarded_interfaces, r.dropped_interfaces, false);
          const rDispInfo = dispositionInfo(r.disposition, r.forwarded_interfaces, r.dropped_interfaces);
          const secName = sectionToString(r.section);
          const rType = dnsTypeToString(r.rr_type);
          const rRoutes = renderRoutingBadges(r.forwarded_interfaces, r.dropped_interfaces);
          const ttlText = r.ttl !== null && r.ttl !== undefined ? `${r.ttl}s` : '-';
          const rdataHtml = renderCopyableText(r.rdata_summary, 'record data');

          return `
            <div class="detail-item-card">
              <div class="detail-item-header">
                <div class="detail-item-status">
                  ${rDot}
                  <span>${escapeHtml(rDispInfo.label)}</span>
                </div>
                <button class="btn-quick-rule" title="Create filtering rule from this resource record"
                  data-src="${escapeHtml(record.src_interface)}"
                  data-disp="${r.disposition}"
                  data-section="answers"
                  data-name="${escapeHtml(r.name)}"
                  data-rrtype="${r.rr_type}"
                  onclick="createQuickRuleFromHistory(this, event)">
                  <i data-lucide="plus"></i>
                  <span>Rule</span>
                </button>
              </div>
              <div class="detail-kv-grid">
                <div class="detail-kv-label">Section</div>
                <div class="detail-kv-value">${escapeHtml(secName)}</div>
                <div class="detail-kv-label">Type</div>
                <div class="detail-kv-value">${escapeHtml(rType)}</div>
                <div class="detail-kv-label">TTL</div>
                <div class="detail-kv-value">${escapeHtml(ttlText)}</div>
                <div class="detail-kv-label">Record Name</div>
                <div class="detail-kv-value">${renderCopyableText(r.name, 'name')}</div>
                <div class="detail-kv-label">Decoded Data</div>
                <div class="detail-kv-value">${rdataHtml}</div>
                <div class="detail-kv-label">Routing</div>
                <div class="detail-kv-value"><div style="display: flex; gap: 4px; flex-wrap: wrap;">${rRoutes}</div></div>
              </div>
            </div>
          `;
        }).join('');
      }

      detailTr.innerHTML = `
        <td colspan="6">
          <div class="history-detail-content">
            <div class="routing-summary-box">
              <div class="routing-summary-item">
                <span class="routing-summary-label">Disposition:</span>
                ${msgDotHtml}
                <strong>${escapeHtml(msgDispInfo.label)}</strong>
              </div>
              <div class="routing-summary-item">
                <span class="routing-summary-label">Source:</span>
                <span><strong>${escapeHtml(record.src_ip)}</strong> on <code>${escapeHtml(record.src_interface)}</code></span>
              </div>
              <div class="routing-summary-item">
                <span class="routing-summary-label">Interface Routing:</span>
                <div style="display: flex; gap: 4px; flex-wrap: wrap;">${renderRoutingBadges(record.forwarded_interfaces, record.dropped_interfaces)}</div>
              </div>
              <div class="routing-summary-item">
                <span class="routing-summary-label">Exact Timestamp:</span>
                <code>${record.timestamp}</code>
              </div>
            </div>

            <div class="detail-grid">
              <div class="detail-card">
                <div class="detail-card-title">
                  <i data-lucide="help-circle" style="width: 14px; height: 14px;"></i>
                  <span>Questions (${questions.length})</span>
                </div>
                <div class="detail-item-list">${questionsHtml}</div>
              </div>

              <div class="detail-card">
                <div class="detail-card-title">
                  <i data-lucide="database" style="width: 14px; height: 14px;"></i>
                  <span>Resource Records (${rrItems.length})</span>
                </div>
                <div class="detail-item-list">${answersHtml}</div>
              </div>
            </div>
          </div>
        </td>
      `;
      tbody.appendChild(detailTr);
    }
  });

  lucide.createIcons();
}

/* ==========================================================================
   Configuration Manager & Visual Rule Builder
   ========================================================================== */
let configInitialized = false;
let savedConfigData = null;
let draftConfigData = null;
let lastServerYaml = '';
let configFilePath = '/etc/mdns-sieve.yaml';
let detectedSystemInterfaces = [];
let serverRestartRequired = false;
let configWritable = true;
let boundWebServer = null;
let highlightedRuleIndex = null;
let draggedRuleIndex = null;
let highlightedSsdpRuleIndex = null;
let draggedSsdpRuleIndex = null;

function defaultConfigTemplate() {
  return {
    interfaces: [],
    default_action: 'drop',
    rewrite_mixed_packets: false,
    forward_known_answers: false,
    web_server: {
      disabled: false,
      host: '127.0.0.1',
      port: 8080,
    },
    tracking: {
      enabled: true,
      max_records: 50000,
      db_path: '/var/lib/mdns-sieve/responses.db',
      flush_interval_seconds: 3600,
      retention_days: 7,
    },
    rules: [],
    ssdp: {
      enabled: false,
      interfaces: [],
      default_action: 'forward',
      rules: [],
    },
  };
}

function normalizeConfigData(raw) {
  const base = defaultConfigTemplate();
  if (!raw || typeof raw !== 'object') return base;

  const interfaces = Array.isArray(raw.interfaces)
    ? raw.interfaces.map(s => String(s).trim()).filter(Boolean)
    : [];

  const default_action = String(raw.default_action || 'drop').toLowerCase() === 'forward' ? 'forward' : 'drop';
  const rewrite_mixed_packets = Boolean(raw.rewrite_mixed_packets);
  const forward_known_answers = Boolean(raw.forward_known_answers);

  const ws = raw.web_server || {};
  const web_server = {
    disabled: Boolean(ws.disabled),
    host: String(ws.host || '127.0.0.1').trim() || '127.0.0.1',
    port: Number(ws.port) > 0 ? Number(ws.port) : 8080,
  };

  const tr = raw.tracking || {};
  const retention = tr.retention_days !== undefined && tr.retention_days !== null
    ? Number(tr.retention_days)
    : (tr.history_retention_days !== undefined && tr.history_retention_days !== null ? Number(tr.history_retention_days) : 7);
  const maxRecs = tr.max_records !== undefined && tr.max_records !== null
    ? Number(tr.max_records)
    : (tr.max_history_records !== undefined && tr.max_history_records !== null ? Number(tr.max_history_records) : 50000);

  const tracking = {
    enabled: tr.enabled !== undefined ? Boolean(tr.enabled) : true,
    max_records: !isNaN(maxRecs) && maxRecs >= 0 ? maxRecs : 50000,
    db_path: String(tr.db_path || '/var/lib/mdns-sieve/responses.db').trim() || '/var/lib/mdns-sieve/responses.db',
    flush_interval_seconds: Number(tr.flush_interval_seconds) > 0 ? Number(tr.flush_interval_seconds) : 3600,
    retention_days: !isNaN(retention) && retention > 0 ? retention : 7,
  };

  const rules = Array.isArray(raw.rules)
    ? raw.rules.map(normalizeRuleItem)
    : [];

  const rawSsdp = raw.ssdp || {};
  const ssdp = {
    enabled: Boolean(rawSsdp.enabled),
    interfaces: Array.isArray(rawSsdp.interfaces)
      ? rawSsdp.interfaces.map(s => String(s).trim()).filter(Boolean)
      : [],
    default_action: String(rawSsdp.default_action || 'forward').toLowerCase() === 'drop' ? 'drop' : 'forward',
    rules: Array.isArray(rawSsdp.rules)
      ? rawSsdp.rules.map(normalizeSsdpRuleItem)
      : [],
  };

  return {
    interfaces,
    default_action,
    rewrite_mixed_packets,
    forward_known_answers,
    web_server,
    tracking,
    rules,
    ssdp,
  };
}

function normalizeEndpointList(val) {
  if (!val) return ['*'];
  if (Array.isArray(val)) {
    const cleaned = val.map(v => String(v).trim()).filter(Boolean);
    if (cleaned.length === 0 || cleaned.includes('*')) return ['*'];
    return Array.from(new Set(cleaned));
  }
  const s = String(val).trim();
  if (!s || s === '*') return ['*'];
  return [s];
}

function serializeEndpointValue(list) {
  const arr = normalizeEndpointList(list);
  if (arr.length === 1) return arr[0];
  return arr;
}

function normalizeOptionalDescription(val) {
  if (typeof val !== 'string') return null;
  const trimmed = val.trim();
  return trimmed.length > 0 ? trimmed : null;
}

function normalizeSsdpMethodArray(val) {
  if (!val) return [];
  const items = Array.isArray(val) ? val : [val];
  const cleaned = [];
  for (const item of items) {
    const m = String(item || '').trim().toUpperCase();
    if (m === '*') return [];
    if (m && !cleaned.includes(m)) cleaned.push(m);
  }
  return cleaned;
}

function serializeSsdpMethodValue(val) {
  const arr = normalizeSsdpMethodArray(val);
  if (arr.length === 0) return null;
  if (arr.length === 1) return arr[0];
  return arr;
}

function normalizeSsdpRuleItem(r) {
  if (!r || typeof r !== 'object') {
    return {
      action: 'allow',
      disabled: false,
      description: null,
      method: null,
      from: null,
      to: null,
      st: null,
      usn: null,
    };
  }
  const rawAction = String(r.action || 'allow').trim().toLowerCase();
  const action = (rawAction === 'deny' || rawAction === 'drop') ? 'deny' : 'allow';
  const description = normalizeOptionalDescription(r.description);
  const method = serializeSsdpMethodValue(r.method);
  const from = Array.isArray(r.from) ? r.from.map(s => String(s).trim()).filter(Boolean) : null;
  const to = Array.isArray(r.to) ? r.to.map(s => String(s).trim()).filter(Boolean) : null;
  const st = r.st ? String(r.st).trim() : null;
  const usn = r.usn ? String(r.usn).trim() : null;
  return {
    action,
    disabled: Boolean(r.disabled),
    description,
    method,
    from: from && from.length > 0 && !from.includes('*') ? Array.from(new Set(from)) : null,
    to: to && to.length > 0 && !to.includes('*') ? Array.from(new Set(to)) : null,
    st: st || null,
    usn: usn || null,
  };
}

function normalizeRuleItem(r) {
  if (!r || typeof r !== 'object') {
    return {
      action: 'forward',
      disabled: false,
      description: null,
      section: 'any',
      src: '*',
      dst: '*',
      services: [],
      hosts: [],
    };
  }
  const action = String(r.action || 'forward').toLowerCase() === 'drop' ? 'drop' : 'forward';
  const description = normalizeOptionalDescription(r.description);
  const rawSec = String(r.section || 'any').toLowerCase();
  const section = (rawSec === 'questions' || rawSec === 'answers') ? rawSec : 'any';
  const services = Array.isArray(r.services) ? r.services.map(s => String(s).trim()).filter(Boolean) : [];
  const hosts = Array.isArray(r.hosts) ? r.hosts.map(s => String(s).trim()).filter(Boolean) : [];
  const src = serializeEndpointValue(r.src);
  const dst = serializeEndpointValue(r.dst);

  return {
    action,
    disabled: Boolean(r.disabled),
    description,
    section,
    src,
    dst,
    services,
    hosts,
  };
}

function cloneConfig(cfg) {
  return normalizeConfigData(JSON.parse(JSON.stringify(cfg)));
}

function isConfigDirty() {
  if (!savedConfigData || !draftConfigData) return false;
  return JSON.stringify(savedConfigData) !== JSON.stringify(draftConfigData);
}

async function ensureConfigViewInitialized() {
  if (!configInitialized) {
    configInitialized = true;
    await Promise.all([loadConfigFromServer(), loadSystemInterfaces()]);
  } else {
    loadSystemInterfaces();
    renderConfigView();
  }
}

async function loadConfigFromServer() {
  try {
    const res = await fetch('/api/config');
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const payload = await res.json();
    if (payload.status !== 'ok' || !payload.data) {
      throw new Error(payload.error || 'Failed to load configuration');
    }

    const data = payload.data;
    savedConfigData = normalizeConfigData(data.config);
    draftConfigData = cloneConfig(savedConfigData);
    lastServerYaml = data.yaml || '';
    configFilePath = data.config_path || '/etc/mdns-sieve.yaml';
    configWritable = data.config_writable !== undefined ? Boolean(data.config_writable) : true;
    serverRestartRequired = Boolean(data.restart_required);
    boundWebServer = data.bound_web_server || null;

    renderConfigView();
  } catch (err) {
    console.error('Failed to load config from server:', err);
    if (!savedConfigData) {
      savedConfigData = defaultConfigTemplate();
      draftConfigData = cloneConfig(savedConfigData);
    }
    showConfigFeedback('error', `Failed to load configuration: ${err.message}`);
    renderConfigView();
  }
}

async function loadSystemInterfaces() {
  try {
    const res = await fetch('/api/interfaces');
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const payload = await res.json();
    if (payload.status === 'ok' && payload.data) {
      detectedSystemInterfaces = Array.isArray(payload.data.detected) ? payload.data.detected : [];
      renderInterfacesSection();
      renderRulesList();
      renderSsdpConfigSection();
      lucide.createIcons();
    }
  } catch (err) {
    console.error('Failed to scan system interfaces:', err);
  }
}

function updateDirtyStateUI() {
  const dirty = isConfigDirty();
  const navBadge = document.getElementById('configDirtyBadge');
  const stateBadge = document.getElementById('configStateBadge');
  const stateText = document.getElementById('configStateText');
  const btnDiscard = document.getElementById('btnDiscardConfig');
  const btnSave = document.getElementById('btnSaveConfig');
  const pathEl = document.getElementById('configFilePath');
  const restartBanner = document.getElementById('configRestartBanner');
  const readOnlyBanner = document.getElementById('configReadOnlyBanner');

  if (pathEl) pathEl.textContent = configFilePath;

  if (navBadge) {
    navBadge.classList.toggle('hidden', !dirty);
  }

  if (stateBadge && stateText) {
    if (dirty) {
      stateBadge.className = 'config-state-badge dirty';
      stateText.textContent = 'Unsaved configuration changes';
    } else {
      stateBadge.className = 'config-state-badge saved';
      stateText.textContent = 'All changes saved & active';
    }
  }

  if (btnDiscard) btnDiscard.disabled = !dirty;
  if (btnSave) btnSave.disabled = !dirty;

  if (restartBanner) {
    restartBanner.classList.toggle('hidden', !serverRestartRequired);
  }
  if (readOnlyBanner) {
    readOnlyBanner.classList.toggle('hidden', configWritable);
  }
}

function renderConfigView() {
  if (!draftConfigData) return;

  updateDirtyStateUI();
  renderInterfacesSection();
  renderGlobalPolicySection();
  renderRulesList();
  renderTrackingAndWebSection();
  renderSsdpConfigSection();
  lucide.createIcons();
}

function toggleReflectorCardCollapse(sectionId) {
  const section = document.getElementById(sectionId);
  if (!section) return;
  const isCollapsed = section.classList.toggle('collapsed');
  const btn = section.querySelector('.btn-collapse-card');
  if (btn) {
    btn.setAttribute('aria-expanded', String(!isCollapsed));
  }
}

function renderRuleDescriptionField(value, oninputHandler) {
  return `
    <div class="rule-field-group" style="grid-column: 1 / -1;">
      <label class="rule-field-label">
        <i data-lucide="file-text" style="width: 13px; height: 13px;"></i>
        <span>Description (optional)</span>
      </label>
      <input type="text" class="config-input" value="${escapeHtml(value || '')}" oninput="${oninputHandler}">
    </div>
  `;
}

function renderInterfaceChipGrid(containerEl, selectedList, toggleFnName) {
  if (!containerEl) return;
  const activeSet = new Set(selectedList || []);
  const operByName = new Map(
    detectedSystemInterfaces
      .filter(i => i && i.name)
      .map(i => [i.name, String(i.operstate || 'unknown').toLowerCase()])
  );
  const allIfaces = allKnownInterfaceNames();

  const rescanBtnHtml = `
    <button type="button" onclick="loadSystemInterfaces()" class="btn btn-icon btn-sm" title="Rescan System Interfaces">
      <i data-lucide="refresh-cw"></i>
    </button>
  `;

  if (allIfaces.length === 0) {
    containerEl.innerHTML = `<span class="help-text">No system interfaces detected.</span>${rescanBtnHtml}`;
    return;
  }

  const chipsHtml = allIfaces.map(name => {
    const isSelected = activeSet.has(name);
    const iconName = isSelected ? 'check-square' : 'square';
    const oper = operByName.get(name);
    let badgeHtml = '';
    if (oper !== undefined) {
      const isUp = oper === 'up' || oper === 'unknown';
      const badgeClass = isUp ? 'up' : 'down';
      const badgeLabel = oper === 'up' ? 'UP' : (oper === 'down' ? 'DOWN' : oper.toUpperCase());
      badgeHtml = `<span class="iface-oper-badge ${badgeClass}">${escapeHtml(badgeLabel)}</span>`;
    }
    return `
      <div class="iface-chip ${isSelected ? 'selected' : ''}" onclick="${toggleFnName}('${escapeHtml(name)}')" title="Click to ${isSelected ? 'remove' : 'add'} ${escapeHtml(name)}">
        <i data-lucide="${iconName}"></i>
        <span>${escapeHtml(name)}</span>
        ${badgeHtml}
      </div>
    `;
  }).join('');

  containerEl.innerHTML = `${chipsHtml}${rescanBtnHtml}`;
}

function updateSegmentedActionButtons(fwdBtnId, dropBtnId, action) {
  const btnFwd = document.getElementById(fwdBtnId);
  const btnDrop = document.getElementById(dropBtnId);
  const isFwd = action !== 'drop';
  if (btnFwd) btnFwd.classList.toggle('active', isFwd);
  if (btnDrop) btnDrop.classList.toggle('active', !isFwd);
}

function renderSsdpConfigSection() {
  if (!draftConfigData) return;
  const ssdp = draftConfigData.ssdp || { enabled: false, interfaces: [], default_action: 'forward', rules: [] };
  const enabledEl = document.getElementById('cfgSsdpEnabled');
  const ifacesEl = document.getElementById('cfgSsdpInterfacesContainer');
  const rulesEl = document.getElementById('cfgSsdpRulesContainer');

  if (enabledEl) enabledEl.checked = Boolean(ssdp.enabled);
  updateSegmentedActionButtons('btnSsdpDefaultForward', 'btnSsdpDefaultDrop', ssdp.default_action || 'forward');
  renderInterfaceChipGrid(ifacesEl, ssdp.interfaces || [], 'toggleSsdpInterface');

  const countBadge = document.getElementById('ssdpRulesCountBadge');
  if (rulesEl) {
    const rules = ssdp.rules || [];
    if (countBadge) {
      countBadge.textContent = `${rules.length} ${rules.length === 1 ? 'rule' : 'rules'}`;
    }
    if (rules.length === 0) {
      rulesEl.innerHTML = `
        <div class="table-empty" style="padding: 30px 20px !important; border: 1px dashed var(--border-color); border-radius: 12px;">
          <p style="margin-bottom: 8px; font-weight: 600; color: var(--text-primary);">No SSDP rules configured</p>
          <p style="font-size: 13px; color: var(--text-secondary); margin-bottom: 14px;">
            All SSDP traffic between configured interfaces will use the SSDP default action (<strong>${escapeHtml((ssdp.default_action || 'forward').toUpperCase())}</strong>).
          </p>
          <button type="button" onclick="addSsdpRule()" class="btn btn-primary" style="margin: 0 auto;">
            <i data-lucide="plus"></i>
            <span>Create First SSDP Rule</span>
          </button>
        </div>
      `;
    } else {
      const candidateIfaces = allKnownInterfaceNames();
      const methodOpts = ['M-SEARCH', 'NOTIFY', 'RESPONSE'];

      rulesEl.innerHTML = rules.map((r, idx) => {
        const isAllow = r.action !== 'deny';
        const fromList = Array.isArray(r.from) && r.from.length > 0 ? r.from : ['*'];
        const toList = Array.isArray(r.to) && r.to.length > 0 ? r.to : ['*'];

        const fromPillsHtml = renderInterfacePills(candidateIfaces, fromList, (iface) => `toggleSsdpRuleInterface(${idx}, 'from', '${escapeHtml(iface)}')`);
        const toPillsHtml = renderInterfacePills(candidateIfaces, toList, (iface) => `toggleSsdpRuleInterface(${idx}, 'to', '${escapeHtml(iface)}')`);

        const selectedMethods = normalizeSsdpMethodArray(r.method);
        const methodPillsHtml = [
          `<span class="rule-iface-pill ${selectedMethods.length === 0 ? 'active' : ''}" onclick="toggleSsdpRuleMethod(${idx}, '*')">* (Any)</span>`,
          ...methodOpts.map(m => `
            <span class="rule-iface-pill ${selectedMethods.includes(m) ? 'active' : ''}" onclick="toggleSsdpRuleMethod(${idx}, '${m}')">${m}</span>
          `),
        ].join('');

        const highlightClass = highlightedSsdpRuleIndex === idx ? 'highlight-new' : '';
        const disabledClass = r.disabled ? 'rule-disabled' : '';

        return `
          <div class="rule-card ${isAllow ? 'rule-allow' : 'rule-deny'} ${disabledClass} ${highlightClass}"
               id="configSsdpRuleCard_${idx}"
               draggable="true"
               ondragstart="onSsdpRuleDragStart(event, ${idx})"
               ondragover="onSsdpRuleDragOver(event, ${idx})"
               ondragleave="onSsdpRuleDragLeave(event)"
               ondrop="onSsdpRuleDrop(event, ${idx})"
               ondragend="onSsdpRuleDragEnd(event)">
            <div class="rule-card-top">
              <div class="rule-top-left">
                <span class="rule-drag-handle" title="Drag to reorder SSDP rule">
                  <i data-lucide="grip-vertical"></i>
                </span>
                <span class="rule-index-badge">Rule #${idx + 1}</span>
                <label class="switch" title="${r.disabled ? 'Enable rule' : 'Disable rule'}">
                  <input type="checkbox" ${!r.disabled ? 'checked' : ''} onchange="toggleSsdpRuleDisabled(${idx}, this.checked)">
                  <span class="slider round"></span>
                </label>
                <div class="rule-action-pill-group">
                  <button type="button" class="rule-action-opt allow ${isAllow ? 'active' : ''}" onclick="setSsdpRuleAction(${idx}, 'allow')">Allow</button>
                  <button type="button" class="rule-action-opt deny ${!isAllow ? 'active' : ''}" onclick="setSsdpRuleAction(${idx}, 'deny')">Deny</button>
                </div>
              </div>
              <div class="rule-top-right">
                <button type="button" class="btn btn-icon btn-sm" onclick="moveSsdpRule(${idx}, -1)" ${idx === 0 ? 'disabled' : ''} title="Move Rule Up">
                  <i data-lucide="arrow-up"></i>
                </button>
                <button type="button" class="btn btn-icon btn-sm" onclick="moveSsdpRule(${idx}, 1)" ${idx === rules.length - 1 ? 'disabled' : ''} title="Move Rule Down">
                  <i data-lucide="arrow-down"></i>
                </button>
                <button type="button" class="btn btn-icon btn-sm" onclick="duplicateSsdpRule(${idx})" title="Duplicate Rule">
                  <i data-lucide="copy"></i>
                </button>
                <button type="button" class="btn btn-icon btn-sm" style="color: var(--color-red);" onclick="deleteSsdpRule(${idx})" title="Delete Rule">
                  <i data-lucide="trash-2"></i>
                </button>
              </div>
            </div>

            <div class="rule-body-grid">
              ${renderRuleDescriptionField(r.description, `updateSsdpRule(${idx}, 'description', this.value)`)}

              <div class="rule-field-group">
                <label class="rule-field-label">
                  <i data-lucide="log-in" style="width: 13px; height: 13px;"></i>
                  <span>Source Interfaces</span>
                </label>
                <div class="rule-iface-selector">${fromPillsHtml}</div>
              </div>

              <div class="rule-field-group">
                <label class="rule-field-label">
                  <i data-lucide="log-out" style="width: 13px; height: 13px;"></i>
                  <span>Destination Interfaces</span>
                </label>
                <div class="rule-iface-selector">${toPillsHtml}</div>
              </div>

              <div class="rule-field-group" style="grid-column: 1 / -1;">
                <label class="rule-field-label">
                  <i data-lucide="radio" style="width: 13px; height: 13px;"></i>
                  <span>SSDP Methods</span>
                </label>
                <div class="rule-iface-selector">${methodPillsHtml}</div>
              </div>

              <div class="rule-field-group">
                <label class="rule-field-label">
                  <i data-lucide="tag" style="width: 13px; height: 13px;"></i>
                  <span>ST / NT Pattern (wildcards supported)</span>
                </label>
                <input type="text" class="config-input" placeholder="e.g. urn:schemas-upnp-org:*" value="${escapeHtml(r.st || '')}" oninput="updateSsdpRule(${idx}, 'st', this.value)">
              </div>

              <div class="rule-field-group">
                <label class="rule-field-label">
                  <i data-lucide="hash" style="width: 13px; height: 13px;"></i>
                  <span>USN Pattern (wildcards supported)</span>
                </label>
                <input type="text" class="config-input" placeholder="e.g. uuid:*" value="${escapeHtml(r.usn || '')}" oninput="updateSsdpRule(${idx}, 'usn', this.value)">
              </div>
            </div>
          </div>
        `;
      }).join('');
    }
  }
}

function renderInterfacePills(candidateIfaces, selectedList, makeOnclick) {
  const candidates = Array.from(new Set([...candidateIfaces, ...selectedList.filter(i => i !== '*')]));
  return [
    `<span class="rule-iface-pill ${selectedList.includes('*') ? 'active' : ''}" onclick="${makeOnclick('*')}">* (Any)</span>`,
    ...candidates.map(iface => `
      <span class="rule-iface-pill ${!selectedList.includes('*') && selectedList.includes(iface) ? 'active' : ''}" onclick="${makeOnclick(iface)}">${escapeHtml(iface)}</span>
    `),
  ].join('');
}

function addSsdpRule() {
  if (!draftConfigData) return;
  if (!draftConfigData.ssdp) draftConfigData.ssdp = { enabled: false, interfaces: [], default_action: 'forward', rules: [] };
  draftConfigData.ssdp.rules.push(normalizeSsdpRuleItem({ action: 'allow' }));
  highlightedSsdpRuleIndex = draftConfigData.ssdp.rules.length - 1;
  renderSsdpConfigSection();
  updateDirtyStateUI();
  lucide.createIcons();
  setTimeout(() => { highlightedSsdpRuleIndex = null; }, 2400);
}

function duplicateSsdpRule(idx) {
  if (!draftConfigData || !draftConfigData.ssdp || !draftConfigData.ssdp.rules[idx]) return;
  const copy = normalizeSsdpRuleItem(JSON.parse(JSON.stringify(draftConfigData.ssdp.rules[idx])));
  draftConfigData.ssdp.rules.splice(idx + 1, 0, copy);
  highlightedSsdpRuleIndex = idx + 1;
  renderSsdpConfigSection();
  updateDirtyStateUI();
  lucide.createIcons();
  setTimeout(() => { highlightedSsdpRuleIndex = null; }, 2400);
}

function deleteSsdpRule(idx) {
  if (!draftConfigData || !draftConfigData.ssdp) return;
  draftConfigData.ssdp.rules.splice(idx, 1);
  renderSsdpConfigSection();
  updateDirtyStateUI();
  lucide.createIcons();
}

function moveSsdpRule(idx, delta) {
  if (!draftConfigData || !draftConfigData.ssdp) return;
  const target = idx + delta;
  const rules = draftConfigData.ssdp.rules;
  if (target < 0 || target >= rules.length) return;
  const [item] = rules.splice(idx, 1);
  rules.splice(target, 0, item);
  highlightedSsdpRuleIndex = target;
  renderSsdpConfigSection();
  updateDirtyStateUI();
  lucide.createIcons();
  setTimeout(() => { highlightedSsdpRuleIndex = null; }, 1500);
}

function toggleSsdpRuleDisabled(idx, isEnabled) {
  if (!draftConfigData || !draftConfigData.ssdp || !draftConfigData.ssdp.rules[idx]) return;
  draftConfigData.ssdp.rules[idx].disabled = !isEnabled;
  renderSsdpConfigSection();
  updateDirtyStateUI();
  lucide.createIcons();
}

function setSsdpRuleAction(idx, action) {
  if (!draftConfigData || !draftConfigData.ssdp || !draftConfigData.ssdp.rules[idx]) return;
  draftConfigData.ssdp.rules[idx].action = action === 'deny' ? 'deny' : 'allow';
  renderSsdpConfigSection();
  updateDirtyStateUI();
  lucide.createIcons();
}

function toggleSsdpRuleMethod(idx, method) {
  if (!draftConfigData || !draftConfigData.ssdp || !draftConfigData.ssdp.rules[idx]) return;
  const rule = draftConfigData.ssdp.rules[idx];
  const current = normalizeSsdpMethodArray(rule.method);
  const next = toggleWildcardList(current.length > 0 ? current : ['*'], method === '*' ? '*' : String(method).toUpperCase());
  rule.method = serializeSsdpMethodValue(next);
  renderSsdpConfigSection();
  updateDirtyStateUI();
  lucide.createIcons();
}

function toggleWildcardList(currentList, item) {
  let list = Array.isArray(currentList) && currentList.length > 0 ? [...currentList] : ['*'];
  if (item === '*') {
    return ['*'];
  }
  list = list.filter(entry => entry !== '*');
  const pos = list.indexOf(item);
  if (pos >= 0) {
    list.splice(pos, 1);
  } else {
    list.push(item);
  }
  return list.length === 0 ? ['*'] : list;
}

function toggleSsdpRuleInterface(idx, field, iface) {
  if (!draftConfigData || !draftConfigData.ssdp || !draftConfigData.ssdp.rules[idx]) return;
  const rule = draftConfigData.ssdp.rules[idx];
  const next = toggleWildcardList(rule[field], iface);
  rule[field] = next.includes('*') ? null : next;
  renderSsdpConfigSection();
  updateDirtyStateUI();
  lucide.createIcons();
}

function onSsdpRuleDragStart(event, idx) {
  const tag = event.target && event.target.tagName ? event.target.tagName.toLowerCase() : '';
  if (tag === 'input' || tag === 'select' || tag === 'button') {
    event.preventDefault();
    return;
  }
  draggedSsdpRuleIndex = idx;
  event.currentTarget.classList.add('dragging');
  if (event.dataTransfer) {
    event.dataTransfer.effectAllowed = 'move';
    event.dataTransfer.setData('text/plain', String(idx));
  }
}

function onSsdpRuleDragOver(event, idx) {
  event.preventDefault();
  if (draggedSsdpRuleIndex === null || draggedSsdpRuleIndex === idx) return;
  event.currentTarget.classList.add('drag-over');
}

function onSsdpRuleDragLeave(event) {
  event.currentTarget.classList.remove('drag-over');
}

function onSsdpRuleDrop(event, targetIdx) {
  event.preventDefault();
  event.currentTarget.classList.remove('drag-over');
  if (draggedSsdpRuleIndex === null || draggedSsdpRuleIndex === targetIdx || !draftConfigData || !draftConfigData.ssdp) return;

  const [moved] = draftConfigData.ssdp.rules.splice(draggedSsdpRuleIndex, 1);
  draftConfigData.ssdp.rules.splice(targetIdx, 0, moved);
  draggedSsdpRuleIndex = null;
  highlightedSsdpRuleIndex = targetIdx;

  renderSsdpConfigSection();
  updateDirtyStateUI();
  lucide.createIcons();
  setTimeout(() => { highlightedSsdpRuleIndex = null; }, 1500);
}

function onSsdpRuleDragEnd(event) {
  draggedSsdpRuleIndex = null;
  event.currentTarget.classList.remove('dragging');
  document.querySelectorAll('#cfgSsdpRulesContainer .rule-card.drag-over').forEach(el => el.classList.remove('drag-over'));
}

function setSsdpDefaultAction(action) {
  if (!draftConfigData) return;
  if (!draftConfigData.ssdp) draftConfigData.ssdp = { enabled: false, interfaces: [], default_action: 'forward', rules: [] };
  draftConfigData.ssdp.default_action = action === 'drop' ? 'drop' : 'forward';
  renderSsdpConfigSection();
  updateDirtyStateUI();
  lucide.createIcons();
}

function onSsdpConfigChange() {
  if (!draftConfigData) return;
  if (!draftConfigData.ssdp) draftConfigData.ssdp = { enabled: false, interfaces: [], default_action: 'forward', rules: [] };
  const enabledEl = document.getElementById('cfgSsdpEnabled');
  if (enabledEl) draftConfigData.ssdp.enabled = enabledEl.checked;
  updateDirtyStateUI();
}

function toggleSsdpInterface(name) {
  if (!draftConfigData) return;
  if (!draftConfigData.ssdp) draftConfigData.ssdp = { enabled: false, interfaces: [], default_action: 'forward', rules: [] };
  const list = draftConfigData.ssdp.interfaces || [];
  const idx = list.indexOf(name);
  if (idx >= 0) {
    list.splice(idx, 1);
  } else {
    list.push(name);
  }
  draftConfigData.ssdp.interfaces = list;
  renderSsdpConfigSection();
  updateDirtyStateUI();
  lucide.createIcons();
}

function updateSsdpRule(idx, field, val) {
  if (!draftConfigData || !draftConfigData.ssdp || !draftConfigData.ssdp.rules[idx]) return;
  const rule = draftConfigData.ssdp.rules[idx];
  if (field === 'from' || field === 'to') {
    const arr = String(val).split(',').map(s => s.trim()).filter(Boolean);
    rule[field] = arr.length > 0 ? arr : null;
  } else if (field === 'method') {
    rule.method = serializeSsdpMethodValue(val);
  } else if (field === 'description' || field === 'st' || field === 'usn') {
    const str = String(val || '');
    rule[field] = str.trim().length > 0 ? str : null;
  } else {
    rule[field] = val;
  }
  updateDirtyStateUI();
}

function allKnownInterfaceNames() {
  const names = new Set();
  detectedSystemInterfaces.forEach(item => {
    if (item && item.name) names.add(item.name);
  });
  if (draftConfigData && Array.isArray(draftConfigData.interfaces)) {
    draftConfigData.interfaces.forEach(iface => names.add(iface));
  }
  if (draftConfigData && draftConfigData.ssdp && Array.isArray(draftConfigData.ssdp.interfaces)) {
    draftConfigData.ssdp.interfaces.forEach(iface => names.add(iface));
  }
  return Array.from(names);
}

function renderInterfacesSection() {
  if (!draftConfigData) return;
  const container = document.getElementById('cfgMdnsInterfacesContainer');
  renderInterfaceChipGrid(container, draftConfigData.interfaces || [], 'toggleInterfaceSelection');
}

function toggleInterfaceSelection(ifaceName) {
  if (!draftConfigData) return;
  const idx = draftConfigData.interfaces.indexOf(ifaceName);
  if (idx >= 0) {
    draftConfigData.interfaces.splice(idx, 1);
  } else {
    draftConfigData.interfaces.push(ifaceName);
  }
  updateDirtyStateUI();
  renderInterfacesSection();
  renderRulesList();
  lucide.createIcons();
}

function renderGlobalPolicySection() {
  if (!draftConfigData) return;
  updateSegmentedActionButtons('btnDefaultForward', 'btnDefaultDrop', draftConfigData.default_action || 'forward');
  const chkRewrite = document.getElementById('cfgRewriteMixed');
  const chkKnown = document.getElementById('cfgForwardKnownAnswers');

  if (chkRewrite) chkRewrite.checked = Boolean(draftConfigData.rewrite_mixed_packets);
  if (chkKnown) chkKnown.checked = Boolean(draftConfigData.forward_known_answers);
}

function setConfigDefaultAction(action) {
  if (!draftConfigData) return;
  draftConfigData.default_action = action === 'drop' ? 'drop' : 'forward';
  updateDirtyStateUI();
  renderGlobalPolicySection();
}

function onGlobalPolicyChange() {
  if (!draftConfigData) return;
  const chkRewrite = document.getElementById('cfgRewriteMixed');
  const chkKnown = document.getElementById('cfgForwardKnownAnswers');
  if (chkRewrite) draftConfigData.rewrite_mixed_packets = Boolean(chkRewrite.checked);
  if (chkKnown) draftConfigData.forward_known_answers = Boolean(chkKnown.checked);
  updateDirtyStateUI();
}

function renderTrackingAndWebSection() {
  if (!draftConfigData) return;
  const tr = draftConfigData.tracking || {};
  const ws = draftConfigData.web_server || {};

  const chkEnabled = document.getElementById('cfgTrackingEnabled');
  const fieldsWrap = document.getElementById('cfgTrackingFieldsWrap');
  const inpRetention = document.getElementById('cfgTrackingRetention');
  const inpMaxRecords = document.getElementById('cfgTrackingMaxRecords');
  const inpFlush = document.getElementById('cfgTrackingFlushInterval');
  const inpDbPath = document.getElementById('cfgTrackingDbPath');

  if (chkEnabled) chkEnabled.checked = Boolean(tr.enabled);
  if (fieldsWrap) {
    fieldsWrap.style.opacity = tr.enabled ? '1' : '0.5';
  }
  if (inpRetention) inpRetention.value = tr.retention_days ?? 7;
  if (inpMaxRecords) inpMaxRecords.value = tr.max_records ?? 50000;
  if (inpFlush) inpFlush.value = tr.flush_interval_seconds ?? 3600;
  if (inpDbPath) inpDbPath.value = tr.db_path || '/var/lib/mdns-sieve/responses.db';

  const inpHost = document.getElementById('cfgWebHost');
  const inpPort = document.getElementById('cfgWebPort');
  if (inpHost) inpHost.value = ws.host || '127.0.0.1';
  if (inpPort) inpPort.value = ws.port || 8080;
}

function onTrackingConfigChange() {
  if (!draftConfigData) return;
  const chkEnabled = document.getElementById('cfgTrackingEnabled');
  const fieldsWrap = document.getElementById('cfgTrackingFieldsWrap');
  const inpRetention = document.getElementById('cfgTrackingRetention');
  const inpMaxRecords = document.getElementById('cfgTrackingMaxRecords');
  const inpFlush = document.getElementById('cfgTrackingFlushInterval');
  const inpDbPath = document.getElementById('cfgTrackingDbPath');

  const enabled = chkEnabled ? Boolean(chkEnabled.checked) : true;
  if (fieldsWrap) {
    fieldsWrap.style.opacity = enabled ? '1' : '0.5';
  }

  const retention = Math.min(365, Math.max(1, parseInt(inpRetention ? inpRetention.value : '7', 10) || 7));
  const maxRecords = Math.max(0, parseInt(inpMaxRecords ? inpMaxRecords.value : '50000', 10) || 0);
  const flushSecs = Math.max(1, parseInt(inpFlush ? inpFlush.value : '3600', 10) || 3600);
  const dbPath = (inpDbPath ? inpDbPath.value.trim() : '') || '/var/lib/mdns-sieve/responses.db';

  draftConfigData.tracking = {
    enabled,
    max_records: maxRecords,
    db_path: dbPath,
    flush_interval_seconds: flushSecs,
    retention_days: retention,
  };
  updateDirtyStateUI();
}

function onWebServerConfigChange() {
  if (!draftConfigData) return;
  const inpHost = document.getElementById('cfgWebHost');
  const inpPort = document.getElementById('cfgWebPort');
  const host = (inpHost ? inpHost.value.trim() : '') || '127.0.0.1';
  const port = Math.min(65535, Math.max(1, parseInt(inpPort ? inpPort.value : '8080', 10) || 8080));

  draftConfigData.web_server = {
    disabled: false,
    host,
    port,
  };
  updateDirtyStateUI();
}

function renderRulesList() {
  if (!draftConfigData) return;
  const listEl = document.getElementById('configRulesList');
  const countBadge = document.getElementById('configRulesCountBadge');
  if (!listEl) return;

  const rules = draftConfigData.rules || [];
  if (countBadge) {
    countBadge.textContent = `${rules.length} ${rules.length === 1 ? 'rule' : 'rules'}`;
  }

  if (rules.length === 0) {
    listEl.innerHTML = `
      <div class="table-empty" style="padding: 36px 20px !important; border: 1px dashed var(--border-color); border-radius: 12px;">
        <p style="margin-bottom: 10px; font-weight: 600; color: var(--text-primary);">No filtering rules configured</p>
        <p style="font-size: 13px; color: var(--text-secondary); margin-bottom: 16px;">
          All mDNS traffic between configured interfaces will use the global default action (<strong>${escapeHtml(draftConfigData.default_action.toUpperCase())}</strong>).
        </p>
        <button onclick="addConfigRule()" class="btn btn-primary" style="margin: 0 auto;">
          <i data-lucide="plus"></i>
          <span>Create First Rule</span>
        </button>
      </div>
    `;
    return;
  }

  const candidateIfaces = allKnownInterfaceNames();
  const sectionOpts = [
    { val: 'any', label: '* (Any)' },
    { val: 'questions', label: 'Questions Only' },
    { val: 'answers', label: 'Answers Only' },
  ];

  listEl.innerHTML = rules.map((rule, idx) => {
    const isFwd = rule.action !== 'drop';
    const srcList = normalizeEndpointList(rule.src);
    const dstList = normalizeEndpointList(rule.dst);

    const srcPillsHtml = renderInterfacePills(candidateIfaces, srcList, (iface) => `toggleRuleInterface(${idx}, 'src', '${escapeHtml(iface)}')`);
    const dstPillsHtml = renderInterfacePills(candidateIfaces, dstList, (iface) => `toggleRuleInterface(${idx}, 'dst', '${escapeHtml(iface)}')`);

    const sectionPillsHtml = sectionOpts.map(s => `
      <span class="rule-iface-pill ${rule.section === s.val ? 'active' : ''}" onclick="setRuleSection(${idx}, '${s.val}')">${s.label}</span>
    `).join('');

    const serviceTagsHtml = (rule.services || []).map((svc, tIdx) => `
      <span class="pattern-tag">
        <span>${escapeHtml(svc)}</span>
        <button type="button" onclick="removeRulePatternTag(${idx}, 'services', ${tIdx})" title="Remove pattern">&times;</button>
      </span>
    `).join('');

    const hostTagsHtml = (rule.hosts || []).map((host, tIdx) => `
      <span class="pattern-tag">
        <span>${escapeHtml(host)}</span>
        <button type="button" onclick="removeRulePatternTag(${idx}, 'hosts', ${tIdx})" title="Remove pattern">&times;</button>
      </span>
    `).join('');

    const highlightClass = highlightedRuleIndex === idx ? 'highlight-new' : '';
    const disabledClass = rule.disabled ? 'rule-disabled' : '';

    return `
      <div class="rule-card ${isFwd ? 'rule-forward' : 'rule-drop'} ${disabledClass} ${highlightClass}"
           id="configRuleCard_${idx}"
           draggable="true"
           ondragstart="onRuleDragStart(event, ${idx})"
           ondragover="onRuleDragOver(event, ${idx})"
           ondragleave="onRuleDragLeave(event, ${idx})"
           ondrop="onRuleDrop(event, ${idx})"
           ondragend="onRuleDragEnd(event)">
        <div class="rule-card-top">
          <div class="rule-top-left">
            <span class="rule-drag-handle" title="Drag to reorder rule">
              <i data-lucide="grip-vertical"></i>
            </span>
            <span class="rule-index-badge">Rule #${idx + 1}</span>
            <label class="switch" title="${rule.disabled ? 'Enable rule' : 'Disable rule'}">
              <input type="checkbox" ${!rule.disabled ? 'checked' : ''} onchange="toggleRuleDisabled(${idx}, this.checked)">
              <span class="slider round"></span>
            </label>
            <div class="rule-action-pill-group">
              <button type="button" class="rule-action-opt forward ${isFwd ? 'active' : ''}" onclick="setRuleAction(${idx}, 'forward')">Forward</button>
              <button type="button" class="rule-action-opt drop ${!isFwd ? 'active' : ''}" onclick="setRuleAction(${idx}, 'drop')">Drop</button>
            </div>
          </div>
          <div class="rule-top-right">
            <button type="button" class="btn btn-icon btn-sm" onclick="moveConfigRule(${idx}, -1)" ${idx === 0 ? 'disabled' : ''} title="Move Rule Up">
              <i data-lucide="arrow-up"></i>
            </button>
            <button type="button" class="btn btn-icon btn-sm" onclick="moveConfigRule(${idx}, 1)" ${idx === rules.length - 1 ? 'disabled' : ''} title="Move Rule Down">
              <i data-lucide="arrow-down"></i>
            </button>
            <button type="button" class="btn btn-icon btn-sm" onclick="duplicateConfigRule(${idx})" title="Duplicate Rule">
              <i data-lucide="copy"></i>
            </button>
            <button type="button" class="btn btn-icon btn-sm" style="color: var(--color-red);" onclick="deleteConfigRule(${idx})" title="Delete Rule">
              <i data-lucide="trash-2"></i>
            </button>
          </div>
        </div>

        <div class="rule-body-grid">
          ${renderRuleDescriptionField(rule.description, `updateRuleDescription(${idx}, this.value)`)}

          <div class="rule-field-group">
            <label class="rule-field-label">
              <i data-lucide="log-in" style="width: 13px; height: 13px;"></i>
              <span>Source Interface (src)</span>
            </label>
            <div class="rule-iface-selector">${srcPillsHtml}</div>
          </div>

          <div class="rule-field-group">
            <label class="rule-field-label">
              <i data-lucide="log-out" style="width: 13px; height: 13px;"></i>
              <span>Destination Interface (dst)</span>
            </label>
            <div class="rule-iface-selector">${dstPillsHtml}</div>
          </div>

          <div class="rule-field-group" style="grid-column: 1 / -1;">
            <label class="rule-field-label">
              <i data-lucide="layers" style="width: 13px; height: 13px;"></i>
              <span>Packet Section</span>
            </label>
            <div class="rule-iface-selector">${sectionPillsHtml}</div>
          </div>

          <div class="rule-field-group">
            <label class="rule-field-label">
              <i data-lucide="radio" style="width: 13px; height: 13px;"></i>
              <span>Service Patterns (PTR / SRV / TXT / NSEC — wildcards supported)</span>
            </label>
            <div class="tag-editor-box" onclick="this.querySelector('input').focus()">
              ${serviceTagsHtml}
              <input type="text" class="tag-inline-input"
                     placeholder="${(rule.services || []).length === 0 ? 'e.g. *.local, *_googlecast._tcp.local (Enter to add)' : 'Add pattern...'}"
                     onkeydown="handleRuleTagInputKeydown(event, ${idx}, 'services')"
                     onblur="handleRuleTagInputBlur(this, ${idx}, 'services')">
            </div>
          </div>

          <div class="rule-field-group">
            <label class="rule-field-label">
              <i data-lucide="server" style="width: 13px; height: 13px;"></i>
              <span>Host Patterns (A / AAAA records — wildcards supported)</span>
            </label>
            <div class="tag-editor-box" onclick="this.querySelector('input').focus()">
              ${hostTagsHtml}
              <input type="text" class="tag-inline-input"
                     placeholder="${(rule.hosts || []).length === 0 ? 'e.g. printer.local, *.iot.local (Enter to add)' : 'Add host...'}"
                     onkeydown="handleRuleTagInputKeydown(event, ${idx}, 'hosts')"
                     onblur="handleRuleTagInputBlur(this, ${idx}, 'hosts')">
            </div>
          </div>
        </div>
      </div>
    `;
  }).join('');
}

function addConfigRule(initialRule = null, insertAtTop = false) {
  if (!draftConfigData) return;
  const newRule = normalizeRuleItem(initialRule || {
    action: draftConfigData.default_action === 'forward' ? 'drop' : 'forward',
    section: 'any',
    src: '*',
    dst: '*',
    services: ['*.local'],
    hosts: [],
  });

  if (insertAtTop) {
    draftConfigData.rules.unshift(newRule);
    highlightedRuleIndex = 0;
  } else {
    draftConfigData.rules.push(newRule);
    highlightedRuleIndex = draftConfigData.rules.length - 1;
  }

  updateDirtyStateUI();
  renderRulesList();
  lucide.createIcons();

  setTimeout(() => {
    highlightedRuleIndex = null;
  }, 2400);
}

function duplicateConfigRule(idx) {
  if (!draftConfigData || !draftConfigData.rules[idx]) return;
  const copy = normalizeRuleItem(JSON.parse(JSON.stringify(draftConfigData.rules[idx])));
  draftConfigData.rules.splice(idx + 1, 0, copy);
  highlightedRuleIndex = idx + 1;
  updateDirtyStateUI();
  renderRulesList();
  lucide.createIcons();
  setTimeout(() => { highlightedRuleIndex = null; }, 2400);
}

function deleteConfigRule(idx) {
  if (!draftConfigData || !draftConfigData.rules[idx]) return;
  draftConfigData.rules.splice(idx, 1);
  updateDirtyStateUI();
  renderRulesList();
  lucide.createIcons();
}

function moveConfigRule(idx, delta) {
  if (!draftConfigData) return;
  const target = idx + delta;
  if (target < 0 || target >= draftConfigData.rules.length) return;
  const [item] = draftConfigData.rules.splice(idx, 1);
  draftConfigData.rules.splice(target, 0, item);
  highlightedRuleIndex = target;
  updateDirtyStateUI();
  renderRulesList();
  lucide.createIcons();
  setTimeout(() => { highlightedRuleIndex = null; }, 1500);
}

function setRuleAction(idx, action) {
  if (!draftConfigData || !draftConfigData.rules[idx]) return;
  draftConfigData.rules[idx].action = action === 'drop' ? 'drop' : 'forward';
  updateDirtyStateUI();
  renderRulesList();
  lucide.createIcons();
}

function toggleRuleDisabled(idx, isEnabled) {
  if (!draftConfigData || !draftConfigData.rules[idx]) return;
  draftConfigData.rules[idx].disabled = !isEnabled;
  updateDirtyStateUI();
  renderRulesList();
  lucide.createIcons();
}

function updateRuleDescription(idx, val) {
  if (!draftConfigData || !draftConfigData.rules[idx]) return;
  const str = String(val || '');
  draftConfigData.rules[idx].description = str.trim().length > 0 ? str : null;
  updateDirtyStateUI();
}

function setRuleSection(idx, section) {
  if (!draftConfigData || !draftConfigData.rules[idx]) return;
  draftConfigData.rules[idx].section = (section === 'questions' || section === 'answers') ? section : 'any';
  updateDirtyStateUI();
  renderRulesList();
  lucide.createIcons();
}

function toggleRuleInterface(idx, field, iface) {
  if (!draftConfigData || !draftConfigData.rules[idx]) return;
  const rule = draftConfigData.rules[idx];
  const next = toggleWildcardList(normalizeEndpointList(rule[field]), iface);
  rule[field] = serializeEndpointValue(next);
  updateDirtyStateUI();
  renderRulesList();
  lucide.createIcons();
}

function addRulePatternTag(idx, field, rawVal) {
  if (!draftConfigData || !draftConfigData.rules[idx]) return false;
  const parts = String(rawVal)
    .split(',')
    .map(s => s.trim())
    .filter(Boolean);
  if (parts.length === 0) return false;

  const arr = draftConfigData.rules[idx][field] || [];
  let changed = false;
  parts.forEach(p => {
    if (!arr.includes(p)) {
      arr.push(p);
      changed = true;
    }
  });
  draftConfigData.rules[idx][field] = arr;

  if (changed) {
    updateDirtyStateUI();
    renderRulesList();
    lucide.createIcons();
  }
  return changed;
}

function removeRulePatternTag(idx, field, tagIdx) {
  if (!draftConfigData || !draftConfigData.rules[idx]) return;
  const arr = draftConfigData.rules[idx][field] || [];
  if (tagIdx >= 0 && tagIdx < arr.length) {
    arr.splice(tagIdx, 1);
    updateDirtyStateUI();
    renderRulesList();
    lucide.createIcons();
  }
}

function handleRuleTagInputKeydown(event, idx, field) {
  const input = event.target;
  if (event.key === 'Enter' || event.key === ',') {
    event.preventDefault();
    const val = input.value.trim();
    if (val) {
      addRulePatternTag(idx, field, val);
    }
  } else if (event.key === 'Backspace' && input.value === '') {
    const arr = (draftConfigData && draftConfigData.rules[idx] && draftConfigData.rules[idx][field]) || [];
    if (arr.length > 0) {
      removeRulePatternTag(idx, field, arr.length - 1);
    }
  }
}

function handleRuleTagInputBlur(inputEl, idx, field) {
  const val = inputEl.value.trim();
  if (val) {
    inputEl.value = '';
    addRulePatternTag(idx, field, val);
  }
}

/* Drag and Drop Reordering for Rule Cards */
function onRuleDragStart(event, idx) {
  // Avoid starting card drag when interacting with inputs or buttons
  const tag = event.target && event.target.tagName ? event.target.tagName.toLowerCase() : '';
  if (tag === 'input' || tag === 'select' || tag === 'button') {
    event.preventDefault();
    return;
  }
  draggedRuleIndex = idx;
  event.currentTarget.classList.add('dragging');
  if (event.dataTransfer) {
    event.dataTransfer.effectAllowed = 'move';
    event.dataTransfer.setData('text/plain', String(idx));
  }
}

function onRuleDragOver(event, idx) {
  event.preventDefault();
  if (draggedRuleIndex === null || draggedRuleIndex === idx) return;
  event.currentTarget.classList.add('drag-over');
}

function onRuleDragLeave(event) {
  event.currentTarget.classList.remove('drag-over');
}

function onRuleDrop(event, targetIdx) {
  event.preventDefault();
  event.currentTarget.classList.remove('drag-over');
  if (draggedRuleIndex === null || draggedRuleIndex === targetIdx || !draftConfigData) return;

  const [moved] = draftConfigData.rules.splice(draggedRuleIndex, 1);
  draftConfigData.rules.splice(targetIdx, 0, moved);
  draggedRuleIndex = null;
  highlightedRuleIndex = targetIdx;

  updateDirtyStateUI();
  renderRulesList();
  lucide.createIcons();
  setTimeout(() => { highlightedRuleIndex = null; }, 1500);
}

function onRuleDragEnd(event) {
  draggedRuleIndex = null;
  event.currentTarget.classList.remove('dragging');
  document.querySelectorAll('.rule-card.drag-over').forEach(el => el.classList.remove('drag-over'));
}

function discardConfigChanges() {
  if (!savedConfigData) return;
  draftConfigData = cloneConfig(savedConfigData);
  hideConfigFeedback();
  renderConfigView();
  showConfigFeedback('info', 'Reverted unsaved changes back to the active daemon configuration.');
}

async function saveAndApplyConfig() {
  if (!draftConfigData) return;
  const btnSave = document.getElementById('btnSaveConfig');
  if (btnSave) btnSave.disabled = true;

  try {
    const res = await fetch('/api/config', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ config: draftConfigData }),
    });
    const payload = await res.json();
    if (!res.ok || payload.status !== 'ok') {
      throw new Error(payload.error || `HTTP ${res.status}`);
    }

    const data = payload.data;
    savedConfigData = normalizeConfigData(data.config);
    draftConfigData = cloneConfig(savedConfigData);
    lastServerYaml = data.yaml || '';
    configFilePath = data.config_path || configFilePath;
    configWritable = data.config_writable !== undefined ? Boolean(data.config_writable) : configWritable;
    serverRestartRequired = Boolean(data.restart_required);
    boundWebServer = data.bound_web_server || boundWebServer;

    renderConfigView();
    showConfigFeedback(
      configWritable ? 'success' : 'warning',
      configWritable
        ? `Configuration saved to ${configFilePath} (backup written to ${configFilePath}.bak) and hot-reloaded in memory.`
        : `Configuration hot-reloaded in memory (not saved to ${configFilePath} because the file is not writable).`
    );
    refreshData();
  } catch (err) {
    console.error('Failed to save configuration:', err);
    showConfigFeedback('error', `Failed to save configuration: ${err.message}`);
    updateDirtyStateUI();
  }
}

function showConfigFeedback(type, message) {
  const banner = document.getElementById('configFeedbackBanner');
  const icon = document.getElementById('configFeedbackIcon');
  const text = document.getElementById('configFeedbackText');
  if (!banner || !text) return;

  banner.className = `config-banner ${type === 'error' ? 'error' : (type === 'success' ? 'success' : 'warning')}`;
  if (icon) {
    const iconName = type === 'error' ? 'alert-circle' : (type === 'success' ? 'check-circle-2' : 'info');
    icon.setAttribute('data-lucide', iconName);
  }
  text.textContent = message;
  lucide.createIcons();
}

function hideConfigFeedback() {
  const banner = document.getElementById('configFeedbackBanner');
  if (banner) banner.classList.add('hidden');
}

/* Raw YAML Preview & Import Modal */
function yamlQuoteScalar(val) {
  const s = String(val ?? '');
  if (
    s === '' ||
    s === '*' ||
    s.startsWith('*') ||
    s.includes(':') ||
    s.includes('#') ||
    s.includes('[') ||
    s.includes(']') ||
    s.includes('{') ||
    s.includes('}') ||
    s.includes(',') ||
    s.includes(' ') ||
    s === 'true' ||
    s === 'false' ||
    s === 'null'
  ) {
    return `"${s.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;
  }
  return s;
}

function generateClientSideYamlPreview(cfg) {
  if (!cfg) return '';
  const lines = [];
  lines.push('# ==============================================================================');
  lines.push('# mDNS Sieve Configuration File');
  lines.push('# ==============================================================================');
  lines.push('');
  lines.push('# 1. Network Interfaces');
  if (!cfg.interfaces || cfg.interfaces.length === 0) {
    lines.push('interfaces: []');
  } else {
    lines.push('interfaces:');
    cfg.interfaces.forEach(iface => {
      lines.push(`  - ${yamlQuoteScalar(iface)}`);
    });
  }
  lines.push('');
  lines.push('# 2. Global Routing Policy');
  lines.push(`default_action: ${yamlQuoteScalar(cfg.default_action || 'drop')}`);
  lines.push(`rewrite_mixed_packets: ${Boolean(cfg.rewrite_mixed_packets)}`);
  lines.push(`forward_known_answers: ${Boolean(cfg.forward_known_answers)}`);
  lines.push('');

  const ws = cfg.web_server || { disabled: false, host: '127.0.0.1', port: 8080 };
  lines.push('# 3. Web Dashboard Server');
  lines.push('web_server:');
  lines.push(`  disabled: ${Boolean(ws.disabled)}`);
  lines.push(`  host: "${ws.host || '127.0.0.1'}"`);
  lines.push(`  port: ${ws.port || 8080}`);
  lines.push('');

  const tr = cfg.tracking || {
    enabled: true,
    max_records: 50000,
    db_path: '/var/lib/mdns-sieve/responses.db',
    flush_interval_seconds: 3600,
    retention_days: 7,
  };
  lines.push('# 4. Telemetry & Message History Database');
  lines.push('tracking:');
  lines.push(`  enabled: ${Boolean(tr.enabled)}`);
  lines.push(`  max_records: ${tr.max_records ?? 50000}`);
  lines.push(`  db_path: "${tr.db_path || '/var/lib/mdns-sieve/responses.db'}"`);
  lines.push(`  flush_interval_seconds: ${tr.flush_interval_seconds ?? 3600}`);
  lines.push(`  retention_days: ${tr.retention_days ?? 7}`);
  lines.push('');

  lines.push('# 5. Filtering Rules (First match wins)');
  if (!cfg.rules || cfg.rules.length === 0) {
    lines.push('rules: []');
  } else {
    lines.push('rules:');
    cfg.rules.forEach((rule, idx) => {
      lines.push(`  # Rule #${idx + 1}`);
      lines.push(`  - action: ${yamlQuoteScalar(rule.action || 'forward')}`);
      if (rule.disabled) {
        lines.push('    disabled: true');
      }
      if (rule.description && rule.description.trim()) {
        lines.push(`    description: ${yamlQuoteScalar(rule.description.trim())}`);
      }
      if (rule.section && rule.section !== 'any') {
        lines.push(`    section: ${yamlQuoteScalar(rule.section)}`);
      }
      const writeEndpoint = (key, val) => {
        if (Array.isArray(val)) {
          if (val.length === 1) {
            lines.push(`    ${key}: ${yamlQuoteScalar(val[0])}`);
          } else {
            lines.push(`    ${key}: [${val.map(yamlQuoteScalar).join(', ')}]`);
          }
        } else {
          lines.push(`    ${key}: ${yamlQuoteScalar(val || '*')}`);
        }
      };
      writeEndpoint('src', rule.src);
      writeEndpoint('dst', rule.dst);
      if (Array.isArray(rule.services) && rule.services.length > 0) {
        lines.push('    services:');
        rule.services.forEach(s => lines.push(`      - ${yamlQuoteScalar(s)}`));
      }
      if (Array.isArray(rule.hosts) && rule.hosts.length > 0) {
        lines.push('    hosts:');
        rule.hosts.forEach(h => lines.push(`      - ${yamlQuoteScalar(h)}`));
      }
    });
  }

  if (cfg.ssdp) {
    lines.push('');
    lines.push('# 6. SSDP Reflector (239.255.255.250:1900)');
    lines.push('ssdp:');
    lines.push(`  enabled: ${Boolean(cfg.ssdp.enabled)}`);
    lines.push(`  default_action: ${yamlQuoteScalar(cfg.ssdp.default_action || 'forward')}`);
    if (!cfg.ssdp.interfaces || cfg.ssdp.interfaces.length === 0) {
      lines.push('  interfaces: []');
    } else {
      lines.push('  interfaces:');
      cfg.ssdp.interfaces.forEach(iface => lines.push(`    - ${yamlQuoteScalar(iface)}`));
    }
    if (!cfg.ssdp.rules || cfg.ssdp.rules.length === 0) {
      lines.push('  rules: []');
    } else {
      lines.push('  rules:');
      cfg.ssdp.rules.forEach(r => {
        lines.push(`    - action: ${yamlQuoteScalar(r.action || 'allow')}`);
        if (r.disabled) lines.push('      disabled: true');
        if (r.description && r.description.trim()) {
          lines.push(`      description: ${yamlQuoteScalar(r.description.trim())}`);
        }
        const methods = normalizeSsdpMethodArray(r.method);
        if (methods.length === 1) {
          lines.push(`      method: ${yamlQuoteScalar(methods[0])}`);
        } else if (methods.length > 1) {
          lines.push(`      method: [${methods.map(yamlQuoteScalar).join(', ')}]`);
        }
        if (Array.isArray(r.from) && r.from.length > 0) {
          lines.push(`      from: [${r.from.map(yamlQuoteScalar).join(', ')}]`);
        }
        if (Array.isArray(r.to) && r.to.length > 0) {
          lines.push(`      to: [${r.to.map(yamlQuoteScalar).join(', ')}]`);
        }
        if (r.st) lines.push(`      st: ${yamlQuoteScalar(r.st)}`);
        if (r.usn) lines.push(`      usn: ${yamlQuoteScalar(r.usn)}`);
      });
    }
  }

  return lines.join('\n') + '\n';
}

function openYamlModal() {
  const errBanner = document.getElementById('yamlModalError');
  if (errBanner) errBanner.classList.add('hidden');

  const textarea = document.getElementById('yamlEditorTextarea');
  if (textarea) {
    textarea.value = (!isConfigDirty() && lastServerYaml)
      ? lastServerYaml
      : generateClientSideYamlPreview(draftConfigData);
  }
  toggleModal('yamlModal', true);
}

function copyYamlFromModal(btn) {
  const textarea = document.getElementById('yamlEditorTextarea');
  if (!textarea) return;
  navigator.clipboard.writeText(textarea.value).then(() => {
    const span = btn.querySelector('span');
    const orig = span ? span.textContent : 'Copy YAML';
    if (span) span.textContent = 'Copied!';
    setTimeout(() => {
      if (span) span.textContent = orig;
    }, 1500);
  });
}

function downloadYamlFile() {
  const textarea = document.getElementById('yamlEditorTextarea');
  const content = textarea ? textarea.value : generateClientSideYamlPreview(draftConfigData);
  const blob = new Blob([content], { type: 'text/yaml;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = 'mdns-sieve.yaml';
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

async function saveYamlDirectlyFromModal() {
  const textarea = document.getElementById('yamlEditorTextarea');
  const errBanner = document.getElementById('yamlModalError');
  const errText = document.getElementById('yamlModalErrorText');
  if (!textarea) return;

  try {
    const res = await fetch('/api/config', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ yaml: textarea.value }),
    });
    const payload = await res.json();
    if (!res.ok || payload.status !== 'ok') {
      throw new Error(payload.error || `HTTP ${res.status}`);
    }

    const data = payload.data;
    savedConfigData = normalizeConfigData(data.config);
    draftConfigData = cloneConfig(savedConfigData);
    lastServerYaml = data.yaml || '';
    configFilePath = data.config_path || configFilePath;
    configWritable = data.config_writable !== undefined ? Boolean(data.config_writable) : configWritable;
    serverRestartRequired = Boolean(data.restart_required);
    boundWebServer = data.bound_web_server || boundWebServer;

    toggleModal('yamlModal', false);
    renderConfigView();
    showConfigFeedback(
      configWritable ? 'success' : 'warning',
      configWritable
        ? `YAML configuration validated, saved to ${configFilePath}, and hot-reloaded in memory.`
        : `YAML configuration validated and hot-reloaded in memory (not saved to ${configFilePath} because the file is not writable).`
    );
    refreshData();
  } catch (err) {
    if (errBanner && errText) {
      errText.textContent = err.message;
      errBanner.classList.remove('hidden');
      lucide.createIcons();
    }
  }
}

/* Quick "+ Rule" Action from Message History */
async function createQuickRuleFromHistory(btnEl, event) {
  if (event) event.stopPropagation();
  if (!btnEl) return;

  const srcIface = btnEl.getAttribute('data-src') || '*';
  const disp = Number(btnEl.getAttribute('data-disp') || 0);
  const section = btnEl.getAttribute('data-section') || 'any';
  const rawName = (btnEl.getAttribute('data-name') || '').trim().replace(/\.$/, '');
  const rrType = Number(btnEl.getAttribute('data-rrtype') || 0);

  if (!configInitialized) {
    configInitialized = true;
    await Promise.all([loadConfigFromServer(), loadSystemInterfaces()]);
  }

  // Toggle opposite action of current item disposition (2 = Dropped -> forward, otherwise drop)
  const targetAction = disp === 2 ? 'forward' : 'drop';
  const isAddressRecord = rrType === 1 || rrType === 28; // A or AAAA

  const draftRule = {
    action: targetAction,
    disabled: false,
    section: (section === 'questions' || section === 'answers') ? section : 'any',
    src: srcIface || '*',
    dst: '*',
    services: !isAddressRecord && rawName ? [rawName] : [],
    hosts: isAddressRecord && rawName ? [rawName] : [],
  };

  switchMainView('config');
  addConfigRule(draftRule, true);
  showConfigFeedback(
    'info',
    `Drafted a new ${targetAction.toUpperCase()} rule #1 for "${rawName || '*'}" from ${srcIface}. Click "Save & Apply" to activate.`
  );

  setTimeout(() => {
    const card = document.getElementById('configRuleCard_0');
    if (card) {
      card.scrollIntoView({ behavior: 'smooth', block: 'center' });
    }
  }, 100);
}

