// ============================================================
//  CyberSafe — WAF Dashboard JS
//  Monitoring-only. No forms. Polls /waf/api/* every 2s.
// ============================================================

let lastLogCount = 0;
let pollInterval = null;
let alertTimer   = null;

// ── dashboard refresh ────────────────────────────────────────

async function refreshDashboard() {
  try {
    const [logsRes, statsRes] = await Promise.all([
      fetch('/waf/api/logs'),
      fetch('/waf/api/stats'),
    ]);
    const logs  = await logsRes.json();
    const stats = await statsRes.json();

    renderStats(stats);
    renderLogs(logs);
    updateProtectedStatus(stats);
    checkNewThreats(logs);
  } catch (_) { /* server not ready yet */ }
}

// ── stats ────────────────────────────────────────────────────

function renderStats(stats) {
  setText('h-total',    stats.total   || 0);
  setText('h-blocked',  stats.blocked || 0);
  setText('h-passed',   stats.passed  || 0);
  setText('sc-total',   stats.total   || 0);
  setText('sc-blocked', stats.blocked || 0);
  setText('sc-passed',  stats.passed  || 0);

  const sc = stats.severity_counts || {};
  setText('sc-critical', sc.CRITICAL || 0);
  setText('sc-high',     sc.HIGH     || 0);
  setText('sev-critical', sc.CRITICAL || 0);
  setText('sev-high',     sc.HIGH     || 0);
  setText('sev-passed',   stats.passed || 0);

  // Block rate bar
  const total   = stats.total   || 0;
  const blocked = stats.blocked || 0;
  const pct     = total > 0 ? Math.round((blocked / total) * 100) : 0;
  const fill    = document.getElementById('brate-fill');
  const pctEl   = document.getElementById('brate-pct');
  if (fill)  fill.style.width = pct + '%';
  if (pctEl) pctEl.textContent = pct + '%';
}

function setText(id, val) {
  const el = document.getElementById(id);
  if (el) el.textContent = val;
}

// ── protected app status ─────────────────────────────────────

function updateProtectedStatus(stats) {
  const pill     = document.getElementById('protected-pill');
  const label    = document.getElementById('protected-label');
  const infoVal  = document.getElementById('prot-status-val');
  const status   = stats.protected_status || 'unknown';

  if (status === 'online') {
    pill?.classList.remove('offline');
    if (label)   label.textContent   = 'PROTECTED APP — ONLINE';
    if (infoVal) { infoVal.textContent = '● ONLINE · :5001'; infoVal.className = 'info-val online-text'; }
  } else {
    pill?.classList.add('offline');
    if (label)   label.textContent   = `PROTECTED APP — ${status.toUpperCase()}`;
    if (infoVal) { infoVal.textContent = `● ${status.toUpperCase()} · :5001`; infoVal.className = 'info-val offline-text'; }
  }
}

// ── log rendering ────────────────────────────────────────────

function renderLogs(logs) {
  const tbody   = document.getElementById('log-body');
  const countEl = document.getElementById('log-count');
  if (!tbody) return;

  if (countEl) countEl.textContent = `${logs.length} entries`;

  if (logs.length === 0) {
    tbody.innerHTML = `<tr class="empty-row"><td colspan="10">Waiting for traffic… Open <a href="/" target="_blank" class="ext-link">localhost:5000</a> and submit a form.</td></tr>`;
    lastLogCount = 0;
    return;
  }

  const isNew = logs.length !== lastLogCount;
  lastLogCount = logs.length;

  tbody.innerHTML = logs.slice(0, 100).map((entry, i) => {
    const severityBadge =
      entry.severity === 'CRITICAL' ? `<span class="badge badge-critical">CRITICAL</span>` :
      entry.severity === 'HIGH'     ? `<span class="badge badge-high">HIGH</span>` :
                                      `<span class="badge badge-none">CLEAN</span>`;

    const decisionBadge = entry.status === 'BLOCKED'
      ? `<span class="badge badge-blocked">⊘ BLOCKED</span>`
      : `<span class="badge badge-passed">✓ PASSED</span>`;

    const methodBadge = `<span class="badge badge-method">${entry.method || 'POST'}</span>`;

    const rowClass = (isNew && i === 0)
      ? (entry.status === 'BLOCKED' ? 'new-blocked' : 'new-passed')
      : '';

    const timeParts = (entry.timestamp || '').split(' ');
    const shortTime = timeParts[1] ? timeParts[1] : entry.timestamp;

    return `<tr class="${rowClass}">
      <td class="td-id">${entry.id}</td>
      <td class="td-time">${shortTime}</td>
      <td>${methodBadge}</td>
      <td class="td-ep">${entry.target_url || '/'}</td>
      <td class="td-type">${entry.attack_type}</td>
      <td class="td-field">${entry.field}</td>
      <td class="td-input" title="${escapeHtml(entry.input)}">${escapeHtml((entry.input || '').substring(0,28))}${(entry.input||'').length>28?'…':''}</td>
      <td class="td-ip">${entry.source_ip || '-'}</td>
      <td>${severityBadge}</td>
      <td>${decisionBadge}</td>
    </tr>`;
  }).join('');
}

// ── threat alert ─────────────────────────────────────────────

let _prevBlocked = 0;

function checkNewThreats(logs) {
  const blocked = logs.filter(l => l.status === 'BLOCKED');
  if (blocked.length > _prevBlocked) {
    const latest = blocked[0];
    showThreatAlert(latest.attack_type, latest.severity);
  }
  _prevBlocked = blocked.length;
}

function showThreatAlert(attackType, severity) {
  const alert = document.getElementById('threat-alert');
  if (!alert) return;
  document.getElementById('alert-title').textContent = '⬡ THREAT BLOCKED';
  document.getElementById('alert-sub').textContent   = `${attackType} · ${severity}`;
  alert.classList.add('show');
  if (alertTimer) clearTimeout(alertTimer);
  alertTimer = setTimeout(() => alert.classList.remove('show'), 4000);
}

// ── clear logs ───────────────────────────────────────────────

async function clearLogs() {
  await fetch('/waf/api/logs/clear', { method: 'POST' });
  lastLogCount = 0;
  _prevBlocked = 0;
  await refreshDashboard();
}

// ── utils ─────────────────────────────────────────────────────

function escapeHtml(str) {
  return String(str || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

// ── auto-refresh ─────────────────────────────────────────────

document.getElementById('auto-refresh').addEventListener('change', function() {
  if (this.checked) startPolling();
  else { clearInterval(pollInterval); pollInterval = null; }
});

function startPolling() {
  if (pollInterval) clearInterval(pollInterval);
  pollInterval = setInterval(refreshDashboard, 2000);
}

// ── boot ─────────────────────────────────────────────────────
startPolling();
refreshDashboard();
