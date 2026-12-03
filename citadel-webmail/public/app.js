'use strict';

const state = {
  token: window.localStorage.getItem('cyrus_token') || null,
  user: null,
  view: 'inbox',
  readerReturn: 'inbox',
  currentEmail: null,
  defenseTimer: null,
  securityPollTimer: null,
  securityJobId: null,
  securityReportJobId: null,
  toastTimer: null,
};

const titles = {
  inbox: ['Inbox', 'Dispatches from across the realm.'],
  sent: ['Sent Dispatches', 'Orders carried by the Citadel relay.'],
  compose: ['Compose Dispatch', 'Send word under the seal of the Iron Gate.'],
  archives: ['Scout Archives', 'Search every scroll held by the Citadel.'],
  defense: ['Defense Status HUD', 'One command view for security and observability.'],
  security: ['Security Center', 'Security operations, scan results, and incident response.'],
  reader: ['Dispatch', 'A scroll recovered from the archives.'],
};

const $ = (id) => document.getElementById(id);

function escapeHtml(value) {
  return String(value ?? '').replace(/[&<>"']/g, (character) => ({
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#039;',
  }[character]));
}

function severityClass(value) {
  const severity = String(value || 'UNKNOWN').toUpperCase();
  return ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'].includes(severity)
    ? `severity-${severity.toLowerCase()}`
    : 'severity-unknown';
}

function initial(name) {
  return escapeHtml(String(name || '?').trim().charAt(0).toUpperCase() || '?');
}

function formatDate(value) {
  if (!value) return '';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return '';
  return date.toLocaleString([], {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

function publicHost() {
  return window.location.hostname || 'localhost';
}

async function api(path, options = {}) {
  const headers = { ...(options.headers || {}) };
  if (options.body !== undefined) headers['Content-Type'] = 'application/json';
  if (state.token) headers.Authorization = `Bearer ${state.token}`;

  const response = await fetch(path, { ...options, headers });
  const text = await response.text();
  let payload = null;
  if (text) {
    try {
      payload = JSON.parse(text);
    } catch (error) {
      payload = null;
    }
  }

  if (response.status === 401 && path !== '/api/auth/login') {
    logout(false);
    throw new Error('Your warrior token has fallen. Enter the Citadel again.');
  }

  if (!response.ok) {
    throw new Error(payload?.error || `The Citadel returned HTTP ${response.status}.`);
  }

  return payload;
}

function showToast(message, type = 'info') {
  const toast = $('toast');
  toast.textContent = message;
  toast.className = `toast ${type}`;
  toast.hidden = false;
  window.clearTimeout(state.toastTimer);
  state.toastTimer = window.setTimeout(() => {
    toast.hidden = true;
  }, 4200);
}

function setView(view) {
  if (['defense', 'security'].includes(view) && state.user?.role !== 'security_admin') return;
  const panel = $(`view-${view}`);
  if (!panel) return;

  document.querySelectorAll('.view').forEach((item) => item.classList.remove('active'));
  panel.classList.add('active');

  document.querySelectorAll('.nav-item').forEach((item) => {
    item.classList.toggle('active', item.dataset.view === view);
  });

  const [title, subtitle] = titles[view] || ['CYRUS', ''];
  $('view-title').textContent = title;
  $('view-subtitle').textContent = subtitle;
  state.view = view;

  if (view === 'compose') {
    window.setTimeout(() => $('compose-to').focus(), 50);
  }
  if (view === 'defense') {
    refreshDefense().catch((error) => showToast(error.message, 'error'));
  }
  if (view === 'security') {
    loadSecurityCenter().catch((error) => showToast(error.message, 'error'));
  }
}

function renderEmails(container, emails, emptyTitle, emptyText) {
  if (!emails || emails.length === 0) {
    container.innerHTML = `
      <div class="empty-state">
        <strong>${escapeHtml(emptyTitle)}</strong>
        ${escapeHtml(emptyText)}
      </div>`;
    return;
  }

  container.innerHTML = emails.map((email) => `
    <button class="dispatch ${email.is_read ? '' : 'unread'}" type="button" data-id="${Number(email.id)}">
      <span class="dispatch-avatar" aria-hidden="true">${initial(email.from_name)}</span>
      <span class="dispatch-main">
        <span class="dispatch-topline">
          <span class="dispatch-from">${escapeHtml(email.from_name)}</span>
          <span class="dispatch-subject">${escapeHtml(email.subject)}</span>
        </span>
        <span class="dispatch-preview">${escapeHtml(String(email.body || '').replace(/\s+/g, ' ').trim().slice(0, 120))}</span>
      </span>
      <span class="dispatch-time">${escapeHtml(formatDate(email.created_at))}</span>
    </button>
  `).join('');
}

async function loadStats() {
  try {
    const stats = await api('/api/stats');
    $('inbox-badge').textContent = String(stats.inbox?.unread ?? 0);
  } catch (error) {
    $('inbox-badge').textContent = '0';
  }
}

async function loadFolder(folder, targetId) {
  const data = await api(`/api/emails?folder=${encodeURIComponent(folder)}`);
  renderEmails(
    $(targetId),
    data.emails,
    folder === 'sent' ? 'No dispatches sent yet' : 'The inbox is quiet',
    folder === 'sent'
      ? 'Compose a dispatch and the Citadel relay will carry it.'
      : 'The Watchtower reports no incoming scrolls. Rest, warrior.'
  );
  return data;
}

async function openEmail(id) {
  try {
    const data = await api(`/api/emails/${encodeURIComponent(id)}`);
    const email = data.email;
    state.currentEmail = email;

    if (state.view !== 'reader') {
      state.readerReturn = state.view === 'archives' ? 'archives' : (state.view === 'sent' ? 'sent' : 'inbox');
    }

    $('reader-folder').textContent = email.folder === 'sent' ? 'Sent Dispatch' : 'Inbox Dispatch';
    $('reader-subject').textContent = email.subject;
    $('reader-from').textContent = `${email.from_name} <${email.from_email}>`;
    $('reader-date').textContent = formatDate(email.created_at);
    $('reader-body').textContent = email.body;
    setView('reader');
    $('reader-delete').dataset.id = String(email.id);

    await loadStats();
    if (state.readerReturn === 'sent') {
      await loadFolder('sent', 'sent-list');
    } else if (state.readerReturn === 'inbox') {
      await loadFolder('inbox', 'inbox-list');
    }
  } catch (error) {
    showToast(error.message, 'error');
  }
}

async function deleteCurrentEmail() {
  const email = state.currentEmail;
  if (!email) return;
  if (!window.confirm('Burn this dispatch from the archive? This cannot be undone.')) return;

  try {
    await api(`/api/emails/${Number(email.id)}`, { method: 'DELETE' });
    showToast('Dispatch burned. The archive is lighter.', 'success');
    state.currentEmail = null;
    setView(state.readerReturn || 'inbox');
    if (state.readerReturn === 'sent') {
      await loadFolder('sent', 'sent-list');
    } else if (state.readerReturn === 'inbox') {
      await loadFolder('inbox', 'inbox-list');
    }
    await loadStats();
  } catch (error) {
    showToast(error.message, 'error');
  }
}

async function searchArchives(query) {
  if (!query) {
    $('archive-results').innerHTML = `
      <div class="empty-state">
        <strong>The scouts await orders</strong>
        Enter a word or phrase to search the Citadel archives.
      </div>`;
    return;
  }

  try {
    const data = await api(`/api/emails?q=${encodeURIComponent(query)}`);
    const results = $('archive-results');
    const summary = document.createElement('p');
    summary.className = 'toolbar-note';
    summary.textContent = `${data.count} scroll${data.count === 1 ? '' : 's'} recovered for “${query}”.`;
    results.innerHTML = '';
    results.appendChild(summary);
    const list = document.createElement('div');
    list.className = 'dispatch-list';
    results.appendChild(list);
    renderEmails(list, data.emails, 'No scrolls recovered', 'Try another phrase, scout.');
  } catch (error) {
    showToast(error.message, 'error');
  }
}

function setThreatPill(level) {
  const pill = $('threat-pill');
  const normalized = String(level || 'LOW').toUpperCase();
  const adminOnly = pill.classList.contains('admin-only') ? ' admin-only' : '';
  pill.className = `threat-pill threat-${normalized.toLowerCase()}${adminOnly}`;
  $('threat-pill-text').textContent = `Watchtower: ${normalized}`;
}

function renderSeverity(severity) {
  const levels = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'];
  const maximum = Math.max(1, ...levels.map((level) => Number(severity[level] || 0)));
  $('severity-bars').innerHTML = levels.map((level) => {
    const value = Number(severity[level] || 0);
    return `
      <div class="severity-row ${level.toLowerCase()}">
        <span>${level}</span>
        <progress class="severity-progress" max="${maximum}" value="${Math.min(value, maximum)}">${value}</progress>
        <strong>${value}</strong>
      </div>`;
  }).join('');
}

async function refreshDefense(silent = false) {
  try {
    const data = await api('/api/defense/status');
    const scanReported = Boolean(data.lastScan);
    const highCritical = Number(data.highAndCritical || 0);
    const breached = data.gateValue === 0;

    $('gate-state').textContent = data.gate || 'AWAITING SCAN';
    $('gate-card').classList.toggle('breached', breached);
    $('gate-detail').textContent = data.gateValue === null
      ? 'The gatekeeper has not published a verdict yet.'
      : breached
        ? `${highCritical} high or critical findings breached the gate.`
        : 'No high or critical findings passed the gate.';
    $('gate-warrior').textContent = data.gateWarrior || 'The Iron Gate (Automated Blocking Policy)';

    $('threat-level').textContent = data.threatLevel || 'UNKNOWN';
    $('security-score').textContent = data.securityScore === null ? '--' : `${data.securityScore}/100`;
    $('high-critical').textContent = scanReported ? String(highCritical) : '--';
    $('firing-alerts').textContent = data.alertStateKnown ? String(data.firingAlerts ?? 0) : '--';
    $('defense-latency').textContent = data.latencyP95Ms === null ? '-- ms' : `${data.latencyP95Ms} ms`;
    $('last-scan').textContent = data.lastScan ? formatDate(data.lastScan) : 'Awaiting';
    $('total-findings').textContent = scanReported
      ? `${data.totalFindings ?? 0} findings`
      : 'No completed scan';

    for (const [scanner, label] of Object.entries({
      gitleaks: 'scanner-gitleaks',
      semgrep: 'scanner-semgrep',
      trivy: 'scanner-trivy',
      zap: 'scanner-zap',
    })) {
      const reportStatus = data.scannerStatus?.[scanner];
      $(`${label}-status`).textContent = reportStatus === true
        ? 'Report ready'
        : reportStatus === false
          ? 'Report missing'
          : data.scannerStatusAvailable
            ? 'Not run'
            : 'Status unavailable';
      $(label).textContent = reportStatus === true
        ? String(data.scanners?.[scanner] ?? 0)
        : '--';
    }

    if (scanReported) {
      renderSeverity(data.severity || {});
    } else {
      $('severity-bars').innerHTML = '<p class="severity-placeholder">No security scan has completed yet. Run the full Windows security pipeline to publish a verdict.</p>';
    }
    setThreatPill(data.threatLevel || 'LOW');

    const alerts = Array.isArray(data.alerts) ? data.alerts : [];
    const alertList = $('alert-list');
    if (alerts.length > 0) {
      alertList.innerHTML = alerts.map((alert) => `<li>${escapeHtml(alert)}</li>`).join('');
    } else if (!data.alertStateAvailable) {
      alertList.innerHTML = '<li class="muted">War Horn alert state is unavailable.</li>';
    } else if (!data.alertStateKnown) {
      alertList.innerHTML = '<li class="muted">No Grafana alert notification has reached the War Horn yet.</li>';
    } else {
      alertList.innerHTML = '<li class="muted">No active alerts. Rules evaluate every minute.</li>';
    }

    $('war-horn-status').textContent = !data.alertStateAvailable
      ? 'Cannot read the War Horn alert state.'
      : !data.alertStateKnown
        ? 'Waiting for the first Grafana alert notification; alert count is not known yet.'
        : data.firingAlerts > 0
          ? `The War Horn is sounding: ${data.firingAlerts} alert(s) firing.`
          : 'No active alerts. Run the Windows alert drill to verify delivery.';

    $('watchtower-health').textContent = data.degraded
      ? 'Degraded link to The Watchtower'
      : 'Unified command link online';
    $('defense-degraded').hidden = !data.degraded;

    const host = publicHost();
    $('defense-grafana-link').href = `http://${host}:3001`;
    $('defense-prometheus-link').href = `http://${host}:9090`;

    if (silent !== true) {
      showToast('Defense HUD synchronized with The Watchtower.', 'success');
    }
  } catch (error) {
    setThreatPill('HIGH');
    $('watchtower-health').textContent = 'Prometheus link unreachable';
    $('defense-degraded').hidden = false;
    throw error;
  }
}

function renderSecurityJob(job) {
  const status = $('security-scan-status');
  const decision = $('opa-decision');
  const testStatus = $('opa-test-status');
  const reasons = $('opa-reasons');
  const table = $('security-findings');
  const scannerStatuses = $('security-scanner-status');
  const reportDownloads = $('security-report-downloads');
  state.securityReportJobId = job?.id || null;

  if (!job) {
    status.textContent = 'No security scan has run from this console yet.';
    $('security-findings-count').textContent = 'No report';
    scannerStatuses.innerHTML = '';
    reportDownloads.innerHTML = '<p class="muted">Run a scan to make PDF reports available.</p>';
    table.innerHTML = '<tr><td colspan="4" class="muted">Run a scan to populate findings.</td></tr>';
    decision.textContent = 'Awaiting evaluation';
    decision.className = 'policy-decision';
    testStatus.textContent = 'OPA policy tests have not run for this scan yet.';
    reasons.innerHTML = '<li class="muted">HIGH or CRITICAL findings and incomplete required scans are blocked.</li>';
    $('run-security-scan').disabled = false;
    return;
  }

  const currentScanner = job.current_scanner ? ` Current scanner: ${job.current_scanner.toUpperCase()}.` : '';
  status.textContent = `${job.message || job.status}.${currentScanner}`;
  if (job.error) status.textContent += ` ${job.error}`;

  const summary = job.summary;
  if (!summary) {
    $('security-findings-count').textContent = job.status === 'failed' ? 'Scan failed' : 'Waiting for report';
    decision.textContent = job.policy?.decision || 'Not evaluated';
    decision.className = `policy-decision ${job.policy?.decision === 'allow' ? 'allow' : job.policy?.decision === 'deny' ? 'deny' : ''}`;
    const policyTests = job.policy?.tests;
    testStatus.textContent = policyTests
      ? `OPA policy tests: ${String(policyTests.status).toUpperCase()} (${policyTests.passed}/${policyTests.total})`
      : 'OPA policy tests were not reached for this scan.';
    scannerStatuses.innerHTML = (job.scanners || []).map((scanner) =>
      `<span class="scanner-status-chip">${escapeHtml(scanner.toUpperCase())}: ${escapeHtml(job.current_scanner === scanner ? 'Running' : job.status)}</span>`
    ).join('');
    reportDownloads.innerHTML = '<p class="muted">PDF downloads appear when scanner reports are ready.</p>';
    table.innerHTML = `<tr><td colspan="4" class="muted">${escapeHtml(job.error || 'The scan report will appear when analysis completes.')}</td></tr>`;
  } else {
    const findings = Array.isArray(summary.details) ? summary.details : [];
    $('security-findings-count').textContent = `${summary.total_findings ?? findings.length} finding(s)`;
    const scannerLabels = { semgrep: 'Semgrep · SAST', gitleaks: 'Gitleaks · Secrets', trivy: 'Trivy · SCA', zap: 'OWASP ZAP · DAST' };
    scannerStatuses.innerHTML = Object.entries(summary.scanner_status || {}).map(([scanner, ready]) => `
      <span class="scanner-status-chip ${ready ? 'ready' : 'missing'}">
        ${escapeHtml(scannerLabels[scanner] || scanner)}: ${ready ? 'Report ready' : 'Not run / missing'}
      </span>`).join('');
    const reportTypes = [
      { id: 'sast', key: 'semgrep', label: 'Semgrep · SAST' },
      { id: 'dast', key: 'zap', label: 'OWASP ZAP · DAST' },
      { id: 'secrets', key: 'gitleaks', label: 'Gitleaks · Secret scan' },
      { id: 'sca', key: 'trivy', label: 'Trivy · SCA' },
    ];
    reportDownloads.innerHTML = reportTypes.map((report) => {
      const ready = Boolean(summary.scanner_status?.[report.key]);
      return `<div class="security-report-card">
        <div class="security-report-meta">
          <strong>${escapeHtml(report.label)}</strong>
          <small>${ready ? 'Complete report ready' : 'Report not available'}</small>
        </div>
        <button class="button button-primary report-download-button" type="button"
          data-report-scanner="${report.id}" ${ready ? '' : 'disabled'}>Download PDF</button>
      </div>`;
    }).join('');
    table.innerHTML = findings.length
      ? findings.map((finding) => {
        const severity = String(finding.severity || 'UNKNOWN').toUpperCase();
        const location = finding.file
          ? `${finding.file}${finding.line ? `:${finding.line}` : ''}`
          : (finding.url || finding.target || '—');
        return `<tr>
          <td class="${severityClass(severity)}">${escapeHtml(severity)}</td>
          <td>${escapeHtml(finding.scanner || '—')}</td>
          <td>${escapeHtml(finding.title || finding.rule || 'Security finding')}</td>
          <td>${escapeHtml(location)}</td>
        </tr>`;
      }).join('')
      : '<tr><td colspan="4" class="muted">No findings in the available scanner reports.</td></tr>';

    const policy = summary.opa || job.policy;
    decision.textContent = policy?.decision || 'Not evaluated';
    decision.className = `policy-decision ${policy?.decision === 'allow' ? 'allow' : policy?.decision === 'deny' ? 'deny' : ''}`;
    const policyTests = policy?.tests;
    testStatus.textContent = policyTests
      ? `OPA policy tests: ${String(policyTests.status).toUpperCase()} (${policyTests.passed}/${policyTests.total})`
      : 'OPA policy tests were not reached for this scan.';
    const policyReasons = Array.isArray(policy?.reasons) ? policy.reasons : [];
    reasons.innerHTML = policyReasons.length
      ? policyReasons.map((reason) => `<li>${escapeHtml(reason)}</li>`).join('')
      : `<li class="muted">${policy?.decision === 'allow' ? 'All required reports passed the current Rego policy.' : 'No policy explanation was returned.'}</li>`;
  }

  $('run-security-scan').disabled = ['queued', 'running'].includes(job.status);
}

function renderSecurityIncidents(data) {
  const list = $('security-incidents');
  const incidents = Array.isArray(data.incidents) ? data.incidents : [];
  if (!incidents.length) {
    const note = data.alertStateAvailable === false
      ? 'No scan findings are available; War Horn state is unreachable.'
      : data.alertStateKnown === false
        ? 'No scan findings. Waiting for the first War Horn alert notification.'
        : 'No findings or active War Horn events are reported.';
    list.innerHTML = `<li class="muted">${escapeHtml(note)}</li>`;
    return;
  }
  list.innerHTML = incidents.map((incident) => `
    <li class="${severityClass(incident.severity)}">
      <strong>${escapeHtml(incident.severity)} · ${escapeHtml(incident.source)}</strong><br>
      ${escapeHtml(incident.title)} <span>(${escapeHtml(incident.status)})</span><br>
      <small>${escapeHtml(incident.location)} · ${escapeHtml(formatDate(incident.occurredAt) || 'Time unavailable')}</small>
    </li>`).join('');
}

async function loadSecurityCenter() {
  const [scanState, incidents] = await Promise.all([
    api('/api/security/scans/latest'),
    api('/api/security/incidents'),
  ]);
  const job = scanState.job || null;
  state.securityJobId = job && ['queued', 'running'].includes(job.status) ? job.id : null;
  renderSecurityJob(job);
  renderSecurityIncidents(incidents);
  if (state.securityJobId) pollSecurityJob(state.securityJobId);
}

async function pollSecurityJob(jobId) {
  window.clearTimeout(state.securityPollTimer);
  try {
    const [scanState, incidents] = await Promise.all([
      api(`/api/security/scans/${encodeURIComponent(jobId)}`),
      api('/api/security/incidents'),
    ]);
    const job = scanState.job;
    renderSecurityJob(job);
    renderSecurityIncidents(incidents);
    if (['queued', 'running'].includes(job.status)) {
      state.securityPollTimer = window.setTimeout(() => pollSecurityJob(jobId), 2000);
    } else {
      state.securityJobId = null;
      if (job.status === 'completed') refreshDefense(true).catch(() => {});
    }
  } catch (error) {
    $('security-scan-status').textContent = error.message;
    $('run-security-scan').disabled = false;
    state.securityJobId = null;
  }
}

async function startSecurityScan() {
  const scanners = [...document.querySelectorAll('input[name="scan-type"]:checked')]
    .map((input) => input.value);
  if (scanners.length === 0) {
    showToast('Select at least one scanner.', 'error');
    return;
  }
  const button = $('run-security-scan');
  button.disabled = true;
  $('security-scan-status').textContent = 'Queueing the isolated scan job...';
  try {
    const result = await api('/api/security/scans', {
      method: 'POST',
      body: JSON.stringify({ scanners }),
    });
    state.securityJobId = result.job.id;
    renderSecurityJob(result.job);
    pollSecurityJob(result.job.id);
  } catch (error) {
    button.disabled = false;
    $('security-scan-status').textContent = error.message;
    showToast(error.message, 'error');
  }
}

async function downloadSecurityReport(button) {
  const scanner = button.dataset.reportScanner;
  const jobId = state.securityReportJobId;
  if (!jobId || !state.token) {
    showToast('Sign in as the Security Admin and select a completed scan.', 'error');
    return;
  }

  button.disabled = true;
  try {
    const response = await fetch(
      `/api/security/scans/${encodeURIComponent(jobId)}/reports/${encodeURIComponent(scanner)}`,
      { headers: { Authorization: `Bearer ${state.token}` } },
    );
    if (!response.ok) {
      let message = `Report download failed (HTTP ${response.status}).`;
      try {
        const payload = await response.json();
        message = payload.error || message;
      } catch {
        // Keep the explicit HTTP error when the response is not JSON.
      }
      throw new Error(message);
    }
    const blob = await response.blob();
    if (blob.type !== 'application/pdf') {
      throw new Error('The server did not return a PDF report.');
    }
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `cyrus-${scanner}-${jobId}.pdf`;
    document.body.append(link);
    link.click();
    link.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    showToast(`${scanner.toUpperCase()} PDF report downloaded.`, 'success');
  } catch (error) {
    showToast(error.message, 'error');
  } finally {
    button.disabled = false;
  }
}

function startDefensePolling() {
  window.clearInterval(state.defenseTimer);
  if (state.user?.role !== 'security_admin') return;
  state.defenseTimer = window.setInterval(() => {
    if (!state.user || document.visibilityState !== 'visible') return;
    refreshDefense(true).catch(() => {});
  }, 15000);
}

function showApp(user) {
  state.user = user;
  const isSecurityAdmin = user.role === 'security_admin';
  $('login-screen').hidden = true;
  $('app').hidden = false;
  document.querySelectorAll('.admin-only').forEach((item) => {
    item.hidden = !isSecurityAdmin;
  });
  $('user-name').textContent = user.name || 'Warrior';
  $('user-email').textContent = user.email || '';
  $('user-initial').textContent = initial(user.name);

  const host = publicHost();
  $('watchtower-link').href = `http://${host}:3001`;
  $('mailpit-link').href = `http://${host}:8025`;
  $('defense-grafana-link').href = `http://${host}:3001`;
  $('defense-prometheus-link').href = `http://${host}:9090`;
  $('security-grafana-link').href = `http://${host}:3001`;
  $('archive-query').value = '';
  $('archive-results').innerHTML = `
    <div class="empty-state">
      <strong>The scouts await orders</strong>
      Enter a word or phrase to search the Citadel archives.
    </div>`;

  setView('inbox');
  startDefensePolling();
}

function logout(showMessage = true) {
  state.token = null;
  state.user = null;
  state.currentEmail = null;
  state.securityJobId = null;
  window.localStorage.removeItem('cyrus_token');
  window.clearInterval(state.defenseTimer);
  window.clearTimeout(state.securityPollTimer);
  $('app').hidden = true;
  $('login-screen').hidden = false;
  $('login-form').reset();
  $('login-error').hidden = true;
  setThreatPill('LOW');
  if (showMessage) showToast('You have left the Citadel.', 'info');
}

async function restoreSession() {
  if (!state.token) {
    $('login-screen').hidden = false;
    return;
  }

  try {
    const data = await api('/api/auth/me');
    showApp(data.user);
    const tasks = [loadStats(), loadFolder('inbox', 'inbox-list')];
    if (data.user.role === 'security_admin') tasks.push(refreshDefense(true));
    await Promise.all(tasks);
  } catch (error) {
    logout(false);
    $('login-screen').hidden = false;
  }
}

function bindEvents() {
  $('login-form').addEventListener('submit', async (event) => {
    event.preventDefault();
    const email = $('login-email').value.trim();
    const password = $('login-password').value;
    const errorBox = $('login-error');
    const button = $('login-button');

    errorBox.hidden = true;
    button.disabled = true;
    button.textContent = 'Raising the Gate...';

    try {
      const data = await api('/api/auth/login', {
        method: 'POST',
        body: JSON.stringify({ email, password }),
      });
      state.token = data.token;
      window.localStorage.setItem('cyrus_token', data.token);
      showApp(data.user);
      showToast('The gate recognizes you. Welcome to the Citadel.', 'success');
      const tasks = [loadStats(), loadFolder('inbox', 'inbox-list')];
      if (data.user.role === 'security_admin') tasks.push(refreshDefense(true));
      await Promise.all(tasks);
    } catch (error) {
      errorBox.textContent = error.message;
      errorBox.hidden = false;
    } finally {
      button.disabled = false;
      button.textContent = 'Raise the Gate';
    }
  });

  document.querySelectorAll('.nav-item').forEach((button) => {
    button.addEventListener('click', () => {
      const view = button.dataset.view;
      setView(view);
      if (view === 'inbox') loadFolder('inbox', 'inbox-list').catch((error) => showToast(error.message, 'error'));
      if (view === 'sent') loadFolder('sent', 'sent-list').catch((error) => showToast(error.message, 'error'));
    });
  });

  $('refresh-inbox').addEventListener('click', () => {
    loadFolder('inbox', 'inbox-list')
      .then(() => showToast('Inbox refreshed.', 'success'))
      .catch((error) => showToast(error.message, 'error'));
  });

  $('refresh-sent').addEventListener('click', () => {
    loadFolder('sent', 'sent-list')
      .then(() => showToast('Sent dispatches refreshed.', 'success'))
      .catch((error) => showToast(error.message, 'error'));
  });

  $('logout-button').addEventListener('click', () => logout(true));
  $('run-security-scan').addEventListener('click', startSecurityScan);
  $('security-report-downloads').addEventListener('click', (event) => {
    const button = event.target.closest('button[data-report-scanner]');
    if (button && !button.disabled) downloadSecurityReport(button);
  });

  $('reader-back').addEventListener('click', () => {
    setView(state.readerReturn || 'inbox');
    if (state.readerReturn === 'sent') {
      loadFolder('sent', 'sent-list').catch((error) => showToast(error.message, 'error'));
    } else if (state.readerReturn === 'inbox') {
      loadFolder('inbox', 'inbox-list').catch((error) => showToast(error.message, 'error'));
    }
  });

  $('reader-delete').addEventListener('click', deleteCurrentEmail);

  $('compose-form').addEventListener('submit', async (event) => {
    event.preventDefault();
    const status = $('compose-status');
    status.textContent = 'Sealing the dispatch...';
    try {
      await api('/api/emails', {
        method: 'POST',
        body: JSON.stringify({
          to: $('compose-to').value.trim(),
          subject: $('compose-subject').value.trim(),
          body: $('compose-body').value.trim(),
        }),
      });
      status.textContent = '';
      $('compose-form').reset();
      showToast('Dispatch sealed and sent through Mailpit.', 'success');
      await loadStats();
    } catch (error) {
      status.textContent = '';
      showToast(error.message, 'error');
    }
  });

  $('compose-clear').addEventListener('click', () => {
    $('compose-form').reset();
    $('compose-status').textContent = '';
    $('compose-to').focus();
  });

  $('archive-form').addEventListener('submit', (event) => {
    event.preventDefault();
    searchArchives($('archive-query').value.trim());
  });

  document.querySelectorAll('#inbox-list, #sent-list, #archive-results').forEach((container) => {
    container.addEventListener('click', (event) => {
      const dispatch = event.target.closest('.dispatch');
      if (dispatch) openEmail(dispatch.dataset.id);
    });
  });

  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'visible' && state.user?.role === 'security_admin') {
      refreshDefense(true).catch(() => {});
    }
  });
}

document.addEventListener('DOMContentLoaded', async () => {
  bindEvents();
  if (state.token) {
    await restoreSession();
  } else {
    $('login-screen').hidden = false;
  }
});
