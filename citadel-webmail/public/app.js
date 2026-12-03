'use strict';

const state = {
  token: window.localStorage.getItem('cyrus_token') || null,
  user: null,
  view: 'inbox',
  readerReturn: 'inbox',
  currentEmail: null,
  defenseTimer: null,
  toastTimer: null,
};

const titles = {
  inbox: ['Inbox', 'Dispatches from across the realm.'],
  sent: ['Sent Dispatches', 'Orders carried by the Citadel relay.'],
  compose: ['Compose Dispatch', 'Send word under the seal of the Iron Gate.'],
  archives: ['Scout Archives', 'Search every scroll held by the Citadel.'],
  defense: ['Defense Status HUD', 'One command view for security and observability.'],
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
  pill.className = `threat-pill threat-${normalized.toLowerCase()}`;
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
    $('high-critical').textContent = String(highCritical);
    $('firing-alerts').textContent = String(data.firingAlerts ?? 0);
    $('defense-latency').textContent = data.latencyP95Ms === null ? '-- ms' : `${data.latencyP95Ms} ms`;
    $('last-scan').textContent = data.lastScan ? formatDate(data.lastScan) : 'Awaiting';
    $('total-findings').textContent = `${data.totalFindings ?? 0} findings`;

    $('scanner-gitleaks').textContent = String(data.scanners?.gitleaks ?? 0);
    $('scanner-semgrep').textContent = String(data.scanners?.semgrep ?? 0);
    $('scanner-trivy').textContent = String(data.scanners?.trivy ?? 0);
    $('scanner-zap').textContent = String(data.scanners?.zap ?? 0);

    renderSeverity(data.severity || {});
    setThreatPill(data.threatLevel || 'LOW');

    const alerts = Array.isArray(data.alerts) ? data.alerts : [];
    const alertList = $('alert-list');
    if (alerts.length > 0) {
      alertList.innerHTML = alerts.map((alert) => `<li>${escapeHtml(alert)}</li>`).join('');
    } else if (Number(data.firingAlerts) > 0) {
      alertList.innerHTML = `<li>${Number(data.firingAlerts)} War Horn alert(s) are firing. Open Grafana for the battle map.</li>`;
    } else {
      alertList.innerHTML = '<li class="muted">No firing alerts reported.</li>';
    }

    $('war-horn-status').textContent = data.firingAlerts > 0
      ? `The War Horn is sounding: ${data.firingAlerts} alert(s) firing.`
      : 'Listening for high CPU, latency above 500ms, and 5xx spikes.';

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

function startDefensePolling() {
  window.clearInterval(state.defenseTimer);
  state.defenseTimer = window.setInterval(() => {
    if (!state.user || document.visibilityState !== 'visible') return;
    refreshDefense(true).catch(() => {});
  }, 15000);
}

function showApp(user) {
  state.user = user;
  $('login-screen').hidden = true;
  $('app').hidden = false;
  $('user-name').textContent = user.name || 'Warrior';
  $('user-email').textContent = user.email || '';
  $('user-initial').textContent = initial(user.name);

  const host = publicHost();
  $('watchtower-link').href = `http://${host}:3001`;
  $('mailpit-link').href = `http://${host}:8025`;
  $('defense-grafana-link').href = `http://${host}:3001`;
  $('defense-prometheus-link').href = `http://${host}:9090`;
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
  window.localStorage.removeItem('cyrus_token');
  window.clearInterval(state.defenseTimer);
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
    await Promise.all([loadStats(), loadFolder('inbox', 'inbox-list'), refreshDefense(true)]);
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
      await Promise.all([loadStats(), loadFolder('inbox', 'inbox-list'), refreshDefense(true)]);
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
    if (document.visibilityState === 'visible' && state.user) {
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
