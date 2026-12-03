'use strict';

const path = require('path');
const crypto = require('crypto');
const express = require('express');
const PDFDocument = require('pdfkit');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const nodemailer = require('nodemailer');
const pino = require('pino');
const pinoHttp = require('pino-http');
const client = require('prom-client');
const { context, trace, SpanKind, SpanStatusCode } = require('@opentelemetry/api');

const {
  startTelemetry,
  shutdownTelemetry,
  tracer,
} = require('./telemetry');
const {
  pool,
  initDb,
  findUserByEmail,
  listEmails,
  getEmail,
  markEmailRead,
  createEmail,
  deleteEmail,
  countEmails,
} = require('./db');

startTelemetry();

const PORT = Number(process.env.PORT || 3000);
const JWT_SECRET = process.env.JWT_SECRET;
const JWT_TTL = process.env.JWT_TTL || '8h';
const PROMETHEUS_URL = process.env.PROMETHEUS_URL || 'http://prometheus:9090';
const WAR_HORN_URL = process.env.WAR_HORN_URL || 'http://war-horn:8080';
const WAR_HORN_STATUS_TOKEN = process.env.WAR_HORN_STATUS_TOKEN || '';
const SCAN_CENTER_URL = process.env.SCAN_CENTER_URL || 'http://scan-center:8081';
const SCAN_API_TOKEN = process.env.CYRUS_SCAN_API_TOKEN || '';
const GRAFANA_URL = process.env.GRAFANA_URL || 'http://localhost:3001';
const MAILPIT_URL = process.env.MAILPIT_URL || 'http://localhost:8025';
const SMTP_HOST = process.env.SMTP_HOST || 'mailpit';
const SMTP_PORT = Number(process.env.SMTP_PORT || 1025);
const SECURITY_REPORTS = {
  sast: {
    title: 'Semgrep · Static Application Security Testing',
    key: 'semgrep',
    filename: 'cyrus-sast-report.pdf',
  },
  secrets: {
    title: 'Gitleaks · Secret Scanning',
    key: 'gitleaks',
    filename: 'cyrus-secrets-report.pdf',
  },
  sca: {
    title: 'Trivy · Software Composition Analysis',
    key: 'trivy',
    filename: 'cyrus-sca-report.pdf',
  },
  dast: {
    title: 'OWASP ZAP · Dynamic Application Security Testing',
    key: 'zap',
    filename: 'cyrus-dast-report.pdf',
  },
};

if (!JWT_SECRET || JWT_SECRET.length < 16) {
  throw new Error('JWT_SECRET must be set and at least 16 characters long');
}

const logger = pino({
  level: process.env.LOG_LEVEL || 'info',
  base: { service: 'citadel-webmail', warrior: 'The Citadel (Cyrus Mail)' },
  timestamp: pino.stdTimeFunctions.isoTime,
  redact: {
    paths: ['req.headers.authorization', 'password', '*.password', '*.token'],
    censor: '[REDACTED]',
  },
});

const register = new client.Registry();
client.collectDefaultMetrics({ register, prefix: 'cyrus_node_' });

const httpRequests = new client.Counter({
  name: 'cyrus_http_requests_total',
  help: 'Total HTTP requests handled by the Citadel',
  labelNames: ['method', 'route', 'status'],
  registers: [register],
});

const httpDuration = new client.Histogram({
  name: 'cyrus_http_request_duration_seconds',
  help: 'HTTP request latency in seconds for the Citadel',
  labelNames: ['method', 'route', 'status'],
  buckets: [0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5],
  registers: [register],
});

const httpInFlight = new client.Gauge({
  name: 'cyrus_http_in_flight',
  help: 'Current in-flight HTTP requests in the Citadel',
  registers: [register],
});

const dbQueryDuration = new client.Histogram({
  name: 'cyrus_db_query_duration_seconds',
  help: 'PostgreSQL operation latency from the Citadel',
  labelNames: ['operation'],
  buckets: [0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5],
  registers: [register],
});

const authFailures = new client.Counter({
  name: 'cyrus_auth_failures_total',
  help: 'Failed login attempts stopped by the Citadel gate',
  registers: [register],
});

const emailsSent = new client.Counter({
  name: 'cyrus_emails_sent_total',
  help: 'Dispatches sent through Mailpit by the Citadel',
  registers: [register],
});

const searchRequests = new client.Counter({
  name: 'cyrus_search_requests_total',
  help: 'Scout Archives search requests',
  registers: [register],
});

const buildInfo = new client.Gauge({
  name: 'cyrus_build_info',
  help: 'CYRUS Citadel build information',
  labelNames: ['version', 'warrior'],
  registers: [register],
});
buildInfo.set({ version: '1.0.0', warrior: 'The Citadel (Cyrus Mail)' }, 1);

const transporter = nodemailer.createTransport({
  host: SMTP_HOST,
  port: SMTP_PORT,
  secure: false,
  connectionTimeout: 3000,
  greetingTimeout: 3000,
  socketTimeout: 5000,
});

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 1);

const loginAttempts = new Map();

function loginRateLimit(req, res, next) {
  const key = req.ip || req.socket.remoteAddress || 'unknown';
  const now = Date.now();
  const windowMs = 5 * 60 * 1000;
  let entry = loginAttempts.get(key);

  if (!entry || now >= entry.resetAt) {
    entry = { count: 0, resetAt: now + windowMs };
    loginAttempts.set(key, entry);
  }

  entry.count += 1;
  if (entry.count > 20) {
    return res.status(429).json({
      error: 'The Iron Gate is sealed. Wait five minutes before another assault.',
    });
  }
  return next();
}

setInterval(() => {
  const now = Date.now();
  for (const [key, entry] of loginAttempts.entries()) {
    if (now >= entry.resetAt) loginAttempts.delete(key);
  }
}, 60 * 1000).unref();

app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; base-uri 'self'; frame-ancestors 'none'; img-src 'self' data:; style-src 'self'; script-src 'self'; connect-src 'self'; form-action 'self'"
  );
  if (req.secure || req.headers['x-forwarded-proto'] === 'https') {
    res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  }
  next();
});

app.use(express.json({ limit: '256kb' }));

app.use((req, res, next) => {
  if (req.path === '/metrics' || req.path === '/health') return next();

  const requestId = crypto.randomUUID();
  const span = tracer.startSpan(
    `citadel ${req.method} ${req.path}`,
    {
      kind: SpanKind.SERVER,
      attributes: {
        'http.method': req.method,
        'http.target': req.path,
        'http.user_agent': req.headers['user-agent'] || 'unknown',
        'cyrus.request_id': requestId,
      },
    },
    context.active()
  );

  res.locals.span = span;
  res.locals.requestId = requestId;
  res.locals.traceId = span.spanContext().traceId;
  res.locals.spanId = span.spanContext().spanId;

  const activeContext = trace.setSpan(context.active(), span);
  return context.with(activeContext, () => {
    res.on('finish', () => {
      const route = req.route
        ? `${req.baseUrl || ''}${req.route.path}`
        : 'unmatched';
      span.setAttribute('http.status_code', res.statusCode);
      span.setAttribute('http.route', route);
      if (res.statusCode >= 500) {
        span.setStatus({ code: SpanStatusCode.ERROR });
      }
      span.end();
    });
    next();
  });
});

app.use(pinoHttp({
  logger,
  quietReqLogger: true,
  autoLogging: {
    ignore: (req) => req.url === '/metrics' || req.url === '/health',
  },
  customProps: (req, res) => ({
    event_type: 'http_request',
    http_method: req.method,
    http_route: req.route
      ? `${req.baseUrl || ''}${req.route.path}`
      : req.path,
    http_status_code: res.statusCode,
    request_id: res.locals.requestId,
    trace_id: res.locals.traceId,
    span_id: res.locals.spanId,
    warrior: 'The Citadel (Cyrus Mail)',
  }),
}));

app.use((req, res, next) => {
  if (req.path === '/metrics' || req.path === '/health') return next();

  httpInFlight.inc();
  const startedAt = process.hrtime.bigint();

  res.on('finish', () => {
    httpInFlight.dec();
    const route = req.route
      ? `${req.baseUrl || ''}${req.route.path}`
      : 'unmatched';
    const labels = {
      method: req.method,
      route,
      status: String(res.statusCode),
    };
    const elapsedSeconds = Number(process.hrtime.bigint() - startedAt) / 1e9;
    httpRequests.inc(labels);
    httpDuration.observe(labels, elapsedSeconds);
  });

  return next();
});

function asyncHandler(fn) {
  return (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
}

function withDbTimer(operation, fn) {
  return async (...args) => {
    const stop = dbQueryDuration.startTimer({ operation });
    try {
      return await fn(...args);
    } finally {
      stop();
    }
  };
}

function markSpan(req, action, userEmail) {
  const span = req.res?.locals?.span;
  if (!span) return;
  span.setAttribute('cyrus.action', action);
  if (userEmail) span.setAttribute('cyrus.user', userEmail);
}

function extractToken(req) {
  const header = req.headers.authorization || '';
  if (!header.startsWith('Bearer ')) return null;
  return header.slice(7).trim();
}

function requireAuth(req, res, next) {
  const token = extractToken(req);
  if (!token) {
    return res.status(401).json({ error: 'The Citadel requires a warrior token.' });
  }

  try {
    const payload = jwt.verify(token, JWT_SECRET);
    req.user = {
      id: Number(payload.sub),
      email: payload.email,
      name: payload.name,
      role: payload.role || 'user',
    };
    if (req.res?.locals?.span) {
      req.res.locals.span.setAttribute('cyrus.user', payload.email);
    }
    return next();
  } catch (error) {
    return res.status(401).json({ error: 'The warrior token has fallen.' });
  }
}

function requireSecurityAdmin(req, res, next) {
  pool.query('SELECT role FROM users WHERE id = $1 LIMIT 1', [req.user.id])
    .then(({ rows }) => {
      if (rows[0]?.role !== 'security_admin') {
        return res.status(403).json({ error: 'Security administrator access is required.' });
      }
      req.user.role = rows[0].role;
      return next();
    })
    .catch(next);
}

async function scannerCenterRequest(
  pathname,
  options = {},
  timeoutMs = Number(process.env.SCAN_CENTER_TIMEOUT_MS || 10000),
) {
  if (!SCAN_API_TOKEN) {
    const error = new Error('The scanner service token is not configured.');
    error.statusCode = 503;
    throw error;
  }
  let response;
  try {
    response = await fetch(new URL(pathname, SCAN_CENTER_URL), {
      ...options,
      headers: {
        ...(options.headers || {}),
        'X-Cyrus-Scan-Token': SCAN_API_TOKEN,
      },
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch (cause) {
    const error = new Error(`The isolated scanner service is unavailable: ${cause.message}`);
    error.statusCode = 503;
    throw error;
  }
  let payload;
  try {
    payload = await response.json();
  } catch (cause) {
    const error = new Error('The isolated scanner service returned an invalid response.');
    error.statusCode = 502;
    throw error;
  }
  if (!response.ok) {
    const error = new Error(payload?.error || `The scanner service returned HTTP ${response.status}.`);
    error.statusCode = response.status;
    throw error;
  }
  return payload;
}

function createScannerReportPdf(payload, reportType) {
  return new Promise((resolve, reject) => {
    const doc = new PDFDocument({
      size: 'A4',
      margins: { top: 48, right: 48, bottom: 52, left: 48 },
      bufferPages: true,
      info: {
        Title: `CYRUS ${reportType.title} Report`,
        Author: 'CYRUS Security Center',
        Subject: 'Full scanner output',
      },
    });
    const chunks = [];
    doc.on('data', (chunk) => chunks.push(chunk));
    doc.on('error', reject);
    doc.on('end', () => resolve(Buffer.concat(chunks)));

    try {
      const { scan, summary, report } = payload;
      const logoPath = path.join(__dirname, '..', 'public', 'cyrus-logo.png');
      doc.image(logoPath, 48, 38, { fit: [72, 72] });
      doc.fillColor('#8a6725').font('Helvetica-Bold').fontSize(10)
        .text('CYRUS SECURITY CENTER', 135, 44);
      doc.fillColor('#182330').fontSize(17).text('Full Scanner Report', 135, 61);
      doc.fillColor('#566273').font('Helvetica').fontSize(9)
        .text(reportType.title, 135, 86, { width: 410 });

      doc.y = 126;
      const metadata = [
        ['Scan ID', scan.id],
        ['Scan status', scan.status],
        ['Started', scan.started_at],
        ['Completed', scan.finished_at],
        ['Report generated', summary.generated_at],
        ['Iron Gate', summary.gate],
        ['OPA decision', summary.opa?.decision],
        ['OPA policy tests', summary.opa?.tests
          ? `${summary.opa.tests.passed}/${summary.opa.tests.total} ${summary.opa.tests.status}`
          : 'Not reported'],
        ['Severity totals', Object.entries(summary.scanner_counts || {})
          .map(([severity, count]) => `${severity}: ${count}`).join(' · ') || 'None'],
      ];
      for (const [label, value] of metadata) {
        doc.fillColor('#243447').font('Helvetica-Bold').fontSize(9)
          .text(`${label}: `, { continued: true });
        doc.fillColor('#34465a').font('Helvetica').text(String(value || 'Not reported'));
      }

      doc.moveDown(1);
      doc.fillColor('#182330').font('Helvetica-Bold').fontSize(12)
        .text('Complete scanner output');
      doc.moveDown(0.5);
      doc.fillColor('#17212c').font('Courier').fontSize(7)
        .text(JSON.stringify(report, null, 2), {
          width: doc.page.width - doc.page.margins.left - doc.page.margins.right,
          lineGap: 1,
        });

      const pages = doc.bufferedPageRange();
      for (let page = pages.start; page < pages.start + pages.count; page += 1) {
        doc.switchToPage(page);
        doc.fillColor('#718096').font('Helvetica').fontSize(7)
          .text(`CYRUS Security Center · Page ${page + 1} of ${pages.count}`, 48,
            doc.page.height - 34, {
              width: doc.page.width - 96,
              align: 'right',
            });
      }
      doc.end();
    } catch (error) {
      reject(error);
    }
  });
}

function securityReportDownload(scanner) {
  const reportType = SECURITY_REPORTS[scanner];
  return asyncHandler(async (req, res) => {
    if (!/^[0-9a-f-]{36}$/i.test(req.params.jobId)) {
      return res.status(400).json({ error: 'Invalid scan identifier.' });
    }
    const result = await scannerCenterRequest(
      `/scans/${encodeURIComponent(req.params.jobId)}/reports/${scanner}`,
      {},
      Number(process.env.SCAN_CENTER_REPORT_TIMEOUT_MS || 60000),
    );
    const pdf = await createScannerReportPdf(result, reportType);
    res.setHeader('Content-Type', 'application/pdf');
    res.setHeader('Content-Disposition', `attachment; filename="${reportType.filename}"`);
    res.setHeader('Cache-Control', 'private, no-store');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.send(pdf);
  });
}

// CYRUS_SEARCH_IMPL_START
async function searchEmails(userId, query) {
  const stop = dbQueryDuration.startTimer({ operation: 'search' });
  try {
    const { rows } = await pool.query(
      `SELECT id, folder, from_name, from_email, to_email, subject, body, is_read, created_at
         FROM emails
        WHERE user_id = $1
          AND (subject ILIKE $2 OR body ILIKE $2)
        ORDER BY created_at DESC
        LIMIT 50`,
      [userId, `%${query}%`]
    );
    return rows;
  } finally {
    stop();
  }
}
// CYRUS_SEARCH_IMPL_END

async function prometheusQuery(expression) {
  const url = new URL('/api/v1/query', PROMETHEUS_URL);
  url.searchParams.set('query', expression);
  const response = await fetch(url, {
    signal: AbortSignal.timeout(Number(process.env.PROMETHEUS_TIMEOUT_MS || 2500)),
  });
  if (!response.ok) {
    throw new Error(`Prometheus returned HTTP ${response.status}`);
  }
  const payload = await response.json();
  if (payload.status !== 'success') {
    throw new Error(payload.error || 'Prometheus query failed');
  }
  return payload.data.result;
}

async function safePrometheusQuery(expression) {
  try {
    return { ok: true, result: await prometheusQuery(expression) };
  } catch (error) {
    logger.warn({ err: error, query: expression }, 'Prometheus query failed');
    return { ok: false, result: [] };
  }
}

async function safeWarHornAlerts() {
  try {
    const response = await fetch(new URL('/alerts', WAR_HORN_URL), {
      headers: { 'X-Cyrus-War-Horn-Token': WAR_HORN_STATUS_TOKEN },
      signal: AbortSignal.timeout(Number(process.env.WAR_HORN_TIMEOUT_MS || 2500)),
    });
    if (!response.ok) {
      throw new Error(`War Horn returned HTTP ${response.status}`);
    }
    const payload = await response.json();
    if (payload.status !== 'ok' || typeof payload.known !== 'boolean'
        || !Array.isArray(payload.alerts) || !Array.isArray(payload.events)) {
      throw new Error('War Horn returned an invalid alert state');
    }
    return { ok: true, known: payload.known, alerts: payload.alerts, events: payload.events };
  } catch (error) {
    logger.warn({ err: error }, 'War Horn alert state query failed');
    return { ok: false, known: false, alerts: [] };
  }
}

function numericValue(rows) {
  if (!Array.isArray(rows) || rows.length === 0) return null;
  const value = Number(rows[0].value?.[1]);
  return Number.isFinite(value) ? value : null;
}

app.get('/health', asyncHandler(async (req, res) => {
  let database = 'up';
  try {
    await pool.query('SELECT 1');
  } catch (error) {
    database = 'down';
  }
  const healthy = database === 'up';
  res.status(healthy ? 200 : 503).json({
    status: healthy ? 'ok' : 'degraded',
    service: 'citadel-webmail',
    warrior: 'The Citadel (Cyrus Mail)',
    database,
    uptime_seconds: Math.round(process.uptime()),
    timestamp: new Date().toISOString(),
  });
}));

app.get('/metrics', asyncHandler(async (req, res) => {
  res.setHeader('Content-Type', register.contentType);
  res.end(await register.metrics());
}));

app.post('/api/auth/login', loginRateLimit, asyncHandler(async (req, res) => {
  const { email, password } = req.body || {};
  if (typeof email !== 'string' || typeof password !== 'string') {
    return res.status(400).json({ error: 'Email and password are required.' });
  }

  const user = await withDbTimer('login_lookup', findUserByEmail)(email.trim());
  const valid = user ? await bcrypt.compare(password, user.password_hash) : false;

  if (!valid) {
    authFailures.inc();
    logger.warn({ email, ip: req.ip, warrior: 'The Iron Gate' }, 'Login denied');
    return res.status(401).json({ error: 'The Iron Gate rejects these credentials.' });
  }

  markSpan(req, 'login', user.email);
  const token = jwt.sign(
    { sub: String(user.id), email: user.email, name: user.name, role: user.role },
    JWT_SECRET,
    { expiresIn: JWT_TTL, issuer: 'cyrus-citadel' }
  );

  logger.info({ email: user.email, warrior: 'The Citadel (Cyrus Mail)' }, 'Warrior entered the Citadel');
  return res.json({
    token,
    user: { id: user.id, email: user.email, name: user.name, role: user.role },
  });
}));

app.get('/api/auth/me', requireAuth, asyncHandler(async (req, res) => {
  const user = await withDbTimer('identity_lookup', findUserByEmail)(req.user.email);
  if (!user) {
    return res.status(401).json({ error: 'This warrior account no longer exists.' });
  }
  req.user.role = user.role || 'user';
  markSpan(req, 'identity');
  return res.json({
    user: { id: user.id, email: user.email, name: user.name, role: req.user.role },
  });
}));

app.get('/api/stats', requireAuth, asyncHandler(async (req, res) => {
  const counts = await withDbTimer('stats', countEmails)(req.user.id);
  const inbox = counts.find((row) => row.folder === 'inbox') || { count: 0, unread: 0 };
  const sent = counts.find((row) => row.folder === 'sent') || { count: 0, unread: 0 };
  res.json({
    inbox: { total: inbox.count, unread: inbox.unread },
    sent: { total: sent.count },
  });
}));

app.get('/api/emails', requireAuth, asyncHandler(async (req, res) => {
  const q = typeof req.query.q === 'string' ? req.query.q.trim() : '';
  const folder = req.query.folder === 'sent' ? 'sent' : 'inbox';

  let emails;
  if (q.length > 0) {
    searchRequests.inc();
    markSpan(req, 'search_archives');
    emails = await searchEmails(req.user.id, q);
  } else {
    emails = await withDbTimer('list_emails', listEmails)(req.user.id, folder);
  }

  res.json({ folder, query: q, count: emails.length, emails });
}));

app.get('/api/emails/:id', requireAuth, asyncHandler(async (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id <= 0) {
    return res.status(400).json({ error: 'Invalid dispatch identifier.' });
  }

  const email = await withDbTimer('get_email', getEmail)(req.user.id, id);
  if (!email) {
    return res.status(404).json({ error: 'Dispatch not found in the archives.' });
  }

  if (!email.is_read) {
    await withDbTimer('mark_read', markEmailRead)(req.user.id, id);
    email.is_read = true;
  }

  markSpan(req, 'read_dispatch');
  return res.json({ email });
}));

app.post('/api/security/scans', requireAuth, requireSecurityAdmin, asyncHandler(async (req, res) => {
  const allowedScanners = new Set(['sast', 'sca', 'secrets', 'dast']);
  const scanners = req.body?.scanners;
  if (!Array.isArray(scanners) || scanners.length === 0
      || scanners.some((scanner) => typeof scanner !== 'string' || !allowedScanners.has(scanner))) {
    return res.status(400).json({ error: 'Select one or more valid security scanners.' });
  }
  const result = await scannerCenterRequest('/scans', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ scanners: [...new Set(scanners)] }),
  });
  return res.status(202).json(result);
}));

app.get('/api/security/scans/latest', requireAuth, requireSecurityAdmin, asyncHandler(async (req, res) => {
  const result = await scannerCenterRequest('/scans/latest');
  res.json(result);
}));

app.get('/api/security/scans/:jobId', requireAuth, requireSecurityAdmin, asyncHandler(async (req, res) => {
  if (!/^[0-9a-f-]{36}$/i.test(req.params.jobId)) {
    return res.status(400).json({ error: 'Invalid scan identifier.' });
  }
  const result = await scannerCenterRequest(`/scans/${encodeURIComponent(req.params.jobId)}`);
  res.json(result);
}));

app.get('/api/security/scans/:jobId/reports/sast', requireAuth, requireSecurityAdmin, securityReportDownload('sast'));
app.get('/api/security/scans/:jobId/reports/dast', requireAuth, requireSecurityAdmin, securityReportDownload('dast'));
app.get('/api/security/scans/:jobId/reports/secrets', requireAuth, requireSecurityAdmin, securityReportDownload('secrets'));
app.get('/api/security/scans/:jobId/reports/sca', requireAuth, requireSecurityAdmin, securityReportDownload('sca'));

app.get('/api/security/incidents', requireAuth, requireSecurityAdmin, asyncHandler(async (req, res) => {
  const [scanState, warHorn] = await Promise.all([
    scannerCenterRequest('/scans/latest'),
    safeWarHornAlerts(),
  ]);
  const job = scanState.job || null;
  const summary = job?.summary;
  const incidents = [];

  for (const [index, alert] of (warHorn.events || []).entries()) {
    incidents.push({
      id: `war-horn-${index}-${alert.name || 'alert'}`,
      source: 'War Horn',
      severity: String(alert.severity || 'unknown').toUpperCase(),
      title: alert.name || 'Grafana alert',
      detail: alert.summary || 'Active Grafana alert.',
      location: 'Live monitoring',
      occurredAt: alert.received_at || alert.active_since || null,
      status: String(alert.status || 'firing').toUpperCase(),
    });
  }
  for (const [index, finding] of (summary?.details || []).entries()) {
    incidents.push({
      id: `scan-${job.id}-${index}`,
      source: String(finding.scanner || 'scanner').toUpperCase(),
      severity: String(finding.severity || 'unknown').toUpperCase(),
      title: finding.title || 'Security finding',
      detail: finding.rule || finding.message || 'Review the scanner report.',
      location: finding.file || finding.url || finding.target || 'No location provided',
      occurredAt: summary.generated_at || job.finished_at,
      status: 'OPEN',
    });
  }
  const severityOrder = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, UNKNOWN: 4 };
  incidents.sort((left, right) => (severityOrder[left.severity] ?? 4) - (severityOrder[right.severity] ?? 4));
  res.json({
    incidents: incidents.slice(0, 100),
    scanStatus: job?.status || 'not_run',
    alertStateKnown: warHorn.known,
    alertStateAvailable: warHorn.ok,
  });
}));

app.post('/api/emails', requireAuth, asyncHandler(async (req, res) => {
  const to = typeof req.body?.to === 'string' ? req.body.to.trim() : '';
  const subject = typeof req.body?.subject === 'string' ? req.body.subject.trim() : '';
  const body = typeof req.body?.body === 'string' ? req.body.body.trim() : '';

  if (!to || !subject || !body) {
    return res.status(400).json({ error: 'Recipient, subject, and dispatch body are required.' });
  }
  if (to.length > 320 || subject.length > 200 || body.length > 20000) {
    return res.status(400).json({ error: 'The dispatch exceeds the Citadel limits.' });
  }

  const email = await withDbTimer('create_email', createEmail)(req.user.id, {
    fromName: req.user.name,
    fromEmail: req.user.email,
    toEmail: to,
    subject,
    body,
  });

  try {
    await transporter.sendMail({
      from: `"${req.user.name}" <${req.user.email}>`,
      to,
      subject: `[Citadel] ${subject}`,
      text: body,
      headers: { 'X-CYRUS-Warrior': 'The Citadel (Cyrus Mail)' },
    });
    emailsSent.inc();
  } catch (error) {
    logger.warn({ err: error }, 'Mailpit delivery failed; dispatch retained in the archive');
  }

  markSpan(req, 'send_dispatch');
  logger.info({ email_id: email.id, warrior: 'The Citadel (Cyrus Mail)' }, 'Dispatch sent');
  return res.status(201).json({ email });
}));

app.delete('/api/emails/:id', requireAuth, asyncHandler(async (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id <= 0) {
    return res.status(400).json({ error: 'Invalid dispatch identifier.' });
  }

  const deleted = await withDbTimer('delete_email', deleteEmail)(req.user.id, id);
  if (!deleted) {
    return res.status(404).json({ error: 'Dispatch not found in the archives.' });
  }
  markSpan(req, 'delete_dispatch');
  return res.status(204).end();
}));

app.get('/api/defense/status', requireAuth, requireSecurityAdmin, asyncHandler(async (req, res) => {
  const [gate, findings, score, lastRun, scannerStatusMetrics, warHorn, latency] = await Promise.all([
    safePrometheusQuery('cyrus_security_gate_status{gate="iron"}'),
    safePrometheusQuery('sum by (scanner, severity) (cyrus_security_findings)'),
    safePrometheusQuery('cyrus_security_score'),
    safePrometheusQuery('cyrus_security_last_run_timestamp_seconds'),
    safePrometheusQuery('cyrus_security_scanner_status'),
    safeWarHornAlerts(),
    safePrometheusQuery('histogram_quantile(0.95, sum(rate(cyrus_http_request_duration_seconds_bucket[5m])) by (le))'),
  ]);

  const degraded = [gate, findings, score, lastRun, scannerStatusMetrics, latency].some((item) => !item.ok)
    || !warHorn.ok;

  const gateValue = numericValue(gate.result);
  let gateState = 'AWAITING SCAN';
  if (gateValue === 1) gateState = 'FORTRESS SECURE';
  if (gateValue === 0) gateState = 'GATE BREACHED';

  const severity = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, UNKNOWN: 0 };
  const scanners = {};
  const scannerStatus = {};
  let totalFindings = 0;

  for (const row of findings.result) {
    const scanner = row.metric?.scanner || 'unknown';
    const level = String(row.metric?.severity || 'UNKNOWN').toUpperCase();
    const count = Number(row.value?.[1] || 0);
    if (!Number.isFinite(count)) continue;
    totalFindings += count;
    severity[level] = (severity[level] || 0) + count;
    scanners[scanner] = (scanners[scanner] || 0) + count;
  }

  for (const row of scannerStatusMetrics.result) {
    const scanner = row.metric?.scanner;
    if (!scanner) continue;
    scannerStatus[scanner] = Number(row.value?.[1]) === 1;
  }

  const lastScanEpoch = numericValue(lastRun.result);
  const scanReported = lastScanEpoch !== null;
  const highAndCritical = scanReported ? severity.HIGH + severity.CRITICAL : null;
  let threatLevel = scanReported ? 'LOW' : 'UNKNOWN';
  if (gateValue === 0 || highAndCritical > 10) threatLevel = 'SEVERE';
  else if (highAndCritical > 3) threatLevel = 'HIGH';
  else if (highAndCritical > 0) threatLevel = 'ELEVATED';

  const rawScore = numericValue(score.result);
  const securityScore = rawScore === null ? null : Math.max(0, Math.min(100, Math.round(rawScore)));
  const latencyP95 = numericValue(latency.result);
  const alerts = warHorn.alerts.map((alert) => {
    const level = alert.severity ? ` (${String(alert.severity).toUpperCase()})` : '';
    return `${alert.name || 'War Horn alert'}${level}`;
  });
  const firingAlerts = warHorn.known ? alerts.length : null;

  markSpan(req, 'defense_status');
  res.json({
    unified: true,
    degraded,
    warrior: 'The Watchtower (Observability & Unified Command)',
    gateWarrior: 'The Iron Gate (Automated Blocking Policy)',
    gate: gateState,
    gateValue,
    threatLevel,
    securityScore,
    totalFindings: scanReported ? totalFindings : null,
    highAndCritical,
    severity: scanReported ? severity : null,
    scanners,
    scannerStatus,
    scannerStatusAvailable: scannerStatusMetrics.ok,
    lastScan: scanReported ? new Date(lastScanEpoch * 1000).toISOString() : null,
    alertStateKnown: warHorn.known,
    alertStateAvailable: warHorn.ok,
    firingAlerts,
    alerts,
    latencyP95Ms: latencyP95 === null ? null : Math.round(latencyP95 * 1000),
    links: {
      grafana: GRAFANA_URL,
      mailpit: MAILPIT_URL,
      prometheus: process.env.PROMETHEUS_PUBLIC_URL || 'http://localhost:9090',
    },
    timestamp: new Date().toISOString(),
  });
}));

app.use('/api', (req, res) => {
  res.status(404).json({ error: 'No such path in the Citadel.' });
});

const publicDir = path.join(__dirname, '..', 'public');
app.use(express.static(publicDir, {
  etag: true,
  maxAge: process.env.NODE_ENV === 'production' ? '1h' : 0,
  setHeaders: (res, filePath) => {
    if (path.basename(filePath) === 'index.html') {
      res.setHeader('Cache-Control', 'no-cache');
    }
  },
}));

app.get('/{*splat}', (req, res) => {
  res.setHeader('Cache-Control', 'no-cache');
  res.sendFile(path.join(publicDir, 'index.html'));
});

app.use((err, req, res, next) => {
  logger.error({ err, path: req.path }, 'Unhandled Citadel error');
  if (res.headersSent) return next(err);
  const status = Number.isInteger(err.statusCode) && err.statusCode >= 400 && err.statusCode < 600
    ? err.statusCode
    : 500;
  return res.status(status).json({
    error: status === 500 ? 'The Citadel sustained an internal wound.' : err.message,
  });
});

let server;
let shuttingDown = false;

async function start() {
  await initDb();
  server = app.listen(PORT, '0.0.0.0', () => {
    logger.info({
      port: PORT,
      warrior: 'The Citadel (Cyrus Mail)',
      otel: process.env.OTEL_EXPORTER_OTLP_TRACES_ENDPOINT || 'http://tempo:4318/v1/traces',
    }, 'The Citadel stands watch');
  });
}

async function shutdown(signal) {
  if (shuttingDown) return;
  shuttingDown = true;
  logger.info({ signal }, 'The Citadel is closing its gates');
  const force = setTimeout(() => process.exit(1), 10000);
  force.unref();

  if (server) {
    await new Promise((resolve) => server.close(resolve));
  }
  await pool.end().catch(() => {});
  await shutdownTelemetry();
  clearTimeout(force);
  process.exit(0);
}

process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT', () => shutdown('SIGINT'));
process.on('unhandledRejection', (reason) => {
  logger.error({ err: reason }, 'Unhandled rejection in the Citadel');
});

start().catch((error) => {
  logger.fatal({ err: error }, 'The Citadel failed to rise');
  process.exit(1);
});
