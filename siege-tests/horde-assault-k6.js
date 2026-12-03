import http from 'k6/http';
import { check, sleep } from 'k6';

const BASE_URL = (__ENV.BASE_URL || 'http://citadel-webmail:3000').replace(/\/+$/, '');
const EMAIL = __ENV.CYRUS_EMAIL || 'commander@cyrus.local';
const PASSWORD = __ENV.CYRUS_PASSWORD || 'DefendTheRealm!';
const SUMMARY_PATH = __ENV.K6_SUMMARY_PATH || 'reports/k6-summary.json';

export const options = {
  scenarios: {
    horde_assault: {
      executor: 'ramping-vus',
      startVUs: 1,
      gracefulRampDown: '5s',
      stages: [
        { duration: '10s', target: 5 },
        { duration: '20s', target: 10 },
        { duration: '5s', target: 0 },
      ],
    },
  },
  thresholds: {
    'http_req_duration{scenario:horde_assault}': ['p(95)<500'],
    'http_req_failed{scenario:horde_assault}': ['rate<0.01'],
    checks: ['rate>0.95'],
  },
  summaryTrendStats: ['avg', 'min', 'med', 'p(90)', 'p(95)', 'p(99)', 'max'],
  tags: {
    testid: 'horde-assault',
    warrior: 'Horde Assault (k6)',
  },
};

function jsonOrNull(response, key) {
  if (!response || response.status < 200 || response.status >= 300) return null;
  try {
    return response.json(key);
  } catch (error) {
    return null;
  }
}

export function setup() {
  const response = http.post(
    `${BASE_URL}/api/auth/login`,
    JSON.stringify({ email: EMAIL, password: PASSWORD }),
    {
      headers: { 'Content-Type': 'application/json' },
      tags: { name: 'login', warrior: 'Horde Assault (k6)' },
    }
  );

  const loggedIn = check(response, {
    'login succeeded': (res) => res.status === 200 && Boolean(jsonOrNull(res, 'token')),
  });

  if (!loggedIn) {
    console.error(`Horde Assault could not enter the Citadel: HTTP ${response.status}`);
    return { token: null };
  }

  return { token: jsonOrNull(response, 'token') };
}

export default function (data) {
  if (!data.token) {
    sleep(1);
    return;
  }

  const params = {
    headers: { Authorization: `Bearer ${data.token}` },
    tags: { warrior: 'Horde Assault (k6)' },
  };

  const inbox = http.get(`${BASE_URL}/api/emails?folder=inbox`, {
    ...params,
    tags: { ...params.tags, name: 'read_inbox' },
  });
  check(inbox, {
    'inbox is readable': (res) => res.status === 200,
  });

  const emails = jsonOrNull(inbox, 'emails') || [];
  if (emails.length > 0) {
    const dispatch = emails[__ITER % emails.length];
    const read = http.get(`${BASE_URL}/api/emails/${dispatch.id}`, {
      ...params,
      tags: { ...params.tags, name: 'read_dispatch' },
    });
    check(read, {
      'dispatch is readable': (res) => res.status === 200,
    });
  }

  const search = http.get(`${BASE_URL}/api/emails?q=gate`, {
    ...params,
    tags: { ...params.tags, name: 'scout_archives' },
  });
  check(search, {
    'archives are searchable': (res) => res.status === 200,
  });

  if (__ITER % 5 === 0) {
    const dispatch = http.post(
      `${BASE_URL}/api/emails`,
      JSON.stringify({
        to: 'scout@cyrus.local',
        subject: `Horde dispatch ${__VU}-${__ITER}`,
        body: 'The horde tests the eastern gate. Hold the line and report to The Watchtower.',
      }),
      {
        ...params,
        headers: {
          ...params.headers,
          'Content-Type': 'application/json',
        },
        tags: { ...params.tags, name: 'send_dispatch' },
      }
    );
    check(dispatch, {
      'dispatch is sent': (res) => res.status === 201,
    });
  }

  sleep(1);
}

export function handleSummary(data) {
  const duration = data.metrics.http_req_duration?.values || {};
  const failed = data.metrics.http_req_failed?.values || {};
  const checks = data.metrics.checks?.values || {};
  const iterations = data.metrics.iterations?.values || {};

  const summary = [
    '',
    '==============================================================',
    'CYRUS - HORDE ASSAULT (k6 LOAD & STRESS)',
    '==============================================================',
    `Requests:       ${data.metrics.http_reqs?.values?.count ?? 0}`,
    `Iterations:     ${iterations.count ?? 0}`,
    `p95 latency:    ${(duration['p(95)'] ?? 0).toFixed(1)} ms`,
    `p99 latency:    ${(duration['p(99)'] ?? 0).toFixed(1)} ms`,
    `Failed rate:    ${((failed.rate ?? 0) * 100).toFixed(2)}%`,
    `Check pass:     ${((checks.rate ?? 0) * 100).toFixed(2)}%`,
    'Metrics flow to The Watchtower through Prometheus remote write.',
    '==============================================================',
    '',
  ].join('\n');

  const output = { stdout: summary };
  output[SUMMARY_PATH] = JSON.stringify(data, null, 2);
  return output;
}
