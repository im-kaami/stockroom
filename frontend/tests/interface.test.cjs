'use strict';
// Drives the real index.html/app.js (in LinkeDOM). Two groups of tests:
//
//  1. "stubbed service" tests answer /api/* with in-process fixtures. They touch no network and
//     need no environment. They cover the sign-in screen, CSRF header, roles, 401/403/429 handling.
//  2. "disposable stack" tests drive the page against the real API of the DISPOSABLE test stack
//     created by scripts/Test-Application.ps1. Required environment, no defaults:
//       TEST_ORIGIN               http://127.0.0.1:<ephemeral published frontend port of the test project>
//       TEST_PROJECT_NAME         inventory-test-<10 hex>
//       TEST_DB_MARKER            disposable-test:<TEST_PROJECT_NAME>
//       TEST_OPERATOR_USERNAME    } a disposable account with role 'operator' (created by the runner in
//       TEST_OPERATOR_PASSWORD    } the disposable database, for example with scripts/Manage-Users.ps1)
//       TEST_VIEWER_USERNAME      } a disposable account with role 'viewer'
//       TEST_VIEWER_PASSWORD      }
//     The credentials are never printed and never have defaults. Before any request the test proves,
//     with the Docker CLI, that the origin's port is the published port of that project's frontend
//     container and that its database carries the marker comment. Any failure prints/throws
//     "REFUSED: ..." and nothing is written.
//
// The test stack's backend only accepts the fixed browser Origin http://127.0.0.1:3190 (compose.test.yaml,
// AUTH_ALLOWED_ORIGINS) while the test reaches the frontend on TEST_ORIGIN, an ephemeral port. A real
// browser would send its own origin, so the test sends the fixed AUTH_ORIGIN as the Origin header on
// every request to the disposable stack, and keeps cookies in a small in-memory jar (Node's fetch has none).
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { parseHTML } = require('linkedom');

const root = path.join(__dirname, '..');
const AUTH_ORIGIN = 'http://127.0.0.1:3190';
const LIVE_PORTS = new Set(['3100', '8100']);
const DISPOSABLE_LABEL = 'com.cloud-inventory.test-disposable';
const pause = ms => new Promise(resolve => setTimeout(resolve, ms));
async function until(check, description) {
  const deadline = Date.now() + 10000;
  while (Date.now() < deadline) {
    if (check()) return;
    await pause(20);
  }
  throw new Error('Timed out: ' + description);
}

function refuse(reason) {
  console.error('REFUSED: ' + reason);
  throw new Error('REFUSED: ' + reason);
}
function docker(args) {
  return execFileSync('docker', args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
}

// Returns the validated origin (no trailing slash). Performs read-only Docker queries only.
function requireDisposableStack() {
  const project = process.env.TEST_PROJECT_NAME || '';
  if (!/^inventory-test-[0-9a-f]{10}$/.test(project)) refuse('TEST_PROJECT_NAME must look like inventory-test-<10 hex characters>');
  const marker = 'disposable-test:' + project;
  if (process.env.TEST_DB_MARKER !== marker) refuse('TEST_DB_MARKER does not match the project name');
  if (!process.env.TEST_ORIGIN) refuse('TEST_ORIGIN is not set; there is no default target');
  let url;
  try { url = new URL(process.env.TEST_ORIGIN); } catch { refuse('TEST_ORIGIN is not a valid URL'); }
  if (url.protocol !== 'http:' || url.hostname !== '127.0.0.1' || !url.port || url.username || url.password ||
      url.pathname !== '/' || url.search || url.hash) {
    refuse('TEST_ORIGIN must be exactly http://127.0.0.1:<port>');
  }
  if (LIVE_PORTS.has(url.port)) refuse(`TEST_ORIGIN port ${url.port} belongs to the live stack`);
  if (url.origin === AUTH_ORIGIN) refuse('TEST_ORIGIN must be the ephemeral published port, not the fixed AUTH origin');
  try {
    const find = service => docker(['ps', '-q', '--no-trunc',
      '--filter', `label=com.docker.compose.project=${project}`,
      '--filter', `label=com.docker.compose.service=${service}`]).split('\n').filter(Boolean);
    const frontends = find('frontend'), databases = find('db');
    if (frontends.length !== 1 || databases.length !== 1) refuse(`project ${project} must have exactly one running frontend and db container`);
    for (const id of [frontends[0], databases[0]]) {
      const labels = docker(['inspect', '-f', `{{index .Config.Labels "${DISPOSABLE_LABEL}"}}`, id]);
      if (labels !== 'true') refuse(`container ${id.slice(0, 12)} is not labelled ${DISPOSABLE_LABEL}=true`);
    }
    const published = docker(['port', frontends[0], '80/tcp']).split('\n').map(line => line.trim());
    if (!published.includes('127.0.0.1:' + url.port)) refuse(`${url.origin} is not the loopback port published by ${project}'s frontend (${published.join(', ')})`);
    const comment = docker(['exec', databases[0], 'psql', '-U', 'inventory_admin', '-d', 'inventory', '-X', '-A', '-t', '-c',
      "SELECT shobj_description(oid, 'pg_database') FROM pg_database WHERE datname = current_database()"]);
    if (comment !== marker) refuse(`the database is not marked '${marker}' (found '${comment}')`);
  } catch (error) {
    if (String(error.message).startsWith('REFUSED:')) throw error;
    refuse('cannot verify the disposable stack with Docker: ' + String(error.message).split('\n')[0]);
  }
  return url.origin;
}

// Disposable accounts supplied by the runner. Values are only ever used, never logged.
function requireAccounts() {
  for (const name of ['TEST_OPERATOR_USERNAME', 'TEST_OPERATOR_PASSWORD', 'TEST_VIEWER_USERNAME', 'TEST_VIEWER_PASSWORD']) {
    if (!process.env[name]) refuse(`${name} is not set; the runner must create disposable operator and viewer accounts`);
  }
  const operator = { username: process.env.TEST_OPERATOR_USERNAME, password: process.env.TEST_OPERATOR_PASSWORD };
  const viewer = { username: process.env.TEST_VIEWER_USERNAME, password: process.env.TEST_VIEWER_PASSWORD };
  if (operator.username.toLowerCase() === viewer.username.toLowerCase()) refuse('operator and viewer accounts must be different users');
  return { operator, viewer };
}
function disposableTarget() {
  const origin = requireDisposableStack();
  const accounts = requireAccounts();
  console.log('guard ok: origin ' + origin + ' belongs to the marked disposable stack');
  return { origin, ...accounts };
}

// ---- Cookie jar and signed-in HTTP client for the disposable stack -----------------------------------
class CookieJar {
  constructor() { this.cookies = new Map(); }
  store(response) {
    for (const line of response.headers.getSetCookie()) {
      const [pair, ...attributes] = line.split(';').map(part => part.trim());
      const equals = pair.indexOf('=');
      if (equals < 1) continue;
      const name = pair.slice(0, equals), cookieValue = pair.slice(equals + 1);
      const maxAge = attributes.find(attribute => /^max-age=/i.test(attribute));
      if (cookieValue === '' || (maxAge && Number(maxAge.split('=')[1]) <= 0)) this.cookies.delete(name);
      else this.cookies.set(name, cookieValue);
    }
  }
  header() { return [...this.cookies].map(([name, cookieValue]) => `${name}=${cookieValue}`).join('; '); }
}
// fetch against the disposable stack: same-origin style relative URLs, fixed Origin header, cookie jar.
function sessionFetch(origin, jar) {
  return async (url, options = {}) => {
    const headers = { ...(options.headers || {}), Origin: AUTH_ORIGIN };
    const cookie = jar.header();
    if (cookie) headers.Cookie = cookie;
    const response = await fetch(origin + url, { ...options, headers, redirect: 'manual' });
    jar.store(response);
    return response;
  };
}
async function signedInClient(origin, account, expectedRole) {
  const jar = new CookieJar(), send = sessionFetch(origin, jar);
  const login = await send('/api/session', { method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: account.username, password: account.password }) });
  assert.equal(login.status, 200, `the disposable ${expectedRole} account could not sign in (status ${login.status})`);
  const cookieLine = login.headers.getSetCookie().join('\n');
  assert.match(cookieLine, /HttpOnly/i, 'the session cookie must be HttpOnly');
  assert.match(cookieLine, /SameSite=Strict/i, 'the session cookie must be SameSite=Strict');
  const session = await login.json();
  assert.equal(session.user.role, expectedRole, `TEST_${expectedRole.toUpperCase()}_* must be a ${expectedRole} account`);
  assert.ok(session.csrf_token, 'sign-in returns a CSRF token');
  return {
    jar, session,
    async call(method, urlPath, body) {
      const headers = { 'Content-Type': 'application/json' };
      if (method !== 'GET') headers['X-CSRF-Token'] = session.csrf_token;
      const response = await send(urlPath, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
      return { status: response.status, body: response.status === 204 ? null : await response.json() };
    }
  };
}

// ---- The page under test ------------------------------------------------------------------------------
const html = fs.readFileSync(path.join(root, 'index.html'), 'utf8');
const script = fs.readFileSync(path.join(root, 'app.js'), 'utf8');
function loadPage(pageFetch, options = {}) {
  const { document, window } = parseHTML(html);
  const $ = id => document.getElementById(id);
  // LinkeDOM supplies the DOM, not a browser's form implementation.
  // Supply form serialization/reset, tabIndex reflection, and select.value without stubbing application logic.
  Object.defineProperty(window.Element.prototype, 'tabIndex', {
    get() { const val = this.getAttribute('tabindex'); return val == null ? -1 : Number(val); },
    set(val) { this.setAttribute('tabindex', String(val)); },
    configurable: true
  });
  for (const select of document.querySelectorAll('select')) {
    Object.defineProperty(select, 'value', {
      get() { return this.querySelector('option[selected]')?.getAttribute('value') || this.querySelector('option').getAttribute('value'); },
      set(selectValue) { this.querySelectorAll('option').forEach(option => {
        if (option.getAttribute('value') === String(selectValue)) option.setAttribute('selected', '');
        else option.removeAttribute('selected');
      }); }
    });
  }
  for (const form of document.querySelectorAll('form')) {
    const original = [...form.querySelectorAll('input[name],select[name]')].map(field => [field, field.value]);
    form.elements = { namedItem: name => form.querySelector(`[name="${name}"]`) };
    form.reset = () => original.forEach(([field, initial]) => { field.value = initial; });
  }
  class FormValues {
    constructor(form) { this.form = form; }
    get(name) { return this.form.elements.namedItem(name).value; }
  }
  const globals = { document, FormData: FormValues, URLSearchParams, URL, setTimeout, clearTimeout, console, fetch: pageFetch };
  if (options.location) globals.location = options.location;
  if (options.history) globals.history = options.history;
  const context = vm.createContext(globals);
  vm.runInContext(script, context);
  const click = element => element.dispatchEvent(new window.Event('click', { bubbles: true }));
  const submit = form => form.dispatchEvent(new window.Event('submit', { bubbles: true, cancelable: true }));
  const value = (formId, name, newValue) => { $(formId).elements.namedItem(name).value = newValue; };
  const key = (element, name) => {
    const event = new window.Event('keydown', { bubbles: true, cancelable: true }); event.key = name; element.dispatchEvent(event);
  };
  const signIn = (username, password) => {
    $('signin-username').value = username; $('signin-password').value = password; submit($('signin-form'));
  };
  const inventoryLoaded = () => $('notice').textContent.startsWith('Showing') || $('notice').textContent === 'No matching items.';
  // Runs a snippet inside the page's own script context, to reach its top-level helpers.
  const evaluate = code => vm.runInContext(code, context);
  return { document, window, $, click, submit, value, key, signIn, inventoryLoaded, evaluate };
}

// ---- Stubbed service ----------------------------------------------------------------------------------
const json = (status, body, headers = {}) => new Response(status === 204 ? null : JSON.stringify(body),
  { status, headers: { 'Content-Type': 'application/json', ...headers } });
const OPERATOR = { id: 1, username: 'stub.operator', display_name: 'Olive Operator', role: 'operator', can_manage_accounts: false, email: null, email_verified: false };
const VIEWER = { id: 2, username: 'stub.viewer', display_name: 'Victor Viewer', role: 'viewer', can_manage_accounts: false, email: null, email_verified: false };
const ADMIN = { id: 3, username: 'stub.admin', display_name: 'Ada Admin', role: 'operator', can_manage_accounts: true, email: 'admin@example.com', email_verified: true };
const STUB_PASSWORD = 'stub-password-value';
const STUB_ITEM = { id: 7, sku: 'STUB-1', name: 'Stub item', quantity: 4, minimum_stock: 2, unit_cost: '3.00', cost_currency: 'USD', fx_snapshot: null, archived: false, created_at: '2026-01-01T00:00:00Z' };
const STUB_MOVEMENTS = [
  { id: 2, item_id: 7, change: 2, reason: 'Delivery by a person', created_at: '2026-02-01T10:00:00Z', actor: { id: 1, username: 'stub.operator' } },
  { id: 1, item_id: 7, change: 4, reason: 'Opening stock', created_at: '2026-01-01T00:00:00Z', actor: null }
];
function stubbedPage(options = {}) {
  const state = {
    user: options.user !== undefined ? options.user : null,
    csrf: options.user ? 'csrf-for-' + options.user.username : null,
    override: options.override || null,
    calls: [],
    oidc: options.oidc || { enabled: false },
    authConfig: options.authConfig || { mail_enabled: false, password_reset_enabled: false }
  };
  const accounts = { [OPERATOR.username]: OPERATOR, [VIEWER.username]: VIEWER, [ADMIN.username]: ADMIN };
  const handle = call => {
    const { url, method } = call;
    if (url === '/api/auth/oidc/config' && method === 'GET') {
      return json(200, state.oidc);
    }
    if (url === '/api/auth/config' && method === 'GET') {
      return json(200, state.authConfig);
    }
    if (url.startsWith('/api/auth/invites/') || url.startsWith('/api/auth/password-reset/') || url.startsWith('/api/auth/email/')) {
      const overridden = state.override?.(call);
      if (overridden) return overridden;
      return json(404, { detail: 'Not found' });
    }
    if (url === '/api/session') {
      if (method === 'GET') return state.user ? json(200, { user: state.user, csrf_token: state.csrf }) : json(401, { detail: 'Sign in required' });
      if (method === 'POST') {
        if (call.body.password === 'locked-out') return json(429, { detail: 'Too many sign-in attempts. Try again later.' }, { 'Retry-After': '1' });
        const account = accounts[call.body.username];
        if (!account || call.body.password !== STUB_PASSWORD) return json(401, { detail: 'Invalid username or password' });
        state.user = account; state.csrf = 'csrf-for-' + account.username;
        return json(200, { user: account, csrf_token: state.csrf });
      }
      if (method === 'DELETE') {
        if (state.user && call.headers['X-CSRF-Token'] !== state.csrf) return json(403, { detail: 'Missing or invalid CSRF token' });
        state.user = null; return json(204);
      }
    }
    if (!state.user) return json(401, { detail: 'Sign in required' });
    if (method !== 'GET' && call.headers['X-CSRF-Token'] !== state.csrf) return json(403, { detail: 'Missing or invalid CSRF token' });
    if (url.startsWith('/api/account/')) {
      const overridden = state.override?.(call);
      if (overridden) return overridden;
      return json(404, { detail: 'Not found' });
    }
    if (url.startsWith('/api/admin/')) {
      if (!state.user.can_manage_accounts) return json(403, { detail: 'This action needs account management permission' });
      const overridden = state.override?.(call);
      if (overridden) return overridden;
      return json(404, { detail: 'Not found' });
    }
    if (method !== 'GET' && state.user.role !== 'operator') return json(403, { detail: 'This action needs the operator role' });
    const overridden = state.override?.(call);
    if (overridden) return overridden;
    if (url.startsWith('/api/items?')) return json(200, [STUB_ITEM]);
    if (url === '/api/items/7') return json(200, STUB_ITEM);
    if (url.startsWith('/api/items/7/movements?')) return json(200, STUB_MOVEMENTS);
    if (url.startsWith('/api/reports/daily-history?')) {
      const params = new URL('http://stub' + url).searchParams;
      return json(200, {
        item: { id: STUB_ITEM.id, sku: params.get('sku') || STUB_ITEM.sku, name: STUB_ITEM.name, quantity: STUB_ITEM.quantity, minimum_stock: STUB_ITEM.minimum_stock, archived: STUB_ITEM.archived },
        period: { start_date: params.get('start_date') || '2026-01-01', end_date: params.get('end_date') || '2026-02-01', calendar_days: 32, active_days: 2 },
        totals: { receipts: 6, issues: 0, net: 6, movement_count: 2 },
        days: [
          { day: '2026-01-01', receipts: 4, issues: 0, net: 4, movement_count: 1 },
          { day: '2026-02-01', receipts: 2, issues: 0, net: 2, movement_count: 1 }
        ]
      });
    }
    if (url === '/api/reports/status') {
      return json(200, {
        status: 'verified',
        stale_after_hours: 36,
        target: 'live',
        exploration_dataset_id: '6f733ec976a9440eb9158a440d096e03',
        exploration_dataset_name: 'Stockroom exploration (free-form questions, unapproved answers)',
        checked_at: '2026-04-20T03:30:00Z',
        last_passed_at: '2026-04-20T03:30:00Z',
        last_failed_at: null,
        age_hours: 1.5,
        stale: false,
        reason_code: 'all_checks_passed',
        checks_passed: 4,
        checks_total: 4,
        reports: {
          low_stock_value_now: { outcome: 'passed', checked_at: '2026-04-20T03:30:00Z', last_passed_at: '2026-04-20T03:30:00Z', stale: false, reason_code: 'verified_ok' },
          weekly_movements_prev_utc_week: { outcome: 'passed', checked_at: '2026-04-20T03:30:00Z', last_passed_at: '2026-04-20T03:30:00Z', stale: false, reason_code: 'verified_ok' },
          control_most_withdrawn_yesterday: { outcome: 'passed', checked_at: '2026-04-20T03:30:00Z', last_passed_at: '2026-04-20T03:30:00Z', stale: false, reason_code: 'verified_ok' },
          daily_history_endpoint: { outcome: 'passed', checked_at: '2026-04-20T03:30:00Z', last_passed_at: '2026-04-20T03:30:00Z', stale: false, reason_code: 'verified_ok' }
        }
      });
    }
    if (url === '/api/items/7/movements' && method === 'POST') return json(201, { item: { ...STUB_ITEM, quantity: 5 }, movement: STUB_MOVEMENTS[0] });
    if (url === '/api/items' && method === 'POST') return json(201, { ...STUB_ITEM, id: 8, sku: call.body.sku, name: call.body.name });
    if (url === '/api/exchange-rates') return json(503, { detail: 'Exchange rates unavailable.' });
    return json(404, { detail: 'Not found' });
  };
  const page = loadPage(async (url, init = {}) => {
    const call = { url, method: init.method || 'GET', headers: init.headers || {}, credentials: init.credentials,
      body: init.body ? JSON.parse(init.body) : undefined };
    state.calls.push(call);
    return handle(call);
  }, options);
  const signedIn = async account => {
    await until(() => !page.$('signin-panel').hidden, 'sign-in screen');
    page.signIn(account.username, STUB_PASSWORD);
    await until(() => !page.$('app-content').hidden && page.inventoryLoaded(), 'signed-in inventory');
  };
  return { ...page, state, signedIn };
}

const nginxConf = fs.readFileSync(path.join(root, 'nginx.conf'), 'utf8');

test('source never stores tokens in browser storage or builds HTML from data', () => {
  assert.doesNotMatch(script, /localStorage|sessionStorage|indexedDB|document\.cookie/);
  assert.doesNotMatch(script, /innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\(|new Function/);
  assert.doesNotMatch(html, /\sstyle=|\son[a-z]+=|value="[^"]*password/i, 'no inline handlers, inline styles or prefilled credentials');
  assert.doesNotMatch(html + script, /default (user|password|credential)|admin\/admin/i);
});

test('source versions static asset URLs and nginx enforces static revalidation with security headers intact', () => {
  const { document } = parseHTML(html);
  const stylesheet = document.querySelector('link[rel="stylesheet"]')?.getAttribute('href') || '';
  const appScript = document.querySelector('script[src]')?.getAttribute('src') || '';
  const styleMatch = stylesheet.match(/^\/styles\.css\?v=([A-Za-z0-9._-]+)$/);
  const scriptMatch = appScript.match(/^\/app\.js\?v=([A-Za-z0-9._-]+)$/);
  assert.ok(styleMatch, `stylesheet href must be versioned (/styles.css?v=...), found ${stylesheet}`);
  assert.ok(scriptMatch, `script src must be versioned (/app.js?v=...), found ${appScript}`);
  assert.equal(styleMatch[1], scriptMatch[1], 'stylesheet and script share the same deployment asset version');
  assert.match(nginxConf, /location\s+\/\s*\{[\s\S]*?add_header\s+Cache-Control\s+"no-cache"\s+always;/, 'nginx static location must require cache revalidation');
  assert.match(nginxConf, /location\s+\/\s*\{[\s\S]*?add_header\s+X-Content-Type-Options\s+nosniff\s+always;/, 'nginx static location preserves X-Content-Type-Options');
  assert.match(nginxConf, /location\s+\/\s*\{[\s\S]*?add_header\s+Referrer-Policy\s+same-origin\s+always;/, 'nginx static location preserves Referrer-Policy');
  assert.match(nginxConf, /location\s+\/\s*\{[\s\S]*?add_header\s+Content-Security-Policy\s+"default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"\s+always;/, 'nginx static location preserves Content-Security-Policy');
});

test('stubbed service: session check, sign-in errors, CSRF header and sign-out', async () => {
  const p = stubbedPage(), { $ } = p;
  // Startup asks the server who is signed in. Nobody is, so only the sign-in screen is visible.
  await until(() => !$('signin-panel').hidden, 'sign-in screen after a 401 session check');
  assert.equal(p.state.calls[0].url, '/api/session');
  assert.equal(p.state.calls[0].credentials, 'same-origin');
  assert.equal($('auth-loading').hidden, true);
  assert.equal($('app-content').hidden, true);
  assert.equal($('app-navigation').hidden, true);
  assert.equal($('session-bar').hidden, true);
  assert.equal($('signin-username').value, '', 'no default credentials');
  assert.equal($('signin-password').value, '');
  assert.equal($('signin-password').getAttribute('type'), 'password');

  p.signIn('', ''); // empty fields never reach the server
  assert.equal($('signin-message').textContent, 'Enter your username and password.');
  assert.equal(p.state.calls.filter(call => call.method === 'POST').length, 0);

  p.signIn('stub.operator', 'not-the-password');
  await until(() => $('signin-message').textContent === 'Invalid username or password' && !$('signin-fields').disabled, 'invalid credentials message');
  assert.ok($('signin-message').classList.contains('error'));
  assert.equal($('signin-password').value, '', 'password is cleared after a failure');
  assert.equal($('app-content').hidden, true);

  p.signIn('stub.operator', 'locked-out');
  await until(() => $('signin-message').textContent.startsWith('Too many sign-in attempts.'), 'rate limit message');
  assert.ok($('signin-message').textContent.includes('Try again in 1 second.'), $('signin-message').textContent);
  assert.equal($('signin-submit').disabled, true, 'sign-in is paused for the Retry-After period');
  await until(() => !$('signin-submit').disabled, 'sign-in re-enabled after Retry-After');
  assert.equal($('signin-message').textContent, 'You can try signing in again.');

  await p.signedIn(OPERATOR);
  assert.equal($('account-trigger-label').textContent, 'Olive Operator');
  assert.equal($('session-name').textContent, 'Olive Operator');
  assert.equal($('session-username').textContent, '@stub.operator');
  assert.equal($('session-role').textContent, 'Operator');
  assert.equal($('signin-password').value, '');
  assert.equal($('signin-panel').hidden, true);
  assert.equal($('app-navigation').hidden, false);
  assert.equal($('header-add-item').hidden, false);
  assert.equal($('readonly-banner').hidden, true);
  const gets = p.state.calls.filter(call => call.method === 'GET');
  assert.ok(gets.every(call => call.credentials === 'same-origin' && !call.headers['X-CSRF-Token']), 'reads send the cookie and no CSRF header');

  // A write carries the in-memory CSRF token and a JSON body.
  p.click($('header-add-item'));
  p.value('item-form', 'name', 'Stub new item'); p.value('item-form', 'sku', 'STUB-NEW');
  p.submit($('item-form'));
  await until(() => !$('created-actions').hidden, 'item created');
  const write = p.state.calls.find(call => call.method === 'POST' && call.url === '/api/items');
  assert.equal(write.headers['X-CSRF-Token'], 'csrf-for-stub.operator');
  assert.equal(write.headers['Content-Type'], 'application/json');
  assert.equal(write.credentials, 'same-origin');

  p.click($('account-menu-button'));
  assert.equal($('account-menu-panel').hidden, false);
  assert.equal($('account-menu-button').getAttribute('aria-expanded'), 'true');
  p.click($('logout'));
  await until(() => !$('signin-panel').hidden, 'sign-out');
  const logout = p.state.calls.find(call => call.method === 'DELETE');
  assert.equal(logout.url, '/api/session');
  assert.equal(logout.headers['X-CSRF-Token'], 'csrf-for-stub.operator');
  assert.equal($('signin-message').textContent, 'You have been signed out.');
  assert.equal($('app-content').hidden, true);
  assert.equal($('session-bar').hidden, true);
  assert.equal($('account-menu-panel').hidden, true);
  assert.equal($('account-menu-button').getAttribute('aria-expanded'), 'false');
  assert.equal($('items').children.length, 0, 'inventory rows are cleared on sign-out');
  assert.equal($('signin-username').value, '');
  assert.equal(p.state.user, null);
  // Signing out again as someone else shows none of the previous session's data.
  await p.signedIn(VIEWER);
  assert.equal($('session-name').textContent, 'Victor Viewer');
  assert.equal($('item-workspace').hidden, true);
  assert.equal($('created-actions').hidden, true);
  assert.equal($('panel-add').hidden, true);
});

test('stubbed service: optional OIDC button is hidden by default, shown when enabled, and maps auth_error safely', async () => {
  // 1. Disabled by default: OIDC section stays hidden.
  const off = stubbedPage();
  await until(() => !off.$('signin-panel').hidden && off.state.calls.some(c => c.url === '/api/auth/oidc/config'), 'sign-in with OIDC disabled');
  assert.equal(off.$('oidc-signin-section').hidden, true, 'OIDC button stays hidden when disabled');

  // 2. Enabled with valid start_url: button renders provider label and preserves password sign-in.
  const on = stubbedPage({
    oidc: { enabled: true, provider_name: 'Acme SSO', start_url: '/api/auth/oidc/start' }
  });
  await until(() => !on.$('oidc-signin-section').hidden, 'OIDC button revealed when enabled');
  assert.equal(on.$('oidc-signin').textContent, 'Continue with Acme SSO');
  assert.equal(on.$('oidc-signin').getAttribute('href'), '/api/auth/oidc/start');
  assert.equal(on.$('signin-form').hidden, false, 'password sign-in remains visible alongside OIDC');
  await on.signedIn(VIEWER);
  assert.equal(on.$('signin-panel').hidden, true);
  assert.equal(on.$('app-content').hidden, false, 'password sign-in continues to work when OIDC is enabled');

  // 3. Untrusted start_url from config is rejected and stays hidden.
  const badUrl = stubbedPage({
    oidc: { enabled: true, provider_name: 'Evil', start_url: 'https://evil.example/start' }
  });
  await until(() => !badUrl.$('signin-panel').hidden && badUrl.state.calls.some(c => c.url === '/api/auth/oidc/config'), 'OIDC config fetched');
  await pause(30);
  assert.equal(badUrl.$('oidc-signin-section').hidden, true, 'non-canonical start_url is ignored');

  // 4. auth_error query parameter shows mapped error and strips auth_error from the URL.
  const replaced = [];
  const errPage = stubbedPage({
    location: { pathname: '/', search: '?auth_error=oidc_account_unavailable&keep=1', hash: '#top' },
    history: { replaceState: (_s, _t, url) => replaced.push(url) }
  });
  await until(() => !errPage.$('signin-panel').hidden, 'sign-in with auth_error');
  assert.match(errPage.$('signin-message').textContent, /not linked to an active Stockroom account/i);
  assert.ok(errPage.$('signin-message').classList.contains('error'));
  assert.deepEqual(replaced, ['/?keep=1#top'], 'auth_error is cleaned from URL while preserving other params');

  // 5. Unknown/untrusted auth_error never reflects query text into the DOM.
  const unknownErr = stubbedPage({
    location: { pathname: '/', search: '?auth_error=%3Cscript%3Ealert(1)%3C/script%3E', hash: '' },
    history: { replaceState: () => {} }
  });
  await until(() => !unknownErr.$('signin-panel').hidden, 'sign-in with unknown auth_error');
  assert.match(unknownErr.$('signin-message').textContent, /could not be completed/i);
  assert.ok(!unknownErr.$('signin-message').textContent.includes('script'));
});

test('stubbed service: viewer sees a read-only interface and movement actors', async () => {
  const p = stubbedPage(), { $ } = p;
  await p.signedIn(VIEWER);
  assert.equal($('session-role').textContent, 'Viewer \u00b7 read-only');
  assert.equal($('readonly-banner').hidden, false);
  assert.equal($('header-add-item').hidden, true);
  assert.equal($('app-content').querySelector('[data-open="add"]').hidden, true, 'Add item button is hidden');
  p.click($('header-add-item'));
  assert.equal($('panel-add').hidden, true, 'the add panel cannot be opened');
  p.key($('tab-inventory'), 'ArrowRight');
  assert.equal($('tab-reports').getAttribute('aria-selected'), 'true', 'keyboard navigation moves between Inventory and Reports');
  assert.equal($('manage-title').textContent, 'View item');
  p.click($('tab-inventory'));
  await until(() => p.inventoryLoaded() && $('items').children.length === 1, 'viewer inventory');
  const open = $('items').querySelector('button');
  assert.equal(open.textContent, 'View');
  p.click(open);
  await until(() => !$('item-workspace').hidden, 'viewer item opened');
  assert.equal($('tab-stock').hidden, true, 'no stock movement tab');
  assert.equal($('section-stock').hidden, true);
  assert.equal($('section-details').hidden, false, 'details open read-only');
  assert.equal($('edit-form').hidden, true);
  assert.equal($('archive-item').closest('.archive-row').hidden, true);
  assert.equal($('readonly-details').hidden, false);
  assert.equal($('readonly-name').textContent, 'Stub item');
  assert.equal($('readonly-minimum').textContent, '2');
  p.click($('tab-stock'));
  assert.equal($('section-stock').hidden, true, 'a viewer cannot open the movement form');

  p.click($('tab-history'));
  await until(() => $('history').children.length === 2, 'history rows');
  const [recent, legacy] = [...$('history').children].map(row => [...row.children].map(cell => cell.textContent));
  assert.equal(recent[3], 'stub.operator', 'the recording user is shown');
  assert.equal(legacy[3], 'Unknown (recorded before sign-in)', 'movements without an actor say so');
  assert.equal(p.state.calls.filter(call => call.method !== 'GET' && call.url !== '/api/session').length, 0, 'viewer made no write requests');
});

test('stubbed service: expired session, forbidden writes and refreshed permissions', async () => {
  const p = stubbedPage(), { $ } = p;
  await p.signedIn(OPERATOR);
  // 401: the server no longer knows the session. The page resets to sign-in and keeps nothing.
  p.state.user = null;
  p.click($('refresh'));
  await until(() => !$('signin-panel').hidden, 'sign-in after session expiry');
  assert.equal($('signin-message').textContent, 'Your session has ended. Sign in again to continue.');
  assert.equal($('items').children.length, 0);
  assert.equal($('app-content').hidden, true);
  assert.equal($('notice').classList.contains('error'), false, 'no error is left in the hidden inventory');

  await p.signedIn(OPERATOR);
  p.click($('items').querySelector('button'));
  await until(() => !$('item-workspace').hidden, 'operator item opened');
  assert.equal($('section-stock').hidden, false);
  const record = (quantity, reason) => { p.value('movement-form', 'direction', 'delivery'); p.value('movement-form', 'quantity', quantity); p.value('movement-form', 'reason', reason); p.submit($('movement-form')); };

  // 403 for a rotated CSRF token: a clear message, a silent session refresh, and the retry works.
  p.state.csrf = 'rotated-token';
  record('1', 'First attempt');
  await until(() => $('movement-message').textContent.includes('security token'), 'CSRF message');
  await until(() => !$('movement-fields').disabled && p.state.calls.filter(call => call.url === '/api/session' && call.method === 'GET').length >= 2, 'session refreshed');
  record('1', 'Second attempt');
  await until(() => $('movement-message').textContent.startsWith('Movement recorded.'), 'retry after refresh');
  assert.equal(p.state.calls.filter(call => call.url === '/api/items/7/movements' && call.method === 'POST').pop().headers['X-CSRF-Token'], 'rotated-token');

  // 403 because the account was demoted: meaningful message, and the interface becomes read-only.
  p.state.user = { ...OPERATOR, role: 'viewer' };
  record('1', 'Third attempt');
  await until(() => $('movement-message').textContent.includes('read-only access'), 'read-only message');
  await until(() => $('session-role').textContent.startsWith('Viewer'), 'role refreshed');
  assert.equal($('header-add-item').hidden, true);
  assert.equal($('section-stock').hidden, true);
  assert.equal($('section-details').hidden, false);
  assert.equal($('global-message').textContent, 'Your account is now read-only.');

  // 401 during a write says the change was not saved.
  p.state.user = null; p.state.override = null;
  p.click($('refresh-selected'));
  await until(() => !$('signin-panel').hidden, 'sign-in after a second expiry');
  assert.ok($('signin-message').textContent.includes('Sign in again'));
});

// ---- Header, account menu, roles -----------------------------------------------------------------------
test('source has a minimal header: no boxed Analytics or Manage in main nav, no tagline, footer or inline Analytics', () => {
  assert.doesNotMatch(html, /Inventory (&amp;|&) stock control/, 'the repeated workspace label is gone');
  assert.doesNotMatch(html, /Inventory management/, 'no tagline under the brand');
  assert.doesNotMatch(html, /<footer/i, 'no footer');
  assert.doesNotMatch(html, /panel-analytics|tab-analytics|analytics-questions|analytics-link/, 'Analytics is not in the header or embedded in this page');
  assert.doesNotMatch(html, /id="tab-manage"|id="tab-add"/, 'Manage and Add item are removed from main tablist');
  assert.doesNotMatch(script, /\/api\/analytics/, 'this page makes no Analytics API calls');
  assert.doesNotMatch(html + script, /Shelfmark/i, 'the product name stays Stockroom');
  assert.match(html, /<strong>Stockroom<\/strong>|Stockroom<\/a>/);
});

test('stubbed service: header shows Stockroom, Inventory, Reports, role-aware + Add item, and accessible compact account menu', async () => {
  const p = stubbedPage(), { $, document } = p;
  await until(() => !$('signin-panel').hidden, 'sign-in screen');
  assert.equal($('session-bar').hidden, true, 'no account menu or + Add item before sign-in');
  assert.equal($('app-navigation').hidden, true);

  await p.signedIn(OPERATOR);
  const tabs = () => [...document.querySelectorAll('[role="tablist"][aria-label="Main navigation"] [role="tab"]')].filter(tab => !tab.hidden).map(tab => tab.textContent.trim());
  assert.deepEqual(tabs(), ['Inventory', 'Reports & Analytics']);
  assert.equal(document.getElementById('tab-analytics'), null, 'no inline Analytics tab');
  assert.equal(document.getElementById('tab-manage'), null, 'no Manage tab in main navigation');
  assert.equal(document.getElementById('tab-add'), null, 'no Add tab in main navigation');
  assert.equal(document.getElementById('analytics-link'), null, 'no boxed Analytics link in header');
  assert.equal(document.querySelector('footer'), null);
  assert.equal(document.querySelector('.brand').textContent.trim(), 'Stockroom');

  // Role-aware + Add item action in header for operator
  assert.equal($('header-add-item').hidden, false);
  assert.equal($('header-add-item').textContent.trim(), 'Add item');

  // Accessible compact account menu holding identity, role and sign out
  assert.equal($('session-bar').hidden, false);
  assert.equal($('account-trigger-label').textContent, 'Olive Operator');
  assert.equal($('account-menu-button').getAttribute('aria-expanded'), 'false');
  assert.equal($('account-menu-panel').hidden, true);
  p.click($('account-menu-button'));
  assert.equal($('account-menu-button').getAttribute('aria-expanded'), 'true');
  assert.equal($('account-menu-panel').hidden, false);
  assert.equal($('session-name').textContent, 'Olive Operator');
  assert.equal($('session-username').textContent, '@stub.operator');
  assert.equal($('session-role').textContent, 'Operator');
  assert.equal($('logout').textContent.trim(), 'Sign out');
  assert.ok($('account-menu-panel').contains($('logout')));

  // Escape closes the account menu
  p.key(document, 'Escape');
  assert.equal($('account-menu-button').getAttribute('aria-expanded'), 'false');
  assert.equal($('account-menu-panel').hidden, true);

  // Clicking outside closes the account menu
  p.click($('account-menu-button'));
  assert.equal($('account-menu-panel').hidden, false);
  p.click($('main-content'));
  assert.equal($('account-menu-panel').hidden, true);
  assert.equal($('account-menu-button').getAttribute('aria-expanded'), 'false');
});

test('stubbed service: a viewer sees Stockroom, Inventory, Reports, no + Add item, and read-only role in account menu', async () => {
  const p = stubbedPage(), { $, document } = p;
  await p.signedIn(VIEWER);
  const tabs = [...document.querySelectorAll('[role="tablist"][aria-label="Main navigation"] [role="tab"]')].filter(tab => !tab.hidden).map(tab => tab.textContent.trim());
  assert.deepEqual(tabs, ['Inventory', 'Reports & Analytics']);
  assert.equal($('header-add-item').hidden, true, '+ Add item is hidden for viewers');
  assert.equal($('account-trigger-label').textContent, 'Victor Viewer');
  p.click($('account-menu-button'));
  assert.equal($('account-menu-panel').hidden, false);
  assert.equal($('session-name').textContent, 'Victor Viewer');
  assert.equal($('session-role').textContent, 'Viewer \u00b7 read-only');
  assert.ok($('session-role').classList.contains('viewer'));
});

test('stubbed service: external links only accept http(s) addresses and always drop the opener', () => {
  const p = stubbedPage();
  const run = code => JSON.parse(p.evaluate(`JSON.stringify((() => { const a = document.createElement('a'); const ok = externalLink(a, ${JSON.stringify(code)}); return [ok, a.getAttribute('href'), a.getAttribute('target'), a.getAttribute('rel')]; })())`));
  assert.deepEqual(run('https://example.test/x'), [true, 'https://example.test/x', '_blank', 'noopener noreferrer']);
  assert.deepEqual(run('javascript:alert(1)'), [false, null, null, null]);
  assert.deepEqual(run('not a url'), [false, null, null, null]);
});

// ---- Exchange-rate equivalents ---------------------------------------------------------------------------
const FX_SNAPSHOT = { base: 'USD', date: '2026-11-18', source: 'Saved ECB rates', rates: { EUR: '0.9', HUF: '350' }, stale: false };
const FX_ESTIMATE = { kind: 'indicative', base: 'USD', date: '2026-11-19', source: 'Test provider', rates: { EUR: '0.8', HUF: '400' }, stale: false };
const fxItem = (id, fields) => ({ ...STUB_ITEM, id, sku: 'FX-' + id, name: 'FX item ' + id, unit_cost: '10.00', cost_currency: 'USD', fx_snapshot: null, ...fields });
const FX_ITEMS = [
  fxItem(11, { fx_snapshot: FX_SNAPSHOT, fx_estimate: FX_ESTIMATE }),                           // frozen snapshot wins over an estimate
  fxItem(12, { fx_estimate: FX_ESTIMATE }),                                                    // estimate only
  fxItem(13, { fx_estimate: { ...FX_ESTIMATE, stale: true } }),                                // stale estimate
  fxItem(14, { cost_currency: null, unit_cost: '5.00', fx_estimate: null }),                   // legacy: currency unknown
  fxItem(15, { fx_estimate: null }),                                                           // USD, no snapshot, no estimate
  fxItem(16, { fx_estimate: { ...FX_ESTIMATE, base: 'EUR' } }),                                // wrong base: ignored
  fxItem(17, { fx_estimate: { ...FX_ESTIMATE, rates: { EUR: '0.8' } } }),                      // missing HUF: ignored
  fxItem(18, { cost_currency: null, unit_cost: '5.00', fx_estimate: FX_ESTIMATE })             // unknown currency is never treated as USD
];
const fmt = (value, currency) => {
  const digits = currency === 'HUF' ? 0 : 2;
  return new Intl.NumberFormat('en-IE', { style: 'currency', currency, minimumFractionDigits: digits, maximumFractionDigits: digits }).format(value);
};
function fxStub(page) {
  const byUrl = Object.fromEntries(FX_ITEMS.map(item => [`/api/items/${item.id}`, item]));
  page.state.override = call => call.url.startsWith('/api/items?') ? json(200, FX_ITEMS) : byUrl[call.url] ? json(200, byUrl[call.url]) : null;
}
const costParts = row => { const cost = row.children[4]; return { price: cost.querySelector('span').textContent, equivalent: cost.querySelector('small').textContent, title: cost.querySelector('small').getAttribute('title') }; };

test('stubbed service: the list shows frozen rates first, then a labelled estimate, and never guesses a currency', async () => {
  const p = stubbedPage(), { $ } = p;
  fxStub(p);
  await p.signedIn(OPERATOR);
  await until(() => $('items').children.length === FX_ITEMS.length, 'fx rows');
  const rows = [...$('items').children].map(costParts);

  assert.equal(rows[0].price, fmt(10, 'USD'));
  assert.equal(rows[0].equivalent, `${fmt(9, 'EUR')} \u00b7 ${fmt(3500, 'HUF')}`, 'the frozen snapshot is used even when an estimate is present');
  assert.ok(rows[0].title.startsWith('Reference rates: 2026-11-18 \u00b7 Saved ECB rates'), rows[0].title);

  assert.equal(rows[1].equivalent, `\u2248 ${fmt(8, 'EUR')} \u00b7 ${fmt(4000, 'HUF')}`, 'an estimate is marked approximate');
  assert.match(rows[1].title, /Current estimate; not saved with price/);
  assert.match(rows[1].title, /2026-11-19 \u00b7 Test provider/);
  assert.doesNotMatch(rows[1].title, /last available/);
  assert.match(rows[2].title, /last available/, 'a stale estimate says so');

  assert.equal(rows[3].price, '5.00 \u00b7 currency not set', 'an unknown currency keeps the legacy label');
  assert.equal(rows[3].equivalent, 'Equivalents unavailable');
  assert.ok(!rows[3].price.includes('$'), 'an unknown currency is not shown as USD');
  assert.equal(rows[7].price, '5.00 \u00b7 currency not set');
  assert.equal(rows[7].equivalent, 'Equivalents unavailable', 'an estimate does not turn an unknown currency into USD');

  for (const index of [4, 5, 6]) {
    assert.equal(rows[index].price, fmt(10, 'USD'));
    assert.equal(rows[index].equivalent, 'Equivalents unavailable', `row ${index}`);
  }
  assert.ok(rows.every(row => !/HUF[\s\u00a0]?[\d,]+\.\d/.test(row.equivalent)), 'forints never show decimals');
  assert.equal(p.state.calls.filter(call => call.method !== 'GET' && call.url !== '/api/session').length, 0, 'the page writes nothing to show estimates');
});

async function openFxItem(p, id) {
  const index = FX_ITEMS.findIndex(item => item.id === id);
  p.click($row(p, index).querySelector('button'));
  await until(() => !p.$('item-workspace').hidden && p.$('selected-sku').textContent === 'FX-' + id, 'fx item ' + id);
  p.click(p.$('tab-details'));
}
const $row = (p, index) => p.$('items').children[index];

test('stubbed service: details label estimates and legacy prices honestly and load rates like the Add tab', async () => {
  const p = stubbedPage(), { $ } = p;
  fxStub(p);
  await p.signedIn(OPERATOR);
  await until(() => $('items').children.length === FX_ITEMS.length, 'fx rows');
  const rateCalls = () => p.state.calls.filter(call => call.url === '/api/exchange-rates').length;

  const before = rateCalls();
  await openFxItem(p, 12);
  await until(() => rateCalls() > before, 'opening Manage requests exchange rates');
  await until(() => $('edit-conversion').textContent.includes('Approximate currency equivalents'), 'estimate preview in the edit form');
  const saved = $('saved-conversion').textContent;
  assert.ok(saved.startsWith('Saved unit cost: ' + fmt(10, 'USD')), saved);
  assert.ok(saved.includes(`\u2248 ${fmt(8, 'EUR')} \u00b7 ${fmt(4000, 'HUF')}`), saved);
  assert.ok(saved.includes('Current estimate; not saved with price \u00b7 2026-11-19 \u00b7 Test provider'), saved);
  assert.ok($('edit-conversion').textContent.includes('Current estimate; not saved with price'));
  assert.ok($('edit-conversion').textContent.includes(fmt(4000, 'HUF')));

  await openFxItem(p, 11);
  await until(() => $('saved-conversion').textContent.includes('Reference rates: 2026-11-18'), 'frozen details');
  assert.ok($('saved-conversion').textContent.includes(`${fmt(9, 'EUR')} \u00b7 ${fmt(3500, 'HUF')}`));
  assert.ok(!$('saved-conversion').textContent.includes('\u2248'), 'frozen amounts are not labelled as estimates');
  assert.ok($('edit-conversion').textContent.includes('Saved currency equivalents'));

  await openFxItem(p, 13);
  await until(() => $('saved-conversion').textContent.includes('last available'), 'stale estimate details');

  await openFxItem(p, 14);
  await until(() => $('saved-conversion').textContent.startsWith('Existing cost: 5.00 (currency not set)'), 'legacy details');
  assert.ok(!$('saved-conversion').textContent.includes('$'));

  // No snapshot and no estimate: say so, without blaming a provider failure at save time.
  await openFxItem(p, 15);
  await until(() => $('saved-conversion').textContent.startsWith('Saved unit cost:'), 'no-rate details');
  const none = $('saved-conversion').textContent;
  assert.ok(none.includes('Equivalents unavailable'), none);
  assert.doesNotMatch(none, /provider|failed|when this price was saved/i);
});

test('stubbed service: a viewer sees estimates in details without requesting exchange rates', async () => {
  const p = stubbedPage(), { $ } = p;
  fxStub(p);
  await p.signedIn(VIEWER);
  await until(() => $('items').children.length === FX_ITEMS.length, 'fx rows');
  await openFxItem(p, 12);
  assert.ok($('saved-conversion').textContent.includes('Current estimate; not saved with price'));
  assert.equal($('edit-form').hidden, true);
  assert.equal(p.state.calls.filter(call => call.url === '/api/exchange-rates').length, 0);
});

test('stubbed service: exchange rates do not survive a sign-out and forints have no decimals in the Add preview', async () => {
  const p = stubbedPage(), { $, window } = p;
  let ratesMode = 'ok';
  p.state.override = call => {
    if (call.url !== '/api/exchange-rates') return null;
    if (ratesMode === 'ok') return json(200, { base: 'USD', date: '2026-11-18', rates: { EUR: '0.9', HUF: '350' }, source: 'Test fixture', stale: false });
    return new Promise(() => {}); // never answers: the page must not fall back to the previous session's rates
  };
  const typeCost = amount => { p.value('item-form', 'unit_cost', amount); $('item-form').elements.namedItem('unit_cost').dispatchEvent(new window.Event('input')); };

  await p.signedIn(OPERATOR);
  p.click($('header-add-item'));
  await until(() => $('add-conversion').textContent.includes('Reference rates:'), 'rates preview');
  typeCost('10');
  assert.ok($('add-conversion').textContent.includes(fmt(9, 'EUR')), $('add-conversion').textContent);
  assert.ok($('add-conversion').textContent.includes(fmt(3500, 'HUF')), $('add-conversion').textContent);
  assert.doesNotMatch($('add-conversion').textContent, /3,500\.\d/);

  p.click($('logout'));
  await until(() => !$('signin-panel').hidden, 'sign-out');
  assert.equal($('add-conversion').textContent, '', 'the preview is cleared on sign-out');

  ratesMode = 'hang';
  await p.signedIn(OPERATOR);
  p.click($('header-add-item'));
  typeCost('10');
  assert.ok($('add-conversion').textContent.includes('estimates unavailable'), 'old rates are not reused: ' + $('add-conversion').textContent);
  assert.ok(!$('add-conversion').textContent.includes('Reference rates'));
});

test('stubbed service: Daily report tab loads UTC date range totals, daily rows, empty state and validation errors for viewers and operators', async () => {
  const p = stubbedPage(), { $ } = p;
  let reportMode = 'active';
  p.state.override = call => {
    if (!call.url.startsWith('/api/reports/daily-history?')) return null;
    const params = new URL('http://stub' + call.url).searchParams;
    if (reportMode === 'error') {
      return json(422, { detail: 'Date range cannot exceed 366 calendar days' });
    }
    if (reportMode === 'empty') {
      return json(200, {
        item: { id: STUB_ITEM.id, sku: params.get('sku'), name: STUB_ITEM.name, quantity: STUB_ITEM.quantity, minimum_stock: STUB_ITEM.minimum_stock, archived: true },
        period: { start_date: params.get('start_date'), end_date: params.get('end_date'), calendar_days: 10, active_days: 0 },
        totals: { receipts: 0, issues: 0, net: 0, movement_count: 0 },
        days: []
      });
    }
    return json(200, {
      item: { id: STUB_ITEM.id, sku: params.get('sku'), name: STUB_ITEM.name, quantity: STUB_ITEM.quantity, minimum_stock: STUB_ITEM.minimum_stock, archived: false },
      period: { start_date: params.get('start_date'), end_date: params.get('end_date'), calendar_days: 15, active_days: 2 },
      totals: { receipts: 12, issues: 5, net: 7, movement_count: 3 },
      days: [
        { day: '2026-11-01', receipts: 10, issues: 2, net: 8, movement_count: 2 },
        { day: '2026-11-15', receipts: 2, issues: 3, net: -1, movement_count: 1 }
      ]
    });
  };

  await p.signedIn(VIEWER);
  p.click($('items').querySelector('button'));
  await until(() => !$('item-workspace').hidden, 'viewer item opened');
  assert.equal($('tab-report').hidden, false, 'Daily report tab is visible to viewers');

  p.click($('tab-report'));
  await until(() => !$('section-report').hidden && $('report-days').children.length === 2, 'initial daily report loaded');
  assert.equal($('report-results').hidden, false);
  assert.equal($('report-empty').hidden, true);
  assert.equal($('report-table-wrap').hidden, false);
  assert.equal($('report-total-receipts').textContent, '+12');
  assert.equal($('report-total-issues').textContent, '5');
  assert.equal($('report-total-net').textContent, '+7');
  assert.equal($('report-active-days').textContent, '2');
  assert.ok($('report-period-label').textContent.includes('15 calendar days'));
  const firstRow = [...$('report-days').children[0].children].map(cell => cell.textContent);
  const secondRow = [...$('report-days').children[1].children].map(cell => cell.textContent);
  assert.deepEqual(firstRow, ['2026-11-01', '+10', '2', '+8', '2']);
  assert.deepEqual(secondRow, ['2026-11-15', '+2', '3', '-1', '1']);

  // Empty period state (including archived items) shows zero totals and a clear empty message.
  reportMode = 'empty';
  p.value('report-form', 'start_date', '2026-10-01');
  p.value('report-form', 'end_date', '2026-10-10');
  p.submit($('report-form'));
  await until(() => !$('report-results').hidden && $('report-total-receipts').textContent === '+0', 'empty period loaded');
  assert.equal($('report-total-issues').textContent, '0');
  assert.equal($('report-total-net').textContent, '0');
  assert.equal($('report-active-days').textContent, '0');
  assert.equal($('report-empty').hidden, false);
  assert.equal($('report-table-wrap').hidden, true);
  assert.ok($('report-empty-text').textContent.includes('No movements recorded for this item in the selected UTC date range.'));
  assert.ok($('report-meta').textContent.includes('(Archived)'));

  // Validation error from the server is surfaced cleanly.
  reportMode = 'error';
  p.value('report-form', 'start_date', '2025-01-01');
  p.value('report-form', 'end_date', '2026-10-10');
  p.submit($('report-form'));
  await until(() => $('report-message').classList.contains('error'), 'validation error displayed');
  assert.equal($('report-message').textContent, 'Date range cannot exceed 366 calendar days');
  assert.equal(p.state.calls.filter(call => call.method !== 'GET' && call.url !== '/api/session').length, 0, 'daily report is strictly read-only');
});

test('source: SAVED_REPORTS_CATALOG stays in sync with integrations/insightforge/experience-definition.json', () => {
  const p = stubbedPage();
  const catalog = JSON.parse(p.evaluate('JSON.stringify(SAVED_REPORTS_CATALOG)'));
  const definitionPath = path.join(root, '..', 'integrations', 'insightforge', 'experience-definition.json');
  const definition = JSON.parse(fs.readFileSync(definitionPath, 'utf8'));
  const expectedIds = ['low_stock_value_now', 'weekly_movements_prev_utc_week', 'control_most_withdrawn_yesterday'];
  assert.deepEqual(catalog.map(entry => entry.id), expectedIds);
  const byId = Object.fromEntries(definition.queries.map(q => [q.id, q]));
  for (const entry of catalog) {
    assert.ok(byId[entry.id], `catalog entry ${entry.id} exists in experience-definition.json`);
    assert.equal(entry.question, byId[entry.id].question, `exact saved question label for ${entry.id} matches experience-definition.json`);
    assert.equal(entry.summary, byId[entry.id].description, `summary for ${entry.id} matches experience-definition.json`);
  }
});

test('stubbed service: fixed reports run on demand in Stockroom and checks refresh independently', async () => {
  const p = stubbedPage(), { $ } = p;
  const [low, week, yesterday] = ['low_stock_value_now', 'weekly_movements_prev_utc_week', 'control_most_withdrawn_yesterday'];
  const common = { utc_date: '2026-04-20', generated_at: '2026-04-20T03:30:00Z' };
  const answers = {
    [low]: { rows: [{currency: 'EUR', labelled: true, value: '12.50', item_count: 2}, {currency: 'no currency label', labelled: false, value: '3.00', item_count: 1}] },
    [week]: { period: {start_date: '2026-04-13', end_date: '2026-04-19'}, totals: {units_received: 12, units_withdrawn: 5, net_change: 7} },
    [yesterday]: { period: {start_date: '2026-04-19', end_date: '2026-04-19'}, has_withdrawals: false },
  };
  let status = 'verified', fail = false;
  const prefix = '/api/reports/saved/';
  const button = id => $('report-view-' + id);
  const result = id => $('report-result-' + id);
  p.state.override = call => {
    if (call.url === '/api/reports/status') return json(200, {status, checks_passed: 4, checks_total: 4, last_passed_at: common.generated_at});
    if (!call.url.startsWith(prefix)) return null;
    if (fail) return json(503, {detail: 'Report unavailable. Try again.'});
    const id = call.url.slice(prefix.length);
    return json(200, {...common, report_id: id, ...answers[id]});
  };

  await p.signedIn(VIEWER);
  p.click($('tab-reports'));
  await until(() => $('reports-status-summary').dataset.status === 'verified', 'checks status shown');
  assert.equal($('panel-reports').querySelector('h1').textContent.trim(), 'Reports & Analytics');
  assert.match($('reports-status-summary').textContent, /^Checks passed/);
  const pageLink = $('reports-open-insightforge');
  assert.equal(pageLink.getAttribute('href'), 'https://insights.mihbuild.tech/api/auth/oidc/start');
  assert.equal(pageLink.getAttribute('rel'), 'noopener noreferrer');
  assert.equal(pageLink.getAttribute('target'), '_blank');
  assert.deepEqual([...$('reports-catalog').children].map(row => row.dataset.reportId), [low, week, yesterday]);
  assert.equal($('panel-manage').hidden, true);
  assert.equal(p.state.calls.filter(call => call.url.startsWith(prefix)).length, 0);

  for (const id of [low, week, yesterday]) {
    assert.equal(result(id).hidden, true);
    assert.equal(button(id).textContent, 'View report');
    p.click(button(id));
    await until(() => button(id).textContent === 'Refresh report', `${id} rendered inline`);
    assert.equal(button(id).getAttribute('aria-expanded'), 'true');
  }
  assert.match(result(low).textContent, /EUR/);
  assert.match(result(low).textContent, /12\.50/);
  assert.match(result(low).textContent, /No currency label/);
  assert.match(result(week).textContent, /2026-04-13 to 2026-04-19 \(UTC/);
  assert.match(result(week).textContent, /Net change\+7/);
  assert.match(result(yesterday).textContent, /No withdrawals were recorded on 2026-04-19 \(UTC\)/);

  for (const [value, label] of [['stale', /^Checks out of date/], ['failed', /^Checks failed/], ['missing', /^Checks missing/]]) {
    status = value;
    p.click($('refresh-reports-status'));
    await until(() => $('reports-status-summary').dataset.status === value, `${value} checks status`);
    assert.match($('reports-status-summary').textContent, label);
    assert.match(result(week).textContent, /Net change\+7/, 'refreshing checks leaves the report intact');
  }
  fail = true;
  p.click(button(week));
  await until(() => /Report unavailable/.test(result(week).textContent), 'retryable report error');
  assert.equal(button(week).textContent, 'View report');
  assert.ok(p.state.calls.filter(call => call.url.startsWith(prefix)).every(call => call.method === 'GET'));
  p.click(button(week));
  p.click($('logout'));
  await until(() => !$('signin-panel').hidden, 'viewer signed out');
  assert.equal(result(low).hidden, true);
  assert.equal(result(week).hidden, true);
});

test('stubbed service: forgot password follows /api/auth/config and submits generic reset requests', async () => {
  const off = stubbedPage();
  await until(() => !off.$('signin-panel').hidden && off.state.calls.some(c => c.url === '/api/auth/config'), 'sign-in with mail disabled');
  assert.equal(off.$('forgot-password-toggle').hidden, true, 'forgot password link stays hidden when mail is disabled');

  const on = stubbedPage({
    authConfig: { mail_enabled: true, password_reset_enabled: true },
    override: call => {
      if (call.url === '/api/auth/password-reset/request' && call.method === 'POST') {
        return json(202, { detail: 'If an active account with that verified email exists, a password reset link has been sent.' });
      }
      return null;
    }
  });
  await until(() => !on.$('forgot-password-toggle').hidden, 'forgot password link revealed');
  on.click(on.$('forgot-password-toggle'));
  assert.equal(on.$('signin-form').hidden, true);
  assert.equal(on.$('forgot-password-form').hidden, false);
  on.$('forgot-email').value = 'someone@example.com';
  on.submit(on.$('forgot-password-form'));
  await until(() => /If an active account/.test(on.$('forgot-message').textContent), 'generic forgot password response');
  const req = on.state.calls.find(c => c.url === '/api/auth/password-reset/request');
  assert.equal(req.method, 'POST');
  assert.deepEqual(req.body, { email: 'someone@example.com' });
  on.click(on.$('forgot-cancel'));
  assert.equal(on.$('forgot-password-form').hidden, true);
  assert.equal(on.$('signin-form').hidden, false);
});

test('stubbed service: fragment token links are scrubbed from URL immediately and require explicit submission', async () => {
  // 1. Invite accept flow: scrubs hash, inspects via POST, accepts via POST, enters app.
  const inviteReplaced = [];
  const invitedUser = { id: 9, username: 'new.hire', display_name: 'Nadia New', role: 'viewer', can_manage_accounts: false, email: 'nadia@example.com', email_verified: true };
  let inviteAccepted = false;
  const inv = stubbedPage({
    location: { pathname: '/', search: '', hash: '#accept-invite?token=inv-secret-token' },
    history: { replaceState: (_s, _t, url) => inviteReplaced.push(url) },
    override: call => {
      if (call.url === '/api/auth/invites/inspect' && call.method === 'POST') {
        assert.deepEqual(call.body, { token: 'inv-secret-token' });
        return json(200, { username: 'new.hire', display_name: 'Nadia New', email: 'nadia@example.com', role: 'viewer' });
      }
      if (call.url === '/api/auth/invites/accept' && call.method === 'POST') {
        assert.deepEqual(call.body, { token: 'inv-secret-token', password: 'StrongPassword123!' });
        inviteAccepted = true;
        inv.state.user = invitedUser;
        inv.state.csrf = 'csrf-for-new.hire';
        return json(201, { user: invitedUser, csrf_token: 'csrf-for-new.hire' });
      }
      return null;
    }
  });
  await until(() => !inv.$('invite-panel').hidden && !inv.$('invite-form').hidden, 'invite form ready');
  assert.deepEqual(inviteReplaced, ['/'], 'invite token fragment is scrubbed from URL immediately');
  assert.match(inv.$('invite-summary').textContent, /Nadia New/);
  assert.match(inv.$('invite-summary').textContent, /@new\.hire/);
  assert.equal(inviteAccepted, false, 'inspect alone does not activate account');
  inv.$('invite-password').value = 'StrongPassword123!';
  inv.$('invite-confirm').value = 'StrongPassword123!';
  inv.submit(inv.$('invite-form'));
  await until(() => !inv.$('app-content').hidden && inv.inventoryLoaded(), 'entered app after accepting invite');
  assert.equal(inv.$('session-username').textContent, '@new.hire');
  assert.equal(inv.$('session-email').textContent, 'nadia@example.com');

  // 2. Email verification flow: scrubs hash, NEVER auto-POSTs on load, submits only on button click.
  const verifyReplaced = [];
  const ver = stubbedPage({
    location: { pathname: '/', search: '', hash: '#verify-email?token=verify-secret-token' },
    history: { replaceState: (_s, _t, url) => verifyReplaced.push(url) },
    override: call => {
      if (call.url === '/api/auth/email/verify' && call.method === 'POST') {
        assert.deepEqual(call.body, { token: 'verify-secret-token' });
        return json(200, { email: 'victor@example.com', email_verified: true });
      }
      return null;
    }
  });
  await until(() => !ver.$('verify-email-panel').hidden, 'verify-email panel shown');
  assert.deepEqual(verifyReplaced, ['/'], 'verify token fragment is scrubbed immediately');
  await pause(30);
  assert.equal(ver.state.calls.filter(c => c.url === '/api/auth/email/verify').length, 0, 'mail scanners loading page must not consume verification token');
  ver.click(ver.$('verify-email-confirm'));
  await until(() => /victor@example\.com/.test(ver.$('verify-email-message').textContent), 'email verified after explicit click');
  assert.equal(ver.state.calls.filter(c => c.url === '/api/auth/email/verify').length, 1);

  // 3. Password reset flow: scrubs hash, submits new password via POST, returns to sign-in without auto-login.
  const resetReplaced = [];
  const rst = stubbedPage({
    location: { pathname: '/', search: '', hash: '#reset-password?token=reset-secret-token' },
    history: { replaceState: (_s, _t, url) => resetReplaced.push(url) },
    override: call => {
      if (call.url === '/api/auth/password-reset/confirm' && call.method === 'POST') {
        assert.deepEqual(call.body, { token: 'reset-secret-token', new_password: 'NewResetPassword123!' });
        return json(200, { detail: 'Password has been reset. Please sign in with your new password.' });
      }
      return null;
    }
  });
  await until(() => !rst.$('reset-panel').hidden, 'reset panel shown');
  assert.deepEqual(resetReplaced, ['/'], 'reset token fragment is scrubbed immediately');
  rst.$('reset-password').value = 'NewResetPassword123!';
  rst.$('reset-confirm').value = 'NewResetPassword123!';
  rst.submit(rst.$('reset-form'));
  await until(() => !rst.$('signin-panel').hidden, 'returned to sign-in after password reset');
  assert.match(rst.$('signin-message').textContent, /Password has been reset/);
  assert.equal(rst.$('app-content').hidden, true, 'password reset never auto-signs in');
});

test('stubbed service: signed-in viewer can access Account Settings, request email verification, and rotate CSRF on password change', async () => {
  const p = stubbedPage({
    authConfig: { mail_enabled: true, password_reset_enabled: true },
    override: call => {
      if (call.url === '/api/account/email/verification-request' && call.method === 'POST') {
        return json(202, { detail: 'If this email address is eligible, a verification link has been sent.' });
      }
      if (call.url === '/api/account/password' && call.method === 'POST') {
        p.state.csrf = 'rotated-csrf-after-password-change';
        return json(200, { user: p.state.user, csrf_token: p.state.csrf });
      }
      return null;
    }
  }), { $ } = p;
  await p.signedIn(VIEWER);
  assert.equal($('tab-accounts').hidden, true, 'viewer without can_manage_accounts does not see Accounts tab');

  p.click($('account-menu-button'));
  p.click($('open-account-settings'));
  assert.equal($('panel-account').hidden, false);
  await until(() => !$('account-email-form').hidden, 'email verification form enabled when mail is configured');

  $('account-email-input').value = 'victor@example.com';
  p.submit($('account-email-form'));
  await until(() => /verification link has been sent/.test($('account-email-message').textContent), 'verification email requested');
  const emailReq = p.state.calls.find(c => c.url === '/api/account/email/verification-request');
  assert.equal(emailReq.headers['X-CSRF-Token'], 'csrf-for-stub.viewer');

  $('current-password').value = STUB_PASSWORD;
  $('new-password').value = 'NewViewerPassword123!';
  $('confirm-new-password').value = 'NewViewerPassword123!';
  p.submit($('change-password-form'));
  await until(() => /Password updated/.test($('change-password-message').textContent), 'password changed');
  const pwdReq = p.state.calls.find(c => c.url === '/api/account/password');
  assert.equal(pwdReq.headers['X-CSRF-Token'], 'csrf-for-stub.viewer');
  assert.deepEqual(pwdReq.body, { current_password: STUB_PASSWORD, new_password: 'NewViewerPassword123!' });

  // Sign-out must now use the rotated CSRF token returned by POST /api/account/password.
  p.click($('account-menu-button'));
  p.click($('logout'));
  await until(() => !$('signin-panel').hidden, 'signed out with rotated CSRF token');
  const logout = p.state.calls.find(c => c.method === 'DELETE' && c.url === '/api/session');
  assert.equal(logout.headers['X-CSRF-Token'], 'rotated-csrf-after-password-change');
});

test('stubbed service: account admin sees Accounts tab, creates invites, and respects manageable boundaries', async () => {
  const peerAdmin = { id: 4, username: 'peer.admin', display_name: 'Pat Peer', email: 'peer@example.com', email_verified: true, role: 'operator', can_manage_accounts: true, disabled: false, locked: false, active_sessions: 1, oidc_linked_count: 0, invited_by_username: null, manageable: false };
  const managedUser = { id: 2, username: 'stub.viewer', display_name: 'Victor Viewer', email: 'victor@example.com', email_verified: true, role: 'viewer', can_manage_accounts: false, disabled: false, locked: true, active_sessions: 2, oidc_linked_count: 1, invited_by_username: 'stub.admin', manageable: true };
  const selfAdmin = { id: 3, username: 'stub.admin', display_name: 'Ada Admin', email: 'admin@example.com', email_verified: true, role: 'operator', can_manage_accounts: true, disabled: false, locked: false, active_sessions: 1, oidc_linked_count: 0, invited_by_username: null, manageable: false };
  const invites = [];
  const p = stubbedPage({
    authConfig: { mail_enabled: true, password_reset_enabled: true },
    override: call => {
      if (call.url === '/api/admin/accounts' && call.method === 'GET') {
        return json(200, { mail_enabled: true, accounts: [selfAdmin, peerAdmin, managedUser], invites });
      }
      if (call.url === '/api/admin/invites' && call.method === 'POST') {
        const created = { id: 101, ...call.body, invited_by_username: 'stub.admin', expired: false };
        invites.push(created);
        return json(201, created);
      }
      if (call.url === '/api/admin/accounts/2/revoke-sessions' && call.method === 'POST') {
        managedUser.active_sessions = 0;
        return json(200, { revoked_sessions: 2 });
      }
      return null;
    }
  }), { $, document } = p;

  await p.signedIn(ADMIN);
  const tabs = [...document.querySelectorAll('[role="tablist"][aria-label="Main navigation"] [role="tab"]')].filter(tab => !tab.hidden).map(tab => tab.textContent.trim());
  assert.deepEqual(tabs, ['Inventory', 'Reports & Analytics', 'Accounts']);

  p.click($('tab-accounts'));
  await until(() => $('admin-accounts-body').children.length === 3, 'admin accounts table loaded');
  const rows = [...$('admin-accounts-body').children];
  assert.match(rows[0].textContent, /Current account/, 'self account is not browser-manageable');
  assert.match(rows[1].textContent, /Managed via CLI only/, 'peer account admin is CLI-only');
  assert.equal(rows[0].querySelectorAll('button').length, 0);
  assert.equal(rows[1].querySelectorAll('button').length, 0);
  assert.ok(rows[2].querySelector('select'), 'non-admin user has role selector');

  // Create an invite with CSRF header.
  p.value('admin-invite-form', 'username', 'alex.stock');
  p.value('admin-invite-form', 'display_name', 'Alex Stock');
  p.value('admin-invite-form', 'email', 'alex@example.com');
  p.value('admin-invite-form', 'role', 'operator');
  p.submit($('admin-invite-form'));
  await until(() => $('admin-invites-body').children.length === 1, 'pending invite rendered');
  const inviteCall = p.state.calls.find(c => c.url === '/api/admin/invites' && c.method === 'POST');
  assert.equal(inviteCall.headers['X-CSRF-Token'], 'csrf-for-stub.admin');
  assert.deepEqual(inviteCall.body, { username: 'alex.stock', display_name: 'Alex Stock', email: 'alex@example.com', role: 'operator' });

  // Revoke managed user's Stockroom sessions.
  const revokeBtn = [...$('admin-accounts-body').children[2].querySelectorAll('button')].find(b => b.textContent === 'Revoke sessions');
  p.click(revokeBtn);
  await until(() => /Revoked Stockroom sessions/.test($('accounts-message').textContent), 'sessions revoked');
  const revokeCall = p.state.calls.find(c => c.url === '/api/admin/accounts/2/revoke-sessions' && c.method === 'POST');
  assert.equal(revokeCall.headers['X-CSRF-Token'], 'csrf-for-stub.admin');
});

test('stubbed service: account settings navigation active-state, tablist keyboard reachability, and session cleanup', async () => {
  const p = stubbedPage({
    authConfig: { mail_enabled: true, password_reset_enabled: true },
    override: call => {
      if (call.url === '/api/admin/accounts' && call.method === 'GET') {
        return json(200, { mail_enabled: true, accounts: [], invites: [] });
      }
      return null;
    }
  }), { $, document } = p;

  await p.signedIn(ADMIN);
  assert.equal($('tab-accounts').hidden, false, 'admin session renders Accounts tab');

  const checkAccountActive = () => {
    assert.equal($('tab-inventory').getAttribute('aria-selected'), 'false');
    assert.equal($('tab-reports').getAttribute('aria-selected'), 'false');
    assert.equal($('tab-accounts').getAttribute('aria-selected'), 'false');
    assert.equal($('tab-inventory').tabIndex, 0);
    assert.equal($('tab-reports').tabIndex, -1);
    assert.equal($('tab-accounts').tabIndex, -1);
    assert.equal($('account-menu-button').classList.contains('is-active'), true);
    assert.equal($('open-account-settings').getAttribute('aria-current'), 'page');
  };

  // 1. Opening Account settings from inventory
  p.click($('account-menu-button'));
  p.click($('open-account-settings'));
  assert.equal($('panel-account').hidden, false);
  checkAccountActive();

  // 2. Leaving Account settings via Back to inventory
  const backBtn = $('panel-account').querySelector('[data-open="inventory"]');
  p.click(backBtn);
  assert.equal($('panel-inventory').hidden, false);
  assert.equal($('tab-inventory').getAttribute('aria-selected'), 'true');
  assert.equal($('tab-reports').getAttribute('aria-selected'), 'false');
  assert.equal($('tab-accounts').getAttribute('aria-selected'), 'false');
  assert.equal($('tab-inventory').tabIndex, 0);
  assert.equal($('tab-reports').tabIndex, -1);
  assert.equal($('tab-accounts').tabIndex, -1);
  assert.equal($('account-menu-button').classList.contains('is-active'), false);
  assert.equal($('open-account-settings').hasAttribute('aria-current'), false);

  // 1 (cont). Opening Account settings from reports
  p.click($('tab-reports'));
  assert.equal($('panel-reports').hidden, false);
  assert.equal($('tab-reports').getAttribute('aria-selected'), 'true');
  p.click($('account-menu-button'));
  p.click($('open-account-settings'));
  assert.equal($('panel-account').hidden, false);
  checkAccountActive();

  // 2 (cont). Leaving Account settings via clicking #tab-reports
  p.click($('tab-reports'));
  assert.equal($('panel-reports').hidden, false);
  assert.equal($('tab-reports').getAttribute('aria-selected'), 'true');
  assert.equal($('tab-inventory').getAttribute('aria-selected'), 'false');
  assert.equal($('tab-accounts').getAttribute('aria-selected'), 'false');
  assert.equal($('tab-reports').tabIndex, 0);
  assert.equal($('tab-inventory').tabIndex, -1);
  assert.equal($('tab-accounts').tabIndex, -1);
  assert.equal($('account-menu-button').classList.contains('is-active'), false);
  assert.equal($('open-account-settings').hasAttribute('aria-current'), false);

  // 1 (cont). Opening Account settings from accounts
  p.click($('tab-accounts'));
  await until(() => $('panel-accounts').hidden === false, 'accounts panel shown');
  assert.equal($('tab-accounts').getAttribute('aria-selected'), 'true');
  p.click($('account-menu-button'));
  p.click($('open-account-settings'));
  assert.equal($('panel-account').hidden, false);
  checkAccountActive();

  // 2 (cont). Leaving Account settings via ArrowRight from #tab-inventory
  p.key($('tab-inventory'), 'ArrowRight');
  assert.equal($('panel-reports').hidden, false);
  assert.equal($('tab-reports').getAttribute('aria-selected'), 'true');
  assert.equal($('tab-inventory').getAttribute('aria-selected'), 'false');
  assert.equal($('tab-accounts').getAttribute('aria-selected'), 'false');
  assert.equal($('tab-reports').tabIndex, 0);
  assert.equal($('account-menu-button').classList.contains('is-active'), false);
  assert.equal($('open-account-settings').hasAttribute('aria-current'), false);

  // 2 (cont). Leaving Account settings via clicking #header-add-item
  p.click($('account-menu-button'));
  p.click($('open-account-settings'));
  assert.equal($('panel-account').hidden, false);
  checkAccountActive();
  p.click($('header-add-item'));
  assert.equal($('panel-add').hidden, false);
  assert.equal($('tab-inventory').getAttribute('aria-selected'), 'true');
  assert.equal($('tab-reports').getAttribute('aria-selected'), 'false');
  assert.equal($('tab-accounts').getAttribute('aria-selected'), 'false');
  assert.equal($('tab-inventory').tabIndex, 0);
  assert.equal($('account-menu-button').classList.contains('is-active'), false);
  assert.equal($('open-account-settings').hasAttribute('aria-current'), false);

  // 3. Opening panel-add and panel-manage keeps #tab-inventory aria-selected="true" and does not set is-active on #account-menu-button
  assert.equal($('panel-add').hidden, false);
  assert.equal($('tab-inventory').getAttribute('aria-selected'), 'true');
  assert.equal($('tab-reports').getAttribute('aria-selected'), 'false');
  assert.equal($('tab-accounts').getAttribute('aria-selected'), 'false');
  assert.equal($('account-menu-button').classList.contains('is-active'), false);
  assert.equal($('open-account-settings').hasAttribute('aria-current'), false);

  p.evaluate('showTab("manage")');
  assert.equal($('panel-manage').hidden, false);
  assert.equal($('tab-inventory').getAttribute('aria-selected'), 'true');
  assert.equal($('tab-reports').getAttribute('aria-selected'), 'false');
  assert.equal($('tab-accounts').getAttribute('aria-selected'), 'false');
  assert.equal($('account-menu-button').classList.contains('is-active'), false);
  assert.equal($('open-account-settings').hasAttribute('aria-current'), false);

  // 4. Signing out from Account settings clears #account-menu-button.is-active and #open-account-settings[aria-current]
  p.click($('account-menu-button'));
  p.click($('open-account-settings'));
  assert.equal($('panel-account').hidden, false);
  checkAccountActive();

  p.click($('account-menu-button'));
  p.click($('logout'));
  await until(() => !$('signin-panel').hidden, 'signed out from account settings');
  assert.equal($('account-menu-button').classList.contains('is-active'), false);
  assert.equal($('open-account-settings').hasAttribute('aria-current'), false);
});

test('stubbed service: active top-level tab persistence via URL hash and sanitization', async () => {
  const makeLocation = (initialHash = '', pathname = '/', search = '') => {
    const loc = { pathname, search, hash: initialHash };
    const history = {
      replaceState: (_state, _title, url) => {
        const parsed = new URL('http://127.0.0.1' + url);
        loc.pathname = parsed.pathname;
        loc.search = parsed.search;
        loc.hash = parsed.hash;
      }
    };
    return { location: loc, history };
  };

  // 1. Interactive switching updates or clears URL hash
  {
    const { location, history } = makeLocation();
    const p = stubbedPage({
      user: ADMIN,
      location,
      history,
      override: call => call.url === '/api/admin/accounts' ? json(200, { mail_enabled: true, accounts: [], invites: [] }) : null
    });
    await until(() => !p.$('app-content').hidden && p.inventoryLoaded(), 'signed-in inventory');
    assert.equal(location.hash, '', 'initial hash is empty');

    // Switch to reports
    p.click(p.$('tab-reports'));
    assert.equal(p.$('panel-reports').hidden, false);
    assert.equal(location.hash, '#reports', 'switching to reports sets #reports');

    // Switch to accounts
    p.click(p.$('tab-accounts'));
    await until(() => !p.$('panel-accounts').hidden, 'accounts panel shown');
    assert.equal(location.hash, '#accounts', 'switching to accounts sets #accounts');

    // Switch to account settings
    p.click(p.$('account-menu-button'));
    p.click(p.$('open-account-settings'));
    assert.equal(p.$('panel-account').hidden, false);
    assert.equal(location.hash, '#account', 'switching to account sets #account');

    // Switch to inventory clears hash
    p.click(p.$('tab-inventory'));
    assert.equal(p.$('panel-inventory').hidden, false);
    assert.equal(location.hash, '', 'switching to inventory clears hash');

    // Switch to reports, then switch to add clears hash
    p.click(p.$('tab-reports'));
    assert.equal(location.hash, '#reports');
    p.click(p.$('header-add-item'));
    assert.equal(p.$('panel-add').hidden, false);
    assert.equal(location.hash, '', 'switching to add clears hash');

    // Switch to reports, then switch to manage clears hash
    p.click(p.$('tab-reports'));
    assert.equal(location.hash, '#reports');
    p.evaluate('showTab("manage")');
    assert.equal(p.$('panel-manage').hidden, false);
    assert.equal(location.hash, '', 'switching to manage clears hash');
  }

  // 2. Refreshing with #reports, #accounts, #account restores that panel
  {
    const { location, history } = makeLocation('#reports');
    const p = stubbedPage({ user: ADMIN, location, history });
    await until(() => !p.$('app-content').hidden && !p.$('panel-reports').hidden, 'restored reports');
    assert.equal(p.$('panel-reports').hidden, false);
    assert.equal(location.hash, '#reports');
  }
  {
    const { location, history } = makeLocation('#accounts');
    const p = stubbedPage({
      user: ADMIN,
      location,
      history,
      override: call => call.url === '/api/admin/accounts' ? json(200, { mail_enabled: true, accounts: [], invites: [] }) : null
    });
    await until(() => !p.$('app-content').hidden && !p.$('panel-accounts').hidden, 'restored accounts');
    assert.equal(p.$('panel-accounts').hidden, false);
    assert.equal(location.hash, '#accounts');
  }
  {
    const { location, history } = makeLocation('#account');
    const p = stubbedPage({ user: ADMIN, location, history });
    await until(() => !p.$('app-content').hidden && !p.$('panel-account').hidden, 'restored account');
    assert.equal(p.$('panel-account').hidden, false);
    assert.equal(location.hash, '#account');
  }

  // 3. Refreshing #accounts as non-admin (OPERATOR/VIEWER) falls back to inventory and scrubs #accounts
  {
    const { location, history } = makeLocation('#accounts');
    const p = stubbedPage({ user: OPERATOR, location, history });
    await until(() => !p.$('app-content').hidden && !p.$('panel-inventory').hidden, 'operator fallback to inventory');
    assert.equal(p.$('panel-inventory').hidden, false);
    assert.equal(p.$('panel-accounts').hidden, true);
    assert.equal(location.hash, '', 'scrubbed #accounts for operator');
  }
  {
    const { location, history } = makeLocation('#accounts');
    const p = stubbedPage({ user: VIEWER, location, history });
    await until(() => !p.$('app-content').hidden && !p.$('panel-inventory').hidden, 'viewer fallback to inventory');
    assert.equal(p.$('panel-inventory').hidden, false);
    assert.equal(p.$('panel-accounts').hidden, true);
    assert.equal(location.hash, '', 'scrubbed #accounts for viewer');
  }

  // 4. Unknown/transient hashes (#add, #manage, #unknown) fall back to inventory
  for (const hash of ['#add', '#manage', '#unknown']) {
    const { location, history } = makeLocation(hash);
    const p = stubbedPage({ user: ADMIN, location, history });
    await until(() => !p.$('app-content').hidden && !p.$('panel-inventory').hidden, 'fallback to inventory for ' + hash);
    assert.equal(p.$('panel-inventory').hidden, false);
  }

  // 5. Signing out clears tab hash while unrelated #top is preserved
  {
    const { location, history } = makeLocation('#reports');
    const p = stubbedPage({ user: ADMIN, location, history });
    await until(() => !p.$('app-content').hidden && !p.$('panel-reports').hidden, 'reports restored before sign out');
    assert.equal(location.hash, '#reports');
    p.click(p.$('account-menu-button'));
    p.click(p.$('logout'));
    await until(() => !p.$('signin-panel').hidden, 'signed out from reports');
    assert.equal(location.hash, '', 'signing out clears #reports hash');
  }
  {
    const { location, history } = makeLocation('#top');
    const p = stubbedPage({ user: ADMIN, location, history });
    await until(() => !p.$('app-content').hidden && !p.$('panel-inventory').hidden, 'inventory loaded with #top');
    p.click(p.$('account-menu-button'));
    p.click(p.$('logout'));
    await until(() => !p.$('signin-panel').hidden, 'signed out with #top');
    assert.equal(location.hash, '#top', 'unrelated #top preserved on sign out');
  }
});

test('stubbed service: accounts tab controls disabled lifecycle on actions and error recovery', async () => {
  let accountsData = {
    mail_enabled: true,
    accounts: [
      { id: 3, username: 'stub.admin', display_name: 'Ada Admin', role: 'operator', can_manage_accounts: true, manageable: false, email: 'admin@example.com', email_verified: true, active_sessions: 1, oidc_linked_count: 0, disabled: false, locked: false },
      { id: 2, username: 'active.user', display_name: 'Active User', role: 'viewer', can_manage_accounts: false, manageable: true, email: 'active@example.com', email_verified: true, active_sessions: 1, oidc_linked_count: 0, disabled: false, locked: false },
      { id: 4, username: 'disabled.user', display_name: 'Disabled User', role: 'operator', can_manage_accounts: false, manageable: true, email: 'disabled@example.com', email_verified: false, active_sessions: 0, oidc_linked_count: 0, disabled: true, locked: true }
    ],
    invites: [
      { id: 201, username: 'invited.user', display_name: 'Invited User', email: 'invited@example.com', role: 'viewer', invited_by_username: 'stub.admin', expired: false }
    ]
  };

  let actionGate = null;
  let actionFailStatus = null;
  let reloadFailStatus = null;

  const p = stubbedPage({
    user: ADMIN,
    authConfig: { mail_enabled: true, password_reset_enabled: true },
    override: call => {
      if (call.url === '/api/admin/accounts' && call.method === 'GET') {
        if (reloadFailStatus) {
          const status = reloadFailStatus;
          reloadFailStatus = null;
          return json(status, { detail: 'Accounts reload failed' });
        }
        return json(200, accountsData);
      }
      if (call.url.startsWith('/api/admin/')) {
        const respond = () => {
          if (actionFailStatus) {
            const status = actionFailStatus;
            actionFailStatus = null;
            return json(status, { detail: `Admin action failed with ${status}` });
          }
          if (call.url === '/api/admin/invites' && call.method === 'POST') {
            return json(201, { id: 202, ...call.body, invited_by_username: 'stub.admin', expired: false });
          }
          return json(200, { ok: true });
        };
        if (actionGate) {
          return actionGate.promise.then(respond);
        }
        return respond();
      }
      return null;
    }
  });

  const getControls = () => {
    const rowButtons = [...p.document.querySelectorAll('#admin-accounts-body button, #admin-invites-body button')];
    const rowSelects = [...p.document.querySelectorAll('#admin-accounts-body select')];
    const refreshBtn = p.$('refresh-accounts');
    return { rowButtons, rowSelects, refreshBtn };
  };

  const assertAllDisabled = label => {
    const { rowButtons, rowSelects, refreshBtn } = getControls();
    assert.ok(rowButtons.length >= 6, `${label}: expected row buttons`);
    assert.ok(rowSelects.length >= 2, `${label}: expected row selects`);
    assert.equal(refreshBtn.disabled, true, `${label}: refresh-accounts disabled`);
    for (const btn of rowButtons) assert.equal(btn.disabled, true, `${label}: button "${btn.textContent}" disabled`);
    for (const sel of rowSelects) assert.equal(sel.disabled, true, `${label}: select disabled`);
  };

  const assertAllEnabled = label => {
    const { rowButtons, rowSelects, refreshBtn } = getControls();
    assert.ok(rowButtons.length >= 6, `${label}: expected row buttons`);
    assert.ok(rowSelects.length >= 2, `${label}: expected row selects`);
    assert.equal(refreshBtn.disabled, false, `${label}: refresh-accounts re-enabled`);
    for (const btn of rowButtons) assert.equal(btn.disabled, false, `${label}: button "${btn.textContent}" re-enabled`);
    for (const sel of rowSelects) assert.equal(sel.disabled, false, `${label}: select re-enabled`);
  };

  // Wait for initial inventory
  await until(() => !p.$('app-content').hidden && p.inventoryLoaded(), 'signed-in inventory');
  p.click(p.$('tab-accounts'));
  await until(() => p.document.querySelectorAll('#admin-accounts-body tr').length === 3, 'accounts loaded');
  assertAllEnabled('Initial load');

  const findButton = (parentSelector, text) => {
    const btn = [...p.document.querySelectorAll(`${parentSelector} button`)].find(b => b.textContent.trim() === text);
    assert.ok(btn, `Button with text "${text}" must exist in ${parentSelector}`);
    return btn;
  };

  const runGated = async (triggerFn, label) => {
    let gateResolve;
    actionGate = { promise: new Promise(res => { gateResolve = res; }) };
    triggerFn();
    await until(() => p.$('refresh-accounts').disabled, `${label} in flight`);
    assertAllDisabled(label + ' in flight');
    gateResolve();
    await until(() => !p.$('refresh-accounts').disabled, `${label} settled`);
    assertAllEnabled(label + ' settled');
    actionGate = null;
  };

  // 1. Disable
  await runGated(() => p.click(findButton('#admin-accounts-body', 'Disable')), 'Disable');

  // 2. Enable
  await runGated(() => p.click(findButton('#admin-accounts-body', 'Enable')), 'Enable');

  // 3. Save role
  await runGated(() => p.click(findButton('#admin-accounts-body', 'Save role')), 'Save role');

  // 4. Revoke sessions
  await runGated(() => p.click(findButton('#admin-accounts-body', 'Revoke sessions')), 'Revoke sessions');

  // 5. Unlock
  await runGated(() => p.click(findButton('#admin-accounts-body', 'Unlock')), 'Unlock');

  // 6. Submitting #admin-invite-form
  await runGated(() => {
    p.value('admin-invite-form', 'username', 'sam.invite');
    p.value('admin-invite-form', 'display_name', 'Sam Invite');
    p.value('admin-invite-form', 'email', 'sam@example.com');
    p.value('admin-invite-form', 'role', 'viewer');
    p.submit(p.$('admin-invite-form'));
  }, 'admin-invite-form');

  // 7. Error paths: API 500 error
  actionFailStatus = 500;
  await runGated(() => p.click(findButton('#admin-accounts-body', 'Disable')), 'Disable API 500');
  assert.match(p.$('accounts-message').textContent, /Admin action failed with 500/i);

  // 7. Error paths: API 400 error
  actionFailStatus = 400;
  await runGated(() => p.click(findButton('#admin-accounts-body', 'Save role')), 'Save role API 400');
  assert.match(p.$('accounts-message').textContent, /Admin action failed with 400/i);

  // 7. Error paths: reload error during loadAccounts after action success
  reloadFailStatus = 500;
  await runGated(() => p.click(findButton('#admin-accounts-body', 'Unlock')), 'Unlock with reload error');
  assert.match(p.$('accounts-message').textContent, /Accounts reload failed/i);
  assert.doesNotMatch(p.$('accounts-message').textContent, /Cleared login throttle/i);

  // 8. mail_enabled: false behavior
  accountsData = { ...accountsData, mail_enabled: false };
  p.click(p.$('refresh-accounts'));
  await until(() => !p.$('refresh-accounts').disabled, 'accounts refreshed with mail_enabled false');
  const resendBtn = findButton('#admin-invites-body', 'Resend');
  const revokeInviteBtn = findButton('#admin-invites-body', 'Revoke');
  assert.equal(resendBtn.disabled, true, 'Resend remains disabled when mail_enabled: false');
  assert.equal(revokeInviteBtn.disabled, false, 'Revoke re-enables when mail_enabled: false');
  const accountButtons = [...p.document.querySelectorAll('#admin-accounts-body button')];
  const accountSelects = [...p.document.querySelectorAll('#admin-accounts-body select')];
  for (const btn of accountButtons) assert.equal(btn.disabled, false, `Account button "${btn.textContent}" re-enabled`);
  for (const sel of accountSelects) assert.equal(sel.disabled, false, 'Account select re-enabled');

  // Also verify action lifecycle when mail_enabled: false (Revoke invite in flight and settled)
  let gateResolve;
  actionGate = { promise: new Promise(res => { gateResolve = res; }) };
  p.click(revokeInviteBtn);
  await until(() => p.$('refresh-accounts').disabled, 'Revoke invite in flight');
  assertAllDisabled('Revoke invite in flight with mail_enabled false');
  gateResolve();
  await until(() => !p.$('refresh-accounts').disabled, 'Revoke invite settled');
  assert.equal(findButton('#admin-invites-body', 'Resend').disabled, true, 'Resend stays disabled after Revoke settles');
  assert.equal(findButton('#admin-invites-body', 'Revoke').disabled, false, 'Revoke re-enables after Revoke settles');
  for (const btn of p.document.querySelectorAll('#admin-accounts-body button')) assert.equal(btn.disabled, false, 'Account button re-enabled');
  for (const sel of p.document.querySelectorAll('#admin-accounts-body select')) assert.equal(sel.disabled, false, 'Account select re-enabled');
  actionGate = null;
});

// ---- Disposable stack ----------------------------------------------------------------------------------
test('disposable stack: sign in, header navigation, item management, movement actor and sign-out', async () => {
  const { origin, operator: operatorAccount } = disposableTarget();
  const operator = await signedInClient(origin, operatorAccount, 'operator');

  // Own fixture: nothing is assumed about existing records.
  const seedSku = 'TEST-UISEED-' + Date.now().toString(36).toUpperCase();
  const seeded = await operator.call('POST', '/api/items', { sku: seedSku, name: 'UI seed item', initial_quantity: 3, minimum_stock: 1, unit_cost: '12.00' });
  assert.equal(seeded.status, 201, JSON.stringify(seeded.body));

  const pageJar = new CookieJar(), pageSend = sessionFetch(origin, pageJar);
  let failSearch = false;
  let ratesFixture = null;           // when set, only /api/exchange-rates is answered locally
  const rateResponses = [];          // status of every exchange-rate request the page made
  let ratesInFlight = 0;             // exchange-rate requests started but not yet answered
  const writes = [];
  const page = loadPage(async (url, options) => {
    if (failSearch && url.includes('include_archived=true')) throw new Error('Simulated offline search');
    if (options?.method) writes.push([url, options.method]);
    if (url === '/api/exchange-rates') {
      ratesInFlight++;
      try {
        const response = ratesFixture
          ? new Response(JSON.stringify(ratesFixture), { status: 200, headers: { 'Content-Type': 'application/json' } })
          : await pageSend(url, options);
        rateResponses.push(response.status);
        return response;
      } finally { ratesInFlight--; }
    }
    return pageSend(url, options);
  });
  const { $, window, click, submit, value } = page;

  // Not signed in: the page shows only the sign-in screen, and a wrong password is refused.
  await until(() => !$('signin-panel').hidden, 'sign-in screen');
  assert.equal($('app-content').hidden, true);
  page.signIn('no-such-user-' + Date.now().toString(36), 'a-password-that-does-not-exist');
  await until(() => $('signin-message').textContent === 'Invalid username or password' && !$('signin-fields').disabled, 'refused credentials');
  assert.equal($('app-content').hidden, true);
  assert.equal(pageJar.header(), '', 'a refused sign-in sets no session cookie');

  page.signIn(operatorAccount.username, operatorAccount.password);
  await until(() => !$('app-content').hidden && page.inventoryLoaded(), 'inventory loaded after sign-in');
  assert.equal($('signin-password').value, '');
  assert.equal($('session-role').textContent, 'Operator');
  assert.equal($('session-username').textContent, '@' + operator.session.user.username);
  assert.ok(pageJar.header(), 'the server set a session cookie');
  assert.equal($('panel-manage').hidden, true);
  assert.equal($('panel-add').hidden, true);

  page.key($('tab-inventory'), 'ArrowRight');
  assert.equal($('panel-reports').hidden, false);
  assert.equal($('tab-reports').getAttribute('aria-selected'), 'true');
  click($('tab-inventory'));
  $('inventory-search').value = seedSku.toLowerCase(); submit($('inventory-search-form'));
  await until(() => [...$('items').children].some(row => row.textContent.includes(seedSku)), 'inventory search finds the fixture');
  click([...$('items').children].find(row => row.textContent.includes(seedSku)).querySelector('button'));
  await until(() => !$('item-workspace').hidden, 'fixture item selected');
  assert.equal($('selected-sku').textContent, seedSku);
  assert.equal($('selected-quantity').textContent, '3');

  const sku = 'TEST-UI-' + Date.now().toString(36).toUpperCase();
  $('manage-search').value = sku; submit($('manage-search-form'));
  await until(() => !$('add-missing').hidden, 'missing item suggestion');
  click($('add-missing'));
  assert.equal($('panel-add').hidden, false);
  assert.equal($('item-form').elements.namedItem('sku').value, sku);
  assert.equal($('created-actions').hidden, true);
  value('item-form', 'name', 'UI verification item');
  value('item-form', 'initial_quantity', '0');
  value('item-form', 'minimum_stock', '2');
  value('item-form', 'unit_cost', '4.25');
  $('item-form').elements.namedItem('unit_cost').dispatchEvent(new window.Event('input'));

  // The test stack has no internet, so the real API reports rates as unavailable. The page must say so
  // and still allow saving; this is the fallback path, exercised for real.
  await until(() => rateResponses.length >= 1, 'first exchange-rate request answered by the real API');
  assert.equal(rateResponses[0], 503, 'the disposable stack is offline by design, so rates must be unavailable');
  assert.ok($('add-conversion').textContent.includes('estimates unavailable'), $('add-conversion').textContent);

  // The rate-preview rendering is checked with a fixture answered locally for this one endpoint only.
  // Opening the Add tab starts more than one rate request. Let every real-API request finish first,
  // otherwise a late 503 could overwrite the fixture rates the page is about to load.
  await until(() => ratesInFlight === 0, 'earlier exchange-rate requests settled');
  await pause(100);
  ratesFixture = { base: 'USD', date: '2026-01-02', rates: { EUR: '0.9', HUF: '350' }, source: 'Test fixture', stale: false };
  const requestsSoFar = rateResponses.length;
  page.evaluate('showTab("inventory"); showTab("add");');
  await until(() => rateResponses.length > requestsSoFar && ratesInFlight === 0 && rateResponses[rateResponses.length - 1] === 200, 'fixture exchange rates loaded');
  await until(() => $('add-conversion').textContent.includes('Reference rates:'), 'exchange preview ready');
  const euros = new Intl.NumberFormat('en-IE', {style: 'currency', currency: 'EUR', minimumFractionDigits: 2, maximumFractionDigits: 2}).format(4.25 * 0.9);
  const forints = new Intl.NumberFormat('en-IE', {style: 'currency', currency: 'HUF', minimumFractionDigits: 0, maximumFractionDigits: 0}).format(4.25 * 350);
  assert.doesNotMatch(forints, /\.\d/, 'forints are shown without decimals');
  assert.ok($('add-conversion').textContent.includes(euros), $('add-conversion').textContent);
  assert.ok($('add-conversion').textContent.includes(forints), $('add-conversion').textContent);
  assert.equal($('item-form').elements.namedItem('sku').value, sku, 'switching tabs keeps the form');
  ratesFixture = null;

  submit($('item-form'));
  await until(() => !$('created-actions').hidden && !$('view-created').disabled, 'item creation');
  assert.ok($('item-message').textContent.includes('exchange rates were unavailable'), $('item-message').textContent);
  assert.equal($('item-fields').disabled, true);
  click($('view-created'));
  await until(() => $('selected-sku').textContent === sku && !$('item-workspace').hidden, 'created item selection');
  assert.equal($('selected-status').textContent, 'Out of stock');
  assert.ok($('saved-conversion').textContent.includes('Saved unit cost:'));
  assert.ok($('saved-conversion').textContent.includes('unavailable'), 'saved without a rate snapshot');
  click($('tab-inventory'));
  $('item-view').value = 'out'; $('inventory-search').value = sku; submit($('inventory-search-form'));
  await until(() => $('items').getAttribute('aria-busy') === 'false' && $('items').children.length === 1 && $('items').textContent.includes(sku), 'out-of-stock inventory filter');
  assert.ok($('items').textContent.includes('Out of stock'));
  assert.ok($('items').textContent.includes('4.25'));
  click($('items').querySelector('button'));
  await until(() => !$('panel-manage').hidden && !$('item-workspace').hidden && $('selected-sku').textContent === sku, 'return to zero-stock item');
  click($('tab-details'));
  value('edit-form', 'name', 'UI verification <b>sample</b>');
  value('edit-form', 'minimum_stock', '3');
  value('edit-form', 'unit_cost', '9.50');
  submit($('edit-form'));
  await until(() => $('edit-message').textContent === 'Item details saved.' && !$('edit-fields').disabled, 'detail editing');
  assert.equal($('selected-name').textContent, 'UI verification <b>sample</b>');
  assert.equal($('selected-name').querySelector('b'), null, 'Names render as text, not HTML');
  click($('archive-item'));
  await until(() => $('archive-item').textContent === 'Restore item' && !$('archive-item').disabled, 'archive zero-stock item');
  assert.equal($('edit-fields').disabled, true);
  assert.equal($('movement-fields').disabled, true);
  click($('tab-history'));
  await until(() => $('history-message').textContent === 'No movements on this page.', 'archived history readable');
  $('manage-search').value = sku; submit($('manage-search-form'));
  await until(() => $('search-results').textContent.includes('Archived'), 'archived item direct search');
  click($('tab-details')); click($('archive-item'));
  await until(() => $('archive-item').textContent === 'Archive item' && !$('edit-fields').disabled, 'restore item');
  click($('tab-stock'));
  value('movement-form', 'direction', 'delivery'); value('movement-form', 'quantity', '2');
  value('movement-form', 'reason', 'UI test delivery');
  const before = writes.filter(([url]) => url.endsWith('/movements')).length;
  submit($('movement-form')); submit($('movement-form'));
  await until(() => $('selected-quantity').textContent === '2' && !$('movement-fields').disabled, 'delivery saved');
  assert.equal(writes.filter(([url]) => url.endsWith('/movements')).length, before + 1, 'Double submit blocked');
  value('movement-form', 'direction', 'withdrawal'); value('movement-form', 'quantity', '3');
  value('movement-form', 'reason', 'Excess withdrawal'); submit($('movement-form'));
  await until(() => $('movement-message').textContent === 'Insufficient stock' && !$('movement-fields').disabled, 'insufficient stock displayed');
  assert.equal($('selected-quantity').textContent, '2');
  value('movement-form', 'quantity', '2'); value('movement-form', 'reason', 'UI test withdrawal'); submit($('movement-form'));
  await until(() => $('selected-quantity').textContent === '0' && !$('movement-fields').disabled, 'withdrawal saved');
  click($('tab-history'));
  await until(() => $('history').children.length === 2, 'movement history refreshed');
  for (const row of $('history').children) {
    assert.equal(row.children[3].textContent, operator.session.user.username, 'each movement shows the signed-in username that recorded it');
  }
  click($('tab-details')); click($('archive-item'));
  await until(() => $('archive-item').textContent === 'Restore item' && !$('archive-item').disabled, 'archive test record');

  // An unavailable search must never suggest that the item does not exist.
  failSearch = true;
  $('manage-search').value = 'offline'; submit($('manage-search-form'));
  await until(() => $('search-message').classList.contains('error'), 'search failure displayed');
  assert.equal($('add-missing').hidden, true);
  failSearch = false;
  click($('tab-inventory'));
  $('item-view').value = 'archived'; $('item-view').dispatchEvent(new window.Event('change'));
  $('inventory-search').value = sku; submit($('inventory-search-form'));
  await until(() => $('items').textContent.includes(sku), 'archived inventory filter and search');
  click($('items').querySelector('button'));
  await until(() => !$('item-workspace').hidden && !$('archived-notice').hidden, 'inventory Manage shortcut');
  assert.equal($('section-details').hidden, false);

  for (const query of ["' OR 1=1 --", '%', '_']) {
    const result = await operator.call('GET', '/api/items?' + new URLSearchParams({search: query, include_archived: 'true', limit: '500'}));
    assert.equal(result.status, 200);
    assert.ok(result.body.every(item => (item.sku + ' ' + item.name).toLowerCase().includes(query.toLowerCase())), 'Search treats query as literal text');
  }

  // Server-side state agrees with what the page showed.
  const final = await operator.call('GET', '/api/items?include_archived=true&limit=500&search=' + encodeURIComponent('TEST-UI'));
  const created = final.body.find(item => item.sku === sku);
  assert.ok(created && created.archived === true && created.quantity === 0 && created.minimum_stock === 3 && created.unit_cost === '9.50');
  assert.equal(final.body.find(item => item.sku === seedSku)?.quantity, 3, 'fixture item untouched');

  // Sign out through the page: the cookie is cleared and the old session no longer works.
  const staleCookie = pageJar.header();
  click($('logout'));
  await until(() => !$('signin-panel').hidden, 'sign-out');
  assert.equal($('signin-message').textContent, 'You have been signed out.');
  assert.equal($('items').children.length, 0);
  assert.equal(pageJar.header(), '', 'the session cookie was cleared');
  const reused = await fetch(origin + '/api/items', { headers: { Cookie: staleCookie, Origin: AUTH_ORIGIN } });
  assert.equal(reused.status, 401, 'the signed-out session cannot be reused');
  console.log(`UI verification items left in the disposable database: ${sku}, ${seedSku}`);
});

test('disposable stack: a viewer account gets a read-only interface and the server refuses writes', async () => {
  const { origin, operator: operatorAccount, viewer: viewerAccount } = disposableTarget();
  const operator = await signedInClient(origin, operatorAccount, 'operator');
  const viewer = await signedInClient(origin, viewerAccount, 'viewer');
  const sku = 'TEST-UIVIEW-' + Date.now().toString(36).toUpperCase();
  const seeded = await operator.call('POST', '/api/items', { sku, name: 'Viewer fixture', initial_quantity: 2, minimum_stock: 1, unit_cost: '1.00' });
  assert.equal(seeded.status, 201, JSON.stringify(seeded.body));

  // Server side: no cookie means 401; a viewer cannot write even with a valid CSRF token.
  const anonymous = await sessionFetch(origin, new CookieJar())('/api/items');
  assert.equal(anonymous.status, 401);
  const refused = await viewer.call('POST', '/api/items', { sku: sku + '-X', name: 'Not allowed', initial_quantity: 0, minimum_stock: 0, unit_cost: '1.00' });
  assert.equal(refused.status, 403);
  assert.equal((await viewer.call('GET', '/api/items?search=' + encodeURIComponent(sku))).status, 200);

  const jar = new CookieJar(), send = sessionFetch(origin, jar), writes = [];
  const page = loadPage(async (url, options) => {
    if (options?.method && url !== '/api/session') writes.push([url, options.method]);
    return send(url, options);
  });
  const { $, click, submit } = page;
  await until(() => !$('signin-panel').hidden, 'sign-in screen');
  page.signIn(viewerAccount.username, viewerAccount.password);
  await until(() => !$('app-content').hidden && page.inventoryLoaded(), 'viewer signed in');
  assert.ok($('session-role').textContent.startsWith('Viewer'));
  assert.equal($('readonly-banner').hidden, false);
  assert.equal($('header-add-item').hidden, true);
  click($('header-add-item'));
  assert.equal($('panel-add').hidden, true);

  click($('tab-reports'));
  click($('tab-inventory'));
  $('inventory-search').value = sku.toLowerCase(); submit($('inventory-search-form'));
  await until(() => [...$('items').children].some(row => row.textContent.includes(sku)), 'inventory search finds the fixture');
  click([...$('items').children].find(row => row.textContent.includes(sku)).querySelector('button'));
  await until(() => !$('item-workspace').hidden, 'viewer item opened');
  assert.equal($('tab-stock').hidden, true);
  assert.equal($('edit-form').hidden, true);
  assert.equal($('readonly-details').hidden, false);
  assert.equal($('selected-quantity').textContent, '2');
  click($('tab-history'));
  await until(() => $('history').children.length === 1, 'viewer history');
  assert.equal($('history').children[0].children[3].textContent, operator.session.user.username, 'the history names the operator who recorded the opening stock');
  assert.equal(writes.length, 0, 'a viewer session sends no write requests');

  click($('logout'));
  await until(() => !$('signin-panel').hidden, 'viewer sign-out');
  assert.equal(jar.header(), '');
});
