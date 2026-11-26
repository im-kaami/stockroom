'use strict';
const $ = id => document.getElementById(id);
const pageSize = 50;
// Analytics is a separate application (InsightForge). It opens in its own tab and is never embedded here.
// The hosted OIDC start endpoint is the entry point so signed-in Google users need no second click; deeper routes are not assumed.
const ANALYTICS_URL = 'https://insights.mihbuild.tech/api/auth/oidc/start';
// The three fixed reports. Titles, questions and summaries must match integrations/insightforge/experience-definition.json;
// the figures come from GET /api/reports/saved/{id}, never from this list.
const SAVED_REPORTS_CATALOG = [
  {
    id: 'low_stock_value_now',
    title: 'Low-stock value',
    question: 'What is the total stock value of the items that are low on stock?',
    summary: "Valuation at current purchase cost of active items that are low on stock (status = 'low'), grouped by currency label without summing different or unlabelled currencies.",
    description: 'Current purchase value of active items at or below minimum stock, grouped by currency.',
    scope: 'Active items right now. Each currency label is totalled separately.'
  },
  {
    id: 'weekly_movements_prev_utc_week',
    title: 'Last week\u2019s movements',
    question: 'How many units were received and withdrawn last week?',
    summary: 'Total units received, withdrawn and net change across all items (archived history included) for the previous complete UTC Monday-Sunday week, with zero totals for an empty week.',
    description: 'Units received, withdrawn and net change for the last completed UTC week.',
    scope: 'Previous complete week, Monday to Sunday in UTC. All items, archived history included.'
  },
  {
    id: 'control_most_withdrawn_yesterday',
    title: 'Yesterday\u2019s top withdrawal',
    question: 'Which item had the most withdrawals yesterday?',
    summary: 'Single item with the highest positive units withdrawn on the previous UTC calendar day (archived items included, ties broken by SKU).',
    description: 'Item with the highest units withdrawn on the previous UTC day.',
    scope: 'Previous UTC calendar day. Archived items included; a tie goes to the lower SKU.'
  }
];
// Points a link at another site so it opens in a new tab without giving that page a handle on this one.
function externalLink(anchor, url) {
  let target;
  try { target = new URL(url); } catch { return false; }
  if (target.protocol !== 'http:' && target.protocol !== 'https:') return false;
  anchor.href = target.href; anchor.target = '_blank'; anchor.rel = 'noopener noreferrer';
  return true;
}
externalLink($('reports-open-insightforge'), ANALYTICS_URL);
let items = [], selected = null, createdItem = null;
let offset = 0, historyOffset = 0;
let listVersion = 0, searchVersion = 0, selectionVersion = 0, historyVersion = 0, reportVersion = 0, reportsStatusVersion = 0, accountsVersion = 0;
let busy = false, listLoading = false, reportLoading = false, reportsStatusLoading = false, accountsLoading = false, searchTimer;
let accountsBusy = false, accountSettingsBusy = false, authActionBusy = false;
let exchangeRates = null;
// On-demand saved reports: id -> {phase: 'idle' | 'loading' | 'ready' | 'error', data, error, version}. Lives here, not in the
// DOM, so refreshing the check status or switching tabs never loses a result or an answer still on its way.
const savedReports = {};
let currentTab = 'inventory', currentSubtab = 'stock';
// Signed-in state lives only in memory: the session itself is an HttpOnly cookie the page cannot read,
// and the CSRF token is kept in this variable only (never in storage, the DOM or the URL).
let session = null, csrfToken = null, sessionEpoch = 0;
let authConfig = {mail_enabled: false, password_reset_enabled: false};
// Single-use fragment tokens live only in memory after immediate URL scrubbing via history.replaceState.
let pendingAction = null;
let signingIn = false, signingOut = false, refreshingSession = false, signinLockTimer;
const UNSAFE_NO_CONNECTION = 'Connection interrupted. Check the item and history before submitting again; your change may have saved.';

class ApiError extends Error {
  constructor(text, details = {}) { super(text); Object.assign(this, details); }
}

// GET by default; a body means POST unless a method is given. Every request carries the session cookie
// (same origin) and, for unsafe methods, the in-memory CSRF token.
async function api(path, body, method, options = {}) {
  method = method || (body === undefined ? 'GET' : 'POST');
  const unsafe = method !== 'GET';
  const epoch = sessionEpoch;
  const init = {credentials: 'same-origin'};
  if (unsafe) {
    init.method = method; init.headers = {};
    if (csrfToken) init.headers['X-CSRF-Token'] = csrfToken;
    if (body !== undefined) { init.headers['Content-Type'] = 'application/json'; init.body = JSON.stringify(body); }
  }
  let response;
  try { response = await fetch('/api' + path, init); }
  catch {
    if (!options.anonymous && epoch !== sessionEpoch) throw new ApiError('', {silent: true, stale: true});
    throw new ApiError(options.networkMessage || (unsafe ? UNSAFE_NO_CONNECTION : 'Cannot reach the application. Please try refreshing.'));
  }
  // The person signed out, or the session ended, while this request was in flight: drop its result.
  if (!options.anonymous && epoch !== sessionEpoch) throw new ApiError('', {silent: true, stale: true});
  let data = null;
  if (response.status !== 204) {
    try { data = await response.json(); }
    catch {
      if (response.ok || ![401, 403, 429].includes(response.status)) {
        throw new ApiError('The service is unavailable. Check the item before retrying a change.', {status: response.status});
      }
    }
  }
  // Reading the body takes a moment too: a sign-out during it must not let this answer reach the next session.
  if (!options.anonymous && epoch !== sessionEpoch) throw new ApiError('', {silent: true, stale: true});
  if (!response.ok) throw failure(response, data, unsafe, options);
  return data;
}
function failure(response, data, unsafe, options) {
  const detail = typeof data?.detail === 'string' ? data.detail :
    Array.isArray(data?.detail) ? data.detail.map(e => `${e.loc.slice(1).join('.')}: ${e.msg}`).join('; ') : 'Request failed';
  const status = response.status;
  if (status === 401 && !options.anonymous) {
    leaveSession(unsafe ? 'Your session has ended, so your last change was not saved. Sign in again to continue.' :
      'Your session has ended. Sign in again to continue.');
    return new ApiError('Your session has ended.', {status, silent: true});
  }
  if (status === 403) {
    // The server may know something this page does not (a changed role, or a newer sign-in in another tab).
    if (!options.anonymous) refreshSession();
    return new ApiError(forbiddenText(detail), {status});
  }
  if (status === 429) {
    const wait = retryAfterSeconds(response.headers.get('Retry-After'));
    const subject = options.anonymous ? 'sign-in attempts' : 'requests';
    return new ApiError(`Too many ${subject}. ${wait === null ? 'Try again later.' : 'Try again in ' + waitText(wait) + '.'}`, {status, retryAfter: wait});
  }
  return new ApiError(detail, {status});
}
function forbiddenText(detail) {
  if (/operator role/i.test(detail)) return 'Your account has read-only access, so this change was not made. Ask an operator to make it.';
  if (/csrf/i.test(detail)) return 'Your session security token was out of date and has been refreshed. Please try again.';
  if (/origin/i.test(detail)) return 'This page is not opened from an address the service accepts. Open the application from its usual address and try again.';
  return detail || 'You do not have permission to do this.';
}
function retryAfterSeconds(header) {
  if (!/^\d{1,7}$/.test((header || '').trim())) return null;
  return Math.min(Math.max(Number(header), 1), 86400);
}
function waitText(seconds) {
  if (seconds <= 90) return `${seconds} second${seconds === 1 ? '' : 's'}`;
  const minutes = Math.ceil(seconds / 60);
  return minutes < 90 ? `about ${minutes} minutes` : `about ${Math.ceil(minutes / 60)} hours`;
}
function message(id, text, error = false) {
  $(id).textContent = text;
  $(id).classList.toggle('error', error);
}
// Shows a failed request in a message area. Errors from a request that was cancelled by a sign-out or a
// session end are dropped: the page has already moved to the sign-in screen.
function report(id, error) { if (!error.silent) message(id, error.message, true); }
const canWrite = () => session?.role === 'operator';
const canManageAccounts = () => Boolean(session?.can_manage_accounts);
function cell(row, text, className = '') {
  const td = document.createElement('td'); td.textContent = text; td.className = className;
  row.append(td); return td;
}
function statusOf(item) { return item.archived ? 'Archived' : item.quantity === 0 ? 'Out of stock' : item.quantity <= item.minimum_stock ? 'Low stock' : 'In stock'; }
function badgeClass(item) { return 'badge' + (item.archived ? ' archived' : item.quantity === 0 ? ' out' : item.quantity <= item.minimum_stock ? ' low' : ''); }
function count(value) { return value.toLocaleString(); }

function closeAccountMenu(focusTrigger = false) {
  const trigger = $('account-menu-button'), panel = $('account-menu-panel');
  if (!trigger || !panel || panel.hidden) return;
  panel.hidden = true;
  trigger.setAttribute('aria-expanded', 'false');
  if (focusTrigger) trigger.focus();
}
function toggleAccountMenu() {
  const trigger = $('account-menu-button'), panel = $('account-menu-panel');
  const open = panel.hidden;
  panel.hidden = !open;
  trigger.setAttribute('aria-expanded', String(open));
  if (open) $('open-account-settings').focus();
}
$('account-menu-button').addEventListener('click', event => {
  event.stopPropagation();
  toggleAccountMenu();
});
document.addEventListener('click', event => {
  if (!$('account-menu-panel').hidden && !event.target.closest('.account-menu')) {
    closeAccountMenu(false);
  }
});
document.addEventListener('keydown', event => {
  if (event.key === 'Escape' && !$('account-menu-panel').hidden) {
    event.preventDefault();
    closeAccountMenu(true);
  }
});

const PERSISTED_TABS = new Set(['reports', 'accounts', 'account']);
const TAB_HASH_RE = /^#(inventory|reports|accounts|account)$/;

function readTabFromHash() {
  if (typeof location === 'undefined' || !location || typeof location.hash !== 'string') return null;
  const match = location.hash.match(TAB_HASH_RE);
  return match ? match[1] : null;
}

function syncTabHash(tab) {
  if (typeof location === 'undefined' || !location || typeof history === 'undefined' || !history || typeof history.replaceState !== 'function') return;
  const currentHash = typeof location.hash === 'string' ? location.hash : '';
  const nextHash = PERSISTED_TABS.has(tab) ? '#' + tab : '';
  if (nextHash) {
    if (currentHash === nextHash) return;
  } else if (!TAB_HASH_RE.test(currentHash)) {
    return; // Do not clobber unrelated fragments (e.g. #top)
  }
  try {
    history.replaceState(null, '', (location.pathname || '/') + (location.search || '') + nextHash);
  } catch { /* ignore restricted history environments */ }
}

function showTab(name, focus = false) {
  if (!session || !['inventory', 'add', 'manage', 'reports', 'account', 'accounts'].includes(name)) return;
  if (name === 'add' && !canWrite()) return;
  if (name === 'accounts' && !canManageAccounts()) return;
  closeAccountMenu(false);
  currentTab = name;
  syncTabHash(name);
  const isAccount = name === 'account';
  const navTab = name === 'reports' ? 'reports' : name === 'accounts' ? 'accounts' : isAccount ? null : 'inventory';
  const focusTab = navTab || 'inventory';
  document.querySelectorAll('[data-tab]').forEach(button => {
    button.setAttribute('aria-selected', String(button.dataset.tab === navTab));
    button.tabIndex = button.dataset.tab === focusTab ? 0 : -1;
  });
  $('account-menu-button').classList.toggle('is-active', isAccount);
  if (isAccount) $('open-account-settings').setAttribute('aria-current', 'page');
  else $('open-account-settings').removeAttribute('aria-current');
  for (const panel of ['inventory', 'add', 'manage', 'reports', 'account', 'accounts']) {
    $('panel-' + panel).hidden = panel !== name;
  }
  if (focus && $('tab-' + name)) $('tab-' + name).focus();
  if (name === 'inventory') loadItems();
  if (name === 'add' || (name === 'manage' && canWrite())) loadExchangeRates();
  if (name === 'reports') { renderReportsCatalog(); loadReportsStatus(); }
  if (name === 'account') { renderAccountSettings(); loadAuthConfig(); }
  if (name === 'accounts') { loadAccounts(); }
}
function showSubtab(name, focus = false) {
  if (name === 'stock' && !canWrite()) name = 'details';
  currentSubtab = name;
  document.querySelectorAll('[data-subtab]').forEach(button => {
    const active = button.dataset.subtab === name;
    button.setAttribute('aria-selected', String(active)); button.tabIndex = active ? 0 : -1;
    $('section-' + button.dataset.subtab).hidden = !active;
  });
  if (focus) $('tab-' + name).focus();
  if (name === 'history' && selected) loadHistory();
  if (name === 'report' && selected) loadDailyReport();
}
function wireTabs(selector, attribute, handler) {
  document.querySelectorAll(selector).forEach(button => {
    button.addEventListener('click', () => handler(button.dataset[attribute]));
    button.addEventListener('keydown', event => {
      const buttons = [...document.querySelectorAll(selector)].filter(candidate => !candidate.hidden);
      const index = buttons.indexOf(button);
      if (index < 0) return;
      let next;
      if (event.key === 'ArrowRight') next = (index + 1) % buttons.length;
      else if (event.key === 'ArrowLeft') next = (index + buttons.length - 1) % buttons.length;
      else if (event.key === 'Home') next = 0;
      else if (event.key === 'End') next = buttons.length - 1;
      else return;
      event.preventDefault(); handler(buttons[next].dataset[attribute], true);
    });
  });
}
wireTabs('[data-tab]', 'tab', showTab);
wireTabs('[data-subtab]', 'subtab', showSubtab);
document.querySelectorAll('[data-open]').forEach(button => button.addEventListener('click', () => {
  if (button.dataset.open === 'add') prepareAdd();
  else showTab(button.dataset.open);
}));
document.querySelector('.brand').addEventListener('click', event => { event.preventDefault(); showTab('inventory'); });

function syncControls() {
  $('header-add-item').disabled = busy;
  $('account-menu-button').disabled = signingOut;
  $('item-fields').disabled = busy || Boolean(createdItem);
  $('view-created').disabled = $('add-another').disabled = busy;
  $('manage-search').disabled = $('find-button').disabled = $('add-missing').disabled = busy;
  $('inventory-add-missing').disabled = busy;
  $('refresh-selected').disabled = busy;
  $('refresh').disabled = listLoading;
  $('refresh').setAttribute('aria-busy', String(listLoading));
  $('refresh-reports-status').disabled = reportsStatusLoading;
  $('refresh-reports-status').setAttribute('aria-busy', String(reportsStatusLoading));
  $('refresh-accounts').disabled = accountsLoading || accountsBusy;
  $('refresh-accounts').setAttribute('aria-busy', String(accountsLoading));
  document.querySelectorAll('#items button, #search-results button').forEach(button => {
    button.disabled = busy || (listLoading && button.closest('#items') !== null);
  });
  $('movement-fields').disabled = busy || !selected || selected.archived;
  $('edit-fields').disabled = busy || !selected || selected.archived;
  $('report-fields').disabled = busy || reportLoading || !selected;
  $('archive-item').disabled = busy || !selected || (!selected.archived && selected.quantity !== 0);
  $('logout').disabled = busy || signingOut;
  $('signin-submit').disabled = signingIn || signinLockTimer !== undefined;
  $('signin-fields').disabled = signingIn;
  $('forgot-password-fields').disabled = authActionBusy;
  $('invite-fields').disabled = authActionBusy;
  $('reset-fields').disabled = authActionBusy;
  $('verify-email-confirm').disabled = authActionBusy || !pendingAction || pendingAction.kind !== 'verify-email';
  $('account-email-fields').disabled = accountSettingsBusy || !authConfig.mail_enabled;
  $('change-password-fields').disabled = accountSettingsBusy;
  $('admin-invite-fields').disabled = accountsBusy || !authConfig.mail_enabled;
  const accountsControlsBusy = accountsBusy || accountsLoading;
  document.querySelectorAll('#admin-accounts-body button, #admin-accounts-body select, #admin-invites-body button').forEach(control => {
    control.disabled = accountsControlsBusy || (control.dataset.requiresMail === 'true' && !authConfig.mail_enabled);
  });
}
function setBusy(value) { busy = value; syncControls(); }

function utcDateString(daysAgo = 0) {
  const now = new Date();
  const utc = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() - daysAgo));
  return utc.toISOString().slice(0, 10);
}
function ensureReportDates() {
  if (!$('report-end').value) $('report-end').value = utcDateString(0);
  if (!$('report-start').value) $('report-start').value = utcDateString(29);
}
function clearReportView() {
  ++reportVersion; reportLoading = false;
  $('report-days').replaceChildren();
  message('report-message', '');
  $('report-results').hidden = true;
  $('report-empty').hidden = true;
  $('report-table-wrap').hidden = true;
}

async function loadItems() {
  if (!session) return;
  const version = ++listVersion;
  listLoading = true; syncControls();
  message('notice', 'Loading inventory…');
  $('previous').disabled = $('next').disabled = true;
  $('items').setAttribute('aria-busy', 'true');
  const view = $('item-view').value;
  const params = new URLSearchParams({limit: String(pageSize + 1), offset: String(offset),
    low_stock: String(view === 'low'), out_of_stock: String(view === 'out'), archived: String(view === 'archived'), search: $('inventory-search').value.trim()});
  try {
    const data = await api('/items?' + params);
    if (version !== listVersion) return;
    items = data.slice(0, pageSize);
    $('items').replaceChildren();
    for (const item of items) {
      const row = document.createElement('tr');
      cell(row, item.name); cell(row, item.sku, 'sku-cell');
      cell(row, count(item.quantity), 'numeric on-hand' + (item.archived ? '' : item.quantity === 0 ? ' out' : item.quantity <= item.minimum_stock ? ' low' : ''));
      cell(row, count(item.minimum_stock), 'numeric');
      const costCell = cell(row, '', 'numeric cost-cell');
      const original = document.createElement('span');
      original.textContent = item.cost_currency === 'USD' ? money(item.unit_cost, 'USD') : item.unit_cost + ' \u00b7 currency not set';
      costCell.append(original);
      const equivalent = document.createElement('small');
      const fx = fxFor(item);
      equivalent.textContent = fx ? equivalents(item.unit_cost, fx) : 'Equivalents unavailable';
      if (fx) equivalent.title = fx.label;
      equivalent.className = fx ? fx.kind : 'none';
      costCell.append(equivalent);
      const badge = document.createElement('span'); badge.className = badgeClass(item); badge.textContent = statusOf(item);
      cell(row, '').append(badge);
      const button = document.createElement('button'); button.type = 'button'; button.className = 'row-action';
      const verb = canWrite() ? 'Manage' : 'View';
      button.textContent = verb; button.setAttribute('aria-label', `${verb} ${item.name}, ${item.sku}`);
      button.addEventListener('click', () => selectItem(item.id)); cell(row, '').append(button);
      $('items').append(row);
    }
    $('empty').hidden = items.length !== 0;
    $('previous').disabled = offset === 0;
    $('next').disabled = data.length <= pageSize;
    $('page-label').textContent = `Page ${offset / pageSize + 1}`;
    message('notice', items.length ? `Showing ${offset + 1}–${offset + items.length}${view === 'archived' ? ' · Archived items' : ''}` : 'No matching items.');
  } catch (error) {
    if (version !== listVersion) return;
    $('items').replaceChildren(); $('empty').hidden = true;
    report('notice', error);
    $('previous').disabled = offset === 0;
  } finally {
    if (version === listVersion) { listLoading = false; $('items').setAttribute('aria-busy', 'false'); syncControls(); }
  }
}

async function findItems() {
  if (!session) return;
  clearTimeout(searchTimer);
  const version = ++searchVersion;
  const term = $('manage-search').value.trim();
  $('search-results').replaceChildren(); $('add-missing').hidden = true;
  if (!term) { message('search-message', 'Enter an item name or SKU. Search includes archived items.'); return; }
  message('search-message', 'Searching…');
  try {
    const results = await api('/items?' + new URLSearchParams({search: term, include_archived: 'true', limit: '11'}));
    if (version !== searchVersion) return;
    if (!results.length) {
      message('search-message', `No item found for “${term}”.`);
      $('add-missing').hidden = !canWrite(); return;
    }
    message('search-message', results.length > 10 ? 'Showing the first 10 matches. Refine your search for more.' : `${results.length} matching item${results.length === 1 ? '' : 's'}. Select one below.`);
    for (const item of results.slice(0, 10)) {
      const li = document.createElement('li'), button = document.createElement('button');
      button.type = 'button'; button.className = 'result-button';
      const label = document.createElement('span'), name = document.createElement('strong'), sku = document.createElement('small');
      name.textContent = item.name; sku.textContent = item.sku; label.append(name, sku);
      const status = document.createElement('span'); status.textContent = `${count(item.quantity)} on hand · ${statusOf(item)}`;
      button.append(label, status); button.addEventListener('click', () => selectItem(item.id)); li.append(button); $('search-results').append(li);
    }
    syncControls();
  } catch (error) { if (version === searchVersion) report('search-message', error); }
}

function prepareAdd(term = '') {
  if (busy || !canWrite()) return;
  createdItem = null; $('created-actions').hidden = true; $('item-form').reset(); message('item-message', '');
  $('prefill-message').hidden = !term;
  if (term) {
    const skuLike = /^[a-z0-9]+(?:[-_][a-z0-9]+)+$/i.test(term) && term.length <= 64;
    $('item-form').elements.namedItem(skuLike ? 'sku' : 'name').value = term;
    $('prefill-message').textContent = `${skuLike ? 'SKU' : 'Item name'} filled from your search. Review the details before creating the item.`;
  }
  updatePricePreview('item-form', 'add-conversion');
  syncControls(); showTab('add');
  $('item-form').elements.namedItem('name').focus();
}

function updateSelected(fill = false) {
  if (!selected) return;
  $('saved-conversion').textContent = savedPriceText(selected);
  $('selected-sku').textContent = selected.sku;
  $('selected-name').textContent = selected.name;
  $('selected-quantity').textContent = count(selected.quantity);
  $('selected-status').textContent = statusOf(selected); $('selected-status').className = badgeClass(selected);
  $('archived-notice').hidden = !selected.archived;
  $('archived-notice').textContent = canWrite() ? 'This item is archived. Restore it in Details to edit it or record stock.' : 'This item is archived. Archived items are shown for reference only.';
  $('readonly-name').textContent = selected.name;
  $('readonly-minimum').textContent = count(selected.minimum_stock);
  $('archive-item').textContent = selected.archived ? 'Restore item' : 'Archive item';
  $('archive-item').classList.toggle('danger', !selected.archived);
  $('archive-item').setAttribute('aria-describedby', 'archive-help');
  $('archive-title').textContent = selected.archived ? 'Restore item' : 'Archive item';
  $('archive-help').textContent = selected.archived ? 'Return this item to active inventory. Its history will be retained.' :
    selected.quantity === 0 ? 'This item has zero stock and can be archived. History will be retained.' :
      `Record the remaining ${count(selected.quantity)} units as withdrawals before archiving. History will be retained.`;
  if (fill) {
    const fields = $('edit-form').elements;
    fields.namedItem('name').value = selected.name;
    fields.namedItem('minimum_stock').value = selected.minimum_stock;
    fields.namedItem('unit_cost').value = selected.unit_cost;
    updatePricePreview('edit-form', 'edit-conversion');
  }
  syncControls();
}
async function selectItem(id, keepSection = false) {
  if (busy || !session) return;
  const version = ++selectionVersion;
  ++historyVersion; clearReportView(); ensureReportDates();
  showTab('manage');
  message('manage-message', 'Loading item…');
  $('item-workspace').hidden = true; $('manage-empty').hidden = true;
  try {
    const item = await api(`/items/${id}`);
    if (version !== selectionVersion || busy) return;
    selected = item; historyOffset = 0;
    $('movement-form').reset();
    message('movement-message', ''); message('edit-message', ''); message('manage-message', '');
    updateSelected(true);
    $('item-workspace').hidden = false;
    $('search-results').replaceChildren(); $('add-missing').hidden = true;
    ++searchVersion; clearTimeout(searchTimer);
    $('manage-search').value = item.sku;
    message('search-message', 'Search by name or SKU to select another item.');
    showSubtab(keepSection ? currentSubtab : item.archived || !canWrite() ? 'details' : 'stock');
  } catch (error) {
    if (version !== selectionVersion) return;
    selected = null; $('manage-empty').hidden = false; syncControls();
    report('manage-message', error);
  }
}

async function loadHistory() {
  if (!selected || !session) return;
  const id = selected.id, version = ++historyVersion;
  $('history').replaceChildren();
  message('history-message', 'Loading history…');
  $('history-previous').disabled = $('history-next').disabled = true;
  try {
    const rows = await api(`/items/${id}/movements?limit=${pageSize + 1}&offset=${historyOffset}`);
    if (version !== historyVersion || selected?.id !== id) return;
    for (const movement of rows.slice(0, pageSize)) {
      const row = document.createElement('tr');
      cell(row, new Date(movement.created_at).toLocaleString());
      cell(row, movement.change > 0 ? `+${count(movement.change)}` : count(movement.change), `numeric ${movement.change > 0 ? 'positive' : 'negative'}`);
      cell(row, movement.reason);
      // The username is recorded with the movement. Movements from before sign-in existed have no actor.
      const actor = movement.actor?.username;
      cell(row, actor || 'Unknown (recorded before sign-in)', actor ? 'actor-cell' : 'actor-cell unknown'); $('history').append(row);
    }
    message('history-message', rows.length ? '' : 'No movements on this page.');
    $('history-previous').disabled = historyOffset === 0;
    $('history-next').disabled = rows.length <= pageSize;
    $('history-page').textContent = `Page ${historyOffset / pageSize + 1}`;
  } catch (error) { if (version === historyVersion) report('history-message', error); }
}

async function loadDailyReport() {
  if (!selected || !session) return;
  ensureReportDates();
  const sku = selected.sku, id = selected.id, version = ++reportVersion;
  const startDate = $('report-start').value.trim(), endDate = $('report-end').value.trim();
  if (!startDate || !endDate) {
    message('report-message', 'Enter both a start date and an end date (YYYY-MM-DD).', true);
    return;
  }
  reportLoading = true; syncControls();
  $('report-days').replaceChildren();
  $('report-results').hidden = true;
  message('report-message', 'Loading daily movement report…');
  try {
    const params = new URLSearchParams({sku, start_date: startDate, end_date: endDate});
    const data = await api('/reports/daily-history?' + params);
    if (version !== reportVersion || selected?.id !== id) return;
    message('report-message', '');
    $('report-period-label').textContent = `Period totals (${data.period.start_date} to ${data.period.end_date} UTC \u00b7 ${count(data.period.calendar_days)} calendar day${data.period.calendar_days === 1 ? '' : 's'})`;
    $('report-total-receipts').textContent = `+${count(data.totals.receipts)}`;
    $('report-total-issues').textContent = count(data.totals.issues);
    const net = data.totals.net;
    $('report-total-net').textContent = net > 0 ? `+${count(net)}` : count(net);
    $('report-total-net').className = net > 0 ? 'positive' : net < 0 ? 'negative' : '';
    $('report-active-days').textContent = count(data.period.active_days);
    $('report-meta').textContent = `${data.item.sku} \u00b7 ${data.item.name}${data.item.archived ? ' (Archived)' : ''} \u00b7 ${count(data.totals.movement_count)} movement${data.totals.movement_count === 1 ? '' : 's'} in range`;
    for (const day of data.days) {
      const row = document.createElement('tr');
      cell(row, day.day);
      cell(row, day.receipts > 0 ? `+${count(day.receipts)}` : '0', 'numeric' + (day.receipts > 0 ? ' positive' : ''));
      cell(row, count(day.issues), 'numeric' + (day.issues > 0 ? ' negative' : ''));
      cell(row, day.net > 0 ? `+${count(day.net)}` : count(day.net), 'numeric' + (day.net > 0 ? ' positive' : day.net < 0 ? ' negative' : ''));
      cell(row, count(day.movement_count), 'numeric');
      $('report-days').append(row);
    }
    $('report-empty').hidden = data.days.length !== 0;
    $('report-table-wrap').hidden = data.days.length === 0;
    $('report-results').hidden = false;
  } catch (error) {
    if (version === reportVersion) report('report-message', error);
  } finally {
    if (version === reportVersion) { reportLoading = false; syncControls(); }
  }
}

$('item-form').addEventListener('submit', async event => {
  event.preventDefault();
  if (busy || createdItem || !canWrite()) return;
  const fields = new FormData(event.currentTarget);
  setBusy(true); message('item-message', 'Creating item…');
  try {
    createdItem = await api('/items', {
      name: fields.get('name'), sku: fields.get('sku'), initial_quantity: Number(fields.get('initial_quantity')),
      minimum_stock: Number(fields.get('minimum_stock')), unit_cost: fields.get('unit_cost')
    });
    message('item-message', `${createdItem.name} (${createdItem.sku}) was created.${createdItem.fx_snapshot ? '' : ' Saved in USD; exchange rates were unavailable.'}`);
    $('created-actions').hidden = false;
    offset = 0; resetSavedReports(); loadItems();
  } catch (error) { report('item-message', error); }
  finally { setBusy(false); }
});
$('view-created').addEventListener('click', () => { if (createdItem) selectItem(createdItem.id); });
$('add-another').addEventListener('click', () => prepareAdd());
$('add-missing').addEventListener('click', () => prepareAdd($('manage-search').value.trim()));
$('inventory-add-missing').addEventListener('click', () => prepareAdd($('inventory-search').value.trim()));

$('movement-form').addEventListener('submit', async event => {
  event.preventDefault();
  if (!selected || selected.archived || busy || !canWrite()) return;
  const form = event.currentTarget, values = new FormData(form), id = selected.id;
  const quantity = Number(values.get('quantity'));
  setBusy(true); message('movement-message', 'Saving stock movement…');
  try {
    const result = await api(`/items/${id}/movements`, {
      change: values.get('direction') === 'withdrawal' ? -quantity : quantity, reason: values.get('reason')
    });
    selected = result.item; updateSelected(); form.reset(); historyOffset = 0; ++historyVersion; clearReportView();
    message('movement-message', `Movement recorded. ${count(selected.quantity)} now on hand.`);
    resetSavedReports(); loadItems();
  } catch (error) { report('movement-message', error); }
  finally { setBusy(false); }
});
$('edit-form').addEventListener('submit', async event => {
  event.preventDefault();
  if (!selected || selected.archived || busy || !canWrite()) return;
  const fields = new FormData(event.currentTarget);
  setBusy(true); message('edit-message', 'Saving details…');
  try {
    selected = await api(`/items/${selected.id}`, {name: fields.get('name'), minimum_stock: Number(fields.get('minimum_stock')), unit_cost: fields.get('unit_cost')}, 'PATCH');
    updateSelected(true); message('edit-message', 'Item details saved.'); resetSavedReports(); loadItems();
  } catch (error) { report('edit-message', error); }
  finally { setBusy(false); }
});
$('archive-item').addEventListener('click', async () => {
  if (!selected || busy || !canWrite() || (!selected.archived && selected.quantity !== 0)) return;
  const action = selected.archived ? 'restore' : 'archive';
  setBusy(true); message('edit-message', action === 'archive' ? 'Archiving item…' : 'Restoring item…');
  try {
    selected = await api(`/items/${selected.id}/${action}`, {});
    updateSelected(true); message('edit-message', action === 'archive' ? 'Item archived. Its history is preserved.' : 'Item restored to active inventory.');
    resetSavedReports(); loadItems();
  } catch (error) { report('edit-message', error); }
  finally { setBusy(false); }
});
$('refresh-selected').addEventListener('click', () => { if (selected && !busy) selectItem(selected.id, true); });
$('inventory-search-form').addEventListener('submit', event => { event.preventDefault(); offset = 0; loadItems(); });
$('inventory-search').addEventListener('input', () => {
  clearTimeout($('inventory-search').searchTimer);
  offset = 0;
  // Invalidate older requests immediately, before the debounce expires.
  ++listVersion; listLoading = true; syncControls();
  $('previous').disabled = $('next').disabled = true;
  $('inventory-search').searchTimer = setTimeout(loadItems, 250);
});
$('item-view').addEventListener('change', () => { offset = 0; loadItems(); });
$('refresh').addEventListener('click', () => loadItems());
$('previous').addEventListener('click', () => { offset = Math.max(0, offset - pageSize); loadItems(); });
$('next').addEventListener('click', () => { offset += pageSize; loadItems(); });
$('manage-search-form').addEventListener('submit', event => { event.preventDefault(); findItems(); });
$('manage-search').addEventListener('input', () => {
  clearTimeout(searchTimer); ++searchVersion;
  $('search-results').replaceChildren(); $('add-missing').hidden = true;
  message('search-message', $('manage-search').value.trim() ? 'Searching…' : 'Search includes active and archived items.');
  searchTimer = setTimeout(findItems, 250);
});
$('history-previous').addEventListener('click', () => { historyOffset = Math.max(0, historyOffset - pageSize); loadHistory(); });
$('history-next').addEventListener('click', () => { historyOffset += pageSize; loadHistory(); });
$('report-form').addEventListener('submit', event => { event.preventDefault(); if (!busy && !reportLoading) loadDailyReport(); });

function formatReceiptTime(iso) {
  if (!iso || typeof iso !== 'string') return null;
  const parsed = new Date(iso);
  return Number.isNaN(parsed.getTime()) ? null : parsed.toLocaleString();
}

// ---- Saved reports: three fixed questions, calculated on demand by GET /api/reports/saved/{id} ----
// Money arrives as exact decimal text (for example "1234567890.10"). It goes to Intl as text, so a large amount is never
// rounded through a floating-point number, and anything that does not look like a decimal is shown exactly as received.
const DECIMAL_TEXT = /^-?\d{1,30}(\.\d{1,6})?$/;
function decimalText(value, currency) {
  const text = String(value);
  if (!DECIMAL_TEXT.test(text)) return text;
  const options = {minimumFractionDigits: 2, maximumFractionDigits: 2};
  if (currency) { options.style = 'currency'; options.currency = currency; }
  try { return new Intl.NumberFormat('en-IE', options).format(text); }
  catch { return text; }
}
// A currency symbol only for a real label. A missing label is never guessed as USD or anything else.
function savedMoney(row) { return decimalText(row.value, row.labelled && /^[A-Z]{3}$/.test(row.currency) ? row.currency : ''); }
function makeEl(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}
const isUtcDay = value => typeof value === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(value);
const signed = value => value > 0 ? `+${count(value)}` : count(value);
// The page trusts the shape it renders, so check it first: a wrong or partial answer becomes a clear error, not a blank report.
function checkedSavedReport(id, data) {
  const unexpected = () => new ApiError('The report returned an unexpected answer. Try again.');
  if (!data || data.report_id !== id || !isUtcDay(data.utc_date) || typeof data.generated_at !== 'string') throw unexpected();
  if (id === 'low_stock_value_now') {
    const valid = row => row && typeof row.currency === 'string' && typeof row.labelled === 'boolean' && DECIMAL_TEXT.test(String(row.value)) && Number.isInteger(row.item_count);
    if (!Array.isArray(data.rows) || !data.rows.every(valid)) throw unexpected();
    return data;
  }
  if (!data.period || !isUtcDay(data.period.start_date) || !isUtcDay(data.period.end_date)) throw unexpected();
  if (id === 'weekly_movements_prev_utc_week') {
    if (!data.totals || !['units_received', 'units_withdrawn', 'net_change'].every(key => Number.isInteger(data.totals[key]))) throw unexpected();
  } else if (data.has_withdrawals) {
    const top = data.top_withdrawal;
    if (!top || typeof top.sku !== 'string' || typeof top.name !== 'string' || !Number.isInteger(top.units_withdrawn)) throw unexpected();
  }
  return data;
}
function savedState(id) {
  return savedReports[id] || (savedReports[id] = {phase: 'idle', data: null, error: '', version: 0});
}
function savedReportBody(item, data) {
  const nodes = [];
  if (item.id === 'low_stock_value_now') {
    if (!data.rows.length) {
      nodes.push(makeEl('p', 'saved-empty', 'No active items are low on stock right now.'));
    } else {
      const wrap = makeEl('div', 'table-wrap');
      wrap.tabIndex = 0; wrap.setAttribute('role', 'region'); wrap.setAttribute('aria-label', `${item.title} by currency label`);
      const table = makeEl('table', 'history-table saved-table');
      table.append(makeEl('caption', 'sr-only', 'Value of low-stock items at current purchase cost, one row per currency label'));
      const head = document.createElement('tr');
      for (const [label, numeric] of [['Currency label', false], ['Value at current cost', true], ['Items', true]]) {
        const th = makeEl('th', numeric ? 'numeric' : '', label); th.scope = 'col'; head.append(th);
      }
      const thead = document.createElement('thead'); thead.append(head);
      const body = document.createElement('tbody');
      for (const row of data.rows) {
        const tr = document.createElement('tr');
        cell(tr, row.labelled ? row.currency : 'No currency label');
        cell(tr, savedMoney(row), 'numeric');
        cell(tr, count(row.item_count), 'numeric');
        body.append(tr);
      }
      table.append(thead, body); wrap.append(table); nodes.push(wrap);
      nodes.push(makeEl('p', 'saved-note', 'Each currency label is totalled on its own and never added to another. Values use each item\u2019s current purchase cost.'));
    }
  } else if (item.id === 'weekly_movements_prev_utc_week') {
    const totals = data.totals;
    nodes.push(makeEl('p', 'saved-period', `Period: ${data.period.start_date} to ${data.period.end_date} (UTC, Monday to Sunday)`));
    const grid = makeEl('div', 'report-summary-grid three');
    for (const [label, value, tone] of [['Received', `+${count(totals.units_received)}`, 'positive'], ['Withdrawn', count(totals.units_withdrawn), 'negative'],
      ['Net change', signed(totals.net_change), totals.net_change > 0 ? 'positive' : totals.net_change < 0 ? 'negative' : '']]) {
      const group = document.createElement('div');
      group.append(makeEl('span', '', label), makeEl('strong', tone, value)); grid.append(group);
    }
    nodes.push(grid);
    if (!totals.units_received && !totals.units_withdrawn && !totals.net_change) nodes.push(makeEl('p', 'saved-empty', 'No stock movements were recorded in this period.'));
  } else {
    const day = data.period.start_date;
    nodes.push(makeEl('p', 'saved-period', `Date: ${day} (UTC)`));
    if (data.has_withdrawals) {
      const top = data.top_withdrawal, box = makeEl('div', 'saved-top');
      box.append(makeEl('strong', '', top.sku), makeEl('span', '', top.name),
        makeEl('span', 'negative', `${count(top.units_withdrawn)} unit${top.units_withdrawn === 1 ? '' : 's'} withdrawn`));
      nodes.push(box);
    } else {
      nodes.push(makeEl('p', 'saved-empty', `No withdrawals were recorded on ${day} (UTC).`));
    }
  }
  const when = formatReceiptTime(data.generated_at);
  nodes.push(makeEl('small', 'saved-meta', `Calculated${when ? ' ' + when : ''} \u00b7 UTC date ${data.utc_date} \u00b7 read from current stock records`));
  return nodes;
}
// Redraws one row's button and result area from its state. Safe to call at any moment.
function renderSavedReport(id) {
  const item = SAVED_REPORTS_CATALOG.find(entry => entry.id === id), state = savedState(id);
  const button = $('report-view-' + id), box = $('report-result-' + id);
  if (!item || !button || !box) return;
  const loading = state.phase === 'loading';
  button.textContent = state.data ? 'Refresh report' : 'View report';
  button.setAttribute('aria-label', `${button.textContent}: ${item.title}`);
  // aria-disabled, not disabled: the button keeps keyboard focus while the report loads.
  button.setAttribute('aria-disabled', String(loading));
  button.setAttribute('aria-expanded', String(state.phase !== 'idle'));
  box.hidden = state.phase === 'idle';
  box.setAttribute('aria-busy', String(loading));
  box.replaceChildren();
  if (loading) {
    box.append(makeEl('p', 'feedback', 'Loading report\u2026'));
  } else if (state.phase === 'error') {
    box.append(makeEl('p', 'feedback error', state.error));
  } else if (state.phase === 'ready') {
    box.append(...savedReportBody(item, state.data));
  }
}
async function loadSavedReport(id) {
  const state = savedState(id);
  if (!session || state.phase === 'loading') return;
  const version = ++state.version, epoch = sessionEpoch;
  state.phase = 'loading'; state.error = ''; renderSavedReport(id);
  try {
    const data = checkedSavedReport(id, await api('/reports/saved/' + encodeURIComponent(id)));
    if (epoch !== sessionEpoch || version !== state.version) return; // signed out, or the stock changed, meanwhile
    state.data = data; state.phase = 'ready';
  } catch (error) {
    // A sign-out or an expired session already reset every report; there is nothing to show for it.
    if (error.silent || epoch !== sessionEpoch || version !== state.version) return;
    state.data = null; state.phase = 'error';
    state.error = error.status === 404 ? 'This report is not available.' : error.message;
  }
  renderSavedReport(id);
}
function buildReportsCatalog() {
  const container = $('reports-catalog');
  container.replaceChildren();
  for (const item of SAVED_REPORTS_CATALOG) {
    const row = makeEl('article', 'report-row');
    row.setAttribute('role', 'listitem');
    row.dataset.reportId = item.id;
    const main = makeEl('div', 'report-row-main');
    const question = makeEl('p', 'report-row-question');
    question.append(makeEl('span', '', 'Question: '), makeEl('span', 'reports-question-text', item.question));
    main.append(makeEl('h2', 'report-row-title', item.title), makeEl('p', 'report-row-description', item.description),
      makeEl('p', 'report-row-scope', item.scope), question);
    const action = makeEl('div', 'report-row-action');
    const button = makeEl('button', 'secondary small');
    button.id = 'report-view-' + item.id; button.type = 'button';
    button.setAttribute('aria-controls', 'report-result-' + item.id);
    button.addEventListener('click', () => loadSavedReport(item.id));
    action.append(button);
    const box = makeEl('div', 'saved-result');
    box.id = 'report-result-' + item.id; box.setAttribute('aria-live', 'polite');
    const head = makeEl('div', 'report-row-head');
    head.append(main, action);
    row.append(head, box);
    container.append(row);
    renderSavedReport(item.id);
  }
}
// Forgets every result and drops any answer still on its way (sign-out, sign-in, or a change to the stock).
function resetSavedReports() {
  for (const item of SAVED_REPORTS_CATALOG) {
    const state = savedState(item.id);
    state.version += 1; state.phase = 'idle'; state.data = null; state.error = '';
  }
  buildReportsCatalog();
}
// The rows hold no check status, so a status refresh never rebuilds them: results and focus stay where they are.
function renderReportsCatalog() {
  if (!$('reports-catalog').children.length) buildReportsCatalog();
}
// The check status line describes the nightly checks only. It says nothing about live stock or the figures shown.
function renderReportsStatus(data) {
  const status = data?.status || 'missing';
  const summary = $('reports-status-summary');
  const passedText = formatReceiptTime(data?.last_passed_at);
  const checkedText = formatReceiptTime(data?.checked_at);
  const ofTotal = Number.isInteger(data?.checks_passed) && Number.isInteger(data?.checks_total) ? ` (${data.checks_passed} of ${data.checks_total})` : '';
  summary.dataset.status = status;
  if (status === 'verified') {
    summary.textContent = `Checks passed${ofTotal}` + (passedText ? ` \u00b7 Last passed ${passedText}` : '') + '.';
  } else if (status === 'stale') {
    summary.textContent = `Checks out of date \u00b7 The last passing run is older than ${data?.stale_after_hours || 36} hours` + (passedText ? ` (${passedText})` : '') + '.';
  } else if (status === 'failed') {
    summary.textContent = 'Checks failed \u00b7 The latest run found a mismatch or an error' + (checkedText ? ` (${checkedText})` : '') + '.';
  } else {
    summary.textContent = 'Checks missing \u00b7 No check result is available yet.';
  }
}
async function loadReportsStatus() {
  if (!session) return;
  const version = ++reportsStatusVersion;
  reportsStatusLoading = true; syncControls();
  message('reports-status-message', '');
  try {
    const data = await api('/reports/status');
    if (version !== reportsStatusVersion) return;
    renderReportsStatus(data);
  } catch (error) {
    if (version !== reportsStatusVersion) return;
    report('reports-status-message', error);
  } finally {
    if (version === reportsStatusVersion) { reportsStatusLoading = false; syncControls(); }
  }
}
$('refresh-reports-status').addEventListener('click', () => { if (!reportsStatusLoading) loadReportsStatus(); });
renderReportsCatalog();

// Forint amounts have no minor unit in practice, so HUF is shown without decimals.
function money(value, currency) {
  const digits = currency === 'HUF' ? 0 : 2;
  return new Intl.NumberFormat('en-IE', {style: 'currency', currency, minimumFractionDigits: digits, maximumFractionDigits: digits}).format(Number(value));
}
function hasRates(rates) {
  return ['EUR', 'HUF'].every(code => rates?.[code] != null && String(rates[code]).trim() !== '' && Number(rates[code]) > 0 && Number.isFinite(Number(rates[code])));
}
function converted(value, snapshot) {
  return money(Number(value) * Number(snapshot.rates.EUR), 'EUR') + ' \u00b7 ' + money(Number(value) * Number(snapshot.rates.HUF), 'HUF');
}
function rateLabel(snapshot) {
  return 'Reference rates: ' + snapshot.date + ' \u00b7 ' + snapshot.source + (snapshot.stale ? ' \u00b7 cached rates (may be outdated)' : '');
}
function estimateLabel(estimate) {
  return 'Current estimate; not saved with price \u00b7 ' + estimate.date + ' \u00b7 ' + estimate.source + (estimate.stale ? ' \u00b7 last available' : '');
}
// Which exchange rates describe an item's USD price. The frozen snapshot saved with the price always wins;
// the server's indicative estimate is only used when there is no snapshot. A cost whose currency is not
// USD (legacy rows) is never treated as USD, so it gets no equivalents.
function fxFor(item) {
  if (item.cost_currency !== 'USD') return null;
  if (item.fx_snapshot) return hasRates(item.fx_snapshot.rates) ? {kind: 'frozen', data: item.fx_snapshot, label: rateLabel(item.fx_snapshot)} : null;
  const estimate = item.fx_estimate;
  if (estimate && estimate.base === 'USD' && hasRates(estimate.rates)) return {kind: 'estimate', data: estimate, label: estimateLabel(estimate)};
  return null;
}
function equivalents(value, fx) { return (fx.kind === 'estimate' ? '\u2248 ' : '') + converted(value, fx.data); }
function savedPriceText(item) {
  if (item.cost_currency !== 'USD') return 'Existing cost: ' + item.unit_cost + ' (currency not set). Saving details confirms the entered unit cost is USD.';
  const fx = fxFor(item), base = 'Saved unit cost: ' + money(item.unit_cost, 'USD');
  return fx ? base + ' \u00b7 ' + equivalents(item.unit_cost, fx) + '. ' + fx.label
    : base + '. Equivalents unavailable: no exchange rates are saved with this price and no current estimate is available.';
}
function renderConversion(target, value, snapshot, heading, label, detail) {
  target.replaceChildren();
  const title = document.createElement('div'); title.className = 'conversion-heading';
  const titleText = document.createElement('strong'); titleText.textContent = heading; title.append(titleText);
  const amounts = document.createElement('div'); amounts.className = 'conversion-values';
  for (const [code, name] of [['EUR', 'Euro'], ['HUF', 'Hungarian forint']]) {
    const group = document.createElement('div'), currency = document.createElement('span'), amount = document.createElement('strong');
    currency.textContent = name + ' (' + code + ')';
    amount.textContent = money(Number(value) * Number(snapshot.rates[code]), code);
    group.append(currency, amount); amounts.append(group);
  }
  const info = document.createElement('small'); info.textContent = label + (detail ? '. ' + detail : '');
  target.append(title, amounts, info);
}
function updatePricePreview(formId, targetId) {
  const value = $(formId).elements.namedItem('unit_cost').value;
  const target = $(targetId);
  const unchanged = formId === 'edit-form' && selected && value !== '' && Number(value) === Number(selected.unit_cost);
  const fx = unchanged ? fxFor(selected) : null;
  if (fx?.kind === 'frozen') {
    renderConversion(target, value, fx.data, 'Saved currency equivalents', fx.label, 'Changing the USD price records new rates.');
    return;
  }
  if (fx?.kind === 'estimate' && !hasRates(exchangeRates?.rates)) {
    renderConversion(target, value, fx.data, 'Approximate currency equivalents', fx.label, '');
    return;
  }
  if (!hasRates(exchangeRates?.rates)) { target.textContent = 'EUR / HUF estimates unavailable. You can still save the USD price.'; return; }
  if (!value || !Number.isFinite(Number(value)) || Number(value) < 0) { target.textContent = 'Enter a USD unit cost to see EUR / HUF estimates.'; return; }
  renderConversion(target, value, exchangeRates, 'Estimated currency equivalents', rateLabel(exchangeRates), 'Reference estimates; rates available when you save are recorded with the price.');
}
async function loadExchangeRates() {
  if (!session) return;
  const epoch = sessionEpoch;
  let rates = null;
  try { rates = await api('/exchange-rates'); } catch { /* the previews explain that estimates are unavailable */ }
  if (epoch !== sessionEpoch) return; // signed out meanwhile: nothing from this answer belongs to the next session
  exchangeRates = rates;
  updatePricePreview('item-form', 'add-conversion');
  updatePricePreview('edit-form', 'edit-conversion');
}
$('item-form').elements.namedItem('unit_cost').addEventListener('input', () => updatePricePreview('item-form', 'add-conversion'));
$('edit-form').elements.namedItem('unit_cost').addEventListener('input', () => updatePricePreview('edit-form', 'edit-conversion'));

// ---- Sign-in, sign-out, account lifecycle and the signed-in session ----
function showView(view) {
  $('auth-loading').hidden = view !== 'loading';
  $('signin-panel').hidden = view !== 'signin';
  $('invite-panel').hidden = view !== 'invite';
  $('reset-panel').hidden = view !== 'reset';
  $('verify-email-panel').hidden = view !== 'verify-email';
  $('app-content').hidden = view !== 'app';
  $('app-navigation').hidden = view !== 'app';
  $('session-bar').hidden = view !== 'app';
}
function normalizeSessionUser(user) {
  return {
    id: user.id,
    username: user.username,
    display_name: user.display_name,
    role: user.role,
    can_manage_accounts: Boolean(user.can_manage_accounts),
    email: typeof user.email === 'string' && user.email ? user.email : null,
    email_verified: Boolean(user.email_verified)
  };
}
function renderAccountSettings() {
  if (!session) return;
  $('account-email-status').textContent = session.email && session.email_verified
    ? `Verified email: ${session.email}. You can sign in with either your username or this email.`
    : 'No verified email address linked yet. Verify an email address to enable email sign-in and password reset.';
  $('account-email-unavailable').hidden = authConfig.mail_enabled;
  $('account-email-form').hidden = !authConfig.mail_enabled;
  $('admin-mail-unavailable').hidden = authConfig.mail_enabled;
}
function renderSession() {
  const displayName = session.display_name || session.username;
  $('account-trigger-label').textContent = displayName;
  $('session-name').textContent = displayName;
  $('session-username').textContent = '@' + session.username;
  const emailEl = $('session-email');
  if (session.email && session.email_verified) {
    emailEl.textContent = session.email;
    emailEl.hidden = false;
  } else {
    emailEl.textContent = '';
    emailEl.hidden = true;
  }
  $('session-role').textContent = canWrite() ? 'Operator' : 'Viewer \u00b7 read-only';
  $('session-role').className = 'role-badge' + (canWrite() ? '' : ' viewer');
  renderAccountSettings();
}
// Presentation follows the role and capability flags. The server enforces them too; hiding is for clarity, not security.
function applyRole() {
  const writable = canWrite();
  const accountAdmin = canManageAccounts();
  document.querySelectorAll('.write-only').forEach(element => { element.hidden = !writable; });
  document.querySelectorAll('.read-only-only').forEach(element => { element.hidden = writable; });
  document.querySelectorAll('.account-admin-only').forEach(element => { element.hidden = !accountAdmin; });
  if (!writable) $('add-missing').hidden = true;
  $('manage-title').textContent = writable ? 'Manage item' : 'View item';
  $('manage-subtitle').textContent = writable ? 'Record stock movements, update details, and review history.' : 'Look up an item to see its details and movement history.';
  $('manage-empty-help').textContent = writable ? 'Find an item above, or choose Manage in the inventory table.' : 'Find an item above, or choose View in the inventory table.';
  $('empty-help').textContent = writable ? 'Add an item or try another search or stock view.' : 'Try another search or stock view.';
  $('details-intro').textContent = writable ? 'Change stock through movements. The SKU stays fixed.' : 'These details are read-only for your account.';
}
// Forgets everything that belongs to the previous person or session, so nothing leaks to the next sign-in.
function resetWorkspace() {
  clearTimeout(searchTimer); clearTimeout($('inventory-search').searchTimer);
  ++listVersion; ++searchVersion; ++selectionVersion; ++historyVersion; ++reportVersion; ++reportsStatusVersion; ++accountsVersion;
  items = []; selected = null; createdItem = null; exchangeRates = null;
  offset = 0; historyOffset = 0; busy = false; listLoading = false; reportLoading = false; reportsStatusLoading = false;
  accountsLoading = false; accountsBusy = false; accountSettingsBusy = false;
  currentTab = 'inventory'; currentSubtab = 'stock';
  closeAccountMenu(false);
  $('account-menu-button').classList.remove('is-active');
  $('open-account-settings').removeAttribute('aria-current');
  for (const form of ['item-form', 'movement-form', 'edit-form', 'report-form', 'account-email-form', 'change-password-form', 'admin-invite-form']) {
    $(form).reset();
  }
  $('inventory-search').value = ''; $('manage-search').value = ''; $('item-view').value = 'active';
  $('report-start').value = ''; $('report-end').value = '';
  for (const body of ['items', 'history', 'report-days', 'search-results', 'add-conversion', 'edit-conversion', 'admin-invites-body', 'admin-accounts-body']) {
    $(body).replaceChildren();
  }
  $('items').setAttribute('aria-busy', 'false');
  for (const id of ['item-message', 'manage-message', 'movement-message', 'edit-message', 'history-message', 'report-message', 'reports-status-message', 'global-message', 'saved-conversion',
    'selected-sku', 'selected-name', 'selected-quantity', 'selected-status', 'readonly-name', 'readonly-minimum',
    'report-period-label', 'report-total-receipts', 'report-total-issues', 'report-total-net', 'report-active-days', 'report-meta', 'account-trigger-label',
    'session-email', 'account-email-message', 'change-password-message', 'accounts-message', 'admin-invite-message']) $(id).textContent = '';
  for (const id of ['item-message', 'manage-message', 'movement-message', 'edit-message', 'history-message', 'report-message', 'reports-status-message', 'global-message', 'notice', 'search-message',
    'account-email-message', 'change-password-message', 'accounts-message', 'admin-invite-message']) $(id).classList.remove('error');
  $('notice').textContent = 'Loading inventory\u2026';
  $('search-message').textContent = 'Search includes active and archived items.';
  $('reports-status-summary').textContent = 'Checking the report check status\u2026';
  delete $('reports-status-summary').dataset.status;
  $('admin-invites-count').textContent = '0 pending';
  $('admin-accounts-count').textContent = '0 accounts';
  $('admin-invites-empty').hidden = false;
  for (const id of ['empty', 'item-workspace', 'created-actions', 'prefill-message', 'add-missing', 'archived-notice', 'report-results', 'report-empty', 'report-table-wrap', 'session-email']) $(id).hidden = true;
  $('manage-empty').hidden = false;
  $('previous').disabled = $('next').disabled = $('history-previous').disabled = $('history-next').disabled = true;
  $('page-label').textContent = $('history-page').textContent = 'Page 1';
  resetSavedReports();
  syncControls();
}
function enterApp(data, initialTab = 'inventory') {
  const user = data?.user;
  if (!user || typeof user.username !== 'string' || typeof user.role !== 'string' || typeof data.csrf_token !== 'string' || !data.csrf_token) {
    throw new ApiError('The service returned an unexpected sign-in response. Please try again.');
  }
  ++sessionEpoch;
  clearTimeout(signinLockTimer); signinLockTimer = undefined;
  pendingAction = null;
  resetWorkspace();
  session = normalizeSessionUser(user);
  csrfToken = data.csrf_token;
  renderSession(); applyRole(); showView('app');
  $('signin-username').value = ''; $('signin-password').value = ''; message('signin-message', '');
  $('forgot-password-form').hidden = true; $('signin-form').hidden = false;
  const targetTab = (initialTab === 'reports' || initialTab === 'account' || (initialTab === 'accounts' && canManageAccounts()))
    ? initialTab
    : 'inventory';
  showTab(targetTab);
  if (canWrite()) loadExchangeRates();
  if (targetTab !== 'account') loadAuthConfig();
  syncControls();
  $('main-content').focus();
}
const OIDC_ERROR_MESSAGES = {
  oidc_cancelled: 'Single sign-in was cancelled. Sign in with your password or try again.',
  oidc_state_invalid: 'Single sign-in could not be verified or has expired. Please try again.',
  oidc_account_unavailable: 'Your external identity is not linked to an active Stockroom account. Contact an administrator or sign in with your Stockroom password.',
  oidc_unavailable: 'Single sign-in is temporarily unavailable. Please try again or sign in with your password.',
  oidc_failed: 'Single sign-in could not be completed. Please try again or sign in with your password.'
};
function consumeAuthError() {
  if (typeof location === 'undefined' || !location || !location.search) return '';
  const params = new URLSearchParams(location.search);
  const code = params.get('auth_error');
  if (!code) return '';
  params.delete('auth_error');
  if (typeof history !== 'undefined' && history && typeof history.replaceState === 'function') {
    const query = params.toString();
    const cleaned = (location.pathname || '/') + (query ? '?' + query : '') + (location.hash || '');
    history.replaceState(null, '', cleaned);
  }
  return Object.prototype.hasOwnProperty.call(OIDC_ERROR_MESSAGES, code)
    ? OIDC_ERROR_MESSAGES[code]
    : OIDC_ERROR_MESSAGES.oidc_failed;
}
function consumeFragmentAction() {
  if (typeof location === 'undefined' || !location || typeof location.hash !== 'string') return null;
  const match = location.hash.match(/^#(accept-invite|verify-email|reset-password)\?(.+)$/);
  if (!match) return null;
  const kind = match[1];
  const token = (new URLSearchParams(match[2]).get('token') || '').trim();
  if (typeof history !== 'undefined' && history && typeof history.replaceState === 'function') {
    const cleaned = (location.pathname || '/') + (location.search || '');
    history.replaceState(null, '', cleaned);
  }
  if (!token) return null;
  return {kind, token};
}
async function loadAuthConfig() {
  const epoch = sessionEpoch;
  try {
    const data = await api('/auth/config', undefined, 'GET', {anonymous: true});
    if (epoch !== sessionEpoch) return;
    authConfig = {
      mail_enabled: Boolean(data?.mail_enabled),
      password_reset_enabled: Boolean(data?.password_reset_enabled)
    };
    $('forgot-password-toggle').hidden = !authConfig.password_reset_enabled;
    if (!authConfig.password_reset_enabled) {
      $('forgot-password-form').hidden = true;
      $('signin-form').hidden = false;
    }
    if (session) renderAccountSettings();
    syncControls();
  } catch { /* Auth config is optional; keep sign-in usable even if unavailable. */ }
}
async function loadOidcConfig() {
  const section = $('oidc-signin-section'), link = $('oidc-signin');
  if (!section || !link) return;
  const epoch = sessionEpoch;
  section.hidden = true;
  try {
    const data = await api('/auth/oidc/config', undefined, 'GET', {anonymous: true});
    if (epoch !== sessionEpoch || session) return;
    if (data && data.enabled === true && data.start_url === '/api/auth/oidc/start') {
      const label = typeof data.provider_name === 'string' && data.provider_name.trim()
        ? data.provider_name.trim()
        : 'Single Sign-On';
      link.setAttribute('href', data.start_url);
      link.textContent = 'Continue with ' + label;
      section.hidden = false;
    }
  } catch { /* OIDC is optional; keep password sign-in usable even if config is unavailable. */ }
}
function leaveSession(notice = '', isError = false) {
  ++sessionEpoch;
  session = null; csrfToken = null; signingOut = false; refreshingSession = false;
  pendingAction = null; authActionBusy = false;
  syncTabHash('inventory');
  resetWorkspace();
  showView('signin');
  $('signin-form').hidden = false;
  $('forgot-password-form').hidden = true;
  $('forgot-password-form').reset();
  message('forgot-message', '');
  $('signin-username').value = ''; $('signin-password').value = '';
  message('signin-message', notice, isError);
  syncControls();
  $('signin-username').focus();
  loadOidcConfig();
  loadAuthConfig();
}
function lockSignin(seconds) {
  clearTimeout(signinLockTimer);
  signinLockTimer = setTimeout(() => {
    signinLockTimer = undefined; syncControls();
    if (!session) message('signin-message', 'You can try signing in again.');
  }, seconds * 1000);
  syncControls();
}
// Picks up a role/capability change or a newer sign-in made elsewhere, after the server answered 403.
async function refreshSession() {
  if (!session || refreshingSession) return;
  refreshingSession = true;
  try {
    const data = await api('/session');
    if (!session) return;
    if (data.user.id !== session.id) { enterApp(data); message('global-message', `You are now signed in as ${data.user.username}.`); return; }
    const roleChanged = data.user.role !== session.role;
    const adminChanged = Boolean(data.user.can_manage_accounts) !== canManageAccounts();
    session = normalizeSessionUser(data.user);
    csrfToken = data.csrf_token;
    renderSession();
    if (!roleChanged && !adminChanged) return;
    applyRole();
    if (!canWrite() && currentTab === 'add') showTab('inventory');
    else if (!canManageAccounts() && currentTab === 'accounts') showTab('inventory');
    else if (currentTab === 'inventory') loadItems();
    if (selected) { updateSelected(); if (!canWrite() && currentSubtab === 'stock') showSubtab('details'); }
    if (roleChanged) {
      message('global-message', canWrite() ? 'Your account now has operator access.' : 'Your account is now read-only.');
    }
  } catch { /* The request that caused this refresh already shows its own error. */ }
  finally { refreshingSession = false; }
}

// ---- Fragment-token flows (accept-invite, reset-password, verify-email) ----
async function startFragmentAction(action) {
  pendingAction = action;
  authActionBusy = false;
  if (action.kind === 'accept-invite') {
    showView('invite');
    $('invite-form').reset();
    $('invite-form').hidden = true;
    $('invite-error-actions').hidden = true;
    message('invite-message', '');
    message('invite-error-message', '');
    $('invite-summary').textContent = 'Checking your invitation\u2026';
    authActionBusy = true; syncControls();
    try {
      const info = await api('/auth/invites/inspect', {token: action.token}, 'POST', {anonymous: true});
      if (!pendingAction || pendingAction.token !== action.token) return;
      $('invite-summary').textContent = `Welcome, ${info.display_name}. Set a password to activate @${info.username} (${info.role}) with ${info.email}.`;
      $('invite-form').hidden = false;
    } catch (error) {
      pendingAction = null;
      $('invite-summary').textContent = 'This invitation link cannot be used.';
      message('invite-error-message', error.message, true);
      $('invite-error-actions').hidden = false;
    } finally {
      authActionBusy = false; syncControls();
    }
    return;
  }
  if (action.kind === 'reset-password') {
    showView('reset');
    $('reset-form').reset();
    message('reset-message', '');
    syncControls();
    return;
  }
  if (action.kind === 'verify-email') {
    showView('verify-email');
    $('verify-email-summary').textContent = 'Confirm below to link this email address to your Stockroom account.';
    message('verify-email-message', '');
    syncControls();
  }
}

$('forgot-password-toggle').addEventListener('click', () => {
  $('signin-form').hidden = true;
  $('forgot-password-form').hidden = false;
  $('forgot-password-form').reset();
  message('forgot-message', '');
  $('forgot-email').focus();
});
$('forgot-cancel').addEventListener('click', () => {
  $('forgot-password-form').hidden = true;
  $('signin-form').hidden = false;
  message('forgot-message', '');
  $('signin-username').focus();
});
$('forgot-password-form').addEventListener('submit', async event => {
  event.preventDefault();
  if (authActionBusy) return;
  const email = $('forgot-email').value.trim();
  if (!email) {
    message('forgot-message', 'Enter your verified email address.', true);
    $('forgot-email').focus(); return;
  }
  authActionBusy = true; syncControls(); message('forgot-message', 'Sending reset link\u2026');
  try {
    const res = await api('/auth/password-reset/request', {email}, 'POST', {anonymous: true});
    $('forgot-password-form').reset();
    message('forgot-message', res?.detail || 'If an active account with that verified email exists, a password reset link has been sent.');
  } catch (error) {
    report('forgot-message', error);
  } finally { authActionBusy = false; syncControls(); }
});

$('invite-back').addEventListener('click', () => leaveSession());
$('invite-error-back').addEventListener('click', () => leaveSession());
$('invite-form').addEventListener('submit', async event => {
  event.preventDefault();
  if (authActionBusy || !pendingAction || pendingAction.kind !== 'accept-invite') return;
  const password = $('invite-password').value;
  const confirm = $('invite-confirm').value;
  if (!password || password.length < 12) {
    message('invite-message', 'Password must be 12 to 256 characters long.', true);
    $('invite-password').focus(); return;
  }
  if (password !== confirm) {
    message('invite-message', 'Passwords do not match.', true);
    $('invite-confirm').focus(); return;
  }
  authActionBusy = true; syncControls(); message('invite-message', 'Creating your account\u2026');
  try {
    const data = await api('/auth/invites/accept', {token: pendingAction.token, password}, 'POST', {anonymous: true});
    $('invite-form').reset();
    enterApp(data);
    message('global-message', 'Welcome to Stockroom. Your account is active.');
  } catch (error) {
    $('invite-password').value = ''; $('invite-confirm').value = '';
    if (error.status === 400) pendingAction = null;
    report('invite-message', error);
  } finally { authActionBusy = false; syncControls(); }
});

$('reset-back').addEventListener('click', () => leaveSession());
$('reset-form').addEventListener('submit', async event => {
  event.preventDefault();
  if (authActionBusy || !pendingAction || pendingAction.kind !== 'reset-password') return;
  const newPassword = $('reset-password').value;
  const confirm = $('reset-confirm').value;
  if (!newPassword || newPassword.length < 12) {
    message('reset-message', 'Password must be 12 to 256 characters long.', true);
    $('reset-password').focus(); return;
  }
  if (newPassword !== confirm) {
    message('reset-message', 'Passwords do not match.', true);
    $('reset-confirm').focus(); return;
  }
  authActionBusy = true; syncControls(); message('reset-message', 'Updating password\u2026');
  try {
    const res = await api('/auth/password-reset/confirm', {token: pendingAction.token, new_password: newPassword}, 'POST', {anonymous: true});
    $('reset-form').reset();
    leaveSession(res?.detail || 'Password has been reset. Please sign in with your new password.');
  } catch (error) {
    $('reset-password').value = ''; $('reset-confirm').value = '';
    if (error.status === 400) pendingAction = null;
    report('reset-message', error);
  } finally { authActionBusy = false; syncControls(); }
});

$('verify-email-confirm').addEventListener('click', async () => {
  if (authActionBusy || !pendingAction || pendingAction.kind !== 'verify-email') return;
  authActionBusy = true; syncControls(); message('verify-email-message', 'Verifying email address\u2026');
  try {
    const res = await api('/auth/email/verify', {token: pendingAction.token}, 'POST', {anonymous: true});
    pendingAction = null;
    message('verify-email-message', res?.email ? `Email address verified (${res.email}).` : 'Email address verified.');
  } catch (error) {
    if (error.status === 400) pendingAction = null;
    report('verify-email-message', error);
  } finally { authActionBusy = false; syncControls(); }
});
$('verify-email-continue').addEventListener('click', () => {
  pendingAction = null;
  startSession();
});

// ---- Signed-in Account Settings (email verification & change password) ----
$('account-email-form').addEventListener('submit', async event => {
  event.preventDefault();
  if (!session || accountSettingsBusy) return;
  const email = $('account-email-input').value.trim();
  if (!email) {
    message('account-email-message', 'Enter an email address.', true);
    $('account-email-input').focus(); return;
  }
  accountSettingsBusy = true; syncControls(); message('account-email-message', 'Sending verification link\u2026');
  try {
    const res = await api('/account/email/verification-request', {email}, 'POST');
    $('account-email-form').reset();
    message('account-email-message', res?.detail || 'If this email address is eligible, a verification link has been sent.');
  } catch (error) {
    report('account-email-message', error);
  } finally { accountSettingsBusy = false; if (session) syncControls(); }
});

$('change-password-form').addEventListener('submit', async event => {
  event.preventDefault();
  if (!session || accountSettingsBusy) return;
  const currentPassword = $('current-password').value;
  const newPassword = $('new-password').value;
  const confirmPassword = $('confirm-new-password').value;
  if (!currentPassword || !newPassword) {
    message('change-password-message', 'Enter your current and new passwords.', true);
    return;
  }
  if (newPassword !== confirmPassword) {
    message('change-password-message', 'New passwords do not match.', true);
    $('confirm-new-password').focus(); return;
  }
  accountSettingsBusy = true; syncControls(); message('change-password-message', 'Updating password\u2026');
  try {
    const data = await api('/account/password', {current_password: currentPassword, new_password: newPassword}, 'POST');
    if (data?.user && data?.csrf_token) {
      session = normalizeSessionUser(data.user);
      csrfToken = data.csrf_token;
      renderSession();
    }
    $('change-password-form').reset();
    message('change-password-message', 'Password updated and other Stockroom sessions signed out.');
  } catch (error) {
    $('current-password').value = ''; $('new-password').value = ''; $('confirm-new-password').value = '';
    report('change-password-message', error);
  } finally { accountSettingsBusy = false; if (session) syncControls(); }
});

// ---- Browser Account Administration (can_manage_accounts=true only) ----
function renderInvites(invites) {
  const tbody = $('admin-invites-body');
  tbody.replaceChildren();
  $('admin-invites-count').textContent = `${invites.length} pending`;
  $('admin-invites-empty').hidden = invites.length > 0;
  for (const inv of invites) {
    const tr = document.createElement('tr');
    cell(tr, '@' + inv.username);
    cell(tr, inv.display_name);
    cell(tr, inv.email);
    cell(tr, inv.role);
    cell(tr, inv.invited_by_username ? '@' + inv.invited_by_username : '\u2014');
    const statusTd = document.createElement('td');
    const badge = document.createElement('span');
    badge.className = 'badge' + (inv.expired ? ' out' : '');
    badge.textContent = inv.expired ? 'Expired' : 'Pending';
    statusTd.append(badge);
    tr.append(statusTd);

    const actionsTd = document.createElement('td');
    const wrap = document.createElement('div'); wrap.className = 'account-row-actions';
    const resendBtn = document.createElement('button');
    resendBtn.type = 'button'; resendBtn.className = 'secondary small';
    resendBtn.textContent = 'Resend';
    resendBtn.dataset.requiresMail = 'true';
    resendBtn.disabled = accountsBusy || accountsLoading || !authConfig.mail_enabled;
    resendBtn.addEventListener('click', () => runAdminAction(`/admin/invites/${inv.id}/resend`, 'POST', undefined, `Invitation resent to ${inv.email}.`));
    const revokeBtn = document.createElement('button');
    revokeBtn.type = 'button'; revokeBtn.className = 'secondary danger small';
    revokeBtn.textContent = 'Revoke';
    revokeBtn.disabled = accountsBusy || accountsLoading;
    revokeBtn.addEventListener('click', () => runAdminAction(`/admin/invites/${inv.id}/revoke`, 'POST', undefined, `Invitation for @${inv.username} revoked.`));
    wrap.append(resendBtn, revokeBtn);
    actionsTd.append(wrap);
    tr.append(actionsTd);
    tbody.append(tr);
  }
}

function renderAccounts(accounts) {
  const tbody = $('admin-accounts-body');
  tbody.replaceChildren();
  $('admin-accounts-count').textContent = `${accounts.length} account${accounts.length === 1 ? '' : 's'}`;
  for (const acct of accounts) {
    const tr = document.createElement('tr');
    const acctTd = document.createElement('td');
    const nameEl = document.createElement('span'); nameEl.textContent = acct.display_name;
    const userEl = document.createElement('small'); userEl.textContent = '@' + acct.username + (acct.invited_by_username ? ` \u00b7 invited by @${acct.invited_by_username}` : '');
    acctTd.append(nameEl, userEl);
    tr.append(acctTd);

    const emailTd = document.createElement('td');
    emailTd.textContent = acct.email || '\u2014';
    if (acct.email) {
      const verEl = document.createElement('small');
      verEl.textContent = acct.email_verified ? 'Verified' : 'Unverified';
      emailTd.append(verEl);
    }
    tr.append(emailTd);

    const roleTd = document.createElement('td');
    if (acct.manageable) {
      const editor = document.createElement('div'); editor.className = 'account-role-editor';
      const select = document.createElement('select');
      select.setAttribute('aria-label', `Role for ${acct.username}`);
      select.disabled = accountsBusy || accountsLoading;
      for (const optRole of ['viewer', 'operator']) {
        const opt = document.createElement('option');
        opt.setAttribute('value', optRole);
        opt.textContent = optRole;
        if (acct.role === optRole) opt.setAttribute('selected', '');
        select.append(opt);
      }
      const saveRoleBtn = document.createElement('button');
      saveRoleBtn.type = 'button'; saveRoleBtn.className = 'secondary small';
      saveRoleBtn.textContent = 'Save role';
      saveRoleBtn.disabled = accountsBusy || accountsLoading;
      saveRoleBtn.addEventListener('click', () => runAdminAction(`/admin/accounts/${acct.id}/role`, 'PATCH', {role: select.value}, `Updated @${acct.username} to ${select.value}.`));
      editor.append(select, saveRoleBtn);
      roleTd.append(editor);
    } else {
      const badge = document.createElement('span');
      badge.className = 'badge' + (acct.can_manage_accounts ? ' admin' : '');
      badge.textContent = acct.can_manage_accounts ? `${acct.role} \u00b7 Account admin` : acct.role;
      roleTd.append(badge);
    }
    tr.append(roleTd);

    const statusTd = document.createElement('td');
    const stBadge = document.createElement('span');
    stBadge.className = 'badge' + (acct.disabled ? ' out' : acct.locked ? ' low' : '');
    stBadge.textContent = acct.disabled ? 'Disabled' : acct.locked ? 'Locked' : 'Active';
    const metaEl = document.createElement('small');
    metaEl.textContent = `${acct.active_sessions} session${acct.active_sessions === 1 ? '' : 's'}` + (acct.oidc_linked_count > 0 ? ` \u00b7 ${acct.oidc_linked_count} SSO` : '');
    statusTd.append(stBadge, metaEl);
    tr.append(statusTd);

    const actionsTd = document.createElement('td');
    if (!acct.manageable) {
      const note = document.createElement('span');
      note.className = 'account-meta-note';
      note.textContent = acct.id === session?.id ? 'Current account' : 'Managed via CLI only';
      actionsTd.append(note);
    } else {
      const wrap = document.createElement('div'); wrap.className = 'account-row-actions';
      const toggleBtn = document.createElement('button');
      toggleBtn.type = 'button'; toggleBtn.className = 'secondary small' + (acct.disabled ? '' : ' danger');
      toggleBtn.textContent = acct.disabled ? 'Enable' : 'Disable';
      toggleBtn.disabled = accountsBusy || accountsLoading;
      toggleBtn.addEventListener('click', () => runAdminAction(
        `/admin/accounts/${acct.id}/${acct.disabled ? 'enable' : 'disable'}`,
        'POST', undefined,
        acct.disabled ? `Enabled @${acct.username}.` : `Disabled @${acct.username} and revoked sessions.`
      ));
      const revokeSessBtn = document.createElement('button');
      revokeSessBtn.type = 'button'; revokeSessBtn.className = 'secondary small';
      revokeSessBtn.textContent = 'Revoke sessions';
      revokeSessBtn.disabled = accountsBusy || accountsLoading;
      revokeSessBtn.addEventListener('click', () => runAdminAction(
        `/admin/accounts/${acct.id}/revoke-sessions`, 'POST', undefined,
        `Revoked Stockroom sessions for @${acct.username}.`
      ));
      const unlockBtn = document.createElement('button');
      unlockBtn.type = 'button'; unlockBtn.className = 'secondary small';
      unlockBtn.textContent = 'Unlock';
      unlockBtn.disabled = accountsBusy || accountsLoading;
      unlockBtn.addEventListener('click', () => runAdminAction(
        `/admin/accounts/${acct.id}/unlock`, 'POST', undefined,
        `Cleared login throttle for @${acct.username}.`
      ));
      wrap.append(toggleBtn, revokeSessBtn, unlockBtn);
      actionsTd.append(wrap);
    }
    tr.append(actionsTd);
    tbody.append(tr);
  }
}

async function loadAccounts() {
  if (!session || !canManageAccounts()) return false;
  const version = ++accountsVersion;
  accountsLoading = true; syncControls();
  message('accounts-message', '');
  try {
    const data = await api('/admin/accounts');
    if (version !== accountsVersion || !session) return false;
    authConfig.mail_enabled = Boolean(data?.mail_enabled);
    authConfig.password_reset_enabled = Boolean(data?.mail_enabled);
    renderAccountSettings();
    renderInvites(Array.isArray(data?.invites) ? data.invites : []);
    renderAccounts(Array.isArray(data?.accounts) ? data.accounts : []);
    return true;
  } catch (error) {
    if (version !== accountsVersion) return false;
    report('accounts-message', error);
    return false;
  } finally {
    if (version === accountsVersion) { accountsLoading = false; syncControls(); }
  }
}

async function runAdminAction(path, method, body, successText) {
  if (!session || !canManageAccounts() || accountsBusy) return;
  accountsBusy = true; syncControls(); message('accounts-message', '');
  try {
    await api(path, body, method);
    const loaded = await loadAccounts();
    if (loaded) message('accounts-message', successText);
  } catch (error) {
    report('accounts-message', error);
  } finally { accountsBusy = false; if (session) syncControls(); }
}

$('refresh-accounts').addEventListener('click', () => { if (!accountsLoading && !accountsBusy) loadAccounts(); });
$('admin-invite-form').addEventListener('submit', async event => {
  event.preventDefault();
  if (!session || !canManageAccounts() || accountsBusy) return;
  const form = event.currentTarget;
  const username = form.elements.namedItem('username').value.trim();
  const displayName = form.elements.namedItem('display_name').value.trim();
  const email = form.elements.namedItem('email').value.trim();
  const role = form.elements.namedItem('role').value;
  if (!username || !displayName || !email) {
    message('admin-invite-message', 'Enter username, display name, and email address.', true);
    return;
  }
  accountsBusy = true; syncControls(); message('admin-invite-message', 'Sending invitation\u2026');
  try {
    await api('/admin/invites', {username, display_name: displayName, email, role}, 'POST');
    form.reset();
    message('admin-invite-message', `Invitation sent to ${email}.`);
    await loadAccounts();
  } catch (error) {
    report('admin-invite-message', error);
  } finally { accountsBusy = false; if (session) syncControls(); }
});

async function startSession() {
  const fragmentAction = consumeFragmentAction();
  if (fragmentAction) {
    await startFragmentAction(fragmentAction);
    return;
  }
  const authError = consumeAuthError();
  const initialTab = readTabFromHash();
  showView('loading');
  message('auth-status', 'Checking your session\u2026');
  $('auth-retry').hidden = true;
  try { enterApp(await api('/session', undefined, 'GET', {anonymous: true}), initialTab); }
  catch (error) {
    if (error.status === 401) { leaveSession(authError, Boolean(authError)); return; }
    message('auth-status', error.message, true);
    $('auth-retry').hidden = false; $('auth-retry').focus();
  }
}
$('auth-retry').addEventListener('click', startSession);
$('signin-form').addEventListener('submit', async event => {
  event.preventDefault();
  if (signingIn || session || signinLockTimer !== undefined) return;
  const username = $('signin-username').value.trim(), password = $('signin-password').value;
  if (!username || !password) {
    message('signin-message', 'Enter your username and password.', true);
    (username ? $('signin-password') : $('signin-username')).focus(); return;
  }
  signingIn = true; syncControls(); message('signin-message', 'Signing in\u2026');
  let failed = null;
  try {
    const data = await api('/session', {username, password}, 'POST',
      {anonymous: true, networkMessage: 'Cannot reach the application. Check your connection and try again.'});
    $('signin-password').value = '';
    enterApp(data);
  } catch (error) { failed = error; }
  signingIn = false;
  if (!failed) { syncControls(); return; }
  $('signin-password').value = '';
  message('signin-message', failed.message, true);
  if (failed.retryAfter) lockSignin(failed.retryAfter); else syncControls();
  $('signin-password').focus();
});
$('logout').addEventListener('click', async () => {
  if (!session || busy || signingOut) return;
  signingOut = true; syncControls(); message('global-message', 'Signing out\u2026');
  try {
    await api('/session', undefined, 'DELETE', {networkMessage: 'Could not reach the service to sign you out. You are still signed in; please try again.'});
    leaveSession('You have been signed out.');
  } catch (error) {
    // A 401 here means the session was already gone: the page has moved to the sign-in screen.
    if (!error.silent && session) message('global-message', error.message, true);
  } finally { signingOut = false; if (session) syncControls(); }
});
startSession();
