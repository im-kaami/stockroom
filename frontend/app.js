'use strict';
const $ = id => document.getElementById(id);
const pageSize = 50;
// Analytics is a separate application (InsightForge). It opens in its own tab and is never embedded here.
// The root address is the one entry point that is always valid; deeper InsightForge addresses are not assumed.
const ANALYTICS_URL = 'http://127.0.0.1:3200/';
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
let listVersion = 0, searchVersion = 0, selectionVersion = 0, historyVersion = 0, reportVersion = 0, reportsStatusVersion = 0;
let busy = false, listLoading = false, reportLoading = false, reportsStatusLoading = false, searchTimer;
let exchangeRates = null;
// On-demand saved reports: id -> {phase: 'idle' | 'loading' | 'ready' | 'error', data, error, version}. Lives here, not in the
// DOM, so refreshing the check status or switching tabs never loses a result or an answer still on its way.
const savedReports = {};
let currentTab = 'inventory', currentSubtab = 'stock';
// Signed-in state lives only in memory: the session itself is an HttpOnly cookie the page cannot read,
// and the CSRF token is kept in this variable only (never in storage, the DOM or the URL).
let session = null, csrfToken = null, sessionEpoch = 0;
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
  if (open) $('logout').focus();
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

function showTab(name, focus = false) {
  if (!session || !['inventory', 'add', 'manage', 'reports'].includes(name)) return;
  if (name === 'add' && !canWrite()) return;
  closeAccountMenu(false);
  currentTab = name;
  const navTab = name === 'reports' ? 'reports' : 'inventory';
  document.querySelectorAll('[data-tab]').forEach(button => {
    const active = button.dataset.tab === navTab;
    button.setAttribute('aria-selected', String(active)); button.tabIndex = active ? 0 : -1;
  });
  for (const panel of ['inventory', 'add', 'manage', 'reports']) {
    $('panel-' + panel).hidden = panel !== name;
  }
  if (focus && $('tab-' + name)) $('tab-' + name).focus();
  if (name === 'inventory') loadItems();
  if (name === 'add' || (name === 'manage' && canWrite())) loadExchangeRates();
  if (name === 'reports') { renderReportsCatalog(); loadReportsStatus(); }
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

// ---- Sign-in, sign-out and the signed-in session ----
// Which one of the three top-level views is visible: checking the session, signing in, or the application.
function showView(view) {
  $('auth-loading').hidden = view !== 'loading';
  $('signin-panel').hidden = view !== 'signin';
  $('app-content').hidden = view !== 'app';
  $('app-navigation').hidden = view !== 'app';
  $('session-bar').hidden = view !== 'app';
}
function renderSession() {
  const displayName = session.display_name || session.username;
  $('account-trigger-label').textContent = displayName;
  $('session-name').textContent = displayName;
  $('session-username').textContent = '@' + session.username;
  $('session-role').textContent = canWrite() ? 'Operator' : 'Viewer \u00b7 read-only';
  $('session-role').className = 'role-badge' + (canWrite() ? '' : ' viewer');
}
// Presentation follows the role. The server enforces it too; hiding is for clarity, not security.
function applyRole() {
  const writable = canWrite();
  document.querySelectorAll('.write-only').forEach(element => { element.hidden = !writable; });
  document.querySelectorAll('.read-only-only').forEach(element => { element.hidden = writable; });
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
  ++listVersion; ++searchVersion; ++selectionVersion; ++historyVersion; ++reportVersion; ++reportsStatusVersion;
  items = []; selected = null; createdItem = null; exchangeRates = null;
  offset = 0; historyOffset = 0; busy = false; listLoading = false; reportLoading = false; reportsStatusLoading = false;
  currentTab = 'inventory'; currentSubtab = 'stock';
  closeAccountMenu(false);
  for (const form of ['item-form', 'movement-form', 'edit-form', 'report-form']) $(form).reset();
  $('inventory-search').value = ''; $('manage-search').value = ''; $('item-view').value = 'active';
  $('report-start').value = ''; $('report-end').value = '';
  for (const body of ['items', 'history', 'report-days', 'search-results', 'add-conversion', 'edit-conversion']) $(body).replaceChildren();
  $('items').setAttribute('aria-busy', 'false');
  for (const id of ['item-message', 'manage-message', 'movement-message', 'edit-message', 'history-message', 'report-message', 'reports-status-message', 'global-message', 'saved-conversion',
    'selected-sku', 'selected-name', 'selected-quantity', 'selected-status', 'readonly-name', 'readonly-minimum',
    'report-period-label', 'report-total-receipts', 'report-total-issues', 'report-total-net', 'report-active-days', 'report-meta', 'account-trigger-label']) $(id).textContent = '';
  for (const id of ['item-message', 'manage-message', 'movement-message', 'edit-message', 'history-message', 'report-message', 'reports-status-message', 'global-message', 'notice', 'search-message']) $(id).classList.remove('error');
  $('notice').textContent = 'Loading inventory\u2026';
  $('search-message').textContent = 'Search includes active and archived items.';
  $('reports-status-summary').textContent = 'Checking the report check status\u2026';
  delete $('reports-status-summary').dataset.status;
  for (const id of ['empty', 'item-workspace', 'created-actions', 'prefill-message', 'add-missing', 'archived-notice', 'report-results', 'report-empty', 'report-table-wrap']) $(id).hidden = true;
  $('manage-empty').hidden = false;
  $('previous').disabled = $('next').disabled = $('history-previous').disabled = $('history-next').disabled = true;
  $('page-label').textContent = $('history-page').textContent = 'Page 1';
  resetSavedReports();
  syncControls();
}
function enterApp(data) {
  const user = data?.user;
  if (!user || typeof user.username !== 'string' || typeof user.role !== 'string' || typeof data.csrf_token !== 'string' || !data.csrf_token) {
    throw new ApiError('The service returned an unexpected sign-in response. Please try again.');
  }
  ++sessionEpoch;
  clearTimeout(signinLockTimer); signinLockTimer = undefined;
  resetWorkspace();
  session = {id: user.id, username: user.username, display_name: user.display_name, role: user.role};
  csrfToken = data.csrf_token;
  renderSession(); applyRole(); showView('app');
  $('signin-username').value = ''; $('signin-password').value = ''; message('signin-message', '');
  showTab('inventory');
  if (canWrite()) loadExchangeRates();
  syncControls();
  $('main-content').focus();
}
function leaveSession(notice = '') {
  ++sessionEpoch;
  session = null; csrfToken = null; signingOut = false; refreshingSession = false;
  resetWorkspace();
  showView('signin');
  $('signin-username').value = ''; $('signin-password').value = '';
  message('signin-message', notice);
  syncControls();
  $('signin-username').focus();
}
function lockSignin(seconds) {
  clearTimeout(signinLockTimer);
  signinLockTimer = setTimeout(() => {
    signinLockTimer = undefined; syncControls();
    if (!session) message('signin-message', 'You can try signing in again.');
  }, seconds * 1000);
  syncControls();
}
// Picks up a role change or a newer sign-in made elsewhere, after the server answered 403.
async function refreshSession() {
  if (!session || refreshingSession) return;
  refreshingSession = true;
  try {
    const data = await api('/session');
    if (!session) return;
    if (data.user.id !== session.id) { enterApp(data); message('global-message', `You are now signed in as ${data.user.username}.`); return; }
    const roleChanged = data.user.role !== session.role;
    session = {id: data.user.id, username: data.user.username, display_name: data.user.display_name, role: data.user.role};
    csrfToken = data.csrf_token;
    renderSession();
    if (!roleChanged) return;
    applyRole();
    if (!canWrite() && currentTab === 'add') showTab('inventory');
    else if (currentTab === 'inventory') loadItems();
    if (selected) { updateSelected(); if (!canWrite() && currentSubtab === 'stock') showSubtab('details'); }
    message('global-message', canWrite() ? 'Your account now has operator access.' : 'Your account is now read-only.');
  } catch { /* The request that caused this refresh already shows its own error. */ }
  finally { refreshingSession = false; }
}
async function startSession() {
  showView('loading');
  message('auth-status', 'Checking your session\u2026');
  $('auth-retry').hidden = true;
  try { enterApp(await api('/session', undefined, 'GET', {anonymous: true})); }
  catch (error) {
    if (error.status === 401) { leaveSession(); return; }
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
