'use strict';
const $ = id => document.getElementById(id);
const pageSize = 50;
let items = [], selected = null, createdItem = null;
let offset = 0, historyOffset = 0;
let listVersion = 0, searchVersion = 0, selectionVersion = 0, historyVersion = 0;
let busy = false, listLoading = false, searchTimer;
let exchangeRates = null;
let currentTab = 'inventory', currentSubtab = 'stock';
let analyticsRunVersion = 0, analyticsTimer, analyticsLoaded = false, analyticsBusy = false;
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

function showTab(name, focus = false) {
  if (!session || !['inventory', 'add', 'manage', 'analytics'].includes(name)) return;
  if (name === 'add' && !canWrite()) return;
  currentTab = name;
  document.querySelectorAll('[data-tab]').forEach(button => {
    const active = button.dataset.tab === name;
    button.setAttribute('aria-selected', String(active)); button.tabIndex = active ? 0 : -1;
    $('panel-' + button.dataset.tab).hidden = !active;
  });
  if (focus) $('tab-' + name).focus();
  if (name === 'inventory') loadItems();
  if (name === 'add') loadExchangeRates();
  if (name === 'analytics') loadAnalytics();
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
}
function wireTabs(selector, attribute, handler) {
  document.querySelectorAll(selector).forEach(button => {
    button.addEventListener('click', () => handler(button.dataset[attribute]));
    button.addEventListener('keydown', event => {
      // Tabs hidden for the current role (a viewer has no Add item tab) are skipped.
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
document.querySelectorAll('[data-open]').forEach(button => button.addEventListener('click', () => showTab(button.dataset.open)));
document.querySelector('.brand').addEventListener('click', event => { event.preventDefault(); showTab('inventory'); });

function syncControls() {
  $('item-fields').disabled = busy || Boolean(createdItem);
  $('view-created').disabled = $('add-another').disabled = busy;
  $('manage-search').disabled = $('find-button').disabled = $('add-missing').disabled = busy;
  $('inventory-add-missing').disabled = busy;
  $('refresh-selected').disabled = busy;
  $('refresh').disabled = listLoading;
  $('refresh').setAttribute('aria-busy', String(listLoading));
  document.querySelectorAll('#items button, #search-results button').forEach(button => {
    button.disabled = busy || (listLoading && button.closest('#items') !== null);
  });
  $('movement-fields').disabled = busy || !selected || selected.archived;
  $('edit-fields').disabled = busy || !selected || selected.archived;
  $('archive-item').disabled = busy || !selected || (!selected.archived && selected.quantity !== 0);
  $('logout').disabled = busy || signingOut;
  $('signin-submit').disabled = signingIn || signinLockTimer !== undefined;
  $('signin-fields').disabled = signingIn;
}
function setBusy(value) { busy = value; syncControls(); }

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
      cell(row, count(item.quantity), 'numeric'); cell(row, count(item.minimum_stock), 'numeric');
      const costCell = cell(row, '', 'numeric cost-cell');
      const original = document.createElement('span');
      original.textContent = item.cost_currency === 'USD' ? money(item.unit_cost, 'USD') : item.unit_cost + ' \u00b7 currency not set';
      costCell.append(original);
      const equivalent = document.createElement('small');
      equivalent.textContent = item.cost_currency === 'USD' && item.fx_snapshot ? converted(item.unit_cost, item.fx_snapshot) : 'Equivalents unavailable';
      if (item.fx_snapshot) equivalent.title = rateLabel(item.fx_snapshot);
      costCell.append(equivalent);
      const badge = document.createElement('span'); badge.className = badgeClass(item); badge.textContent = statusOf(item);
      cell(row, '').append(badge);
      const button = document.createElement('button'); button.type = 'button'; button.className = 'secondary small';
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
  $('saved-conversion').textContent = selected.cost_currency === 'USD'
    ? 'Saved unit cost: ' + money(selected.unit_cost, 'USD') + (selected.fx_snapshot ? ' \u00b7 ' + converted(selected.unit_cost, selected.fx_snapshot) + '. ' + rateLabel(selected.fx_snapshot) : '. Exchange rates were unavailable when this price was saved.')
    : 'Existing cost: ' + selected.unit_cost + ' (currency not set). Saving details confirms the entered unit cost is USD.';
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
  ++historyVersion;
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
    offset = 0; loadItems();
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
    selected = result.item; updateSelected(); form.reset(); historyOffset = 0; ++historyVersion;
    message('movement-message', `Movement recorded. ${count(selected.quantity)} now on hand.`);
    loadItems();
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
    updateSelected(true); message('edit-message', 'Item details saved.'); loadItems();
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
    loadItems();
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

function money(value, currency) {
  return new Intl.NumberFormat('en-IE', {style: 'currency', currency, minimumFractionDigits: 2, maximumFractionDigits: 2}).format(Number(value));
}
function converted(value, snapshot) {
  return money(Number(value) * Number(snapshot.rates.EUR), 'EUR') + ' \u00b7 ' + money(Number(value) * Number(snapshot.rates.HUF), 'HUF');
}
function rateLabel(snapshot) {
  return 'Reference rates: ' + snapshot.date + ' \u00b7 ' + snapshot.source + (snapshot.stale ? ' \u00b7 cached rates (may be outdated)' : '');
}
function renderConversion(target, value, snapshot, heading, detail) {
  target.replaceChildren();
  const title = document.createElement('div'); title.className = 'conversion-heading';
  const label = document.createElement('strong'); label.textContent = heading; title.append(label);
  const amounts = document.createElement('div'); amounts.className = 'conversion-values';
  for (const [code, name] of [['EUR', 'Euro'], ['HUF', 'Hungarian forint']]) {
    const group = document.createElement('div'), currency = document.createElement('span'), amount = document.createElement('strong');
    currency.textContent = name + ' (' + code + ')';
    amount.textContent = money(Number(value) * Number(snapshot.rates[code]), code);
    group.append(currency, amount); amounts.append(group);
  }
  const info = document.createElement('small'); info.textContent = rateLabel(snapshot) + '. ' + detail;
  target.append(title, amounts, info);
}
function updatePricePreview(formId, targetId) {
  const value = $(formId).elements.namedItem('unit_cost').value;
  const target = $(targetId);
  if (formId === 'edit-form' && selected?.cost_currency === 'USD' && selected.fx_snapshot && value !== '' && Number(value) === Number(selected.unit_cost)) {
    renderConversion(target, value, selected.fx_snapshot, 'Saved currency equivalents', 'Changing the USD price records new rates.');
    return;
  }
  if (!exchangeRates) { target.textContent = 'EUR / HUF estimates unavailable. You can still save the USD price.'; return; }
  if (!value || !Number.isFinite(Number(value)) || Number(value) < 0) { target.textContent = 'Enter a USD unit cost to see EUR / HUF estimates.'; return; }
  renderConversion(target, value, exchangeRates, 'Estimated currency equivalents', 'Reference estimates; rates available when you save are recorded with the price.');
}
async function loadExchangeRates() {
  if (!session) return;
  try { exchangeRates = await api('/exchange-rates'); } catch { exchangeRates = null; }
  updatePricePreview('item-form', 'add-conversion');
  updatePricePreview('edit-form', 'edit-conversion');
}
$('item-form').elements.namedItem('unit_cost').addEventListener('input', () => updatePricePreview('item-form', 'add-conversion'));
$('edit-form').elements.namedItem('unit_cost').addEventListener('input', () => updatePricePreview('edit-form', 'edit-conversion'));

// ---- Analytics: fixed questions, answered through the server (no question text, SQL or token comes from here) ----
const ANALYTICS_POLL_MS = 2000, ANALYTICS_GIVE_UP_MS = 5 * 60 * 1000;
const ANALYTICS_CHART_URL = /^\/api\/analytics\/runs\/[0-9a-f]{32}\/plots\/[A-Za-z0-9_.%-]{1,200}\.png$/;
function clearAnalyticsResult() {
  $('analytics-result').hidden = true; $('analytics-result').setAttribute('aria-busy', 'false');
  for (const id of ['analytics-summary', 'analytics-tables', 'analytics-warnings']) $(id).replaceChildren();
  for (const id of ['analytics-question', 'analytics-meta', 'analytics-source', 'analytics-caution', 'analytics-chart-caption', 'analytics-method', 'analytics-sql']) $(id).textContent = '';
  $('analytics-chart').removeAttribute('src'); $('analytics-chart').setAttribute('alt', '');
  $('analytics-chart-wrap').hidden = true; $('analytics-warnings').hidden = true;
}
function resetAnalytics() {
  ++analyticsRunVersion; clearTimeout(analyticsTimer); analyticsLoaded = false; analyticsBusy = false;
  $('analytics-questions').replaceChildren(); $('analytics-engine').textContent = '';
  message('analytics-message', 'Loading analytics\u2026');
  clearAnalyticsResult();
}
function syncAnalyticsControls() {
  document.querySelectorAll('#analytics-questions button').forEach(button => { button.disabled = analyticsBusy; });
}
async function loadAnalytics() {
  if (!session || analyticsLoaded) return;
  const epoch = sessionEpoch;
  message('analytics-message', 'Loading analytics\u2026');
  try {
    const status = await api('/analytics/status');
    if (epoch !== sessionEpoch || analyticsLoaded) return;
    $('analytics-questions').replaceChildren();
    if (!status.enabled) { message('analytics-message', 'Analytics is not set up on this server.'); return; }
    if (!status.available || !status.questions.length) { message('analytics-message', 'Analytics is temporarily unavailable. Open this tab again in a moment.', true); return; }
    analyticsLoaded = true;
    const model = status.engine?.local_model;
    $('analytics-engine').textContent = model ? `Summaries: ${model}, running on this computer` : 'Summaries: no model reported';
    message('analytics-message', 'Choose a question. Answers take about half a minute because the model runs on this computer.');
    for (const question of status.questions) {
      const button = document.createElement('button');
      button.type = 'button'; button.className = 'secondary'; button.textContent = question.label; button.title = question.question;
      button.addEventListener('click', () => runAnalytics(question.id, question.label));
      $('analytics-questions').append(button);
    }
    syncAnalyticsControls();
  } catch (error) { report('analytics-message', error); }
}
async function runAnalytics(id, label) {
  if (!session || analyticsBusy) return;
  const version = ++analyticsRunVersion, epoch = sessionEpoch;
  clearTimeout(analyticsTimer); clearAnalyticsResult();
  analyticsBusy = true; syncAnalyticsControls();
  $('analytics-result').hidden = false; $('analytics-result').setAttribute('aria-busy', 'true');
  $('analytics-question').textContent = label;
  message('analytics-message', `Starting \u201c${label}\u201d\u2026`);
  const finish = () => { if (version === analyticsRunVersion) { analyticsBusy = false; $('analytics-result').setAttribute('aria-busy', 'false'); syncAnalyticsControls(); } };
  try {
    const started = await api('/analytics/runs', {question_id: id});
    if (version !== analyticsRunVersion || epoch !== sessionEpoch) return;
    message('analytics-message', `Working on \u201c${label}\u201d: running the saved query, then writing the summary\u2026`);
    pollAnalytics(started.run_id, label, version, Date.now());
  } catch (error) {
    if (version !== analyticsRunVersion) return;
    $('analytics-result').hidden = true; report('analytics-message', error); finish();
  }
}
async function pollAnalytics(runId, label, version, startedAt) {
  const epoch = sessionEpoch;
  try {
    const run = await api('/analytics/runs/' + runId);
    if (version !== analyticsRunVersion || epoch !== sessionEpoch) return;
    if (run.status === 'completed' || run.status === 'failed') {
      renderAnalytics(run, label); analyticsBusy = false; $('analytics-result').setAttribute('aria-busy', 'false'); syncAnalyticsControls();
      message('analytics-message', run.status === 'completed' ? `\u201c${label}\u201d is ready.` : `\u201c${label}\u201d could not be completed.`, run.status === 'failed');
      return;
    }
    if (Date.now() - startedAt > ANALYTICS_GIVE_UP_MS) {
      analyticsBusy = false; $('analytics-result').hidden = true; syncAnalyticsControls();
      message('analytics-message', 'The analysis is taking too long. Try again in a few minutes.', true); return;
    }
    analyticsTimer = setTimeout(() => pollAnalytics(runId, label, version, startedAt), ANALYTICS_POLL_MS);
  } catch (error) {
    if (version !== analyticsRunVersion) return;
    analyticsBusy = false; $('analytics-result').hidden = true; syncAnalyticsControls(); report('analytics-message', error);
  }
}
// The summary arrives as small markdown (headings, "- " bullets, paragraphs). It is rebuilt with text nodes only.
function renderSummary(target, text) {
  target.replaceChildren(); let list = null;
  for (const raw of text.split('\n')) {
    const line = raw.trim();
    if (!line) { list = null; continue; }
    const bullet = /^[-*]\s+(.*)$/.exec(line);
    if (bullet) {
      if (!list) { list = document.createElement('ul'); target.append(list); }
      const item = document.createElement('li'); item.textContent = bullet[1]; list.append(item); continue;
    }
    list = null;
    const heading = /^#{1,6}\s+(.*)$/.exec(line);
    const element = document.createElement(heading ? 'h4' : 'p'); element.textContent = heading ? heading[1] : line; target.append(element);
  }
}
function analyticsValue(value) {
  if (value === null || value === undefined) return '';
  if (typeof value === 'number') return Number.isInteger(value) ? count(value) : value.toLocaleString(undefined, {maximumFractionDigits: 2});
  return String(value);
}
function renderAnalyticsTable(table) {
  const wrap = document.createElement('div'); wrap.className = 'table-wrap analytics-table-wrap'; wrap.tabIndex = 0;
  wrap.setAttribute('role', 'region'); wrap.setAttribute('aria-label', 'Result table, scroll horizontally for more columns');
  const element = document.createElement('table'); element.className = 'analytics-table';
  const head = document.createElement('tr');
  table.columns.forEach(name => { const th = document.createElement('th'); th.scope = 'col'; th.textContent = name.replace(/_/g, ' '); head.append(th); });
  const thead = document.createElement('thead'); thead.append(head);
  const body = document.createElement('tbody');
  for (const values of table.rows) {
    const row = document.createElement('tr');
    values.forEach(value => cell(row, analyticsValue(value), typeof value === 'number' ? 'numeric' : ''));
    body.append(row);
  }
  element.append(thead, body); wrap.append(element);
  const note = document.createElement('p'); note.className = 'list-message';
  note.textContent = table.truncated ? `Showing ${table.rows.length} of ${count(table.total_rows)} rows.` : `${count(table.total_rows)} row${table.total_rows === 1 ? '' : 's'}.`;
  const holder = document.createElement('div'); holder.append(wrap, note); return holder;
}
function renderAnalytics(run, label) {
  $('analytics-result').hidden = false;
  $('analytics-question').textContent = run.question || label;
  const model = run.model || {};
  const meta = [];
  if (run.seconds !== null && run.seconds !== undefined) meta.push(`${run.seconds} s`);
  if (model.name) meta.push(`${model.name} (${model.provider || 'unknown'})`);
  $('analytics-meta').textContent = meta.join(' \u00b7 ');
  const summary = $('analytics-summary');
  if (run.status === 'failed') {
    $('analytics-source').textContent = ''; $('analytics-caution').textContent = '';
    renderSummary(summary, run.error || 'The analysis failed.');
    return;
  }
  if (run.summary) renderSummary(summary, run.summary);
  const written = run.summary_source === 'local_model';
  $('analytics-source').textContent = written ? `Written by ${model.name || 'the local model'} on this computer` : 'No AI summary';
  $('analytics-source').className = 'source-badge' + (written ? ' ai' : ' none');
  $('analytics-caution').textContent = written
    ? 'This summary is written by a small language model and can contain mistakes. The table is the source of truth: check the figures there before acting.'
    : 'The language model did not produce a summary, so only the table is shown.';
  const chart = run.charts?.[0];
  if (chart && ANALYTICS_CHART_URL.test(chart.url)) {
    $('analytics-chart').setAttribute('alt', `${chart.title}: chart of the table below`);
    $('analytics-chart').setAttribute('src', chart.url);
    $('analytics-chart-caption').textContent = chart.title;
    $('analytics-chart-wrap').hidden = false;
  }
  for (const table of run.tables || []) $('analytics-tables').append(renderAnalyticsTable(table));
  const warnings = run.warnings || [];
  for (const warning of warnings) { const item = document.createElement('li'); item.textContent = warning; $('analytics-warnings').append(item); }
  $('analytics-warnings').hidden = warnings.length === 0;
  const first = run.tables?.[0];
  const info = first?.approved_query;
  $('analytics-method').textContent = info
    ? `The numbers come from a saved, approved query (revision ${info.revision ?? '?'}, matched by ${info.matched_by}) over read-only inventory views. It runs exactly as approved; the model never writes or changes it. The summary is the only part the model writes.`
    : 'The numbers come from a saved query over read-only inventory views.';
  $('analytics-sql').textContent = first?.sql || '';
}
$('analytics-chart').addEventListener('error', () => {
  if ($('analytics-chart').getAttribute('src')) { $('analytics-chart-wrap').hidden = true; message('analytics-message', 'The chart could not be loaded; the table below is complete.', true); }
});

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
  $('session-name').textContent = session.display_name || session.username;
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
  $('tab-manage-label').textContent = writable ? 'Manage item' : 'View item';
  $('manage-title').textContent = writable ? 'Manage item' : 'View item';
  $('manage-subtitle').textContent = writable ? 'Record stock movements, update details, and review history.' : 'Look up an item to see its details and movement history.';
  $('manage-empty-help').textContent = writable ? 'Find an item above, or choose Manage in the inventory table.' : 'Find an item above, or choose View in the inventory table.';
  $('manage-empty-detail').textContent = writable ? 'Stock movements \u00a0\u00b7\u00a0 Item details \u00a0\u00b7\u00a0 Full history' : 'Item details \u00a0\u00b7\u00a0 Full history';
  $('empty-help').textContent = writable ? 'Add an item or try another search or stock view.' : 'Try another search or stock view.';
  $('details-intro').textContent = writable ? 'Change stock through movements. The SKU stays fixed.' : 'These details are read-only for your account.';
}
// Forgets everything that belongs to the previous person or session, so nothing leaks to the next sign-in.
function resetWorkspace() {
  clearTimeout(searchTimer); clearTimeout($('inventory-search').searchTimer);
  ++listVersion; ++searchVersion; ++selectionVersion; ++historyVersion;
  items = []; selected = null; createdItem = null; exchangeRates = null;
  offset = 0; historyOffset = 0; busy = false; listLoading = false;
  currentTab = 'inventory'; currentSubtab = 'stock';
  for (const form of ['item-form', 'movement-form', 'edit-form']) $(form).reset();
  $('inventory-search').value = ''; $('manage-search').value = ''; $('item-view').value = 'active';
  for (const body of ['items', 'history', 'search-results', 'add-conversion', 'edit-conversion']) $(body).replaceChildren();
  $('items').setAttribute('aria-busy', 'false');
  for (const id of ['item-message', 'manage-message', 'movement-message', 'edit-message', 'history-message', 'global-message', 'saved-conversion',
    'selected-sku', 'selected-name', 'selected-quantity', 'selected-status', 'readonly-name', 'readonly-minimum']) $(id).textContent = '';
  for (const id of ['item-message', 'manage-message', 'movement-message', 'edit-message', 'history-message', 'global-message', 'notice', 'search-message']) $(id).classList.remove('error');
  $('notice').textContent = 'Loading inventory\u2026';
  $('search-message').textContent = 'Search includes active and archived items.';
  for (const id of ['empty', 'item-workspace', 'created-actions', 'prefill-message', 'add-missing', 'archived-notice']) $(id).hidden = true;
  $('manage-empty').hidden = false;
  $('previous').disabled = $('next').disabled = $('history-previous').disabled = $('history-next').disabled = true;
  $('page-label').textContent = $('history-page').textContent = 'Page 1';
  resetAnalytics();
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
