'use strict';
const $ = id => document.getElementById(id);
const pageSize = 50;
let items = [], selected = null, createdItem = null;
let offset = 0, historyOffset = 0;
let listVersion = 0, searchVersion = 0, selectionVersion = 0, historyVersion = 0;
let busy = false, listLoading = false, searchTimer;
let exchangeRates = null;
let currentTab = 'inventory', currentSubtab = 'stock';

async function api(path, body, method = 'POST') {
  let response;
  try {
    response = await fetch('/api' + path, body === undefined ? {} : {
      method, headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body)
    });
  } catch {
    throw new Error(body === undefined ? 'Cannot reach the application. Please try refreshing.' :
      'Connection interrupted. Check the item and history before submitting again; your change may have saved.');
  }
  let data;
  try { data = await response.json(); }
  catch { throw new Error('The service is unavailable. Check the item before retrying a change.'); }
  if (!response.ok) {
    const detail = typeof data.detail === 'string' ? data.detail :
      Array.isArray(data.detail) ? data.detail.map(e => `${e.loc.slice(1).join('.')}: ${e.msg}`).join('; ') : 'Request failed';
    throw new Error(detail);
  }
  return data;
}
function message(id, text, error = false) {
  $(id).textContent = text;
  $(id).classList.toggle('error', error);
}
function cell(row, text, className = '') {
  const td = document.createElement('td'); td.textContent = text; td.className = className;
  row.append(td); return td;
}
function statusOf(item) { return item.archived ? 'Archived' : item.quantity === 0 ? 'Out of stock' : item.quantity <= item.minimum_stock ? 'Low stock' : 'In stock'; }
function badgeClass(item) { return 'badge' + (item.archived ? ' archived' : item.quantity === 0 ? ' out' : item.quantity <= item.minimum_stock ? ' low' : ''); }
function count(value) { return value.toLocaleString(); }

function showTab(name, focus = false) {
  if (!['inventory', 'add', 'manage'].includes(name)) return;
  currentTab = name;
  document.querySelectorAll('[data-tab]').forEach(button => {
    const active = button.dataset.tab === name;
    button.setAttribute('aria-selected', String(active)); button.tabIndex = active ? 0 : -1;
    $('panel-' + button.dataset.tab).hidden = !active;
  });
  if (focus) $('tab-' + name).focus();
  if (name === 'inventory') loadItems();
  if (name === 'add') loadExchangeRates();
}
function showSubtab(name, focus = false) {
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
  const buttons = [...document.querySelectorAll(selector)];
  buttons.forEach((button, index) => {
    button.addEventListener('click', () => handler(button.dataset[attribute]));
    button.addEventListener('keydown', event => {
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
}
function setBusy(value) { busy = value; syncControls(); }

async function loadItems() {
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
      button.textContent = 'Manage'; button.setAttribute('aria-label', `Manage ${item.name}, ${item.sku}`);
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
    message('notice', error.message, true);
    $('previous').disabled = offset === 0;
  } finally {
    if (version === listVersion) { listLoading = false; $('items').setAttribute('aria-busy', 'false'); syncControls(); }
  }
}

async function findItems() {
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
      $('add-missing').hidden = false; return;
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
  } catch (error) { if (version === searchVersion) message('search-message', error.message, true); }
}

function prepareAdd(term = '') {
  if (busy) return;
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
  if (busy) return;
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
    showSubtab(keepSection ? currentSubtab : item.archived ? 'details' : 'stock');
  } catch (error) {
    if (version !== selectionVersion) return;
    selected = null; $('manage-empty').hidden = false; syncControls();
    message('manage-message', error.message, true);
  }
}

async function loadHistory() {
  if (!selected) return;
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
      cell(row, movement.reason); $('history').append(row);
    }
    message('history-message', rows.length ? '' : 'No movements on this page.');
    $('history-previous').disabled = historyOffset === 0;
    $('history-next').disabled = rows.length <= pageSize;
    $('history-page').textContent = `Page ${historyOffset / pageSize + 1}`;
  } catch (error) { if (version === historyVersion) message('history-message', error.message, true); }
}

$('item-form').addEventListener('submit', async event => {
  event.preventDefault();
  if (busy || createdItem) return;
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
  } catch (error) { message('item-message', error.message, true); }
  finally { setBusy(false); }
});
$('view-created').addEventListener('click', () => { if (createdItem) selectItem(createdItem.id); });
$('add-another').addEventListener('click', () => prepareAdd());
$('add-missing').addEventListener('click', () => prepareAdd($('manage-search').value.trim()));
$('inventory-add-missing').addEventListener('click', () => prepareAdd($('inventory-search').value.trim()));

$('movement-form').addEventListener('submit', async event => {
  event.preventDefault();
  if (!selected || selected.archived || busy) return;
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
  } catch (error) { message('movement-message', error.message, true); }
  finally { setBusy(false); }
});
$('edit-form').addEventListener('submit', async event => {
  event.preventDefault();
  if (!selected || selected.archived || busy) return;
  const fields = new FormData(event.currentTarget);
  setBusy(true); message('edit-message', 'Saving details…');
  try {
    selected = await api(`/items/${selected.id}`, {name: fields.get('name'), minimum_stock: Number(fields.get('minimum_stock')), unit_cost: fields.get('unit_cost')}, 'PATCH');
    updateSelected(true); message('edit-message', 'Item details saved.'); loadItems();
  } catch (error) { message('edit-message', error.message, true); }
  finally { setBusy(false); }
});
$('archive-item').addEventListener('click', async () => {
  if (!selected || busy || (!selected.archived && selected.quantity !== 0)) return;
  const action = selected.archived ? 'restore' : 'archive';
  setBusy(true); message('edit-message', action === 'archive' ? 'Archiving item…' : 'Restoring item…');
  try {
    selected = await api(`/items/${selected.id}/${action}`, {});
    updateSelected(true); message('edit-message', action === 'archive' ? 'Item archived. Its history is preserved.' : 'Item restored to active inventory.');
    loadItems();
  } catch (error) { message('edit-message', error.message, true); }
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
loadItems();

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
  try { exchangeRates = await api('/exchange-rates'); } catch { exchangeRates = null; }
  updatePricePreview('item-form', 'add-conversion');
  updatePricePreview('edit-form', 'edit-conversion');
}
$('item-form').elements.namedItem('unit_cost').addEventListener('input', () => updatePricePreview('item-form', 'add-conversion'));
$('edit-form').elements.namedItem('unit_cost').addEventListener('input', () => updatePricePreview('edit-form', 'edit-conversion'));
loadExchangeRates();
