const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { parseHTML } = require('linkedom');

const root = path.join(__dirname, '..');
const origin = process.env.TEST_ORIGIN || 'http://127.0.0.1:3100';
const pause = ms => new Promise(resolve => setTimeout(resolve, ms));
async function until(check, description) {
  const deadline = Date.now() + 10000;
  while (Date.now() < deadline) {
    if (check()) return;
    await pause(20);
  }
  throw new Error('Timed out: ' + description);
}

test('three-tab interface, live search, missing-item creation, and item management', async () => {
  const { document, window } = parseHTML(fs.readFileSync(path.join(root, 'index.html'), 'utf8'));
  const $ = id => document.getElementById(id);
  // LinkeDOM supplies the DOM, not a browser's form implementation.
  // Supply form serialization/reset and select.value without stubbing application logic.
  for (const select of document.querySelectorAll('select')) {
    Object.defineProperty(select, 'value', {
      get() { return this.querySelector('option[selected]')?.getAttribute('value') || this.querySelector('option').getAttribute('value'); },
      set(value) { this.querySelectorAll('option').forEach(option => {
        if (option.getAttribute('value') === String(value)) option.setAttribute('selected', '');
        else option.removeAttribute('selected');
      }); }
    });
  }
  for (const form of document.querySelectorAll('form')) {
    const original = [...form.querySelectorAll('input[name],select[name]')].map(field => [field, field.value]);
    form.elements = { namedItem: name => form.querySelector(`[name="${name}"]`) };
    form.reset = () => original.forEach(([field, value]) => { field.value = value; });
  }
  class FormValues {
    constructor(form) { this.form = form; }
    get(name) { return this.form.elements.namedItem(name).value; }
  }
  let failSearch = false;
  const writes = [];
  const context = vm.createContext({document, FormData: FormValues, URLSearchParams, setTimeout, clearTimeout, console,
    fetch: async (url, options) => {
      if (failSearch && url.includes('include_archived=true')) throw new Error('Simulated offline search');
      if (options?.method) writes.push([url, options.method]);
      return fetch(origin + url, options);
    }
  });
  vm.runInContext(fs.readFileSync(path.join(root, 'app.js'), 'utf8'), context);
  const click = element => element.dispatchEvent(new window.Event('click', {bubbles: true}));
  const submit = form => form.dispatchEvent(new window.Event('submit', {bubbles: true, cancelable: true}));
  const value = (formId, name, value) => { $(formId).elements.namedItem(name).value = value; };
  await until(() => $('notice').textContent.startsWith('Showing') || $('notice').textContent === 'No matching items.', 'inventory loaded');
  assert.equal($('panel-manage').hidden, true);
  assert.equal($('panel-add').hidden, true);

  const key = new window.Event('keydown', {bubbles: true, cancelable: true}); key.key = 'ArrowRight';
  $('tab-inventory').dispatchEvent(key);
  assert.equal($('panel-add').hidden, false);
  assert.equal($('tab-add').getAttribute('aria-selected'), 'true');
  click($('tab-manage'));
  $('manage-search').value = 'kb-002'; submit($('manage-search-form'));
  await until(() => $('search-results').children.length > 0, 'case-insensitive existing SKU lookup');
  click($('search-results').querySelector('button'));
  await until(() => !$('item-workspace').hidden, 'existing item selected');
  assert.equal($('selected-sku').textContent, 'KB-002');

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
  const rateResponse = await fetch(origin + '/api/exchange-rates');
  if (rateResponse.ok) {
    const rates = await rateResponse.json();
    await until(() => $('add-conversion').textContent.includes('Reference rates:'), 'exchange preview ready');
    const euros = new Intl.NumberFormat('en-IE', {style: 'currency', currency: 'EUR', minimumFractionDigits: 2, maximumFractionDigits: 2}).format(4.25 * Number(rates.rates.EUR));
    const forints = new Intl.NumberFormat('en-IE', {style: 'currency', currency: 'HUF', minimumFractionDigits: 2, maximumFractionDigits: 2}).format(4.25 * Number(rates.rates.HUF));
    assert.ok($('add-conversion').textContent.includes(euros));
    assert.ok($('add-conversion').textContent.includes(forints));
  }
  submit($('item-form'));
  await until(() => !$('created-actions').hidden && !$('view-created').disabled, 'item creation');
  assert.equal($('item-fields').disabled, true);
  click($('view-created'));
  await until(() => $('selected-sku').textContent === sku && !$('item-workspace').hidden, 'created item selection');
  assert.equal($('selected-status').textContent, 'Out of stock');
  assert.ok($('saved-conversion').textContent.includes('Saved unit cost:'));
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
    const result = await fetch(origin + '/api/items?' + new URLSearchParams({search: query, include_archived: 'true', limit: '500'}));
    assert.equal(result.status, 200);
    const rows = await result.json();
    assert.ok(rows.every(item => (item.sku + ' ' + item.name).toLowerCase().includes(query.toLowerCase())), 'Search treats query as literal text');
  }
  console.log(`Retained archived UI verification item: ${sku}`);
});