'use strict';
// Drives the real index.html/app.js (in LinkeDOM) against the real API of the DISPOSABLE test stack
// created by scripts/Test-Application.ps1. Required environment, no defaults:
//   TEST_ORIGIN        http://127.0.0.1:<published frontend port of the test project>
//   TEST_PROJECT_NAME  inventory-test-<10 hex>
//   TEST_DB_MARKER     disposable-test:<TEST_PROJECT_NAME>
// Before any request the test proves, with the Docker CLI, that the origin's port is the published
// port of that project's frontend container and that its database carries the marker comment.
// Any failure prints/throws "REFUSED: ..." and nothing is written.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { parseHTML } = require('linkedom');

const root = path.join(__dirname, '..');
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

test('three-tab interface, live search, missing-item creation, and item management', async () => {
  const origin = requireDisposableStack();
  console.log('guard ok: origin ' + origin + ' belongs to the marked disposable stack');
  const api = async (method, urlPath, body) => {
    const response = await fetch(origin + urlPath, { method, headers: { 'Content-Type': 'application/json' }, body: body === undefined ? undefined : JSON.stringify(body) });
    return { status: response.status, body: await response.json() };
  };

  // Own fixture: nothing is assumed about existing records.
  const seedSku = 'TEST-UISEED-' + Date.now().toString(36).toUpperCase();
  const seeded = await api('POST', '/api/items', { sku: seedSku, name: 'UI seed item', initial_quantity: 3, minimum_stock: 1, unit_cost: '12.00' });
  assert.equal(seeded.status, 201, JSON.stringify(seeded.body));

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
  let ratesFixture = null;           // when set, only /api/exchange-rates is answered locally
  const rateResponses = [];          // status of every exchange-rate request the page made
  let ratesInFlight = 0;             // exchange-rate requests started but not yet answered
  const writes = [];
  const context = vm.createContext({document, FormData: FormValues, URLSearchParams, setTimeout, clearTimeout, console,
    fetch: async (url, options) => {
      if (failSearch && url.includes('include_archived=true')) throw new Error('Simulated offline search');
      if (options?.method) writes.push([url, options.method]);
      if (url === '/api/exchange-rates') {
        ratesInFlight++;
        try {
          const response = ratesFixture
            ? new Response(JSON.stringify(ratesFixture), { status: 200, headers: { 'Content-Type': 'application/json' } })
            : await fetch(origin + url, options);
          rateResponses.push(response.status);
          return response;
        } finally { ratesInFlight--; }
      }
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
  $('manage-search').value = seedSku.toLowerCase(); submit($('manage-search-form'));
  await until(() => $('search-results').children.length > 0, 'case-insensitive lookup of the fixture SKU');
  click($('search-results').querySelector('button'));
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
  click($('tab-inventory')); click($('tab-add'));
  await until(() => rateResponses.length > requestsSoFar && ratesInFlight === 0 && rateResponses[rateResponses.length - 1] === 200, 'fixture exchange rates loaded');
  await until(() => $('add-conversion').textContent.includes('Reference rates:'), 'exchange preview ready');
  const euros = new Intl.NumberFormat('en-IE', {style: 'currency', currency: 'EUR', minimumFractionDigits: 2, maximumFractionDigits: 2}).format(4.25 * 0.9);
  const forints = new Intl.NumberFormat('en-IE', {style: 'currency', currency: 'HUF', minimumFractionDigits: 2, maximumFractionDigits: 2}).format(4.25 * 350);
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

  // Server-side state agrees with what the page showed.
  const final = await api('GET', '/api/items?include_archived=true&limit=500&search=' + encodeURIComponent('TEST-UI'));
  const created = final.body.find(item => item.sku === sku);
  assert.ok(created && created.archived === true && created.quantity === 0 && created.minimum_stock === 3 && created.unit_cost === '9.50');
  assert.equal(final.body.find(item => item.sku === seedSku)?.quantity, 3, 'fixture item untouched');
  console.log(`UI verification items left in the disposable database: ${sku}, ${seedSku}`);
});
