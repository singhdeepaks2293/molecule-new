#!/usr/bin/env node
// Browser-logic E2E for Collector GUI: runs the real collector section of
// static/index.html against a fake DOM + fake API state. Covers the bugs
// where Add Identify was a no-op, saved groups/parsers did not render,
// group Edit dropdown only had "Raw only", and re-saving a group duplicated it.
import fs from 'node:fs';
import assert from 'node:assert/strict';

const html = fs.readFileSync(new URL('../static/index.html', import.meta.url), 'utf8');
const start = html.indexOf('// ---- Collector UI ----');
const end = html.indexOf('\nboot();', start);
assert(start >= 0 && end > start, 'collector UI section found');
// Also pull in the real tab-navigation wiring (VIEWS/show/nav onclick) so the
// tab-return path is exercised, not just loadCollector() called directly.
const viewsStart = html.indexOf("const UI_VERSION=");
const viewsEnd = html.indexOf("for(const g of['Network'", viewsStart);
assert(viewsStart >= 0 && viewsEnd > viewsStart, 'navigation section found');
const confirmStart = html.indexOf('let confirmResolve=');
const confirmEnd = html.indexOf('function parsedTargets()', confirmStart);
assert(confirmStart >= 0 && confirmEnd > confirmStart, 'in-page confirm helper found');
const devicesStart = html.indexOf('function statusPill(');
const devicesEnd = html.indexOf('async function loadEvents()', devicesStart);
assert(devicesStart >= 0 && devicesEnd > devicesStart, 'devices section found');
let code = html.slice(confirmStart, confirmEnd) +
  html.slice(viewsStart, viewsEnd) + html.slice(devicesStart, devicesEnd) +
  html.slice(start, end);

// ---- fake DOM ----
class El {
  constructor(id = '') {
    this.id = id; this.innerHTML = ''; this.textContent = ''; this.value = '';
    this.checked = false; this.disabled = false; this.dataset = {};
    this.style = {}; this.children = []; this.options = [];
    this._classes = new Set();
    this.classList = {
      add: c => this._classes.add(c),
      remove: c => this._classes.delete(c),
      toggle: (c, force) => { const on = force === undefined ? !this._classes.has(c) : !!force;
        on ? this._classes.add(c) : this._classes.delete(c); return on; },
      contains: c => this._classes.has(c),
    };
  }
  setAttribute() {} getAttribute() { return null; } focus() {}
  querySelector() { return null; } querySelectorAll() { return []; }
  closest() { return null; }
}
const els = new Map();
const $ = id => { if (!els.has(id)) els.set(id, new El(id)); return els.get(id); };
// parser form defaults (mirrors the HTML)
$('parserVendor').value = 'cisco';
$('parserCommand').value = 'show lldp neighbors';
$('parserTag').value = 'e2e';
$('parserRaw').value = 'neighbor switch2';
$('parserTemplate').value = 'Value NEIGHBOR (\\S+)\n\nStart\n  ^neighbor ${NEIGHBOR}$$ -> Record';
$('groupSearch').value = '';

const document = {
  activeElement: null,
  querySelectorAll: () => [],
  querySelector: () => null,
};
const esc = x => String(x ?? '').replace(/[&<>"']/g,
  c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const me = { username: 'admin' };
const loadVault = () => {}, loadUsers = () => {}, loadRoles = () => {};
const loadSessions = () => {}, loadMfa = () => {}, loadLogs = () => {};
const loadEvents = () => {}, loadProfiles = () => {};

// ---- fake API state: deliberately partial/legacy-shaped ----
let server = {
  identify: [{ name: null, regex: null, commands: null, match_words: null }],
  groups: [{ id: 'g1', name: 'Saved Group', vendor: null, os_tag: null, commands: null }],
  parsers: [{ id: 'p1', name: 'cisco_show_lldp_neighbors_v1_e2e_admin',
              vendor: 'Cisco', command: 'show lldp neighbors', custom_tag: 'e2e',
              username: 'admin', version: 1, group_ids: ['g1'], template: null }],
  unidentified: null, username: 'admin',
};
let groupPosts = 0;
let deviceServer = [], deviceFetches = 0, deviceFetchFailures = 0;
let collectCalls = 0, collectNextStatus = 'running';
const api = async (path, body) => {
  if (/^\/api\/devices\/.+\/collect$/.test(path)) {
    collectCalls++;
    if (deviceServer[0]) deviceServer[0].collection_status = collectNextStatus;
    return { ok: true };
  }
  if (path === '/api/collector/parsers/test') return { records: [{ NEIGHBOR: 'switch2' }], errors: [] };
  if (path === '/api/collector/identify') { server.identify = body.identify; return { ok: true }; }
  if (path === '/api/collector/groups') {
    groupPosts++;
    const g = { ...body };
    if (!g.id) g.id = 'srv-' + groupPosts; // server assigns only when client sends none
    const ix = server.groups.findIndex(x => x.id === g.id);
    ix >= 0 ? server.groups[ix] = g : server.groups.push(g);
    return { ok: true, group: g };
  }
  if (path === '/api/collector/groups/delete') {
    const deleted = server.groups.filter(g => body.ids.includes(g.id)).map(g => g.id);
    server.groups = server.groups.filter(g => !body.ids.includes(g.id));
    server.parsers.forEach(x => { x.group_ids = (x.group_ids || []).filter(id => !body.ids.includes(id)); });
    return { ok: true, deleted: deleted.length, deleted_ids: deleted };
  }
  if (path === '/api/collector/parsers/delete') {
    const deleted = server.parsers.filter(x => body.ids.includes(x.id)).map(x => x.id);
    server.parsers = server.parsers.filter(x => !body.ids.includes(x.id));
    server.groups.forEach(g => (g.commands || []).forEach(m => {
      if (body.ids.includes(m.parser_id)) m.parser_id = ''; }));
    return { ok: true, deleted: deleted.length, deleted_ids: deleted };
  }
  if (path === '/api/collector/parsers') {
    const p = { id: 'p' + (server.parsers.length + 1), name: 'cisco_show_lldp_neighbors_v2_e2e_admin',
                version: 2, records: [{ NEIGHBOR: 'switch2' }], ...body };
    server.parsers.push(p); return { ok: true, parser: p };
  }
  throw new Error('unexpected api ' + path);
};
let stateFetches = 0;
const fetch = async (path, opts) => {
  if (path === '/health') {
    assert.equal(opts?.cache, 'no-store', 'version check bypasses cache');
    return { ok: true, status: 200, json: async () => ({ ui_version: 'test-version' }) };
  }
  if (opts?.method === 'DELETE') {
    if (path.startsWith('/api/collector/groups/')) {
      const id = decodeURIComponent(path.slice('/api/collector/groups/'.length));
      server.groups = server.groups.filter(g => g.id !== id);
      server.parsers.forEach(x => { x.group_ids = (x.group_ids || []).filter(g => g !== id); });
      return { ok: true, status: 200, json: async () => ({ ok: true }) };
    }
    if (path.startsWith('/api/collector/parsers/')) {
      const id = decodeURIComponent(path.slice('/api/collector/parsers/'.length));
      server.parsers = server.parsers.filter(x => x.id !== id);
      return { ok: true, status: 200, json: async () => ({ ok: true }) };
    }
    throw new Error('unexpected DELETE ' + path);
  }
  if (path === '/api/devices') {
    assert.equal(opts?.cache, 'no-store', 'devices fetch bypasses cache');
    deviceFetches++;
    if (deviceFetchFailures > 0) { deviceFetchFailures--; throw new Error('devices fetch failed'); }
    return { ok: true, status: 200,
      json: async () => JSON.parse(JSON.stringify({ devices: deviceServer })) };
  }
  assert.equal(path, '/api/collector/state');
  assert.equal(opts?.cache, 'no-store', 'collector state bypasses cache');
  stateFetches++;
  return { ok: true, status: 200, json: async () => JSON.parse(JSON.stringify(server)) };
};
// Stale-tab guard: page carries a version token the server stamps, and the
// server must never let browsers cache the page or live API state. (Live
// failure twice: tab opened before the auto-refresh deploy kept running the
// old JS; list counts updated, Edit dropdown did not.)
assert.ok(html.includes("const UI_VERSION='__UI_VERSION__'"), 'UI version token in page');
assert.ok(html.includes('id="uiStale"'), 'stale UI banner exists');
const frontendRs = fs.readFileSync(new URL('../src/bin/frontend.rs', import.meta.url), 'utf8');
assert.ok(frontendRs.includes('Cache-Control: no-store'), 'server sends no-store');
assert.ok(frontendRs.includes('"ui_version": ui_version()'), 'health reports ui_version');
// Deletes use the in-page modal, never browser dialogs.
assert.ok(html.includes('id="confirmOverlay"'), 'in-page confirm modal exists');
assert.ok(html.includes('role="alertdialog"'), 'confirm modal is an alertdialog');
assert.ok(!html.includes("confirm('"), 'no window.confirm delete dialogs');
assert.ok(!html.includes('alert('), 'no alert dialogs');
assert.ok(html.includes('id="groupDeleteSelected"'), 'bulk group delete button');
assert.ok(html.includes('id="parserDeleteSelected"'), 'bulk parser delete button');
assert.ok(frontendRs.includes('"/api/collector/groups/delete"'), 'bulk group delete API');
assert.ok(frontendRs.includes('"/api/collector/parsers/delete"'), 'bulk parser delete API');

// ---- drive the real GUI code ----
code += `
;(async () => {
  await loadCollector();
  // Saved groups + parsers render even from partial legacy state
  assert.match($('groupList').innerHTML, /Saved Group/, 'saved group renders');
  assert.match($('parserList').innerHTML, /cisco_show_lldp_neighbors_v1_e2e_admin/, 'saved parser renders');
  assert.match($('groupPicker').innerHTML, /Saved Group/, 'group picker renders');

  // Add Identify rule actually adds + opens a rule
  const before = collector.identify.length;
  $('addIdentify').onclick();
  assert.equal(collector.identify.length, before, 'identify draft opens before save');
  assert.equal(editingIdentify, -1, 'new identify draft');
  assert.match($('identifyEdit').innerHTML, /Add identify rule/, 'identify form opens');
  assert.match($('identifyEdit').innerHTML, /Initial commands — one per line/, 'exact POC identify fields');
  assert.match($('identifyEdit').innerHTML, /Save identify rule/, 'exact POC save label');

  // Group Edit dropdown contains that group's parser, not only Raw only
  editGroup(collector.groups.find(g => g.id === 'g1'));
  assert.ok($('groupEdit').innerHTML.includes('— No parser (raw output only) —'));
  assert.ok($('groupEdit').innerHTML.includes('Command ↔ Parser mapping (one-to-one)'));
  assert.ok($('groupEdit').innerHTML.includes('Priority (lowest first)'));
  assert.ok($('groupEdit').innerHTML.includes('Save group + mapping'));
  assert.match($('groupEdit').innerHTML, /cisco_show_lldp_neighbors_v1_e2e_admin/,
    'group parser in dropdown');

  // Parser saved while Edit form is open appears on return, no second Edit click,
  // and unsaved edits in the open form survive the refresh
  $('gName').value = 'Unsaved Name'; $('gTag').value = 'ios-xe';
  $('gModel').value = '*'; $('gMin').value = ''; $('gMax').value = ''; $('gPriority').value = '100';
  server.parsers.push({ id: 'p9', name: 'cisco_show_lldp_neighbors_v9_e2e_admin',
    vendor: 'Cisco', command: 'show lldp neighbors', custom_tag: 'e2e',
    username: 'admin', version: 9, group_ids: ['g1'], template: null });
  await loadCollector();
  assert.match($('groupEdit').innerHTML, /cisco_show_lldp_neighbors_v9_e2e_admin/,
    'new parser auto-appears in open Edit dropdown');
  assert.equal(editingGroup.name, 'Unsaved Name', 'unsaved edit preserved on auto-refresh');
  assert.match($('groupEdit').innerHTML, /value="Unsaved Name"/, 'unsaved name still in form');

  // Tab return: leave Device Groups for TextFSM Parsers, parsers change
  // server-side (new parser for this group, existing parser renamed, parser
  // for another group), then navigate back. Navigating to Device Groups must
  // reload collector state and refresh the still-open Edit dropdown, while
  // unsaved edits (name, typed command, selected parser, blank added row)
  // survive.
  show('parsers');
  await new Promise(r => setTimeout(r, 0));
  server.parsers.find(p => p.id === 'p1').name = 'cisco_show_lldp_neighbors_v1_renamed_admin';
  server.parsers.push({ id: 'p10', name: 'cisco_show_lldp_neighbors_v10_e2e_admin',
    vendor: 'Cisco', command: 'show lldp neighbors', custom_tag: 'e2e',
    username: 'admin', version: 10, group_ids: ['g1'], template: null });
  server.parsers.push({ id: 'pOther', name: 'juniper_show_lldp_neighbors_v1_e2e_admin',
    vendor: 'Juniper', command: 'show lldp neighbors', custom_tag: 'e2e',
    username: 'admin', version: 1, group_ids: ['other-group'], template: null });
  $('gName').value = 'Unsaved Return'; $('gTag').value = 'ios-xe';
  $('gModel').value = 'C9300*'; $('gMin').value = '17.0'; $('gMax').value = '';
  $('gPriority').value = '10';
  editingGroup.commands[0] = { command: 'show unsaved command', parser_id: 'p1' };
  $('gAddCmd').onclick();
  assert.match($('groupEdit').innerHTML, /Command 2/, 'blank added command row is shown');
  const fetchesBeforeReturn = stateFetches;
  show('groups');
  await new Promise(r => setTimeout(r, 0));
  assert.ok(stateFetches > fetchesBeforeReturn, 'navigating to Device Groups reloads collector');
  assert.match($('groupEdit').innerHTML, /cisco_show_lldp_neighbors_v10_e2e_admin/,
    'new parser appears in Edit dropdown on tab return');
  assert.match($('groupEdit').innerHTML, /cisco_show_lldp_neighbors_v1_renamed_admin/,
    'renamed parser refreshes in Edit dropdown on tab return');
  assert.ok(!$('groupEdit').innerHTML.includes('juniper_show_lldp_neighbors_v1_e2e_admin'),
    'other group parser stays out of dropdown');
  assert.ok($('groupEdit').innerHTML.includes(
    '3 parser(s) of this group in this dropdown · 1 parser(s) saved to other group(s) hidden'),
    'dropdown counts refresh on tab return');
  assert.equal(editingGroup.name, 'Unsaved Return', 'unsaved name preserved on tab return');
  assert.match($('groupEdit').innerHTML, /value="Unsaved Return"/, 'unsaved name still in form');
  assert.equal(editingGroup.commands[0].command, 'show unsaved command',
    'unsaved typed command preserved on tab return');
  assert.equal(editingGroup.commands[0].parser_id, 'p1',
    'unsaved parser selection preserved on tab return');
  assert.match($('groupEdit').innerHTML, /value="p1" selected/, 'selected parser still selected');
  assert.match($('groupEdit').innerHTML, /Command 2/, 'blank command row preserved on tab return');

  // New group: save twice -> one group, stable id (update, not duplicate)
  $('newGroup').onclick();
  const clientId = editingGroup.id;
  assert.ok(clientId, 'new group gets client id before first save');
  $('gName').value = 'E2E Group'; $('gTag').value = 'ios-xe';
  $('gModel').value = '*'; $('gMin').value = ''; $('gMax').value = ''; $('gPriority').value = '100';
  $('gSensitiveAck').checked = false;
  await $('gf').onsubmit({ preventDefault() {} });
  assert.equal(editingGroup.id, clientId, 'editing group keeps id after save');
  assert.match($('groupList').innerHTML, /E2E Group/, 'new group visible after save');
  $('gName').value = 'E2E Group Renamed';
  await $('gf').onsubmit({ preventDefault() {} });
  assert.equal(server.groups.filter(g => g.id === clientId).length, 1, 're-save updates, no duplicate');
  assert.equal(server.groups.find(g => g.id === clientId).name, 'E2E Group Renamed');

  // Parser save appears in Saved parsers list
  selectedGroups = new Set(['g1']);
  await $('tff').onsubmit({ preventDefault() {} });
  assert.match($('parserList').innerHTML, /cisco_show_lldp_neighbors_v2_e2e_admin/,
    'new parser visible in saved list');
  assert.match($('parserMsg').textContent, /Added/, 'parser save message');

  // Exact live sequence that failed twice: create group, save (Edit form
  // stays open), go to TextFSM Parsers via nav, save parser for that group
  // while Edit is still open, return via nav WITHOUT clicking Edit again.
  const flush = () => new Promise(r => setTimeout(r, 0));
  $('navGroups').onclick({ preventDefault() {} }); await flush();
  $('newGroup').onclick();
  $('gName').value = 'Exact Seq Group'; $('gTag').value = 'ios-xe';
  $('gModel').value = '*'; $('gMin').value = ''; $('gMax').value = ''; $('gPriority').value = '100';
  $('gSensitiveAck').checked = false;
  editingGroup.commands = [{ command: 'show lldp neighbors', parser_id: '' }];
  await $('gf').onsubmit({ preventDefault() {} });
  const exactId = editingGroup.id;
  assert.ok($('groupEdit').innerHTML.includes('0 parser(s) of this group in this dropdown'),
    'exact seq: dropdown empty before parser exists');
  $('navParsers').onclick({ preventDefault() {} }); await flush();
  selectedGroups = new Set([exactId]);
  await $('tff').onsubmit({ preventDefault() {} });
  assert.match($('parserMsg').textContent, /Added/, 'exact seq: parser saved');
  $('navGroups').onclick({ preventDefault() {} }); await flush();
  assert.ok(!$('groupEdit').innerHTML.includes('No parser is saved to'),
    'exact seq: stale banner gone on tab return, no Edit click');
  assert.ok($('groupEdit').innerHTML.includes('1 parser(s) of this group in this dropdown'),
    'exact seq: dropdown count refreshed on tab return');
  assert.match($('groupEdit').innerHTML, /cisco_show_lldp_neighbors_v2_e2e_admin/,
    'exact seq: saved parser in dropdown on tab return');

  // In-page confirm + bulk delete: tick groups/parsers, Cancel deletes
  // nothing, Delete removes only ticked items (keep the lab-tested ones).
  const evt = map => ({ target: { closest: sel => map[sel] || null } });
  server.groups.push(
    { id: 'bulk-keep', name: 'Lab Tested Keep', os_tag: 'eos', commands: [] },
    { id: 'bulk-drop1', name: 'Bulk Drop 1', os_tag: 'eos', commands: [] },
    { id: 'bulk-drop2', name: 'Bulk Drop 2', os_tag: 'eos', commands: [] });
  server.parsers.push(
    { id: 'p-bulk-keep', name: 'lab_tested_keep_parser', vendor: 'Arista',
      command: 'show version', custom_tag: 'lab', username: 'admin', version: 1,
      group_ids: ['bulk-keep', 'bulk-drop1'], template: null },
    { id: 'p-bulk-drop', name: 'bulk_drop_parser', vendor: 'Arista',
      command: 'show version', custom_tag: 'lab', username: 'admin', version: 1,
      group_ids: ['bulk-drop1'], template: null });
  await loadCollector();
  assert.match($('groupList').innerHTML, /data-gselect="bulk-drop1"/, 'group delete checkbox');
  assert.match($('parserList').innerHTML, /data-pselect="p-bulk-drop"/, 'parser delete checkbox');
  for (const id of ['bulk-drop1', 'bulk-drop2'])
    await $('groupList').onchange(evt({ '[data-gselect]': { dataset: { gselect: id }, checked: true } }));
  assert.equal(selectedDeleteGroups.size, 2, 'two groups ticked');
  assert.equal($('groupDeleteSelected').disabled, false, 'bulk group delete enabled');
  assert.match($('groupDeleteSelected').textContent, /\(2\)/, 'bulk group count');
  let pending = $('groupDeleteSelected').onclick(); await flush();
  assert.equal($('confirmOverlay').classList.contains('hidden'), false, 'confirm modal opens');
  assert.match($('confirmTitle').textContent, /Delete 2 Device Group/, 'modal title');
  assert.match($('confirmList').innerHTML, /Bulk Drop 1/, 'modal lists ticked group');
  assert.ok(!$('confirmList').innerHTML.includes('Lab Tested Keep'), 'modal excludes keeper');
  $('confirmCancel').onclick(); await pending;
  assert.ok(server.groups.some(g => g.id === 'bulk-drop1'), 'cancel deletes nothing');
  pending = $('groupDeleteSelected').onclick(); await flush();
  $('confirmOk').onclick(); await pending;
  assert.ok(!server.groups.some(g => g.id.startsWith('bulk-drop')), 'bulk groups deleted');
  assert.ok(server.groups.some(g => g.id === 'bulk-keep'), 'unticked group kept');
  assert.equal(selectedDeleteGroups.size, 0, 'group selection cleared');
  assert.deepEqual(server.parsers.find(x => x.id === 'p-bulk-keep').group_ids, ['bulk-keep'],
    'parser assignment to deleted group cleaned');

  $('parserList').onchange(evt({ '[data-pselect]': { dataset: { pselect: 'p-bulk-drop' }, checked: true } }));
  assert.equal(selectedDeleteParsers.size, 1, 'one parser ticked');
  pending = $('parserDeleteSelected').onclick(); await flush();
  assert.match($('confirmList').innerHTML, /bulk_drop_parser/, 'modal lists ticked parser');
  $('confirmCancel').onclick(); await pending;
  assert.ok(server.parsers.some(x => x.id === 'p-bulk-drop'), 'parser cancel deletes nothing');
  pending = $('parserDeleteSelected').onclick(); await flush();
  $('confirmOk').onclick(); await pending;
  assert.ok(!server.parsers.some(x => x.id === 'p-bulk-drop'), 'bulk parser deleted');
  assert.ok(server.parsers.some(x => x.id === 'p-bulk-keep'), 'unticked parser kept');
  assert.equal(selectedDeleteParsers.size, 0, 'parser selection cleared');

  // Select-all ticks everything; unticking the keeper leaves the rest.
  $('groupSelectAll').onchange({ target: { checked: true } });
  assert.equal(selectedDeleteGroups.size, collector.groups.length, 'select all groups');
  await $('groupList').onchange(evt({ '[data-gselect]': { dataset: { gselect: 'bulk-keep' }, checked: false } }));
  assert.ok(!selectedDeleteGroups.has('bulk-keep'), 'keeper unticked after select all');
  $('groupSelectAll').onchange({ target: { checked: false } });
  assert.equal(selectedDeleteGroups.size, 0, 'select-all off clears groups');

  // Single deletes also go through the modal: parser, group, identify rule.
  pending = $('parserList').onclick(evt({ '[data-pdel]': { dataset: { pdel: 'p-bulk-keep' } } }));
  await flush(); $('confirmCancel').onclick(); await pending;
  assert.ok(server.parsers.some(x => x.id === 'p-bulk-keep'), 'single parser cancel keeps');
  pending = $('parserList').onclick(evt({ '[data-pdel]': { dataset: { pdel: 'p-bulk-keep' } } }));
  await flush(); $('confirmOk').onclick(); await pending;
  assert.ok(!server.parsers.some(x => x.id === 'p-bulk-keep'), 'single parser deleted');

  editGroup(collector.groups.find(g => g.id === 'bulk-keep'));
  pending = $('gDelete').onclick(); await flush();
  assert.match($('confirmList').innerHTML, /Lab Tested Keep/, 'single group modal lists group');
  $('confirmCancel').onclick(); await pending;
  assert.ok(server.groups.some(g => g.id === 'bulk-keep'), 'single group cancel keeps');
  pending = $('gDelete').onclick(); await flush();
  $('confirmOk').onclick(); await pending;
  assert.ok(!server.groups.some(g => g.id === 'bulk-keep'), 'single group deleted');
  assert.equal(editingGroup, null, 'edit form closed after group delete');

  const rulesBefore = collector.identify.length;
  pending = $('identifyList').onclick(evt({ '[data-iddel]': { dataset: { iddel: String(rulesBefore - 1) } } }));
  await flush(); $('confirmCancel').onclick(); await pending;
  assert.equal(collector.identify.length, rulesBefore, 'identify cancel keeps rule');
  pending = $('identifyList').onclick(evt({ '[data-iddel]': { dataset: { iddel: String(rulesBefore - 1) } } }));
  await flush(); $('confirmOk').onclick(); await pending; await flush();
  assert.equal(collector.identify.length, rulesBefore - 1, 'identify rule deleted via modal');

  // Devices auto-refresh: a running collection must move to done by itself
  // (live bug: row/detail stayed 'running' >15s after backend finished).
  const sleep = ms => new Promise(r => setTimeout(r, ms));
  devicePollMs = 5;
  deviceServer = [{ ip: '172.24.23.6', hostname: 'switch1', collection_status: 'running',
    group_name: 'e2e-test-lab-eos',
    identity: { vendor: 'Drones', os: 'EOS', version: '0.1.0', os_tag: 'eos', hardware: 'DRN-7050X' },
    snapshots: [] }];
  openDevice = '172.24.23.6';
  await loadDevices();
  assert.match($('devBody').innerHTML, /running/, 'device row shows running');
  assert.match($('devDetail').innerHTML, /Collection: running/, 'device detail shows running');
  const fetchesWhileRunning = deviceFetches;
  deviceServer[0].collection_status = 'done';
  await sleep(50);
  assert.ok(deviceFetches > fetchesWhileRunning, 'devices poll while running');
  assert.match($('devBody').innerHTML, /done/, 'device row auto-refreshes to done');
  assert.ok(!$('devBody').innerHTML.includes('running'), 'stale running gone from row');
  assert.match($('devDetail').innerHTML, /Collection: done/, 'device detail auto-refreshes to done');
  const fetchesAfterDone = deviceFetches;
  await sleep(40);
  assert.equal(deviceFetches, fetchesAfterDone, 'devices poll stops when done');

  // A failed poll fetch retries instead of leaving the row stale.
  deviceServer[0].collection_status = 'running';
  await loadDevices();
  deviceFetchFailures = 1;
  setTimeout(() => { deviceServer[0].collection_status = 'done'; }, 25);
  await sleep(80);
  assert.match($('devBody').innerHTML, /done/, 'poll retries after fetch error');

  // Re-run: poll is forced even if the first fetch still sees the old
  // status (collection thread has not flipped it to running yet).
  collectNextStatus = 'done';
  await $('devBody').onclick(evt({ '[data-collect]': { dataset: { collect: '172.24.23.6' } } }));
  assert.equal(collectCalls, 1, 're-run collect called');
  deviceServer[0].collection_status = 'running';
  await sleep(20);
  assert.match($('devBody').innerHTML, /running/, 're-run running picked up by forced poll');
  deviceServer[0].collection_status = 'done';
  await sleep(50);
  assert.match($('devBody').innerHTML, /done/, 're-run auto-refreshes to done');
  assert.ok(!$('devBody').innerHTML.includes('running'), 're-run stale running gone');

  console.log('PASS collector GUI logic: exact POC fields, identify add, groups/parsers render, dropdown, auto-refresh, tab-return refresh, exact live sequence, stale-tab guard, group update, in-page confirm, bulk delete, devices auto-refresh');
})().catch(e => { console.error(e); process.exit(1); });
`;
eval(code);
