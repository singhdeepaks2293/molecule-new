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
let perms = ['collector.run', 'device.remove', 'collector.write'];
const loadVault = () => {}, loadUsers = () => {}, loadRoles = () => {};
const loadSessions = () => {}, loadMfa = () => {}, loadLogs = () => {};
const loadEvents = () => {}, loadProfiles = () => {};

// ---- fake API state: deliberately partial/legacy-shaped ----
let server = {
  identify: [{ name: null, regex: null, commands: null, match_words: null }],
  groups: [{ id: 'g1', name: 'Saved Group', vendor: null, os_tag: null, commands: null }],
  parsers: [{ id: 'p1', name: 'cisco_show_lldp_neighbors_v1_e2e_admin',
              vendor: 'Cisco', command: 'show lldp neighbors', custom_tag: 'e2e',
              username: 'admin', version: 1, group_ids: ['g1'], records: [{ NEIGHBOR: 'switch2' }],
              template: 'Value NEIGHBOR (\\S+)\n\nStart\n  ^neighbor ${NEIGHBOR}$$ -> Record' }],
  unidentified: null, username: 'admin',
};
let groupPosts = 0;
let previewNext = null, previewCalls = 0, restoreCalls = 0;
let deviceServer = [], deviceFetches = 0, deviceFetchFailures = 0;
let collectCalls = 0, collectNextStatus = 'running';
const api = async (path, body) => {
  if (/^\/api\/devices\/.+\/collect$/.test(path)) {
    collectCalls++;
    if (deviceServer[0]) deviceServer[0].collection_status = collectNextStatus;
    return { ok: true };
  }
  if (path.startsWith('/api/integrations/populator/actions/')) {
    globalThis.__popAction = { path, body };
    return { ok: true, state: 'ok', duplicate: false,
      downstream: { ticket_id: 'MOLPOP-test', state: 'pending' },
      dummy_ticket: { ticket_id: 'DUMMY-0009' } };
  }
  if (path === '/api/collector/parsers/test') return { records: [{ NEIGHBOR: 'switch2' }], errors: [] };
  if (path === '/api/collector/identify') { server.identify = body.identify; return { ok: true }; }
  if (path === '/api/collector/groups/preview') {
    previewCalls++;
    return previewNext || { ok: true, moves: [], stays: [], ambiguous: [], leaving: [], requeued: 0 };
  }
  if (path === '/api/collector/groups/restore-defaults') {
    restoreCalls++;
    if (!server.groups.some(g => g.id === 'all-eos')) {
      server.groups.push({ id: 'all-eos', name: 'All EOS', vendor: 'Arista',
        os_tag: 'eos', model: '*', enabled: true, priority: 100, commands: [] });
      return { ok: true, added: ['all-eos'], added_count: 1, requeued: 1, moves: [], ambiguous: [] };
    }
    return { ok: true, added: [], added_count: 0, requeued: 0, moves: [], ambiguous: [] };
  }
  if (path === '/api/collector/groups') {
    groupPosts++;
    // server assigns mapped builtin parsers to the saved group
    for (const m of (body.commands || [])) {
      const p = server.parsers.find(x => x.id === m.parser_id && x.builtin);
      if (p && body.id && !(p.group_ids || []).includes(body.id)) {
        p.group_ids = [...(p.group_ids || []), body.id];
      }
    }
    const g = { ...body };
    if (!g.id) g.id = 'srv-' + groupPosts; // server assigns only when client sends none
    const ix = server.groups.findIndex(x => x.id === g.id);
    ix >= 0 ? server.groups[ix] = g : server.groups.push(g);
    return { ok: true, group: g, requeued: 0, moves: [], ambiguous: [] };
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
  if (path.startsWith('/api/identifiers')) {
    return { ok: true, status: 200, json: async () => ({ device: '172.24.23.6', identifiers: [
      { kind: 'ip', value: '172.24.23.6', interface: '', source: 'import', identity: true, class: 'management' },
      { kind: 'ip', value: '127.0.0.1', interface: 'lo', source: 'interfaces', identity: false, class: 'loopback' },
      { kind: 'mac', value: 'aa:aa:aa:aa:aa:01', interface: 'Ethernet1', source: 'interfaces', identity: true, class: 'interface' },
      { kind: 'name', value: 'switch1', interface: '', source: 'hostname', identity: true, class: 'hostname' }] }) };
  }
  if (path === '/api/topology') {
    return { ok: true, status: 200, json: async () => ({ nodes: [{ ip: '10.0.0.1' }, { ip: '10.0.0.2' }],
      edges: [{ a_device: '10.0.0.1', a_port: 'GigabitEthernet1/0/1', b_device: '10.0.0.2',
        b_port: 'GigabitEthernet1/0/2', protocol: 'LLDP', kind: 'neighbour', confidence: 'high',
        confirmed: true, evidence: 'hostname sw2 matches' },
        { a_device: '10.0.0.1', a_port: 'GigabitEthernet1/0/1', b_device: '10.0.0.2',
        b_port: '', protocol: 'ARP', kind: 'inferred-arp', confidence: 'medium',
        confirmed: false, evidence: 'ARP direct' }],
      unmanaged: [{ seen_by: '10.0.0.1', local_interface: 'Gi1/0/3', protocol: 'LLDP',
        remote_device: 'unknown-sw', remote_port: 'Gi0/1', confidence: 'unresolved',
        evidence: 'no match' }] }) };
  }
  if (path === '/api/integrations/status') {
    return { ok: true, status: 200, json: async () => ({ services: [
      { id: 'forgesot', label: 'ForgeSoT', state: 'ok', configured: true },
      { id: 'forgeharvest', label: 'ForgeHarvest', state: 'ok', configured: true },
      { id: 'populator', label: 'ForgeSoT Populator', state: 'ok', configured: true }],
      itsm: { mode: 'dummy', real: false }, forgesot_categories: [] }) };
  }
  if (path === '/api/integrations/forgesot/entities') {
    return { ok: true, status: 200, json: async () => ({ state: 'ok',
      entity_count: 113,
      categories: [{ name: 'DCIM', count: 1, entities: [
        { name: 'device', plural: 'devices', category: 'DCIM' }] }],
      entities: [{ name: 'device', plural: 'devices', category: 'DCIM' }] }) };
  }
  if (path.startsWith('/api/integrations/forgeharvest/')) {
    globalThis.__harvPath = path;
    return { ok: true, status: 200, json: async () => ({ state: 'ok',
      resource: 'targets', count: 1, limit: 25, offset: 0,
      next_offset: null, previous_offset: null,
      results: [{ id: 't1', host: '10.0.0.9', status: 'confirmed' }] }) };
  }
  if (path.startsWith('/api/integrations/populator/')) {
    globalThis.__popPath = path;
    return { ok: true, status: 200, json: async () => ({ state: 'ok',
      resource: 'diff', count: 1, limit: 25, offset: 0,
      next_offset: null, previous_offset: null,
      results: [{ dedup_key: 'sw1-diff', class: 'conflict', state: 'pending' }] }) };
  }
  if (path.startsWith('/api/integrations/forgesot/entities/devices')) {
    globalThis.__sotPath = path;
    return { ok: true, status: 200, json: async () => ({ state: 'ok',
      entity: 'device', count: 1, limit: 25, offset: 0,
      next_offset: null, previous_offset: null,
      results: [{ id: 'd1', name: 'sw1', serial: 'LAB-1' }] }) };
  }
  if (path === '/api/integrations/itsm/tickets') {
    return { ok: true, status: 200, json: async () => ({ tickets: [] }) };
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
  assert.ok($('groupEdit').innerHTML.includes('Command → Parser → Device tab (one-to-one)'));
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
  editingGroup.commands[0] = { command: 'show unsaved command', parser_id: 'p1',
    device_tab: 'Neighbours', field_map: { NEIGHBOR: 'Neighbours.remote_device' } };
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
  assert.equal(editingGroup.commands[0].device_tab, 'Neighbours', 'tab linking preserved on tab return');
  assert.equal(editingGroup.commands[0].field_map.NEIGHBOR, 'Neighbours.remote_device',
    'field linking preserved on tab return');
  assert.ok($('groupEdit').innerHTML.includes('Fills device tab'), 'POC tab picker in Edit');
  assert.ok($('groupEdit').innerHTML.includes('data-gfield="0:NEIGHBOR"'), 'parser field dropdown');
  assert.ok($('groupEdit').innerHTML.includes("don't store"), 'dont-store option');
  assert.ok(!$('groupEdit').innerHTML.includes('value="SoT'), 'SoT record is never a tab option');
  assert.match($('groupEdit').innerHTML, /Preview — what lands on the device Neighbours tab/,
    'live linking preview');
  assert.match($('groupEdit').innerHTML, /switch2/, 'preview row from parser sample');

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

  const evt = map => ({ target: { closest: sel => map[sel] || null } });
  // Field linking: pick parser in Edit -> tab + field suggestions ->
  // preview -> one Save persists command/parser/tab/field_map together.
  const exactParser = server.parsers.filter(x => x.group_ids?.includes(exactId)).at(-1);
  $('groupEdit').onchange(evt({ '[data-gparser]': { dataset: { gparser: '0' }, value: exactParser.id } }));
  assert.equal(editingGroup.commands[0].parser_id, exactParser.id, 'parser picked in Edit');
  assert.equal(editingGroup.commands[0].device_tab, 'Neighbours', 'LLDP parser defaults to Neighbours tab');
  assert.equal(editingGroup.commands[0].field_map.NEIGHBOR, 'Neighbours.remote_device',
    'NEIGHBOR suggested to Remote device column');
  assert.match($('groupEdit').innerHTML, /Fills device tab/, 'linkbox after parser pick');
  // All don't-store is rejected client-side before any save.
  editingGroup.commands[0].field_map = { NEIGHBOR: '' };
  const postsBeforeBadLink = groupPosts;
  await $('gf').onsubmit({ preventDefault() {} });
  assert.match($('gMsg').textContent, /don't store/, 'all dont-store rejected in GUI');
  assert.equal(groupPosts, postsBeforeBadLink, 'bad linking not saved');
  editingGroup.commands[0].field_map = { NEIGHBOR: 'Neighbours.remote_device' };
  await $('gf').onsubmit({ preventDefault() {} });
  const savedExact = server.groups.find(g => g.id === exactId);
  assert.equal(savedExact.commands[0].device_tab, 'Neighbours', 'device_tab persisted on save');
  assert.equal(savedExact.commands[0].field_map.NEIGHBOR, 'Neighbours.remote_device',
    'field_map persisted on save');
  assert.match($('groupList').innerHTML, /Neighbours tab/, 'group list shows filled tab');

  // Lab bug: show version parser (VENDOR/VERSION) stuck suggesting
  // Neighbours with both fields don't-store. Opening Edit must repair
  // the suggestion to Overview, VERSION -> Platform (observed),
  // VENDOR don't-store.
  const verParser = { id: 'p-ver', name: 'arista_show_version_v1_lab_eos_admin',
    vendor: 'Arista', command: 'show version', custom_tag: 'lab-eos',
    username: 'admin', version: 1, group_ids: [exactId],
    records: [{ VENDOR: 'Drones', VERSION: '0.1.0' }],
    template: 'Value VENDOR (\\S+)\\nValue VERSION (\\S+)\\n\\nStart\\n  ^Software image version: \${VENDOR} EOS-flavour \${VERSION} -> Record' };
  server.parsers.push(verParser); collector.parsers.push(verParser);
  editingGroup.commands[0] = { command: 'show version', parser_id: 'p-ver',
    device_tab: 'Neighbours', field_map: { VENDOR: '', VERSION: '' } };
  editGroup(editingGroup);
  assert.equal(editingGroup.commands[0].device_tab, 'Overview',
    'show version suggestion repairs Neighbours -> Overview');
  assert.equal(editingGroup.commands[0].field_map.VERSION, 'Overview.platform',
    'VERSION suggested to Platform (observed)');
  assert.equal(editingGroup.commands[0].field_map.VENDOR, '',
    'VENDOR stays dont-store');
  assert.match($('groupEdit').innerHTML, /mapped 1 : 1 → Overview tab/,
    'pill shows Overview tab');
  assert.match($('groupEdit').innerHTML, /Preview — what lands on the device Overview tab/,
    'preview lands on Overview');
  assert.match($('groupEdit').innerHTML, /0\.1\.0/, 'preview shows version value');
  // An explicit manual tab pick in this edit session is not bounced
  // back, so fields can still be linked by hand.
  $('groupEdit').onchange(evt({ '[data-gtab]': { dataset: { gtab: '0' }, value: 'Neighbours' } }));
  assert.equal(editingGroup.commands[0].device_tab, 'Neighbours',
    'manual tab pick preserved in edit session');
  assert.deepEqual(editingGroup.commands[0].field_map, { VENDOR: '', VERSION: '' },
    'manual Neighbours pick suggests dont-store for both');
  // Re-picking the parser re-suggests from the command again.
  $('groupEdit').onchange(evt({ '[data-gparser]': { dataset: { gparser: '0' }, value: 'p-ver' } }));
  assert.equal(editingGroup.commands[0].device_tab, 'Overview',
    'parser re-pick re-suggests Overview');
  assert.equal(editingGroup.commands[0].field_map.VERSION, 'Overview.platform',
    'parser re-pick re-suggests VERSION -> Platform');

  // In-page confirm + bulk delete: tick groups/parsers, Cancel deletes
  // nothing, Delete removes only ticked items (keep the lab-tested ones).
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

  // Devices exact POC replica (real data, no SoT) + auto-refresh: a
  // running collection must move to done by itself (live bug: row/detail
  // stayed 'running' >15s after backend finished).
  const sleep = ms => new Promise(r => setTimeout(r, ms));
  devicePollMs = 5;
  const tabSrc = (command, parser, field_map) => [{ group: 'e2e-test-lab-eos',
    command, parser, field_map }];
  deviceServer = [{ ip: '172.24.23.6', hostname: 'switch1', collection_status: 'running',
    group_name: 'e2e-test-lab-eos', last_collected_at: 1760000000,
    credential_profile_name: 'lab-router-ssh',
    identity: { vendor: 'Drones', os: 'EOS', version: '0.1.0', os_tag: 'eos', hardware: 'DRN-7050X' },
    snapshots: [{ command: 'show running-config', parser_name: 'cfg_p', device_tab: 'Config',
      raw: 'hostname switch1', parsed: [{ HOSTNAME: 'switch1' }], size_bytes: 16,
      sha256: 'abcdef0123456789abcdef', collected_at: 1760000000, redacted: true }],
    device_tabs: {
      Overview: { columns: [['platform', 'Platform (observed)']], rows: [['0.1.0']], column_sources: { platform: 'show version' },
        sources: tabSrc('show version', 'arista_show_version_v1_lab_eos_admin', { VERSION: 'Overview.platform' }) },
      Neighbours: { columns: [['local_interface', 'Local interface'], ['protocol', 'Protocol (auto: LLDP)'],
          ['remote_device', 'Remote device'], ['remote_port', 'Remote port']],
        rows: [['Gi1/0/1', 'LLDP', 'fw-1', 'port1']],
        sources: tabSrc('show lldp neighbors', 'lldp_p', { NEIGHBOR: 'Neighbours.remote_device' }) },
      ARP: { columns: [['ip', 'IP'], ['mac', 'MAC'], ['interface', 'Interface']],
        rows: [['10.0.0.1', '00:09:0f:aa:10:01', 'Vlan1']],
        sources: tabSrc('show ip arp', 'arp_p', { IP_ADDRESS: 'ARP.ip' }) },
      Routes: { columns: [['prefix', 'Prefix'], ['protocol', 'Protocol'], ['next_hop', 'Next hop']],
        rows: [['0.0.0.0/0', 'static', '10.0.0.1']],
        sources: tabSrc('show ip route', 'route_p', { PREFIX: 'Routes.prefix' }) },
      Config: { columns: [['hostname', 'Hostname']], rows: [['switch1']],
        sources: tabSrc('show running-config', 'cfg_p', { HOSTNAME: 'Config.hostname' }) },
      Firewall: { columns: [['rule', 'Rule'], ['name', 'Name'], ['from_to', 'From → To'],
          ['action', 'Action'], ['state', 'State (auto)']],
        rows: [['1', 'lan-to-wan', 'lan → wan', 'accept', 'enabled']],
        sources: tabSrc('show ip access-lists', 'acl_p', { SOURCE: 'Firewall.from_to' }) },
    } }];
  openDevice = null;
  await loadDevices();
  assert.ok($('devList').innerHTML.includes('soth1'), 'POC Devices heading');
  assert.match($('devList').innerHTML, /device tabs filled/, 'POC summary boxes');
  assert.match($('devList').innerHTML, /switch1/, 'device row hostname');
  assert.match($('devList').innerHTML, /running/, 'device row shows running');
  assert.ok(!$('devList').innerHTML.includes('Intended'), 'no intended/SoT column');
  assert.ok(!$('devList').innerHTML.includes('Drift'), 'no drift column');
  assert.ok(!$('devList').innerHTML.includes('SoT record'), 'no SoT record in list');
  // Click device -> detail with POC tabs, no SoT/History tab.
  await $('devList').onclick(evt({ '[data-devview]': { dataset: { devview: '172.24.23.6' } } }));
  assert.equal($('devList').innerHTML, '', 'detail replaces list like POC');
  for (const t of ['Overview', 'Interfaces', 'Neighbours', 'ARP', 'MAC', 'Routes', 'Config', 'Firewall', 'Identifiers'])
    assert.ok($('devDetail').innerHTML.includes('data-devtab="' + t + '"'), t + ' tab exists');
  assert.ok(!$('devDetail').innerHTML.includes('data-devtab="SoT'), 'no SoT record tab');
  assert.ok(!$('devDetail').innerHTML.includes('data-devtab="History"'), 'no History tab');
  assert.ok($('devDetail').innerHTML.includes('Overview <small'), 'Overview observed frame');
  assert.match($('devDetail').innerHTML, /Overview record/, 'merged Overview record');
  assert.match($('devDetail').innerHTML, /from <code>show version/, 'Overview per-key source');
  assert.match($('devDetail').innerHTML, /Not filled: model, serial, mgmt_ip, vlans, status, base_mac, fqdn/, 'Overview unfilled hint');
  assert.match($('devDetail').innerHTML, /arista_show_version_v1_lab_eos_admin/,
    'Overview source chain parser');
  assert.match($('devDetail').innerHTML, /Collection: running/, 'device detail shows running');
  for (const [tab, needle] of [['Neighbours', 'fw-1'], ['ARP', '00:09:0f:aa:10:01'],
      ['Routes', '0.0.0.0/0'], ['Config', 'hostname switch1'], ['Firewall', 'lan → wan']]) {
    await $('devDetail').onclick(evt({ '[data-devtab]': { dataset: { devtab: tab } } }));
    assert.ok($('devDetail').innerHTML.includes(needle), tab + ' tab rows render');
    assert.match($('devDetail').innerHTML, /Filled by:/, tab + ' source chain');
  }
  await $('devDetail').onclick(evt({ '[data-devtab]': { dataset: { devtab: 'Overview' } } }));
  const fetchesWhileRunning = deviceFetches;
  deviceServer[0].collection_status = 'done';
  await sleep(50);
  assert.ok(deviceFetches > fetchesWhileRunning, 'devices poll while running');
  assert.match($('devDetail').innerHTML, /Collection: done/, 'device detail auto-refreshes to done');
  assert.ok(!$('devDetail').innerHTML.includes('Collection: running'), 'stale running gone');
  const fetchesAfterDone = deviceFetches;
  await sleep(40);
  assert.equal(deviceFetches, fetchesAfterDone, 'devices poll stops when done');
  // Back to list.
  await $('devDetail').onclick(evt({ '[data-devback]': { dataset: { devback: '1' } } }));
  assert.match($('devList').innerHTML, /switch1/, 'back returns to Devices list');
  assert.match($('devList').innerHTML, /done/, 'list shows done');

  // A failed poll fetch retries instead of leaving the row stale.
  deviceServer[0].collection_status = 'running';
  await loadDevices();
  deviceFetchFailures = 1;
  setTimeout(() => { deviceServer[0].collection_status = 'done'; }, 25);
  await sleep(80);
  assert.match($('devList').innerHTML, /done/, 'poll retries after fetch error');

  // Re-run: poll is forced even if the first fetch still sees the old
  // status (collection thread has not flipped it to running yet).
  collectNextStatus = 'done';
  await $('devList').onclick(evt({ '[data-collect]': { dataset: { collect: '172.24.23.6' } } }));
  assert.equal(collectCalls, 1, 're-run collect called');
  deviceServer[0].collection_status = 'running';
  await sleep(20);
  assert.match($('devList').innerHTML, /running/, 're-run running picked up by forced poll');
  deviceServer[0].collection_status = 'done';
  await sleep(50);
  assert.match($('devList').innerHTML, /done/, 're-run auto-refreshes to done');
  assert.ok(!$('devList').innerHTML.includes('running'), 're-run stale running gone');


  // A1-A5: stuck partial identity is not identified, missing chips,
  // no_group reason, error reason, red pills, viewer gating.
  perms = ['collector.run', 'device.remove'];
  deviceServer = [
    { ip: '10.0.0.1', hostname: 'stuck1', collection_status: 'stuck',
      identity_status: 'unidentified', identify_missing: ['version'],
      identity: { vendor: 'Arista', os: 'EOS', version: '', os_tag: 'eos', hardware: 'DCS-7050' },
      snapshots: [], device_tabs: {} },
    { ip: '10.0.0.2', hostname: 'nogroup1', collection_status: 'stuck',
      identity_status: 'identified', identify_missing: ['device_group'],
      identity: { vendor: 'Cisco', os: 'IOS XE', version: '17.9', os_tag: 'ios-xe', hardware: 'ISR' },
      group_rejections: [{ group_id: 'g1', group_name: 'Catalyst', reasons: ["model 'C9300*' does not match hardware 'ISR'"] }],
      snapshots: [], device_tabs: {} },
    { ip: '10.0.0.3', hostname: 'err1', collection_status: 'error',
      identity_status: 'unidentified',
      identify_error: 'SSH authentication failed — stopped to avoid account lockout; check credential profile',
      identity: {}, snapshots: [{ command: 'show version', raw: 'old', parsed: [] }],
      device_tabs: { Overview: { columns: [['platform','Platform (observed)']], rows: [['1.0']],
        column_sources: { platform: 'show version' }, sources: [] } },
      data_stale: true, last_good_collected_at: 1760000000, last_collected_at: 1760000000 },
  ];
  openDevice = null; lastDevicesJson = '';
  await loadDevices();
  assert.match($('devList').innerHTML, /<b>0<\\/b><span>identified<\\/span>/,
    'stuck/no-group devices do not count as identified');
  assert.match($('devList').innerHTML, /Arista · EOS/, 'captured vendor/os shown for stuck');
  assert.match($('devList').innerHTML, /misschip">version ✕/, 'missing version chip in list');
  assert.match($('devList').innerHTML, /no matching Device Group/, 'no_group labelled');
  assert.match($('devList').innerHTML, /Catalyst: model/, 'first rejection reason shown');
  assert.match($('devList').innerHTML, /SSH authentication failed/, 'error reason under pill');
  assert.match($('devList').innerHTML, /pill sotp bad">stuck/, 'stuck pill red/bad');
  assert.match($('devList').innerHTML, /pill sotp bad">error/, 'error pill red/bad');
  assert.match($('devList').innerHTML, /data-collect="10.0.0.1"/, 'Re-run shown with collector.run');
  await $('devList').onclick(evt({ '[data-devview]': { dataset: { devview: '10.0.0.1' } } }));
  assert.match($('devDetail').innerHTML, /Identify stuck, missing: version/, 'steps stuck wording');
  assert.ok(!$('devDetail').innerHTML.includes('Identified Arista'), 'steps never claim identified when stuck');
  await $('devDetail').onclick(evt({ '[data-devback]': { dataset: { devback: '1' } } }));
  await $('devList').onclick(evt({ '[data-devview]': { dataset: { devview: '10.0.0.3' } } }));
  assert.match($('devDetail').innerHTML, /Collection error:<\\/b> SSH authentication failed/, 'error banner in detail');
  assert.match($('devDetail').innerHTML, /Showing data from the last successful collection on/, 'stale banner');
  assert.match($('devDetail').innerHTML, /stale-data/, 'stale tables greyed');
  assert.match($('devDetail').innerHTML, /data-del="10.0.0.3"/, 'Remove shown with device.remove');
  // Viewer/L1: no Re-run, no Remove.
  perms = [];
  lastDevicesJson = ''; renderDevices();
  assert.ok(!$('devDetail').innerHTML.includes('data-collect='), 'viewer sees no Re-run');
  assert.ok(!$('devDetail').innerHTML.includes('data-del='), 'viewer sees no Remove');
  await $('devDetail').onclick(evt({ '[data-devback]': { dataset: { devback: '1' } } }));
  assert.ok(!$('devList').innerHTML.includes('data-collect='), 'viewer list has no Re-run');
  perms = ['collector.run', 'device.remove'];

  // A6: expanded details + view survive a poll cycle; unchanged data
  // does not re-render at all.
  deviceServer = [{ ip: '10.0.0.9', hostname: 'poll1', collection_status: 'running',
    identity_status: 'identified', group_name: 'g1',
    identity: { vendor: 'Arista', os: 'EOS', version: '4.30', os_tag: 'eos', hardware: 'DCS' },
    snapshots: [{ command: 'show version', parser_name: 'p', raw: 'raw-out', parsed: [] },
                { command: 'show inventory', parser_name: 'p2', raw: 'inv', parsed: [] }],
    device_tabs: {} }];
  openDevice = '10.0.0.9'; openDeviceTab = 'Overview'; lastDevicesJson = '';
  openDetails = new Set(['show inventory']);
  await loadDevices();
  assert.match($('devDetail').innerHTML, /<details data-cmd="show inventory" open>/,
    'expanded output open before poll');
  const htmlBeforePoll = $('devDetail').innerHTML;
  await loadDevices(); // same data: no re-render
  assert.equal($('devDetail').innerHTML, htmlBeforePoll, 'unchanged poll does not redraw');
  deviceServer[0].collection_status = 'done';
  await loadDevices(); // changed data: re-render, details stay open, tab kept
  assert.match($('devDetail').innerHTML, /<details data-cmd="show inventory" open>/,
    'expanded output still open after poll re-render');
  assert.equal(openDeviceTab, 'Overview', 'sub-tab preserved across poll');
  assert.match($('devDetail').innerHTML, /Collection: done/, 'poll updated status');

  // B4 group editor: Overview coverage + duplicate-column warning.
  collector.parsers.push(
    { id: 'p-cov-ver', name: 'cov_ver', command: 'show version', group_ids: ['cov1'],
      records: [{ VERSION: '17.9', MGMT: '10.0.0.1' }],
      template: 'Value VERSION (\\S+)\\nValue MGMT (\\S+)\\n\\nStart\\n  ^x \${VERSION} \${MGMT} -> Record' },
    { id: 'p-cov-ip', name: 'cov_ip', command: 'show ip interface brief', group_ids: ['cov1'],
      records: [{ IP_ADDRESS: '10.0.0.2' }],
      template: 'Value IP_ADDRESS (\\S+)\\n\\nStart\\n  ^x \${IP_ADDRESS} -> Record' });
  server.groups.push({ id: 'cov1', name: 'Coverage', os_tag: 'ios-xe', commands: [] });
  editGroup({ id: 'cov1', name: 'Coverage', os_tag: 'ios-xe', model: '*',
    priority: 100, commands: [
      { command: 'show version', parser_id: 'p-cov-ver', device_tab: 'Overview',
        field_map: { VERSION: 'Overview.platform', MGMT: 'Overview.mgmt_ip' } },
      { command: 'show ip interface brief', parser_id: 'p-cov-ip', device_tab: 'Overview',
        field_map: { IP_ADDRESS: 'Overview.mgmt_ip' } }] });
  assert.match($('groupEdit').innerHTML, /Overview coverage:/, 'coverage line in editor');
  assert.match($('groupEdit').innerHTML, /platform ← <code>show version/, 'coverage source');
  assert.match($('groupEdit').innerHTML, /still unlinked: model, serial, vlans, status/,
    'coverage unlinked keys');
  assert.match($('groupEdit').innerHTML,
    /mgmt_ip. is linked by both .show ip interface brief. and .show version.; the first command wins/,
    'duplicate Overview column warning in editor');
  // Neighbours is CDP/LLDP only: BGP/OSPF default to Routes, no auto protocol.
  assert.equal(defaultDeviceTab('show ip bgp neighbors'), 'Routes', 'bgp not neighbours');
  assert.equal(defaultDeviceTab('show ip ospf neighbors'), 'Routes', 'ospf not neighbours');
  assert.equal(defaultDeviceTab('show cdp neighbors'), 'Neighbours', 'cdp neighbours');
  assert.equal(defaultDeviceTab('show ip interface brief'), 'Interfaces', 'interfaces tab');
  assert.equal(defaultDeviceTab('show mac address-table'), 'MAC', 'mac tab');
  const bgp = transformRecords([{ NEIGHBOR: '10.0.0.2' }], 'Neighbours',
    { NEIGHBOR: 'Neighbours.remote_device' }, 'show ip bgp neighbors');
  assert.ok(!bgp.rows[0].includes('BGP'), 'no bgp auto protocol');
  // Interfaces coverage + suggested identity commands in editor.
  collector.suggested_commands = { 'ios-xe': [
    { command: 'show interfaces', device_tab: 'Interfaces', parser_id: 'builtin-ios_xe-show_interfaces' }] };
  editGroup(editingGroup);
  assert.match($('groupEdit').innerHTML, /Interfaces coverage:/, 'interfaces coverage line');
  assert.match($('groupEdit').innerHTML, /Suggested identity commands/, 'suggested commands offered');
  // Identifiers sub-tab renders grouped rows + not-used marker.
  openDevice = '172.24.23.6'; openDeviceTab = 'Identifiers';
  deviceServer = [{ ip: '172.24.23.6', hostname: 'switch1', collection_status: 'done',
    identity: { vendor: 'Drones', os: 'EOS', version: '0.1.0', os_tag: 'eos', hardware: 'DRN' },
    snapshots: [], device_tabs: {} }];
  lastDevicesJson = ''; await loadDevices(); await sleep(10);
  assert.match($('identBody').innerHTML, /IP addresses/, 'identifiers IPs grouped');
  assert.match($('identBody').innerHTML, /not used for matching/, 'excluded identifier marked');
  assert.match($('identBody').innerHTML, /aa:aa:aa:aa:aa:01/, 'identifier MAC shown');
  // Topology links page: confirmed + inferred + unmanaged, filters.
  await loadTopology();
  assert.match($('topoBody').innerHTML, /Links/, 'topology links render');
  assert.match($('topoBody').innerHTML, /inferred-arp/, 'inferred ARP link labelled');
  assert.match($('topoBody').innerHTML, /unknown-sw/, 'unmanaged neighbour listed');
  $('topoConf').value = 'high'; renderTopology();
  assert.ok($('topoBody').innerHTML.includes('Links (1 of 2)'), 'confidence filter');
  $('topoConf').value = ''; $('topoConfirmed').checked = true; renderTopology();
  assert.ok($('topoBody').innerHTML.includes('Links (1 of 2)'), 'confirmed filter');
  // Resolved device cell is a link opening that device.
  const resolvedHtml = tabTable('Neighbours', { columns: [['remote_device','Remote device'],
    ['resolved_device','Resolved device'], ['match','Match']],
    rows: [['sw2', '10.0.0.2', 'hostname · medium']], sources: [] });
  assert.match(resolvedHtml, /data-devview="10.0.0.2"/, 'resolved device link');


  // ---- No Device Group after Discovery + overlapping groups ----
  perms = ['collector.run', 'collector.write'];
  server.groups = [];
  server.parsers.push({ id: 'builtin-eos-show_interfaces', builtin: true,
    name: 'builtin_eos_show_interfaces', vendor: 'Arista',
    command: 'show interfaces', group_ids: [], records: [],
    template: 'Value INTERFACE (\\S+)\\nValue IP_ADDRESS (\\S+)\\n\\nStart\\n  ^\${INTERFACE} \${IP_ADDRESS} -> Record' });
  server.suggested_commands = { eos: [
    { command: 'show interfaces', device_tab: 'Interfaces',
      parser_id: 'builtin-eos-show_interfaces' }] };
  const noGroupDev = { ip: '10.0.0.20', hostname: 'eos-nogroup',
    collection_status: 'stuck', identity_status: 'identified',
    identify_missing: ['device_group'],
    identity: { vendor: 'Drones', os: 'EOS', version: '0.1.0',
      os_tag: 'eos', hardware: 'DRN-7050X' },
    group_id: '', group_name: '',
    group_rejections: [{ group_id: '', group_name: '', reasons: [
      'no Device Group has been created yet — create a Device Group for this OS (or restore the default groups), then this identified device will move into it and collect'] }],
    snapshots: [], device_tabs: {} };
  const regexDev = { ip: '10.0.0.21', hostname: 'regex-stuck',
    collection_status: 'stuck', identity_status: 'unidentified',
    identify_missing: ['version'],
    identity: { vendor: 'Arista', os: 'EOS', version: '', os_tag: 'eos',
      hardware: 'DCS' }, identify_outputs: [{ command: 'show version',
      raw: 'Arista EOS DCS' }], snapshots: [], device_tabs: {} };
  deviceServer = [noGroupDev, regexDev];
  server.unidentified = [noGroupDev, regexDev];
  openDevice = null; lastDevicesJson = '';
  await loadCollector(); await loadDevices();
  // Devices list: explicit reason, create+restore buttons, no fix-regex
  // for the no-group device (regex device still says fix regex).
  assert.match($('devList').innerHTML, /no Device Group has been created yet/,
    'empty-groups reason in devices list');
  assert.match($('devList').innerHTML, /Create Device Group for EOS/,
    'create-group button for writer');
  assert.match($('devList').innerHTML, /data-restore-defaults="1"/,
    'restore-defaults button on empty-groups device');
  assert.match($('devList').innerHTML, /stuck — no group/, 'no-group pill');
  assert.match($('devList').innerHTML, /stuck — fix regex/,
    'regex device still fix-regex');
  // Device Groups empty state + Discovery warning
  assert.match($('groupEmpty').innerHTML, /No Device Groups yet/,
    'groups empty banner');
  assert.match($('groupList').innerHTML, /No Device Groups yet/,
    'groups empty table row');
  assert.ok(!$('restoreDefaults').classList.contains('hidden'),
    'restore button visible for writer');
  assert.match($('noGroupWarn').innerHTML, /No Device Groups yet/,
    'discovery warning when groups empty');
  // Unidentified: no-group card separate from regex form
  renderUnidentified();
  assert.match($('unList').innerHTML, /identified — no group/,
    'unidentified no-group card');
  assert.match($('unList').innerHTML, /not<\\/b> a regex problem/,
    'unidentified says not regex');
  assert.match($('unList').innerHTML, /Create Device Group for EOS/,
    'unidentified create button');
  assert.match($('unList').innerHTML, /Save regex/,
    'regex device keeps regex form');
  // Detail banner
  await $('devList').onclick(evt({
    '[data-devview]': { dataset: { devview: '10.0.0.20' } } }));
  assert.match($('devDetail').innerHTML, /Identified — but no Device Group/,
    'detail no-group banner');
  assert.match($('devDetail').innerHTML, /No group commands have run/,
    'detail says no group commands ran');
  assert.ok(!$('devDetail').innerHTML.includes('Fix regex'),
    'detail never says fix regex for no-group');
  // Viewer/L1: no create/restore buttons anywhere
  perms = [];
  lastDevicesJson = ''; renderDevices(); renderGroups(); renderUnidentified();
  assert.ok(!$('devDetail').innerHTML.includes('Create Device Group'),
    'viewer detail no create button');
  assert.ok(!$('unList').innerHTML.includes('Create Device Group'),
    'viewer unidentified no create button');
  assert.ok($('restoreDefaults').classList.contains('hidden'),
    'viewer restore button hidden');
  assert.ok($('newGroup').classList.contains('hidden'),
    'viewer new-group button hidden');
  // Harvest dashboard regression: stale search/offset from another tab
  // must not zero the dashboard on re-entry
  perms = ['sot.view', 'sot.read'];
  harvSearch = 'zzz-no-match'; harvOffset = 50;
  await loadSot('Overview');
  await loadSot('harvest');
  assert.equal(harvSearch, '', 'stale harvest search reset on entry');
  assert.equal(harvOffset, 0, 'stale harvest offset reset on entry');
  assert.ok(!globalThis.__harvPath.includes('zzz'), 'dashboard fetch unfiltered');
  // M4 Populator UI: diff table + viewer gate + approve dummy stays
  popSearch = ''; popOffset = 0;
  await loadSot('populator');
  sotSub = 'Diff preview';
  await loadSot();
  assert.match($('sotBody').innerHTML, /Populator · Diff preview/, 'populator tab');
  assert.ok($('sotBody').innerHTML.includes('sw1-diff'), 'populator diff row');
  assert.ok(globalThis.__popPath.includes('diff'), 'populator resource fetched');
  perms = ['sot.view'];
  await loadSot('populator');
  assert.match($('sotBody').innerHTML, /Viewer sees status only/,
    'populator viewer gate');
  assert.ok(!$('sotBody').innerHTML.includes('sw1-diff'),
    'populator viewer row hidden');
  perms = ['collector.run', 'collector.write'];
  await $('devDetail').onclick(evt({ '[data-devback]': { dataset: { devback: '1' } } }));
  // Create Device Group: prefilled form + suggested builtin commands
  await createGroupForDevice(importedDevices.find(x => x.ip === '10.0.0.20'));
  assert.equal(editingGroup.name, 'All EOS', 'prefill name All EOS');
  assert.equal(editingGroup.vendor, 'Drones', 'prefill vendor from identity');
  assert.equal(editingGroup.os_tag, 'eos', 'prefill os_tag');
  assert.equal(editingGroup.model, '*', 'prefill model *');
  assert.equal(editingGroup.enabled, true, 'prefill enabled');
  assert.equal(editingGroup.priority, 100, 'prefill priority 100');
  assert.equal(editingGroup.commands.length, 1, 'suggested command pre-added');
  assert.equal(editingGroup.commands[0].parser_id,
    'builtin-eos-show_interfaces', 'suggested builtin parser pre-mapped');
  assert.equal(editingGroup.commands[0].device_tab, 'Interfaces',
    'suggested tab pre-linked');
  assert.ok(Object.values(editingGroup.commands[0].field_map)
    .some(v => v.startsWith('Interfaces.')), 'field linking pre-filled');
  assert.match($('groupEdit').innerHTML,
    /value="builtin-eos-show_interfaces" selected/,
    'builtin parser selected in new-group dropdown (not lost)');
  // Save: preview shows the stuck device moving in; confirm required.
  previewNext = { ok: true, stays: [], ambiguous: [], leaving: [],
    moves: [{ ip: '10.0.0.20', hostname: 'eos-nogroup',
      from_group_id: '', from_group_name: '',
      to_group_id: editingGroup.id, to_group_name: 'All EOS',
      reason: 'only matching group' }], requeued: 1 };
  $('gName').value = editingGroup.name; $('gTag').value = 'eos';
  $('gModel').value = '*'; $('gMin').value = ''; $('gMax').value = '';
  $('gPriority').value = '100'; $('gSensitiveAck').checked = false;
  const postsBefore = groupPosts;
  const pendingSave = $('gf').onsubmit({ preventDefault() {} });
  await flush();
  assert.match($('confirmBody').textContent, /1 device\\(s\\) will move/,
    'preview confirm counts moves');
  assert.match($('confirmList').innerHTML, /MOVE 10\.0\.0\.20/,
    'preview lists moving device');
  assert.match($('confirmBody').textContent, /old latest snapshots are replaced/,
    'preview states data consequence');
  assert.equal(groupPosts, postsBefore, 'no save before confirm');
  $('confirmOk').onclick(); await pendingSave;
  assert.equal(groupPosts, postsBefore + 1, 'save after confirm');
  const savedGroup = server.groups.find(g => g.name === 'All EOS');
  assert.ok(savedGroup, 'new group saved');
  assert.equal(savedGroup.vendor, 'Drones', 'identity vendor kept in payload');
  assert.equal(savedGroup.commands[0].parser_id,
    'builtin-eos-show_interfaces', 'builtin parser retained in save payload');
  assert.equal(savedGroup.commands[0].device_tab, 'Interfaces',
    'tab retained in save payload');
  assert.ok(server.parsers.find(p => p.id === 'builtin-eos-show_interfaces')
    .group_ids.includes(savedGroup.id),
    'builtin parser assigned to new group server-side');
  previewNext = null;
  // Restore defaults from empty state
  server.groups = []; editingGroup = null;
  await loadCollector();
  assert.match($('groupEmpty').innerHTML, /No Device Groups yet/,
    'empty again before restore');
  await restoreDefaultGroups();
  assert.equal(restoreCalls, 1, 'restore endpoint called');
  assert.ok(server.groups.some(g => g.id === 'all-eos'),
    'default group restored');
  // Overlap preview: narrow move + ambiguity + cancel saves nothing
  previewNext = { ok: true,
    moves: [{ ip: '10.0.0.30', hostname: 'sw14', from_group_id: 'broad',
      from_group_name: 'IOS 13-15', to_group_id: 'narrow',
      to_group_name: 'IOS 14-14.5',
      reason: 'narrower version range 14–14.5 inside 13–15' }],
    stays: [{ ip: '10.0.0.31', hostname: 'sw13', from_group_id: 'broad',
      from_group_name: 'IOS 13-15', to_group_id: 'broad',
      to_group_name: 'IOS 13-15', reason: 'stays' }],
    ambiguous: [{ ip: '10.0.0.32', hostname: 'swamb',
      from_group_id: 'a', from_group_name: 'A', to_group_id: 'a',
      to_group_name: 'A', reason: 'partial overlap',
      warning: 'overlap ambiguity: partially overlapping version ranges — set an explicit priority' }],
    leaving: [], requeued: 1 };
  editGroup({ id: 'narrow', name: 'IOS 14-14.5', vendor: 'Cisco',
    os_tag: 'ios-xe', model: '2960', min_version: '14',
    max_version: '14.5', priority: 100, enabled: true,
    commands: [{ command: 'show version', parser_id: '',
      device_tab: '', field_map: {} }] });
  $('gName').value = 'IOS 14-14.5'; $('gTag').value = 'ios-xe';
  $('gModel').value = '2960'; $('gMin').value = '14';
  $('gMax').value = '14.5'; $('gPriority').value = '100';
  $('gSensitiveAck').checked = false;
  const postsBefore2 = groupPosts;
  const pending2 = $('gf').onsubmit({ preventDefault() {} });
  await flush();
  assert.match($('confirmList').innerHTML, /MOVE 10\.0\.0\.30.*narrower version range/,
    'overlap preview move with narrower reason');
  assert.match($('confirmList').innerHTML, /STAY 10\.0\.0\.31/,
    'overlap preview stay listed');
  assert.match($('confirmList').innerHTML, /AMBIGUOUS 10\.0\.0\.32.*priority/,
    'overlap preview ambiguity with priority guidance');
  $('confirmCancel').onclick(); await pending2;
  assert.equal(groupPosts, postsBefore2, 'cancelled preview saves nothing');
  previewNext = null;
  // Why-in-group + overlap warning + pending move in devices list
  deviceServer = [{ ip: '10.0.0.30', hostname: 'sw14',
    collection_status: 'partial', identity_status: 'identified',
    group_id: 'broad', group_name: 'IOS 13-15',
    group_match_reason: 'narrower version range 14–14.5 inside 13–15',
    group_overlap_warning: 'overlap ambiguity: exact tie — set priority',
    group_move_pending: { from_group_id: 'broad',
      from_group_name: 'IOS 13-15', to_group_id: 'narrow',
      to_group_name: 'IOS 14-14.5', reason: 'narrower',
      error: 'collection under new group was partial' },
    identity: { vendor: 'Cisco', os: 'IOS-XE', version: '14.2',
      os_tag: 'ios-xe', hardware: '2960' },
    snapshots: [], device_tabs: {}, data_stale: true }];
  openDevice = null; lastDevicesJson = '';
  await loadDevices();
  assert.match($('devList').innerHTML, /why: narrower version range/,
    'why-in-group shown');
  assert.match($('devList').innerHTML, /overlap ambiguity/,
    'overlap warning shown');
  assert.match($('devList').innerHTML, /move to IOS 14-14\.5 pending/,
    'pending move shown with old group kept');

  // M2 ForgeSoT read UI: registry + entity table + viewer gate
  perms = ['sot.view', 'sot.read'];
  sotReg = null; sotEntity = 'devices';
  await loadSot('DCIM');
  assert.match($('sotBody').innerHTML, /DCIM · 1/, 'SoT category chip');
  assert.match($('sotBody').innerHTML, /sw1/, 'ForgeSoT entity row rendered');
  assert.match($('sotBody').innerHTML, /1 record/, 'entity count shown');
  perms = ['sot.view'];
  await loadSot('DCIM');
  assert.match($('sotBody').innerHTML, /Viewer sees registry.status only/,
    'viewer sees no entity rows');
  assert.ok(!$('sotBody').innerHTML.includes('LAB-1'), 'viewer row data hidden');
  // search regression: lowercase typed + immediate Search click
  // (synchronous wiring; was setTimeout race) forwards search=active
  perms = ['sot.view', 'sot.read'];
  sotReg = null; sotEntity = 'devices'; sotSearch = '';
  await loadSot('DCIM');
  $('sotSearch').value = 'active';
  assert.equal(typeof $('sotSearchBtn').onclick, 'function',
    'search button wired synchronously: '+$('sotMsg').textContent);
  $('sotSearchBtn').onclick();
  await new Promise(r => setTimeout(r, 10));
  assert.match(globalThis.__sotPath, /search=active/,
    'lowercase search forwarded');
  // M3 Harvest UI: targets table + viewer gate
  harvSearch = ''; harvOffset = 0;
  await loadSot('harvest');
  sotSub = 'Targets';
  await loadSot();
  assert.match($('sotBody').innerHTML, /ForgeHarvest · Targets/, 'harvest tab');
  assert.ok($('sotBody').innerHTML.includes('10.0.0.9'), 'harvest target row');
  assert.ok(globalThis.__harvPath.includes('targets'), 'harvest resource fetched');
  perms = ['sot.view'];
  await loadSot('harvest');
  assert.match($('sotBody').innerHTML, /Viewer sees status only/,
    'harvest viewer gate');
  assert.ok(!$('sotBody').innerHTML.includes('10.0.0.9'),
    'harvest viewer row hidden');
  // Harvest dashboard regression: stale search/offset from another tab
  // must not zero the dashboard on re-entry
  perms = ['sot.view', 'sot.read'];
  harvSearch = 'zzz-no-match'; harvOffset = 50;
  await loadSot('Overview');
  await loadSot('harvest');
  assert.equal(harvSearch, '', 'stale harvest search reset on entry');
  assert.equal(harvOffset, 0, 'stale harvest offset reset on entry');
  assert.ok(!globalThis.__harvPath.includes('zzz'), 'dashboard fetch unfiltered');
  // M4 Populator UI: diff table + viewer gate + approve dummy stays
  popSearch = ''; popOffset = 0;
  await loadSot('populator');
  sotSub = 'Diff preview';
  await loadSot();
  assert.match($('sotBody').innerHTML, /Populator · Diff preview/, 'populator tab');
  assert.ok($('sotBody').innerHTML.includes('sw1-diff'), 'populator diff row');
  assert.ok(globalThis.__popPath.includes('diff'), 'populator resource fetched');
  perms = ['sot.view'];
  await loadSot('populator');
  assert.match($('sotBody').innerHTML, /Viewer sees status only/,
    'populator viewer gate');
  assert.ok(!$('sotBody').innerHTML.includes('sw1-diff'),
    'populator viewer row hidden');
  // Harvest dashboard regression: stale search/offset from another tab
  // must not zero the dashboard on re-entry
  perms = ['sot.view', 'sot.read'];
  harvSearch = 'zzz-no-match'; harvOffset = 50;
  await loadSot('Overview');
  await loadSot('harvest');
  assert.equal(harvSearch, '', 'stale harvest search reset on entry');
  assert.equal(harvOffset, 0, 'stale harvest offset reset on entry');
  assert.ok(!globalThis.__harvPath.includes('zzz'), 'dashboard fetch unfiltered');
  // M4 Populator UI: diff table + viewer gate + approve dummy stays
  popSearch = ''; popOffset = 0;
  await loadSot('populator');
  sotSub = 'Diff preview';
  await loadSot();
  assert.match($('sotBody').innerHTML, /Populator · Diff preview/, 'populator tab');
  assert.ok($('sotBody').innerHTML.includes('sw1-diff'), 'populator diff row');
  assert.ok(globalThis.__popPath.includes('diff'), 'populator resource fetched');
  perms = ['sot.view'];
  await loadSot('populator');
  assert.match($('sotBody').innerHTML, /Viewer sees status only/,
    'populator viewer gate');
  assert.ok(!$('sotBody').innerHTML.includes('sw1-diff'),
    'populator viewer row hidden');

  // M5 Populator approve UI: select queue item, confirm modal exact
  // consequence, Approve & Raise Ticket, dummy result; viewer/operator gate
  perms = ['sot.view', 'sot.read', 'sot.approve'];
  popSearch = ''; popOffset = 0; popActionMsg = '';
  await loadSot('populator');
  sotSub = 'Approve & Raise Ticket';
  await loadSot();
  assert.match($('sotBody').innerHTML, /Approve &amp; Raise Ticket/,
    'approve tab renders');
  assert.ok($('sotBody').innerHTML.includes('popApproveKey'),
    'queue select renders');
  assert.equal(typeof $('popApproveBtn').onclick, 'function',
    'approve button wired synchronously');
  $('popApproveKey').value = 'sw1-diff';
  $('popJustification').value = 'reviewed';
  const pendingApprove = $('popApproveBtn').onclick();
  await flush();
  assert.match($('confirmBody').textContent, /Sync stays locked until ITSM approval/,
    'confirm states sync lock consequence');
  assert.match($('confirmBody').textContent, /Nothing is applied/,
    'confirm states no apply');
  assert.ok(!globalThis.__popAction, 'no action before confirm');
  $('confirmOk').onclick(); await pendingApprove;
  await flush();
  assert.equal(globalThis.__popAction.path,
    '/api/integrations/populator/actions/approve-raise-ticket');
  assert.equal(globalThis.__popAction.body.key, 'sw1-diff');
  assert.equal(globalThis.__popAction.body.confirm, true);
  assert.ok(globalThis.__popAction.body.idempotency_key.length >= 8,
    'idempotency key sent');
  assert.match(popActionMsg, /DUMMY ticket DUMMY-0009/,
    'dummy ticket result shown');
  // baseline cap warning blocks >20 before any action
  sotSub = 'Baseline'; await loadSot();
  assert.match($('sotBody').innerHTML, /Cap 20 devices/,
    'baseline cap warning shown');
  globalThis.__popAction = null;
  $('popSerials').value = Array.from({length: 21}, (_, i) => 'S' + i).join(',');
  await $('popBaselineBtn').onclick(); await flush();
  assert.match(popActionMsg, /cap 20/, 'baseline over cap refused in UI');
  assert.ok(!globalThis.__popAction, 'over-cap baseline never sent');
  // viewer/operator: approve button disabled in preview/perms
  perms = ['sot.view', 'sot.read'];
  sotSub = 'Approve & Raise Ticket'; await loadSot();
  assert.match($('sotBody').innerHTML, /cannot approve/,
    'operator/viewer approve gate shown');
  assert.ok($('sotBody').innerHTML.includes('id="popApproveBtn" disabled'),
    'approve button disabled without sot.approve');
  perms = ['collector.run', 'collector.write'];

  console.log('PASS collector GUI logic: exact POC fields, identify add, groups/parsers render, dropdown, auto-refresh, tab-return refresh, exact live sequence, stale-tab guard, group update, in-page confirm, bulk delete, devices POC replica + tabs, field linking, devices auto-refresh, stuck/error/viewer/poll-preserve/coverage/identifiers/topology/no-group-create-restore/overlap-preview/forgesot-m2-read-viewer-gate/search-lowercase-sync-wire/forgeharvest-m3-read-viewer-gate/harvest-dashboard-stale-reset/populator-m4-read-viewer-gate/populator-m5-approve-confirm-gate');
})().catch(e => { console.error(e); process.exit(1); });
`;
eval(code);
