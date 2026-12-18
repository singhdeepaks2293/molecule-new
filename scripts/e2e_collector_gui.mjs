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
let code = html.slice(start, end);

// ---- fake DOM ----
class El {
  constructor(id = '') {
    this.id = id; this.innerHTML = ''; this.textContent = ''; this.value = '';
    this.checked = false; this.disabled = false; this.dataset = {};
    this.style = {}; this.children = []; this.options = [];
    this.classList = { add() {}, remove() {}, toggle() { return false; }, contains() { return false; } };
  }
  setAttribute() {} getAttribute() { return null; } focus() {}
  querySelector() { return null; } querySelectorAll() { return []; }
  closest() { return null; }
}
const els = new Map();
const $ = id => { if (!els.has(id)) els.set(id, new El(id)); return els.get(id); };
// parser form defaults (mirrors the HTML)
$('parserVendor').value = 'Cisco';
$('parserCommand').value = 'show lldp neighbors';
$('parserTag').value = 'e2e';
$('parserRaw').value = 'neighbor switch2';
$('parserTemplate').value = 'Value NEIGHBOR (\\S+)\n\nStart\n  ^neighbor ${NEIGHBOR}$$ -> Record';
$('groupSearch').value = '';

const document = {
  querySelectorAll: () => [],
  querySelector: () => null,
};
const esc = x => String(x ?? '').replace(/[&<>"']/g,
  c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const me = { username: 'admin' };
const loadDevices = () => {};
const confirm = () => true;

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
const api = async (path, body) => {
  if (path === '/api/collector/identify') { server.identify = body.identify; return { ok: true }; }
  if (path === '/api/collector/groups') {
    groupPosts++;
    const g = { ...body };
    if (!g.id) g.id = 'srv-' + groupPosts; // server assigns only when client sends none
    const ix = server.groups.findIndex(x => x.id === g.id);
    ix >= 0 ? server.groups[ix] = g : server.groups.push(g);
    return { ok: true, group: g };
  }
  if (path === '/api/collector/parsers') {
    const p = { id: 'p' + (server.parsers.length + 1), name: 'cisco_show_lldp_neighbors_v2_e2e_admin',
                version: 2, records: [{ NEIGHBOR: 'switch2' }], ...body };
    server.parsers.push(p); return { ok: true, parser: p };
  }
  throw new Error('unexpected api ' + path);
};
const fetch = async path => {
  assert.equal(path, '/api/collector/state');
  return { ok: true, status: 200, json: async () => JSON.parse(JSON.stringify(server)) };
};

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
  assert.equal(collector.identify.length, before + 1, 'identify rule added');
  assert.match($('identifyList').innerHTML, /New rule/, 'new identify rule visible');

  // Group Edit dropdown contains that group's parser, not only Raw only
  editGroup(collector.groups.find(g => g.id === 'g1'));
  assert.match($('groupEdit').innerHTML, /Raw only/);
  assert.match($('groupEdit').innerHTML, /cisco_show_lldp_neighbors_v1_e2e_admin/,
    'group parser in dropdown');

  // New group: save twice -> one group, stable id (update, not duplicate)
  $('newGroup').onclick();
  const clientId = editingGroup.id;
  assert.ok(clientId, 'new group gets client id before first save');
  $('gName').value = 'E2E Group'; $('gVendor').value = 'Cisco'; $('gTag').value = 'ios-xe';
  $('gVer').value = ''; $('gHw').value = ''; $('gSensitiveAck').checked = false;
  const ev = () => ({ currentTarget: $('gSave') });
  await $('gSave').onclick(ev());
  assert.equal(editingGroup.id, clientId, 'editing group keeps id after save');
  assert.match($('groupList').innerHTML, /E2E Group/, 'new group visible after save');
  $('gName').value = 'E2E Group Renamed';
  await $('gSave').onclick(ev());
  assert.equal(server.groups.filter(g => g.id === clientId).length, 1, 're-save updates, no duplicate');
  assert.equal(server.groups.find(g => g.id === clientId).name, 'E2E Group Renamed');

  // Parser save appears in Saved parsers list
  selectedGroups = new Set(['g1']);
  await $('parserSave').onclick({ currentTarget: $('parserSave') });
  assert.match($('parserList').innerHTML, /cisco_show_lldp_neighbors_v2_e2e_admin/,
    'new parser visible in saved list');
  assert.match($('parserMsg').textContent, /saved/, 'parser save message');

  console.log('PASS collector GUI logic: identify add, groups/parsers render, dropdown, group update');
})().catch(e => { console.error(e); process.exit(1); });
`;
eval(code);
