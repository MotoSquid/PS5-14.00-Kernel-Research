#!/usr/bin/env node
// Offline test for the WINNER_SCAN diagnostic in arw.js.
//
// Extracts the `winner-scan` region from the shipped source and runs it against
// mocked carrier views. It checks the match count, the identity/geometry
// formatting, the no-allocation collection split and the truncation guard.
// It does not touch the console.
//
// Usage: node tools/test_winner_scan.js

const assert = require('assert');
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const SRC = path.join(__dirname, '..', 'document', 'en', 'ps5', 'src', 'webkit', 'arw.js');
const source = fs.readFileSync(SRC, 'utf8');
const match = source.match(/\n\/\/#region winner-scan\n([\s\S]*?)\n\/\/#endregion\n/);
if (!match) {
  console.error('winner-scan region not found in arw.js');
  process.exit(1);
}

const TABLE_OFFSET = 88;
const WRAPPER_OFFSET = 104;
const ID_OFFSET = 168;
const MAX_OP_OFFSET = 100;
const STATUS_OFFSET = 130;
const WINNER_SCAN_LIMIT = 6;
const WINNER_SCAN_FIELDS = 7;

function put64(v, off, value) {
  for (let j = 0; j < 8; j++) v[off + j] = Math.floor(value / Math.pow(256, j)) % 256;
}
function put32(v, off, value) {
  for (let j = 0; j < 4; j++) v[off + j] = (value >>> (8 * j)) & 255;
}
function read_uint32(v, off) {
  return (v[off] | (v[off + 1] << 8) | (v[off + 2] << 16) | (v[off + 3] << 24)) >>> 0;
}
function read_qword(v, off) {
  return read_uint32(v, off) + read_uint32(v, off + 4) * 4294967296;
}
function has_non_zero(v, off) {
  for (let j = 0; j < 8; j++) if (v[off + j] !== 0) return true;
  return false;
}
function ptr_at(v, i) {
  if (i < 0 || i + 7 >= v.length || v[i + 4] !== 0x10 || v[i + 5] || v[i + 6] || v[i + 7]) return false;
  return (v[i] | v[i + 1] | v[i + 2] | v[i + 3]) !== 0;
}
function hex64(x) {
  let s = '';
  for (let j = 7; j >= 0; j--) {
    const b = Math.floor(x / Math.pow(256, j)) % 256;
    s += ('00' + b.toString(16)).slice(-2);
  }
  return s;
}

const beacons = [];
const sandbox = {
  WINNER_SCAN_LIMIT,
  WINNER_SCAN_FIELDS,
  WINNER_ANCHOR: 41,
  TABLE_OFFSET,
  WRAPPER_OFFSET,
  ID_OFFSET,
  MAX_OP_OFFSET,
  STATUS_OFFSET,
  carrier_views: [],
  carrier_fill: 0,
  read_uint32,
  read_qword,
  has_non_zero,
  ptr_at,
  hex64,
  beacon(tag, data) {
    beacons.push({ tag, data });
  },
};
sandbox.globalThis = sandbox;

vm.runInNewContext(
  match[1] +
    '\nglobalThis.__winner_scan_collect = winner_scan_collect;' +
    '\nglobalThis.__winner_scan_emit = winner_scan_emit;',
  sandbox,
);

function carrier(id) {
  const v = new Uint8Array(192);
  put32(v, MAX_OP_OFFSET, 512);
  v[STATUS_OFFSET] = 3;
  put32(v, ID_OFFSET, (0x63000000 + id) >>> 0);
  return v;
}
function reclaimed(id, wrapper, table) {
  const v = carrier(id);
  put64(v, WRAPPER_OFFSET, wrapper);
  put64(v, TABLE_OFFSET, table);
  return v;
}
function carriers(n) {
  const out = [];
  for (let i = 0; i < n; i++) out.push(carrier(i));
  return out;
}
function buffer() {
  const buf = new Float64Array(1 + WINNER_SCAN_FIELDS * WINNER_SCAN_LIMIT);
  buf[0] = -1;
  return buf;
}
function run(tag, views) {
  beacons.length = 0;
  sandbox.carrier_views = views;
  sandbox.carrier_fill = views.length;
  const buf = buffer();
  const n = sandbox.__winner_scan_collect(buf);
  sandbox.__winner_scan_emit(tag, buf);
  assert.strictEqual(beacons.length, 1, 'exactly one WINNER_SCAN beacon');
  assert.strictEqual(beacons[0].tag, 'WINNER_SCAN');
  return { n, data: beacons[0].data };
}

// 1. No candidates.
let r = run('EARLY', carriers(3));
assert.strictEqual(r.n, 0);
assert.strictEqual(r.data, 'tag=EARLY|n=0|fill=3|a=41');
assert.ok(!r.data.includes('|i='), 'no candidate fields');

// 2. One genuine candidate: identity and geometry are formatted.
let views = carriers(32);
views[30] = reclaimed(30, 0x1001acf5c0, 0x1001a17710);
r = run('EARLY', views);
assert.strictEqual(r.n, 1);
assert.strictEqual(
  r.data,
  'tag=EARLY|n=1|fill=32|a=41' +
    '|i=30|id=0x6300001e|w=0x0000001001acf5c0|t=0x0000001001a17710|toff=0x0000000000003710|max=512|st=3',
);

// 3. Two candidates (the false-positive/second-winner case) are both reported.
views = carriers(41);
views[30] = reclaimed(30, 0x1001acf5c0, 0x1001a17710);
views[40] = reclaimed(40, 0x1001ad75b0, 0x1001a1b6c0);
r = run('LATE', views);
assert.strictEqual(r.n, 2);
assert.strictEqual(
  r.data,
  'tag=LATE|n=2|fill=41|a=41' +
    '|i=30|id=0x6300001e|w=0x0000001001acf5c0|t=0x0000001001a17710|toff=0x0000000000003710|max=512|st=3' +
    ';i=40|id=0x63000028|w=0x0000001001ad75b0|t=0x0000001001a1b6c0|toff=0x00000000000036c0|max=512|st=3',
);

// 4. Wrapper-only and table-only carriers are rejected (find_winner parity).
const wrapper_only = carrier(5);
put64(wrapper_only, WRAPPER_OFFSET, 0x1001a00000);
const table_only = carrier(6);
put64(table_only, TABLE_OFFSET, 0x1001a00000);
r = run('EARLY', [wrapper_only, table_only]);
assert.strictEqual(r.n, 0);

// 5. More candidates than the limit: count stays exact, fields truncate.
views = carriers(9);
for (let i = 0; i < 9; i++) views[i] = reclaimed(i, 0x1001a00000 + i * 0x100, 0x1001b00000 + i * 0x100);
r = run('EARLY', views);
assert.strictEqual(r.n, 9);
assert.ok(r.data.includes('|n=9|'), 'exact match count');
assert.ok(r.data.endsWith('|trunc=1'), 'truncation flag');
assert.strictEqual((r.data.match(/;i=/g) || []).length, 5, 'six entries separated by semicolons');

// 6. An uncollected buffer reports n=unknown rather than a false zero.
beacons.length = 0;
sandbox.carrier_views = carriers(1);
sandbox.carrier_fill = 1;
sandbox.__winner_scan_emit('EARLY', buffer());
assert.strictEqual(beacons[0].data, 'tag=EARLY|n=unknown|fill=1|a=41');

console.log('winner_scan test passed');
