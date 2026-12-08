#!/usr/bin/env node
// Offline test for the calibration pair-index model in arw.js.
//
// The model is linear in the victim table offset: one pair = 2 ordinal cells =
// 0xA0 bytes, so `shift = round((0x3850 - tableOff) / 0xA0)`. This test locks
// every confirmed tableOff/branch point from host.log, the branch coupling and
// the page-fit guard. Two historical outliers from distinct heap states are
// excluded and listed at the bottom.
//
// Usage: node tools/test_calibration_model.js

const assert = require('assert');
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const ROOT = path.join(__dirname, '..');
const ARW = path.join(ROOT, 'document', 'en', 'ps5', 'src', 'webkit', 'arw.js');
const CAL = path.join(ROOT, 'document', 'en', 'ps5', 'src', 'firmware', 'calibration', '14.00.js');

const source = fs.readFileSync(ARW, 'utf8');
const model = source.match(/\n\/\/#region calibration-model\n([\s\S]*?)\n\/\/#endregion\n/);
if (!model) {
  console.error('calibration-model region not found in arw.js');
  process.exit(1);
}

const calibration = fs.readFileSync(CAL, 'utf8');
const earlyString = Number(calibration.match(/early_string_index:\s*(\d+)/)[1]);
const earlyDash = Number(calibration.match(/early_dash_index:\s*(\d+)/)[1]);
const bias = Number(calibration.match(/stage_bias_cells:\s*(\d+)/)[1]);

const sandbox = {
  VARIANT_SMALL: false,
  EARLY_STRING_INDEX: earlyString,
  EARLY_DASH_INDEX: earlyDash,
};
sandbox.globalThis = sandbox;
vm.runInNewContext(model[1] + '\nglobalThis.__shift = table_shift_of;', sandbox);

function predict(toff) {
  const shift = sandbox.__shift(toff);
  return { shift: shift, string: earlyString + shift, dash: earlyDash + shift };
}

// Every confirmed (tableOff, branch, measured index) from the current chain.
const measured = [
  { toff: 0x0150, branch: 'string', index: 1598 },
  { toff: 0x3210, branch: 'string', index: 1520 },
  { toff: 0x3260, branch: 'dash', index: 1519 },
  { toff: 0x3300, branch: 'dash', index: 1518 },
  { toff: 0x3350, branch: 'string', index: 1518 },
  { toff: 0x33f0, branch: 'string', index: 1517 },
  { toff: 0x3440, branch: 'dash', index: 1516 },
  { toff: 0x34e0, branch: 'dash', index: 1515 },
  { toff: 0x3530, branch: 'string', index: 1515 },
  { toff: 0x3580, branch: 'dash', index: 1514 },
  { toff: 0x3620, branch: 'dash', index: 1513 },
  { toff: 0x3670, branch: 'string', index: 1513 },
  { toff: 0x36c0, branch: 'dash', index: 1512 },
  { toff: 0x3710, branch: 'string', index: 1512 },
  { toff: 0x3760, branch: 'dash', index: 1511 },
  { toff: 0x38a0, branch: 'dash', index: 1509 },
  { toff: 0x3940, branch: 'dash', index: 1508 },
];
for (const point of measured) {
  const p = predict(point.toff);
  const got = point.branch === 'string' ? p.string : p.dash;
  assert.strictEqual(
    got,
    point.index,
    `toff 0x${point.toff.toString(16)} ${point.branch}: predicted ${got}, measured ${point.index}`,
  );

  // Page-fit guard: the 12-cell pre-placed block must stay inside one page.
  const ordinal = (point.branch === 'dash' ? 1 : 2) + 2 * (1700 - got) + bias;
  const slot = ordinal % 204;
  assert.ok(slot + 11 <= 203, `toff 0x${point.toff.toString(16)} ${point.branch} idx ${got} slot ${slot} crosses a page`);
}

// Invariants: both branches move together, and the model is a pure function.
for (const toff of [0x0000, 0x1500, 0x3210, 0x36c0, 0x38a0, 0x3940, 0x3fff]) {
  const p = predict(toff);
  assert.strictEqual(p.string - p.dash, earlyString - earlyDash, 'branch bases stay coupled');
  assert.strictEqual(p.string, predict(toff).string, 'deterministic');
}

// The relation is one index per 0xA0; half-steps round like JS Math.round.
assert.strictEqual(sandbox.__shift(0x3850), 0);
assert.strictEqual(sandbox.__shift(0x3210), 10);
assert.strictEqual(sandbox.__shift(0x0150), 88);
assert.strictEqual(sandbox.__shift(0x38a0), 0); // -0.5 -> 0
assert.strictEqual(sandbox.__shift(0x3940), -1); // -1.5 -> -1

// Known outliers from distinct heap states, excluded on purpose:
//   idx=45 toff=0x1e10 -> measured 1551 (model 1552, one run)
//   idx=14 toff=0x2130 -> measured 1513 (different pre-fix geometry)
console.log(`calibration model test passed (${measured.length} confirmed points, ${bias} bias cells)`);
