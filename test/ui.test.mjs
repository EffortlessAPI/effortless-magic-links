// The sign-in screen's markup, read as text (no browser here): what a page can put in it.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { ROOT } from './helpers.mjs';

const ui = fs.readFileSync(path.join(ROOT, 'ui', 'magic-links-ui.js'), 'utf8');

test('ui: the page\'s own line (slot "foot") is in the card while someone signs in, and only then', () => {
  assert.match(ui, /const foot = s\.step === 'email' \|\| s\.step === 'code' \? '<div class="foot"><slot name="foot"><\/slot><\/div>' : '';/);
  assert.match(ui, /<div class="wrap" part="wrap"><div class="card" part="card">\$\{body\}\$\{foot\}<\/div><\/div>/);
  // Signed in, the gate shows its children through the default slot alone: a foot child is not shown there.
  const signedIn = ui.slice(ui.indexOf("if (s.step === 'in')"), ui.indexOf("const err = s.error"));
  assert.doesNotMatch(signedIn, /slot name="foot"/);
});

test('ui: a page where anybody may join (<ml-gate anyone>) does not say only approved people get a code', () => {
  assert.match(ui, /const anyone = this\.hasAttribute\('anyone'\);/);
  const between = (a, b) => ui.slice(ui.indexOf(a), ui.indexOf(b));
  const email = between("if (s.step === 'email') {", "if (s.step === 'code') {"), code = between("if (s.step === 'code') {", 'const foot =');
  // The page that says nothing keeps the words it had.
  assert.match(email, /anyone \? '[^']*confirm[^']*' : 'We email you a six-digit code\. Only people this app has approved get one\.'/);
  assert.match(code, /anyone \? 'We sent a code to' : 'If you have an account, we sent a code to'/);
});
