'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const lib = require('./sbd-lib.cjs');
const { checkStack, computeFingerprint, listFingerprintInputs } = require('./validate-stack.cjs');

function slot(status, value = null, extra = {}) {
  if (status === 'found') return { value, status, confidence: 'high', source: 'package-lock.json', ...extra };
  if (status === 'absent') return { value: null, status, confidence: 'high', source: 'package-lock.json', ...extra };
  return { value: null, status: 'unknown', confidence: 'none', source: null, ...extra };
}

function profile() {
  const slots = {};
  for (const s of lib.STACK_SLOTS) slots[s] = slot('unknown');
  slots.languages = slot('found', ['typescript']);
  slots.web_framework = slot('found', 'express@4.19.2');
  slots.templating = slot('absent');
  return {
    schema_version: '1',
    generated_at: '2026-11-21T10:00:00Z',
    fingerprint: 'sha256:' + 'a'.repeat(64),
    units: [
      {
        path: '.',
        ecosystem: 'npm',
        ecosystem_known: true,
        slots,
        idioms: [{ concern: 'sql', name: 'Prisma client', locations: ['src/db.ts:12'], verdict: 'meets-invariant' }],
      },
    ],
  };
}

const hasError = (res, re) => res.errors.some((e) => re.test(e));

test('a well-formed profile is valid', () => {
  const res = checkStack(profile());
  assert.deepEqual(res.errors, []);
});

test('every slot is required', () => {
  const p = profile();
  delete p.units[0].slots.llm;
  assert.ok(hasError(checkStack(p), /missing required property "llm"/));
});

test('slot status, value, confidence and source must agree', () => {
  const cases = [
    [slot('found', null), /status found needs a value/],
    [{ ...slot('found', 'x'), source: null }, /status found needs a source/],
    [{ ...slot('found', 'x'), confidence: 'none' }, /cannot have confidence none/],
    [{ ...slot('absent'), value: 'x' }, /absent must have an empty value/],
    [{ ...slot('absent'), confidence: 'none' }, /means it was checked/],
    [{ ...slot('unknown'), confidence: 'low' }, /unknown needs confidence none/],
    [{ ...slot('unknown'), value: ['x'] }, /unknown must have an empty value/],
  ];
  for (const [s, re] of cases) {
    const p = profile();
    p.units[0].slots.authn = s;
    assert.ok(hasError(checkStack(p), re), `${JSON.stringify(s)} -> ${re}`);
  }
});

test('auto_escape belongs only to templating and is expected when templating is found', () => {
  let p = profile();
  p.units[0].slots.authn = slot('unknown', null, { auto_escape: true });
  assert.ok(hasError(checkStack(p), /auto_escape is only for the templating slot/));
  p = profile();
  p.units[0].slots.templating = slot('found', 'nunjucks@3');
  assert.ok(checkStack(p).warnings.some((w) => /auto_escape not determined/.test(w)));
  p.units[0].slots.templating.auto_escape = true;
  assert.deepEqual(checkStack(p).warnings, []);
});

test('unit paths are unique and repo-relative; idiom locations are file:line', () => {
  let p = profile();
  p.units.push(JSON.parse(JSON.stringify(p.units[0])));
  assert.ok(hasError(checkStack(p), /duplicate unit path/));
  p = profile();
  p.units[0].path = '../outside';
  assert.ok(hasError(checkStack(p), /path: does not match pattern/));
  p = profile();
  p.units[0].idioms[0].locations = ['src/db.ts'];
  assert.ok(hasError(checkStack(p), /locations\[0\]: does not match pattern/));
});

function tempRepo() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'sbd-stack-'));
  const write = (rel, text) => {
    fs.mkdirSync(path.dirname(path.join(root, rel)), { recursive: true });
    fs.writeFileSync(path.join(root, rel), text);
  };
  write('package.json', '{"name":"x"}');
  write('package-lock.json', '{}');
  write('src/app.js', 'console.log(1)');
  write('services/api/pyproject.toml', '[project]');
  write('services/api/app/settings/base.py', 'DEBUG = False');
  write('infra/main.tf', 'resource "x" "y" {}');
  write('Dockerfile.prod', 'FROM scratch');
  write('node_modules/lib/package.json', '{}');
  write('.env', 'SECRET=1');
  write('.env.production', 'SECRET=2');
  write('certs/server.key', 'KEY');
  write('.git/config', '[core]');
  return { root, write };
}

test('fingerprint inputs: manifests and config, never secrets or excluded dirs', () => {
  const { root } = tempRepo();
  assert.deepEqual(listFingerprintInputs(root), [
    'Dockerfile.prod',
    'infra/main.tf',
    'package-lock.json',
    'package.json',
    'services/api/app/settings/base.py',
    'services/api/pyproject.toml',
  ]);
});

test('fingerprint changes with manifests, not with source files', () => {
  const { root, write } = tempRepo();
  const a = computeFingerprint(root).fingerprint;
  assert.match(a, /^sha256:[0-9a-f]{64}$/);
  write('src/app.js', 'console.log(2)');
  write('.env', 'SECRET=changed');
  assert.equal(computeFingerprint(root).fingerprint, a);
  write('package.json', '{"name":"y"}');
  assert.notEqual(computeFingerprint(root).fingerprint, a);
});

test('fingerprint does not follow symlinks', () => {
  const { root } = tempRepo();
  const outside = fs.mkdtempSync(path.join(os.tmpdir(), 'sbd-outside-'));
  fs.writeFileSync(path.join(outside, 'package.json'), '{}');
  fs.symlinkSync(outside, path.join(root, 'linked'));
  assert.ok(!listFingerprintInputs(root).some((f) => f.startsWith('linked/')));
});

test('CLI: --fingerprint, fresh and stale profiles', () => {
  const { root, write } = tempRepo();
  const cli = path.join(__dirname, 'validate-stack.cjs');
  const fp = spawnSync(process.execPath, [cli, '--fingerprint', root], { encoding: 'utf8' });
  assert.equal(fp.status, 0, fp.stderr);
  const fingerprint = fp.stdout.trim();
  const p = profile();
  p.fingerprint = fingerprint;
  const file = path.join(root, '.secure-by-default', 'stack.json');
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, JSON.stringify(p));
  let r = spawnSync(process.execPath, [cli, file, '--root', root], { encoding: 'utf8' });
  assert.equal(r.status, 0, r.stderr + r.stdout);
  assert.match(r.stdout, /fresh/);
  write('package.json', '{"name":"changed"}');
  r = spawnSync(process.execPath, [cli, file, '--root', root], { encoding: 'utf8' });
  assert.equal(r.status, 2);
  assert.match(r.stdout, /stale/);
  fs.writeFileSync(file, '{"schema_version":"1"}');
  r = spawnSync(process.execPath, [cli, file], { encoding: 'utf8' });
  assert.equal(r.status, 1);
});
