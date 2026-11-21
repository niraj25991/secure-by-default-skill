'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync, spawnSync } = require('node:child_process');
const { runGate } = require('./sbd-gate.cjs');

const TODAY = '2026-11-21';

function hasGit() {
  try {
    execFileSync('git', ['--version'], { stdio: 'ignore' });
    return true;
  } catch {
    return false;
  }
}

function repo() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sbd-gate-'));
  const g = (...args) => execFileSync('git', ['-c', 'user.email=test@example.invalid', '-c', 'user.name=test', '-c', 'commit.gpgsign=false', ...args], { cwd: dir, encoding: 'utf8' });
  g('init', '-q', '-b', 'main');
  fs.writeFileSync(path.join(dir, 'README.md'), '# test\n');
  g('add', '.');
  g('commit', '-q', '-m', 'base');
  const write = (rel, text) => {
    fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    fs.writeFileSync(path.join(dir, rel), text);
  };
  return { dir, g, write };
}

function record(files, overrides = {}) {
  return {
    schema_version: '1',
    created_at: '2026-11-21T10:00:00Z',
    summary: 'add handler',
    base_ref: 'main',
    classification: ['input-and-injection'],
    files_changed: files,
    policy: null,
    stack: { fingerprint: 'sha256:' + 'a'.repeat(64), units: ['.'] },
    rules: [
      {
        rule_id: 'INJ-001',
        status: 'satisfied:judgment',
        evidence: [{ file: files[0], line: 1 }],
        rationale: 'bound parameter',
      },
    ],
    conflicts: [],
    findings: [],
    verification: { checks: [], audit: { status: 'not-installed' } },
    compliant: true,
    ...overrides,
  };
}

const skip = !hasGit() && 'git is not installed';

test('only exempt files changed: gate passes without a record', { skip }, () => {
  const { dir, g, write } = repo();
  write('docs/guide.md', 'x\n');
  g('add', '.');
  const res = runGate({ mode: 'pre-commit', repo: dir, today: TODAY });
  assert.equal(res.skipped, true);
});

test('code changed without a record: gate fails', { skip }, () => {
  const { dir, g, write } = repo();
  write('src/a.js', 'db.query("select 1")\n');
  g('add', '.');
  const res = runGate({ mode: 'pre-commit', repo: dir, today: TODAY });
  assert.match(res.errors.join('\n'), /secure-change\.json is missing/);
});

test('pre-commit: record must be staged, valid and cover staged files', { skip }, () => {
  const { dir, g, write } = repo();
  write('src/a.js', 'db.query("select ?", [id])\n');
  write('secure-change.json', JSON.stringify(record(['src/a.js'])));
  g('add', 'src/a.js');
  let res = runGate({ mode: 'pre-commit', repo: dir, today: TODAY });
  assert.match(res.errors.join('\n'), /not staged/);
  g('add', 'secure-change.json');
  res = runGate({ mode: 'pre-commit', repo: dir, today: TODAY });
  assert.deepEqual(res.errors, []);
  write('src/b.js', 'x\n');
  g('add', 'src/b.js');
  res = runGate({ mode: 'pre-commit', repo: dir, today: TODAY });
  assert.match(res.errors.join('\n'), /src\/b\.js changed but is not listed/);
});

test('pending audit and unresolved rules block the commit', { skip }, () => {
  const { dir, g, write } = repo();
  write('src/a.js', 'x\n');
  write('secure-change.json', JSON.stringify(record(['src/a.js'], { verification: { checks: [], audit: { status: 'pending-commit' } } })));
  g('add', '.');
  let res = runGate({ mode: 'pre-commit', repo: dir, today: TODAY });
  assert.match(res.errors.join('\n'), /pending-commit/);
  const rec = record(['src/a.js'], { compliant: false });
  rec.rules[0] = { rule_id: 'INJ-001', status: 'unresolved', reason: 'confirmed audit finding' };
  write('secure-change.json', JSON.stringify(rec));
  g('add', '.');
  res = runGate({ mode: 'pre-commit', repo: dir, today: TODAY });
  assert.match(res.errors.join('\n'), /unresolved rule\(s\): INJ-001/);
});

test('agent mode includes unstaged and untracked files', { skip }, () => {
  const { dir, write } = repo();
  write('src/a.js', 'x\n');
  write('secure-change.json', JSON.stringify(record(['src/a.js'])));
  assert.deepEqual(runGate({ mode: 'agent', repo: dir, today: TODAY }).errors, []);
  write('src/untracked.js', 'y\n');
  assert.match(runGate({ mode: 'agent', repo: dir, today: TODAY }).errors.join('\n'), /src\/untracked\.js changed/);
});

test('ci mode: denied override evidence must be part of the change', { skip }, () => {
  const { dir, g, write } = repo();
  write('src/existing.js', 'old\n');
  g('add', '.');
  g('commit', '-q', '-m', 'existing');
  g('checkout', '-q', '-b', 'feature');
  write('src/a.js', 'secrets.get("k")\n');
  const rec = record(['src/a.js']);
  rec.classification.push('secrets-and-crypto');
  rec.rules.push({ rule_id: 'SEC-001', status: 'satisfied:judgment', evidence: [{ file: 'src/a.js', line: 1 }], rationale: 'from secret manager' });
  rec.conflicts.push({
    rule_id: 'SEC-001',
    requested: 'hardcode the key',
    override_requested: 'denied',
    denial_reason: 'rule-non-waivable',
    secure_alternative: 'secrets.get("k")',
    evidence: [{ file: 'src/existing.js', line: 1 }],
  });
  write('secure-change.json', JSON.stringify(rec));
  g('add', '.');
  g('commit', '-q', '-m', 'feature');
  let res = runGate({ mode: 'ci', repo: dir, base: 'main', today: TODAY });
  assert.match(res.errors.join('\n'), /src\/existing\.js is not part of this change/);
  rec.conflicts[0].evidence = [{ file: 'src/a.js', line: 1 }];
  write('secure-change.json', JSON.stringify(rec));
  g('add', '.');
  g('commit', '-q', '-m', 'fix record');
  res = runGate({ mode: 'ci', repo: dir, base: 'main', today: TODAY });
  assert.deepEqual(res.errors, []);
});

test('an invalid org policy fails the gate', { skip }, () => {
  const { dir, g, write } = repo();
  write('policy/org-policy.yaml', 'schema_version: "9"\n');
  write('src/a.js', 'x\n');
  g('add', '.');
  const res = runGate({ mode: 'pre-commit', repo: dir, today: TODAY });
  assert.match(res.errors.join('\n'), /org policy: .*must equal "1"/);
});

test('CLI: usage errors and exit codes', { skip }, () => {
  const cli = path.join(__dirname, 'sbd-gate.cjs');
  let r = spawnSync(process.execPath, [cli], { encoding: 'utf8' });
  assert.equal(r.status, 1);
  r = spawnSync(process.execPath, [cli, 'ci'], { encoding: 'utf8' });
  assert.match(r.stderr, /needs --base/);
  const { dir, g, write } = repo();
  write('docs/x.md', 'x\n');
  g('add', '.');
  r = spawnSync(process.execPath, [cli, 'pre-commit', '--repo', dir], { encoding: 'utf8' });
  assert.equal(r.status, 0, r.stderr);
});
