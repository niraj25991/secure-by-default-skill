'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const lib = require('./sbd-lib.cjs');
const { checkPolicy, loadPolicy } = require('./validate-org-policy.cjs');

const TODAY = '2026-11-21';
const EXAMPLE = path.join(__dirname, 'org-policy.example.yaml');
const { rules } = lib.loadRules();

function base(extra = {}) {
  return {
    schema_version: '1',
    org: 'Test Org',
    policy_version: '1',
    owner: 'appsec',
    ...extra,
  };
}

function exception(overrides = {}) {
  return {
    id: 'EXC-1',
    rule: 'INJ-012',
    scope: { paths: ['src/legacy/**'] },
    expires: '2027-01-31',
    approver: { name: 'Owner', role: 'business-owner' },
    reason: 'legacy',
    ...overrides,
  };
}

const check = (policy) => checkPolicy(policy, { rules, today: TODAY });
const hasError = (res, re) => res.errors.some((e) => re.test(e));
const hasWarning = (res, re) => res.warnings.some((e) => re.test(e));

test('the shipped example policy is valid', () => {
  const res = loadPolicy(EXAMPLE, { rules, today: TODAY });
  assert.deepEqual(res.errors, []);
  assert.match(res.sha256, /^[0-9a-f]{64}$/);
});

test('a minimal policy is valid', () => {
  assert.deepEqual(check(base()).errors, []);
});

test('exceptions to baseline non-waivable rules are rejected', () => {
  for (const rule of ['INJ-008', 'SEC-001']) {
    const res = check(base({ exceptions: [exception({ rule })] }));
    assert.ok(hasError(res, new RegExp(`${rule} is non-waivable`)), res.errors.join('\n'));
  }
});

test('a rule the policy makes non-waivable cannot be excepted', () => {
  const res = check(base({ rules: [{ id: 'AUTH-003', waivable: false }], exceptions: [exception({ rule: 'AUTH-003' })] }));
  assert.ok(hasError(res, /AUTH-003 is non-waivable/));
});

test('making a non-waivable rule waivable warns, and then allows an exception', () => {
  const res = check(base({ rules: [{ id: 'SEC-001', waivable: true }], exceptions: [exception({ rule: 'SEC-001' })] }));
  assert.deepEqual(res.errors, []);
  assert.ok(hasWarning(res, /SEC-001 is non-waivable in the baseline/));
});

test('baseline rules cannot be disabled', () => {
  const res = check(base({ rules: [{ id: 'INJ-001', enabled: false }] }));
  assert.ok(hasError(res, /rules\[0\]\.enabled: unknown property/), res.errors.join('\n'));
});

test('org rules need ORG- prefix and a custom definition', () => {
  assert.ok(hasError(check(base({ rules: [{ id: 'ORG-001' }] })), /needs a "custom" definition/));
  assert.ok(hasError(check(base({ rules: [{ id: 'FOO-001' }] })), /not a baseline rule/));
  const custom = { title: 't', topic: 'api-and-web', invariant: 'i', applies_when: 'a', cwe: ['CWE-1'] };
  assert.ok(hasError(check(base({ rules: [{ id: 'INJ-001', custom }] })), /"custom" is only for ORG- rules/));
  assert.deepEqual(check(base({ rules: [{ id: 'ORG-001', custom }] })).errors, []);
});

test('exceptions need a business-owner approver and complete fields', () => {
  let res = check(base({ exceptions: [exception({ approver: { name: 'Dev', role: 'developer' } })] }));
  assert.ok(hasError(res, /approver\.role: must equal "business-owner"/), res.errors.join('\n'));
  const { expires, ...noExpiry } = exception();
  res = check(base({ exceptions: [noExpiry] }));
  assert.ok(hasError(res, /missing required property "expires"/));
  res = check(base({ exceptions: [exception({ scope: {} })] }));
  assert.ok(hasError(res, /scope: must have at least 1/));
  res = check(base({ exceptions: [exception({ expires: '2027-02-30' })] }));
  assert.ok(hasError(res, /must be a date/));
  res = check(base({ exceptions: [exception({ scope: { paths: ['../other/**'] } })] }));
  assert.ok(hasError(res, /does not match pattern/));
});

test('expired and very long exceptions warn', () => {
  assert.ok(hasWarning(check(base({ exceptions: [exception({ expires: '2026-01-01' })] })), /expired on 2026-01-01/));
  assert.ok(hasWarning(check(base({ exceptions: [exception({ expires: '2029-01-01' })] })), /more than a year/));
});

test('exceptions and allowances must reference known rules', () => {
  assert.ok(hasError(check(base({ exceptions: [exception({ rule: 'INJ-999' })] })), /unknown rule INJ-999/));
  const res = check(base({ allowances: [{ id: 'ALW-1', rules: ['XYZ-001'], paths: ['test/**'], description: 'd' }] }));
  assert.ok(hasError(res, /unknown rule XYZ-001/));
});

test('IDs must be unique across allowances and exceptions', () => {
  const res = check(base({
    allowances: [{ id: 'ALW-1', rules: ['SEC-001'], paths: ['test/**'], description: 'd' }],
    exceptions: [exception(), exception()],
  }));
  assert.ok(hasError(res, /ID EXC-1 is already used/));
});

test('ecosystem entries are checked', () => {
  let res = check(base({ ecosystems: { npm: { approved: [{ concern: 'sql' }] } } }));
  assert.ok(hasError(res, /needs "package" or "apis"/));
  res = check(base({ ecosystems: { npm: { banned: [{ reason: 'x' }] } } }));
  assert.ok(hasError(res, /needs "package" or "api"/));
  res = check(base({ ecosystems: { npm: { approved: [{ concern: 'sql', package: 'x' }], banned: [{ package: 'x', reason: 'r' }] } } }));
  assert.ok(hasError(res, /both approved and banned/));
  res = check(base({ ecosystems: { npm: { approved: [{ concern: 'sql', package: 'x' }], banned: [{ package: 'x', versions: '<2', reason: 'r' }] } } }));
  assert.deepEqual(res.errors, []);
  res = check(base({ ecosystems: { NPM: {} } }));
  assert.ok(hasError(res, /does not match pattern/));
  res = check(base({ ecosystems: { npm: { new_dependencies: 'approved-only' } } }));
  assert.ok(hasWarning(res, /no packages are approved/));
});

test('loadPolicy reports YAML errors and unreadable files', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sbd-policy-'));
  const file = path.join(dir, 'p.yaml');
  fs.writeFileSync(file, 'schema_version: &v "1"\n');
  assert.ok(loadPolicy(file, { rules }).errors.some((e) => /anchors/.test(e)));
  assert.ok(loadPolicy(path.join(dir, 'missing.yaml'), { rules }).errors.some((e) => /cannot read/.test(e)));
});

test('CLI: exit codes and sha256 output', () => {
  const ok = spawnSync(process.execPath, [path.join(__dirname, 'validate-org-policy.cjs'), EXAMPLE, '--today', TODAY], { encoding: 'utf8' });
  assert.equal(ok.status, 0, ok.stderr);
  assert.match(ok.stdout, /sha256: [0-9a-f]{64}/);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sbd-policy-'));
  const bad = path.join(dir, 'bad.yaml');
  fs.writeFileSync(bad, 'schema_version: "2"\n');
  const r = spawnSync(process.execPath, [path.join(__dirname, 'validate-org-policy.cjs'), bad], { encoding: 'utf8' });
  assert.equal(r.status, 1);
  assert.match(r.stderr, /must equal "1"/);
});
