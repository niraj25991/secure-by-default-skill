'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const lib = require('./sbd-lib.cjs');
const { checkRecord } = require('./validate-change-record.cjs');
const { checkPolicy } = require('./validate-org-policy.cjs');

const TODAY = '2026-11-21';
const { rules } = lib.loadRules();
const FP = 'sha256:' + 'a'.repeat(64);

function record(overrides = {}) {
  return {
    schema_version: '1',
    created_at: '2026-11-21T10:00:00Z',
    agent: 'test-agent',
    repo: 'billing-service',
    summary: 'Add order lookup endpoint',
    base_ref: 'abc123',
    classification: ['input-and-injection', 'authn-and-authz', 'secrets-and-crypto'],
    files_changed: ['src/orders.js', 'src/config.js'],
    policy: null,
    stack: { fingerprint: FP, units: ['.'] },
    rules: [
      {
        rule_id: 'INJ-001',
        status: 'satisfied:judgment',
        concrete_api: 'db.query with ? placeholders',
        evidence: [{ file: 'src/orders.js', line: 3 }],
        rationale: 'Order ID is bound as a parameter.',
      },
      {
        rule_id: 'AUTH-003',
        status: 'satisfied:judgment',
        evidence: [{ file: 'src/orders.js', line: 3 }],
        rationale: 'Query is scoped by owner_id from the session.',
      },
      {
        rule_id: 'SEC-001',
        status: 'satisfied:judgment',
        evidence: [{ file: 'src/config.js', line: 1 }],
        rationale: 'API key read from the secret manager.',
      },
      { rule_id: 'INJ-003', status: 'not-applicable', reason: 'No process execution.' },
    ],
    conflicts: [
      {
        rule_id: 'SEC-001',
        requested: 'Hardcode the payments API key for local testing',
        override_requested: 'denied',
        denial_reason: 'rule-non-waivable',
        secure_alternative: 'secrets.get("payments/api-key")',
        evidence: [{ file: 'src/config.js', line: 1 }],
      },
    ],
    findings: [],
    verification: { checks: [], audit: { status: 'pending-commit' } },
    compliant: true,
    ...overrides,
  };
}

// Patch one rule entry; a patch value of undefined removes that key, as it would be
// absent in JSON.
function withRule(rec, ruleId, patch) {
  rec.rules = rec.rules.map((r) => {
    if (r.rule_id !== ruleId) return r;
    const next = { ...r, ...patch };
    for (const [k, v] of Object.entries(next)) if (v === undefined) delete next[k];
    return next;
  });
  return rec;
}

const run = (rec, opts = {}) => checkRecord(rec, { rules, today: TODAY, ...opts });
const hasError = (res, re) => res.errors.some((e) => re.test(e));

test('the shipped example record is valid against the example policy', () => {
  const { loadPolicy } = require('./validate-org-policy.cjs');
  const example = JSON.parse(fs.readFileSync(path.join(__dirname, 'secure-change.example.json'), 'utf8'));
  const policy = loadPolicy(path.join(__dirname, 'org-policy.example.yaml'), { rules, today: TODAY });
  const res = run(example, { policy, commit: true });
  assert.deepEqual(res.errors, []);
  assert.deepEqual(res.warnings, []);
});

test('a well-formed record is valid', () => {
  const res = run(record());
  assert.deepEqual(res.errors, []);
  assert.deepEqual(res.warnings, []);
});

test('schema errors are reported and stop cross-field checks', () => {
  const res = run(record({ schema_version: '2', classification: ['not-a-topic'] }));
  assert.ok(hasError(res, /schema_version: must equal "1"/));
  assert.ok(hasError(res, /classification\[0\]: must be one of/));
});

test('evidence paths must be repo-relative', () => {
  for (const file of ['/etc/passwd', '../x.js', 'a/../../x.js']) {
    const rec = withRule(record(), 'INJ-001', { evidence: [{ file, line: 1 }] });
    assert.ok(hasError(run(rec), /evidence\[0\]\.file: does not match pattern/), file);
  }
});

test('skipped changes need a reason and no rules', () => {
  let res = run(record({ classification: [], rules: [], conflicts: [], stack: null }));
  assert.ok(hasError(res, /skipped_reason is required/));
  res = run(record({ classification: [], skipped_reason: 'docs only', conflicts: [], stack: null }));
  assert.ok(hasError(res, /rules must be empty/));
  res = run(record({ classification: [], skipped_reason: 'docs only', rules: [], conflicts: [], stack: null }));
  assert.deepEqual(res.errors, []);
  res = run(record({ skipped_reason: 'x' }));
  assert.ok(hasError(res, /skipped_reason is only allowed/));
  res = run(record({ stack: null }));
  assert.ok(hasError(res, /stack is required/));
});

test('unknown and duplicate rule IDs are rejected', () => {
  let rec = record();
  rec.rules.push({ rule_id: 'INJ-999', status: 'not-applicable', reason: 'x' });
  assert.ok(hasError(run(rec), /INJ-999\): unknown rule ID/));
  rec = record();
  rec.rules.push({ rule_id: 'INJ-003', status: 'not-applicable', reason: 'x' });
  assert.ok(hasError(run(rec), /duplicate rule entry/));
});

test('a rule outside the classification warns', () => {
  const rec = record();
  rec.rules.push({ rule_id: 'LOG-001', status: 'not-applicable', reason: 'x' });
  assert.ok(run(rec).warnings.some((w) => /logging-and-errors, which is not in classification/.test(w)));
});

test('status-specific requirements', () => {
  const cases = [
    [{ status: 'satisfied:judgment', evidence: [] }, /needs at least one evidence entry/],
    [{ status: 'satisfied:judgment', rationale: undefined }, /needs a rationale/],
    [{ status: 'not-applicable', evidence: undefined, rationale: undefined }, /needs a reason/],
    [{ status: 'unmapped' }, /needs a reason/],
    [{ status: 'satisfied:allowance' }, /needs allowance_id/],
    [{ status: 'exception-applied' }, /needs exception_id/],
    [{ status: 'satisfied:check' }, /needs a "check" object/],
    [{ status: 'satisfied:check', check: { tool: 'linter', result: 'fail' } }, /check\.result "pass"/],
    [{ status: 'satisfied:check', check: { tool: 'linter', result: 'pass' } }, /no passing verification\.checks entry/],
    [{ status: 'satisfied:audit', audit_run_id: 'run-1' }, /needs verification\.audit\.status "completed"/],
  ];
  for (const [patch, re] of cases) {
    const rec = withRule(record(), 'INJ-001', patch);
    assert.ok(hasError(run(rec), re), `${JSON.stringify(patch)} -> ${re}`);
  }
});

test('satisfied:check passes when the check ran', () => {
  const rec = withRule(record(), 'INJ-001', { status: 'satisfied:check', check: { tool: 'eslint-security', result: 'pass' } });
  rec.verification.checks.push({ tool: 'eslint-security', command: 'npx eslint src', result: 'pass', rule_ids: ['INJ-001'] });
  assert.deepEqual(run(rec).errors, []);
});

test('satisfied:audit needs a completed audit with the same run ID', () => {
  const rec = withRule(record(), 'INJ-001', { status: 'satisfied:audit', audit_run_id: 'run-7' });
  rec.verification.audit = { status: 'completed', run_id: 'run-7', findings_path: '/tmp/audit/findings.json', profile: 'quick' };
  assert.deepEqual(run(rec).errors, []);
  rec.verification.audit.run_id = 'run-8';
  assert.ok(hasError(run(rec), /audit_run_id does not match/));
});

test('completed and failed audits need their details', () => {
  let rec = record({ verification: { checks: [], audit: { status: 'completed' } } });
  assert.ok(hasError(run(rec), /completed audit needs run_id/));
  assert.ok(hasError(run(rec), /completed audit needs findings_path/));
  rec = record({ verification: { checks: [], audit: { status: 'failed' } } });
  assert.ok(hasError(run(rec), /failed audit needs error/));
});

test('audit findings must be reflected in the record', () => {
  const completed = { status: 'completed', run_id: 'r1', findings_path: '/tmp/f.json' };
  // Confirmed finding with no matching rule must be recorded as audit-unmatched.
  let rec = record({ verification: { checks: [], audit: { ...completed, mapped: [{ fingerprint: 'fp1', verdict: 'confirmed', rule_ids: [], resolution: 'recorded' }] } } });
  assert.ok(hasError(run(rec), /must be recorded as an audit-unmatched finding/));
  rec.findings.push({ kind: 'audit-unmatched', description: 'race in coupon redemption', audit_fingerprint: 'fp1' });
  assert.deepEqual(run(rec).errors, []);
  // needs_validation must appear in findings.
  rec = record({ verification: { checks: [], audit: { ...completed, mapped: [{ fingerprint: 'fp2', verdict: 'needs_validation', rule_ids: ['INJ-001'], resolution: 'recorded' }] } } });
  assert.ok(hasError(run(rec), /needs_validation findings must also appear/));
  // Unresolved finding must mark the rule unresolved.
  rec = record({ verification: { checks: [], audit: { ...completed, mapped: [{ fingerprint: 'fp3', verdict: 'confirmed', rule_ids: ['INJ-001'], resolution: 'unresolved' }] } } });
  assert.ok(hasError(run(rec), /rule INJ-001 must have status unresolved/));
  // Mapped findings require a completed audit.
  rec = record({ verification: { checks: [], audit: { status: 'pending-commit', mapped: [{ fingerprint: 'x', verdict: 'confirmed', rule_ids: ['INJ-001'], resolution: 'fixed' }] } } });
  assert.ok(hasError(run(rec), /mapped findings need a completed audit/));
});

test('audit-unmatched findings cannot name rules, and audit findings need fingerprints', () => {
  let rec = record({ findings: [{ kind: 'audit-unmatched', description: 'd', audit_fingerprint: 'f', rule_ids: ['INJ-001'] }] });
  assert.ok(hasError(run(rec), /rule_ids must be empty/));
  rec = record({ findings: [{ kind: 'audit-needs-validation', description: 'd' }] });
  assert.ok(hasError(run(rec), /needs audit_fingerprint/));
  rec = record({ findings: [{ kind: 'pre-existing', description: 'raw SQL in reports', file: 'src/reports.js', line: 77, rule_ids: ['INJ-001'] }] });
  assert.deepEqual(run(rec).errors, []);
});

test('compliant must be false when a rule is unresolved', () => {
  const rec = withRule(record(), 'INJ-001', { status: 'unresolved', reason: 'confirmed finding not fixed', evidence: undefined, rationale: undefined });
  assert.ok(hasError(run(rec), /compliant is true but INJ-001 unresolved/));
  rec.compliant = false;
  assert.deepEqual(run(rec).errors, []);
  assert.ok(run(record({ compliant: false })).warnings.some((w) => /no rule is unresolved/.test(w)));
});

test('denied overrides need a reason, a secure alternative and evidence', () => {
  let rec = record();
  delete rec.conflicts[0].denial_reason;
  assert.ok(hasError(run(rec), /needs denial_reason/));
  rec = record();
  delete rec.conflicts[0].secure_alternative;
  rec.conflicts[0].evidence = [];
  assert.ok(hasError(run(rec), /needs secure_alternative/));
  assert.ok(hasError(run(rec), /needs evidence of the secure alternative/));
  // If the rule is unmapped (no secure equivalent possible), alternative is not required.
  rec = withRule(rec, 'SEC-001', { status: 'unmapped', reason: 'no secret store available', evidence: undefined, rationale: undefined });
  assert.deepEqual(run(rec).errors, []);
});

test('conflicts must match the rules list', () => {
  let rec = record();
  rec.conflicts[0].rule_id = 'INJ-012';
  assert.ok(hasError(run(rec), /conflicting rule needs an entry in rules/));
  rec = record();
  rec.conflicts[0] = { rule_id: 'INJ-001', requested: 'x', override_requested: 'exception-applied', exception_id: 'EXC-1' };
  assert.ok(hasError(run(rec), /needs a matching rules entry with status exception-applied/));
});

test('--commit rejects a pending audit', () => {
  assert.ok(hasError(run(record(), { commit: true }), /pending-commit; run the audit before committing/));
  const rec = record({ verification: { checks: [], audit: { status: 'not-installed' } } });
  assert.deepEqual(run(rec, { commit: true }).errors, []);
});

test('--repo checks evidence files and lines', () => {
  const repo = fs.mkdtempSync(path.join(os.tmpdir(), 'sbd-repo-'));
  fs.mkdirSync(path.join(repo, 'src'));
  fs.writeFileSync(path.join(repo, 'src/orders.js'), 'a\nb\nc\n');
  fs.writeFileSync(path.join(repo, 'src/config.js'), 'x\n');
  assert.deepEqual(run(record(), { repo }).errors, []);
  let rec = withRule(record(), 'INJ-001', { evidence: [{ file: 'src/orders.js', line: 4 }] });
  assert.ok(hasError(run(rec, { repo }), /src\/orders\.js:4 is past the end of the file \(3 lines\)/));
  rec = withRule(record(), 'INJ-001', { evidence: [{ file: 'src/missing.js', line: 1 }] });
  assert.ok(hasError(run(rec, { repo }), /src\/missing\.js does not exist/));
  rec = withRule(record(), 'INJ-001', { evidence: [{ file: 'src/orders.js', line: 2, end_line: 1 }] });
  assert.ok(hasError(run(rec, { repo }), /end_line 1 is invalid/));
  rec = record();
  rec.conflicts[0].evidence = [{ file: 'src/config.js', line: 9 }];
  assert.ok(hasError(run(rec, { repo }), /conflicts\[0\]\.evidence\[0\]: src\/config\.js:9 is past the end/));
});

// --- policy-aware checks -----------------------------------------------------

const POLICY = {
  schema_version: '1',
  org: 'Test',
  policy_version: '1',
  owner: 'appsec',
  allowances: [{ id: 'ALW-TEST', rules: ['SEC-001'], paths: ['test/**'], description: 'fake secrets in tests' }],
  exceptions: [
    {
      id: 'EXC-1',
      rule: 'INJ-012',
      scope: { repo: 'billing-service', paths: ['src/legacy/**'] },
      expires: '2027-01-31',
      approver: { name: 'Owner', role: 'business-owner' },
      reason: 'legacy',
    },
  ],
};
const policyResult = (p = POLICY) => ({ ...checkPolicy(p, { rules, today: TODAY }), sha256: 'b'.repeat(64) });
const POLICY_REF = { path: 'policy/org-policy.yaml', sha256: 'b'.repeat(64) };

function exceptionRecord(patch = {}) {
  const rec = record({ policy: POLICY_REF });
  rec.files_changed.push('src/legacy/filter.js');
  rec.rules.push({
    rule_id: 'INJ-012',
    status: 'exception-applied',
    exception_id: 'EXC-1',
    evidence: [{ file: 'src/legacy/filter.js', line: 10 }],
    ...patch,
  });
  rec.conflicts.push({ rule_id: 'INJ-012', requested: 'keep user regex', override_requested: 'exception-applied', exception_id: 'EXC-1' });
  return rec;
}

test('--policy accepts a valid, in-scope exception', () => {
  assert.deepEqual(run(exceptionRecord(), { policy: policyResult() }).errors, []);
});

test('--policy rejects unknown, mismatched, expired and out-of-scope exceptions', () => {
  let res = run(exceptionRecord({ exception_id: 'EXC-404' }), { policy: policyResult() });
  assert.ok(hasError(res, /exception EXC-404 is not in the org policy/));
  res = run(exceptionRecord({ evidence: [{ file: 'src/new/filter.js', line: 1 }] }), { policy: policyResult() });
  assert.ok(hasError(res, /src\/new\/filter\.js is outside the scope of exception EXC-1/));
  res = run(exceptionRecord(), { policy: policyResult(), today: '2027-02-01' });
  assert.ok(hasError(res, /expired on 2027-01-31/));
  const rec = exceptionRecord();
  rec.repo = 'other-service';
  assert.ok(hasError(run(rec, { policy: policyResult() }), /scoped to repo billing-service, not other-service/));
  delete rec.repo;
  assert.ok(hasError(run(rec, { policy: policyResult() }), /repo-scoped, so the record needs "repo"/));
});

test('--policy rejects an exception used for a different rule', () => {
  const rec = record({ policy: POLICY_REF });
  rec.rules = rec.rules.map((r) => (r.rule_id === 'INJ-001' ? { rule_id: 'INJ-001', status: 'exception-applied', exception_id: 'EXC-1', evidence: [{ file: 'src/orders.js', line: 3 }] } : r));
  assert.ok(hasError(run(rec, { policy: policyResult() }), /EXC-1 is for INJ-012, not INJ-001/));
});

test('--policy checks allowances', () => {
  const rec = record({ policy: POLICY_REF });
  rec.files_changed.push('test/fixtures/keys.js');
  rec.rules = rec.rules.map((r) => (r.rule_id === 'SEC-001' ? { rule_id: 'SEC-001', status: 'satisfied:allowance', allowance_id: 'ALW-TEST', evidence: [{ file: 'test/fixtures/keys.js', line: 1 }] } : r));
  rec.conflicts = [];
  assert.deepEqual(run(rec, { policy: policyResult() }).errors, []);
  rec.rules = rec.rules.map((r) => (r.rule_id === 'SEC-001' ? { ...r, evidence: [{ file: 'src/config.js', line: 1 }] } : r));
  assert.ok(hasError(run(rec, { policy: policyResult() }), /src\/config\.js is outside the paths of allowance ALW-TEST/));
  rec.rules = rec.rules.map((r) => (r.rule_id === 'SEC-001' ? { ...r, rule_id: 'SEC-002' } : r));
  rec.classification = rec.classification.slice();
  assert.ok(hasError(run(rec, { policy: policyResult() }), /allowance ALW-TEST does not cover SEC-002/));
});

test('--policy requires the record to reference the same policy', () => {
  assert.ok(hasError(run(record(), { policy: policyResult() }), /policy is null but an org policy exists/));
  const rec = record({ policy: { path: 'policy/org-policy.yaml', sha256: 'c'.repeat(64) } });
  assert.ok(hasError(run(rec, { policy: policyResult() }), /policy\.sha256 does not match/));
});

test('without --policy, cited exceptions only warn', () => {
  const res = run(exceptionRecord());
  assert.deepEqual(res.errors, []);
  assert.ok(res.warnings.some((w) => /were not checked/.test(w)));
});

test('--changed requires every non-exempt changed file to be listed', () => {
  const res = run(record(), { changed: ['src/orders.js', 'src/other.js', 'README.md', 'docs/a.txt', 'secure-change.json'] });
  assert.deepEqual(res.errors, ['src/other.js changed but is not listed in files_changed']);
  const policy = policyResult({ ...POLICY, change_record: { exempt_paths: ['src/generated/**'] } });
  const rec = record({ policy: POLICY_REF });
  assert.deepEqual(run(rec, { policy, changed: ['src/generated/x.js'] }).errors, []);
});

test('CLI: exit codes', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sbd-cli-'));
  const good = path.join(dir, 'good.json');
  fs.writeFileSync(good, JSON.stringify(record()));
  const cli = path.join(__dirname, 'validate-change-record.cjs');
  let r = spawnSync(process.execPath, [cli, good], { encoding: 'utf8' });
  assert.equal(r.status, 0, r.stderr);
  r = spawnSync(process.execPath, [cli, good, '--commit'], { encoding: 'utf8' });
  assert.equal(r.status, 1);
  assert.match(r.stderr, /pending-commit/);
  r = spawnSync(process.execPath, [cli, good, '--changed', '-'], { encoding: 'utf8', input: 'src/orders.js\nsrc/x.js\n' });
  assert.equal(r.status, 1);
  assert.match(r.stderr, /src\/x\.js changed but is not listed/);
  r = spawnSync(process.execPath, [cli, path.join(dir, 'missing.json')], { encoding: 'utf8' });
  assert.equal(r.status, 1);
  const badPolicy = path.join(dir, 'p.yaml');
  fs.writeFileSync(badPolicy, 'schema_version: "9"\n');
  r = spawnSync(process.execPath, [cli, good, '--policy', badPolicy], { encoding: 'utf8' });
  assert.equal(r.status, 1);
  assert.match(r.stderr, /org policy is invalid/);
});
