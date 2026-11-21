'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const lib = require('./sbd-lib.cjs');
const { lintRules } = require('./validate-rules.cjs');

test('shipped topic files are well formed', () => {
  const { errors, warnings, rules } = lintRules();
  assert.deepEqual(errors, []);
  assert.deepEqual(warnings, []);
  assert.ok(rules.size > 50, `expected the full rule set, got ${rules.size}`);
});

test('shipped rules cover every 2025 CWE Top 25 entry', () => {
  const { rules } = lintRules();
  const covered = new Set([...rules.values()].flatMap((r) => r.cwe));
  for (const cwe of lib.CWE_TOP25_2025) assert.ok(covered.has(cwe), `CWE-${cwe} not covered`);
});

test('shipped rules cite every ASVS 5.0 Level 1-2 code requirement', () => {
  assert.deepEqual(lintRules().uncited, []);
});

test('baseline non-waivable rules are exactly INJ-008 and SEC-001', () => {
  const { rules } = lintRules();
  const nonWaivable = [...rules.values()].filter((r) => r.waivable === false).map((r) => r.id).sort();
  assert.deepEqual(nonWaivable, ['INJ-008', 'SEC-001']);
});

function tempSkill(ruleText) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sbd-rules-'));
  fs.copyFileSync(path.join(__dirname, 'asvs-5.0-index.json'), path.join(dir, 'asvs-5.0-index.json'));
  fs.writeFileSync(path.join(dir, 'INPUT-AND-INJECTION.md'), ruleText);
  return dir;
}

const RULE = (asvs, cwe = 'CWE-89') => `
### INJ-001 Test rule

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| ${asvs} | ${cwe} | yes | \`data_access\` |

**Invariant** x
**Applies when** x
**Compliant** x
**Non-compliant** x
**Not sufficient:** x
**Evidence:** x
`;

test('flags ASVS IDs that do not exist', () => {
  const { errors } = lintRules({ skillDir: tempSkill(RULE('1.2.99')), allowMissing: true });
  assert.ok(errors.some((e) => /1\.2\.99, which is not in ASVS 5\.0/.test(e)), errors.join('\n'));
});

test('flags Level 3 citations without "(L3)" and wrong "(L3)" markers', () => {
  let { errors } = lintRules({ skillDir: tempSkill(RULE('1.3.12')), allowMissing: true });
  assert.ok(errors.some((e) => /Level 3 requirement 1\.3\.12 without marking/.test(e)), errors.join('\n'));
  ({ errors } = lintRules({ skillDir: tempSkill(RULE('1.2.4 (L3)')), allowMissing: true }));
  assert.ok(errors.some((e) => /marks 1\.2\.4 as "\(L3\)" but it is Level 1/.test(e)), errors.join('\n'));
});

test('missing topic files are errors unless --allow-missing', () => {
  const dir = tempSkill(RULE('1.2.4'));
  assert.ok(lintRules({ skillDir: dir }).errors.some((e) => /AUTHN-AND-AUTHZ\.md is missing/.test(e)));
  assert.ok(!lintRules({ skillDir: dir, allowMissing: true }).errors.some((e) => /is missing/.test(e)));
});

test('reports Top 25 gaps when the full topic set is present', () => {
  const dir = tempSkill(RULE('1.2.4'));
  for (const t of lib.TOPICS.slice(1)) fs.writeFileSync(path.join(dir, t.file), '# empty\n');
  const { errors } = lintRules({ skillDir: dir });
  assert.ok(errors.some((e) => /CWE-79 \(2025 CWE Top 25\) is not covered/.test(e)), errors.join('\n'));
});

test('CLI exits 0 on the shipped files', () => {
  const r = spawnSync(process.execPath, [path.join(__dirname, 'validate-rules.cjs')], { encoding: 'utf8' });
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.stdout, /rules: OK/);
});
