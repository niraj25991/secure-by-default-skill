#!/usr/bin/env node
'use strict';
// Validates policy/org-policy.yaml.
//
//   node validate-org-policy.cjs <policy.yaml> [--today YYYY-MM-DD] [--skill-dir <dir>]
//
// Exit 0 when valid (warnings allowed), 1 when invalid.

const fs = require('node:fs');
const path = require('node:path');
const lib = require('./sbd-lib.cjs');

const SCHEMA = lib.readJson(path.join(__dirname, 'org-policy.schema.json'));

function todayUtc() {
  return new Date().toISOString().slice(0, 10);
}

function addDays(date, days) {
  const d = new Date(date + 'T00:00:00Z');
  d.setUTCDate(d.getUTCDate() + days);
  return d.toISOString().slice(0, 10);
}

// Returns { policy, errors, warnings, waivable(ruleId), knownRule(ruleId) }.
function checkPolicy(policy, { rules, today = todayUtc() } = {}) {
  const errors = [];
  const warnings = [];
  const baseline = rules || lib.loadRules().rules;

  if (!lib.isPlainObject(policy)) {
    return { policy, errors: ['policy must be a mapping at the top level'], warnings, waivable: () => true, knownRule: () => false };
  }
  errors.push(...lib.formatSchemaErrors(lib.checkSchema(SCHEMA, policy)));

  const policyRules = new Map();
  for (const r of Array.isArray(policy.rules) ? policy.rules : []) {
    if (!r || typeof r.id !== 'string') continue;
    if (policyRules.has(r.id)) errors.push(`rules: duplicate entry for ${r.id}`);
    policyRules.set(r.id, r);
    const isOrg = r.id.startsWith('ORG-');
    if (isOrg && !r.custom) errors.push(`rules: ${r.id} is an org rule and needs a "custom" definition`);
    if (!isOrg && r.custom) errors.push(`rules: ${r.id} is a baseline rule; "custom" is only for ORG- rules`);
    if (!isOrg && !baseline.has(r.id)) errors.push(`rules: ${r.id} is not a baseline rule (org rules must use the ORG- prefix)`);
    if (!isOrg && baseline.has(r.id) && baseline.get(r.id).waivable === false && r.waivable === true) {
      warnings.push(`rules: ${r.id} is non-waivable in the baseline and this policy makes it waivable`);
    }
  }

  const knownRule = (id) => baseline.has(id) || (id.startsWith('ORG-') && policyRules.has(id));
  const waivable = (id) => {
    const override = policyRules.get(id);
    if (override && typeof override.waivable === 'boolean') return override.waivable;
    if (baseline.has(id)) return baseline.get(id).waivable !== false;
    return true;
  };

  const ids = new Map();
  const claimId = (id, where) => {
    if (typeof id !== 'string') return;
    if (ids.has(id)) errors.push(`${where}: ID ${id} is already used by ${ids.get(id)}`);
    else ids.set(id, where);
  };

  (Array.isArray(policy.allowances) ? policy.allowances : []).forEach((a, i) => {
    if (!lib.isPlainObject(a)) return;
    const where = `allowances[${i}]`;
    claimId(a.id, where);
    for (const r of Array.isArray(a.rules) ? a.rules : []) {
      if (typeof r === 'string' && !knownRule(r)) errors.push(`${where}: unknown rule ${r}`);
    }
  });

  (Array.isArray(policy.exceptions) ? policy.exceptions : []).forEach((e, i) => {
    if (!lib.isPlainObject(e)) return;
    const where = `exceptions[${i}] (${e.id || 'no id'})`;
    claimId(e.id, where);
    if (typeof e.rule === 'string') {
      if (!knownRule(e.rule)) errors.push(`${where}: unknown rule ${e.rule}`);
      else if (!waivable(e.rule)) errors.push(`${where}: rule ${e.rule} is non-waivable; no exception can apply to it`);
    }
    if (lib.isValidDate(e.expires)) {
      if (e.expires < today) warnings.push(`${where}: expired on ${e.expires}; agents treat it as absent`);
      else if (e.expires > addDays(today, 366)) warnings.push(`${where}: expires more than a year from now (${e.expires})`);
    }
  });

  if (lib.isPlainObject(policy.ecosystems)) {
    for (const [eco, cfg] of Object.entries(policy.ecosystems)) {
      if (!lib.isPlainObject(cfg)) continue;
      const approvedPkgs = new Set();
      (Array.isArray(cfg.approved) ? cfg.approved : []).forEach((a, i) => {
        if (!lib.isPlainObject(a)) return;
        if (!a.package && !(Array.isArray(a.apis) && a.apis.length)) {
          errors.push(`ecosystems.${eco}.approved[${i}]: needs "package" or "apis"`);
        }
        if (a.package) approvedPkgs.add(a.package);
        for (const r of Array.isArray(a.rule_ids) ? a.rule_ids : []) {
          if (typeof r === 'string' && !knownRule(r)) errors.push(`ecosystems.${eco}.approved[${i}]: unknown rule ${r}`);
        }
      });
      (Array.isArray(cfg.banned) ? cfg.banned : []).forEach((b, i) => {
        if (!lib.isPlainObject(b)) return;
        if (!b.package && !b.api) errors.push(`ecosystems.${eco}.banned[${i}]: needs "package" or "api"`);
        if (b.package && !b.versions && approvedPkgs.has(b.package)) {
          errors.push(`ecosystems.${eco}: package ${b.package} is both approved and banned`);
        }
        for (const r of Array.isArray(b.rule_ids) ? b.rule_ids : []) {
          if (typeof r === 'string' && !knownRule(r)) errors.push(`ecosystems.${eco}.banned[${i}]: unknown rule ${r}`);
        }
      });
      if (cfg.new_dependencies === 'approved-only' && approvedPkgs.size === 0) {
        warnings.push(`ecosystems.${eco}: new_dependencies is approved-only but no packages are approved`);
      }
    }
  }

  return { policy, errors, warnings, waivable, knownRule };
}

function loadPolicy(file, opts = {}) {
  let text;
  try {
    text = fs.readFileSync(file, 'utf8');
  } catch (e) {
    return { policy: null, errors: [`cannot read ${file}: ${e.code || e.message}`], warnings: [], waivable: () => true, knownRule: () => false, sha256: null };
  }
  let policy;
  try {
    policy = lib.parseYaml(text);
  } catch (e) {
    return { policy: null, errors: [`${file}: ${e.message}`], warnings: [], waivable: () => true, knownRule: () => false, sha256: null };
  }
  return { ...checkPolicy(policy, opts), sha256: lib.sha256(text) };
}

function main(argv) {
  const args = argv.slice(2);
  const opt = (name) => {
    const i = args.indexOf(name);
    return i === -1 ? undefined : args[i + 1];
  };
  const file = args.find((a, i) => !a.startsWith('--') && !(i > 0 && args[i - 1].startsWith('--')));
  if (!file) {
    console.error('usage: node validate-org-policy.cjs <policy.yaml> [--today YYYY-MM-DD] [--skill-dir <dir>]');
    return 1;
  }
  const today = opt('--today');
  if (today && !lib.isValidDate(today)) {
    console.error('error: --today must be YYYY-MM-DD');
    return 1;
  }
  const skillDir = opt('--skill-dir');
  const rules = lib.loadRules(skillDir || lib.SKILL_DIR).rules;
  const result = loadPolicy(file, { rules, today: today || undefined });
  const code = lib.report(result, `org policy ${file}`);
  if (code === 0) console.log(`sha256: ${result.sha256}`);
  return code;
}

if (require.main === module) process.exitCode = main(process.argv);

module.exports = { checkPolicy, loadPolicy, main };
