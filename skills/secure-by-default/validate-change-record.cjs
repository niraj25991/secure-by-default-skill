#!/usr/bin/env node
'use strict';
// Validates secure-change.json.
//
//   node validate-change-record.cjs <secure-change.json>
//       [--repo <root>]          check evidence files and line numbers exist
//       [--policy <yaml>]        check exceptions/allowances against org policy
//       [--changed <file|->]     newline-separated changed paths (- for stdin);
//                                each must appear in files_changed unless exempt
//       [--commit]               the record is about to be committed: the audit
//                                must have run (not pending-commit)
//       [--today YYYY-MM-DD]     date used for exception expiry
//       [--skill-dir <dir>]      where the topic files live (default: here)
//
// Exit 0 when valid (warnings allowed), 1 when invalid.

const fs = require('node:fs');
const path = require('node:path');
const lib = require('./sbd-lib.cjs');
const { loadPolicy } = require('./validate-org-policy.cjs');

const SCHEMA = lib.readJson(path.join(__dirname, 'change-record.schema.json'));

const DEFAULT_EXEMPT = ['secure-change.json', '**/*.md', 'docs/**', 'LICENSE', 'LICENSE.*', '.gitignore'];

const NEEDS_EVIDENCE = new Set([
  'satisfied:check', 'satisfied:audit', 'satisfied:judgment', 'satisfied:allowance', 'exception-applied',
]);
const NEEDS_REASON = new Set(['not-applicable', 'unmapped', 'unresolved']);

function checkRecord(record, opts = {}) {
  const errors = [];
  const warnings = [];
  const { rules: baseline = lib.loadRules(opts.skillDir || lib.SKILL_DIR).rules } = opts;

  if (!lib.isPlainObject(record)) return { errors: ['record must be a JSON object'], warnings };
  const schemaErrors = lib.checkSchema(SCHEMA, record);
  errors.push(...lib.formatSchemaErrors(schemaErrors));
  if (schemaErrors.length) return { errors, warnings }; // cross-field checks assume a well-formed record

  const policyResult = opts.policy || null;
  const knownRule = (id) => baseline.has(id) || (policyResult ? policyResult.knownRule(id) : id.startsWith('ORG-'));

  // --- classification ---------------------------------------------------
  if (record.classification.length === 0) {
    if (!record.skipped_reason) errors.push('classification is empty, so skipped_reason is required');
    if (record.rules.length) errors.push('classification is empty, so rules must be empty');
  } else {
    if (record.skipped_reason) errors.push('skipped_reason is only allowed when classification is empty');
    if (record.stack === null) errors.push('stack is required when classification is not empty');
  }

  // --- rules --------------------------------------------------------------
  const byId = new Map();
  record.rules.forEach((r, i) => {
    const at = `rules[${i}] (${r.rule_id})`;
    if (byId.has(r.rule_id)) errors.push(`${at}: duplicate rule entry`);
    byId.set(r.rule_id, r);
    if (!knownRule(r.rule_id)) errors.push(`${at}: unknown rule ID`);
    const b = baseline.get(r.rule_id);
    if (b && !record.classification.includes(b.topic)) {
      warnings.push(`${at}: rule belongs to ${b.topic}, which is not in classification`);
    }
    const ev = r.evidence || [];
    if (NEEDS_EVIDENCE.has(r.status) && ev.length === 0) errors.push(`${at}: status ${r.status} needs at least one evidence entry`);
    if (NEEDS_REASON.has(r.status) && !r.reason) errors.push(`${at}: status ${r.status} needs a reason`);
    switch (r.status) {
      case 'satisfied:check': {
        if (!r.check) {
          errors.push(`${at}: satisfied:check needs a "check" object`);
        } else {
          if (r.check.result !== 'pass') errors.push(`${at}: satisfied:check needs check.result "pass"`);
          const ran = record.verification.checks.some((c) => c.tool === r.check.tool && c.result === 'pass');
          if (!ran) errors.push(`${at}: no passing verification.checks entry for tool "${r.check.tool}"`);
        }
        break;
      }
      case 'satisfied:audit': {
        const audit = record.verification.audit;
        if (audit.status !== 'completed') errors.push(`${at}: satisfied:audit needs verification.audit.status "completed"`);
        if (!r.audit_run_id) errors.push(`${at}: satisfied:audit needs audit_run_id`);
        else if (audit.run_id !== r.audit_run_id) errors.push(`${at}: audit_run_id does not match verification.audit.run_id`);
        break;
      }
      case 'satisfied:judgment':
        if (!r.rationale) errors.push(`${at}: satisfied:judgment needs a rationale`);
        break;
      case 'satisfied:allowance':
        if (!r.allowance_id) errors.push(`${at}: satisfied:allowance needs allowance_id`);
        break;
      case 'exception-applied':
        if (!r.exception_id) errors.push(`${at}: exception-applied needs exception_id`);
        break;
      default:
        break;
    }
    if (r.status === 'unresolved' && r.check && r.check.result === 'pass') {
      warnings.push(`${at}: a passing check is recorded but the rule is unresolved`);
    }
  });

  // --- conflicts ----------------------------------------------------------
  record.conflicts.forEach((c, i) => {
    const at = `conflicts[${i}] (${c.rule_id})`;
    if (!knownRule(c.rule_id)) errors.push(`${at}: unknown rule ID`);
    const entry = byId.get(c.rule_id);
    if (c.override_requested === 'denied') {
      if (!c.denial_reason) errors.push(`${at}: a denied override needs denial_reason`);
      const unmapped = entry && entry.status === 'unmapped';
      if (!unmapped) {
        if (!c.secure_alternative) errors.push(`${at}: a denied override needs secure_alternative (or the rule must be unmapped)`);
        if (!c.evidence || c.evidence.length === 0) errors.push(`${at}: a denied override needs evidence of the secure alternative`);
      }
      if (entry && entry.status === 'exception-applied') errors.push(`${at}: override denied but the rule entry says exception-applied`);
    } else {
      if (!c.exception_id) errors.push(`${at}: exception-applied needs exception_id`);
      if (!entry || entry.status !== 'exception-applied' || entry.exception_id !== c.exception_id) {
        errors.push(`${at}: needs a matching rules entry with status exception-applied and the same exception_id`);
      }
    }
    if (!entry) errors.push(`${at}: the conflicting rule needs an entry in rules`);
  });

  // --- findings -----------------------------------------------------------
  record.findings.forEach((f, i) => {
    for (const id of f.rule_ids || []) {
      if (!knownRule(id)) errors.push(`findings[${i}]: unknown rule ID ${id}`);
    }
    if (f.kind !== 'pre-existing' && !f.audit_fingerprint) {
      errors.push(`findings[${i}]: ${f.kind} needs audit_fingerprint`);
    }
    if (f.kind === 'audit-unmatched' && f.rule_ids && f.rule_ids.length) {
      errors.push(`findings[${i}]: audit-unmatched means no rule covers the finding; rule_ids must be empty`);
    }
  });

  // --- audit ----------------------------------------------------------------
  const audit = record.verification.audit;
  if (audit.status === 'completed') {
    if (!audit.run_id) errors.push('verification.audit: completed audit needs run_id');
    if (!audit.findings_path) errors.push('verification.audit: completed audit needs findings_path');
  }
  if (audit.status === 'failed' && !audit.error) errors.push('verification.audit: failed audit needs error');
  (audit.mapped || []).forEach((m, i) => {
    const at = `verification.audit.mapped[${i}] (${m.fingerprint})`;
    if (audit.status !== 'completed') errors.push(`${at}: mapped findings need a completed audit`);
    for (const id of m.rule_ids) {
      if (!knownRule(id)) errors.push(`${at}: unknown rule ID ${id}`);
    }
    if (m.verdict === 'confirmed' && m.rule_ids.length === 0) {
      const recorded = record.findings.some((f) => f.kind === 'audit-unmatched' && f.audit_fingerprint === m.fingerprint);
      if (!recorded) errors.push(`${at}: a confirmed finding with no matching rule must be recorded as an audit-unmatched finding`);
    }
    if (m.verdict === 'needs_validation') {
      const recorded = record.findings.some((f) => f.kind === 'audit-needs-validation' && f.audit_fingerprint === m.fingerprint);
      if (!recorded) errors.push(`${at}: needs_validation findings must also appear in findings`);
    }
    if (m.resolution === 'unresolved') {
      for (const id of m.rule_ids) {
        const e = byId.get(id);
        if (!e || e.status !== 'unresolved') errors.push(`${at}: unresolved finding, so rule ${id} must have status unresolved`);
      }
    }
    if (m.resolution === 'exception-applied') {
      for (const id of m.rule_ids) {
        const e = byId.get(id);
        if (!e || e.status !== 'exception-applied') errors.push(`${at}: rule ${id} must have status exception-applied`);
      }
    }
  });
  if (opts.commit && audit.status === 'pending-commit') {
    errors.push('verification.audit.status is pending-commit; run the audit before committing');
  }

  // --- compliant ------------------------------------------------------------
  const unresolved = record.rules.filter((r) => r.status === 'unresolved');
  if (unresolved.length && record.compliant) {
    errors.push(`compliant is true but ${unresolved.map((r) => r.rule_id).join(', ')} unresolved`);
  }
  if (!unresolved.length && !record.compliant) {
    warnings.push('compliant is false but no rule is unresolved');
  }

  // --- evidence files exist (--repo) -----------------------------------------
  if (opts.repo) {
    const lineCounts = new Map();
    const countLines = (rel) => {
      if (lineCounts.has(rel)) return lineCounts.get(rel);
      const abs = path.join(opts.repo, rel);
      let n = null;
      try {
        const st = fs.lstatSync(abs);
        if (st.isFile()) {
          const text = fs.readFileSync(abs, 'utf8');
          n = text.length === 0 ? 0 : text.split('\n').length - (text.endsWith('\n') ? 1 : 0);
        }
      } catch {
        n = null;
      }
      lineCounts.set(rel, n);
      return n;
    };
    const checkEvidence = (ev, at) => {
      const n = countLines(ev.file);
      if (n === null) errors.push(`${at}: evidence file ${ev.file} does not exist`);
      else if (ev.line > n) errors.push(`${at}: ${ev.file}:${ev.line} is past the end of the file (${n} lines)`);
      else if (ev.end_line && (ev.end_line > n || ev.end_line < ev.line)) errors.push(`${at}: ${ev.file} end_line ${ev.end_line} is invalid`);
    };
    record.rules.forEach((r, i) => (r.evidence || []).forEach((ev, j) => checkEvidence(ev, `rules[${i}].evidence[${j}]`)));
    record.conflicts.forEach((c, i) => (c.evidence || []).forEach((ev, j) => checkEvidence(ev, `conflicts[${i}].evidence[${j}]`)));
  }

  // --- exceptions and allowances (--policy) -----------------------------------
  if (policyResult) {
    const p = policyResult.policy || {};
    const today = opts.today || new Date().toISOString().slice(0, 10);
    const exceptions = new Map((p.exceptions || []).map((e) => [e.id, e]));
    const allowances = new Map((p.allowances || []).map((a) => [a.id, a]));
    const filesFor = (r) => (r.evidence || []).map((e) => e.file);
    record.rules.forEach((r, i) => {
      const at = `rules[${i}] (${r.rule_id})`;
      if (r.status === 'exception-applied' && r.exception_id) {
        const e = exceptions.get(r.exception_id);
        if (!e) {
          errors.push(`${at}: exception ${r.exception_id} is not in the org policy`);
        } else {
          if (e.rule !== r.rule_id) errors.push(`${at}: exception ${e.id} is for ${e.rule}, not ${r.rule_id}`);
          if (e.expires < today) errors.push(`${at}: exception ${e.id} expired on ${e.expires}`);
          if (!policyResult.waivable(r.rule_id)) errors.push(`${at}: ${r.rule_id} is non-waivable`);
          if (e.scope.repo && record.repo && e.scope.repo !== record.repo) {
            errors.push(`${at}: exception ${e.id} is scoped to repo ${e.scope.repo}, not ${record.repo}`);
          }
          if (e.scope.repo && !record.repo) errors.push(`${at}: exception ${e.id} is repo-scoped, so the record needs "repo"`);
          if (e.scope.paths) {
            for (const f of filesFor(r)) {
              if (!lib.matchAny(e.scope.paths, f)) errors.push(`${at}: ${f} is outside the scope of exception ${e.id}`);
            }
          }
        }
      }
      if (r.status === 'satisfied:allowance' && r.allowance_id) {
        const a = allowances.get(r.allowance_id);
        if (!a) {
          errors.push(`${at}: allowance ${r.allowance_id} is not in the org policy`);
        } else {
          if (!a.rules.includes(r.rule_id)) errors.push(`${at}: allowance ${a.id} does not cover ${r.rule_id}`);
          for (const f of filesFor(r)) {
            if (!lib.matchAny(a.paths, f)) errors.push(`${at}: ${f} is outside the paths of allowance ${a.id}`);
          }
        }
      }
    });
    record.conflicts.forEach((c, i) => {
      if (c.override_requested === 'exception-applied' && c.exception_id && !exceptions.has(c.exception_id)) {
        errors.push(`conflicts[${i}]: exception ${c.exception_id} is not in the org policy`);
      }
    });
    if (record.policy === null) {
      errors.push('policy is null but an org policy exists; the record must be written against it');
    } else if (policyResult.sha256 && record.policy.sha256 !== policyResult.sha256) {
      errors.push('policy.sha256 does not match the org policy file; the record was written against a different policy');
    }
  } else if (record.rules.some((r) => r.status === 'exception-applied' || r.status === 'satisfied:allowance')) {
    warnings.push('exceptions or allowances are cited but no --policy was given, so they were not checked');
  }

  // --- changed files covered (--changed) ---------------------------------------
  if (opts.changed) {
    const exempt = [...DEFAULT_EXEMPT, ...((policyResult && policyResult.policy && policyResult.policy.change_record && policyResult.policy.change_record.exempt_paths) || [])];
    const listed = new Set(record.files_changed);
    for (const f of opts.changed) {
      if (!lib.matchAny(exempt, f) && !listed.has(f)) {
        errors.push(`${f} changed but is not listed in files_changed`);
      }
    }
  }

  return { errors, warnings };
}

function main(argv) {
  const args = argv.slice(2);
  const valueFlags = new Set(['--repo', '--policy', '--changed', '--today', '--skill-dir']);
  const opt = (name) => {
    const i = args.indexOf(name);
    return i === -1 ? undefined : args[i + 1];
  };
  const file = args.find((a, i) => !a.startsWith('--') && !(i > 0 && valueFlags.has(args[i - 1])));
  if (!file) {
    console.error('usage: node validate-change-record.cjs <secure-change.json> [--repo <root>] [--policy <yaml>] [--changed <file|->] [--commit] [--today YYYY-MM-DD] [--skill-dir <dir>]');
    return 1;
  }
  const today = opt('--today');
  if (today && !lib.isValidDate(today)) {
    console.error('error: --today must be YYYY-MM-DD');
    return 1;
  }
  let record;
  try {
    record = JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch (e) {
    console.error(`error: cannot read ${file}: ${e.code || e.message}`);
    return 1;
  }
  const rules = lib.loadRules(opt('--skill-dir') || lib.SKILL_DIR).rules;
  let policy = null;
  if (opt('--policy')) {
    policy = loadPolicy(opt('--policy'), { rules, today });
    if (policy.errors.length) {
      for (const e of policy.errors) console.error(`error: policy: ${e}`);
      console.error('change record: not checked because the org policy is invalid');
      return 1;
    }
  }
  let changed;
  if (opt('--changed')) {
    const src = opt('--changed') === '-' ? fs.readFileSync(0, 'utf8') : fs.readFileSync(opt('--changed'), 'utf8');
    changed = src.split('\n').map((s) => s.trim()).filter(Boolean);
  }
  const result = checkRecord(record, {
    rules,
    policy,
    repo: opt('--repo'),
    changed,
    commit: args.includes('--commit'),
    today,
  });
  return lib.report(result, `change record ${file}`);
}

if (require.main === module) process.exitCode = main(process.argv);

module.exports = { checkRecord, main, DEFAULT_EXEMPT };
