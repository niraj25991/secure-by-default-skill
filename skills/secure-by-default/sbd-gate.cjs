#!/usr/bin/env node
'use strict';
// Enforcement gate shared by the git hook, agent hooks and CI.
//
//   node sbd-gate.cjs pre-commit            staged changes (git pre-commit hook)
//   node sbd-gate.cjs agent                 all uncommitted changes (agent hooks,
//                                           before the agent runs `git commit`)
//   node sbd-gate.cjs ci --base <ref>       changes between <ref> and HEAD (CI)
//
// Options: --repo <dir> (default: git top level).
//
// Fails (exit 1) when code changed and secure-change.json is missing, stale or
// invalid; when the audit is still pending; when the record lists an unresolved
// rule; or, in ci mode, when a denied override's evidence is not part of the change.
// Exit 0 when nothing but exempt files changed or the record passes.

const fs = require('node:fs');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const lib = require('./sbd-lib.cjs');
const { checkRecord, DEFAULT_EXEMPT } = require('./validate-change-record.cjs');
const { loadPolicy } = require('./validate-org-policy.cjs');

const RECORD = 'secure-change.json';
const POLICY = path.join('policy', 'org-policy.yaml');

function git(repo, args) {
  return execFileSync('git', args, { cwd: repo, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
}

function lines(text) {
  return text.split('\n').map((s) => s.trim()).filter(Boolean);
}

function changedFiles(repo, mode, base) {
  if (mode === 'pre-commit') return lines(git(repo, ['diff', '--cached', '--name-only', '--diff-filter=ACMRD']));
  if (mode === 'agent') {
    let tracked = [];
    try {
      tracked = lines(git(repo, ['diff', 'HEAD', '--name-only', '--diff-filter=ACMRD']));
    } catch {
      tracked = lines(git(repo, ['diff', '--cached', '--name-only', '--diff-filter=ACMRD'])); // no HEAD yet
    }
    const untracked = lines(git(repo, ['ls-files', '--others', '--exclude-standard']));
    return [...new Set([...tracked, ...untracked])];
  }
  if (mode === 'ci') return lines(git(repo, ['diff', '--name-only', '--diff-filter=ACMRD', `${base}...HEAD`]));
  throw new Error(`unknown mode ${mode}`);
}

function runGate({ mode, repo, base, today }) {
  const errors = [];
  const warnings = [];
  const rules = lib.loadRules().rules;

  const policyPath = path.join(repo, POLICY);
  let policy = null;
  if (fs.existsSync(policyPath)) {
    policy = loadPolicy(policyPath, { rules, today });
    if (policy.errors.length) {
      return { errors: policy.errors.map((e) => `org policy: ${e}`), warnings };
    }
  }

  const changed = changedFiles(repo, mode, base);
  const exempt = [...DEFAULT_EXEMPT, ...((policy && policy.policy.change_record && policy.policy.change_record.exempt_paths) || [])];
  const relevant = changed.filter((f) => !lib.matchAny(exempt, f));
  if (relevant.length === 0) return { errors, warnings, skipped: true };

  const recordPath = path.join(repo, RECORD);
  if (!fs.existsSync(recordPath)) {
    return { errors: [`${relevant.length} file(s) changed but ${RECORD} is missing. Run the secure-by-default workflow first.`], warnings };
  }
  if (mode === 'pre-commit' && !changed.includes(RECORD)) {
    errors.push(`${RECORD} is not staged. Update it for this change and stage it.`);
  }
  let record;
  try {
    record = JSON.parse(fs.readFileSync(recordPath, 'utf8'));
  } catch (e) {
    return { errors: [`${RECORD} is not valid JSON: ${e.message}`], warnings };
  }

  const res = checkRecord(record, { rules, policy, repo, changed, commit: true, today });
  errors.push(...res.errors);
  warnings.push(...res.warnings);

  if (lib.isPlainObject(record) && Array.isArray(record.rules)) {
    const unresolved = record.rules.filter((r) => r && r.status === 'unresolved').map((r) => r.rule_id);
    if (unresolved.length) errors.push(`unresolved rule(s): ${unresolved.join(', ')}. Fix them or get an approved exception.`);
  }

  if (mode === 'ci' && lib.isPlainObject(record) && Array.isArray(record.conflicts)) {
    const changedSet = new Set(changed);
    record.conflicts.forEach((c, i) => {
      if (!c || c.override_requested !== 'denied') return;
      for (const ev of c.evidence || []) {
        if (ev && typeof ev.file === 'string' && !changedSet.has(ev.file)) {
          errors.push(`conflicts[${i}] (${c.rule_id}): evidence ${ev.file} is not part of this change, so the denied override is not shown to be honoured`);
        }
      }
    });
  }
  return { errors, warnings };
}

function findRepo(start) {
  return git(start, ['rev-parse', '--show-toplevel']).trim();
}

function main(argv) {
  const args = argv.slice(2);
  const mode = args[0];
  const opt = (name) => {
    const i = args.indexOf(name);
    return i === -1 ? undefined : args[i + 1];
  };
  if (!['pre-commit', 'agent', 'ci'].includes(mode)) {
    console.error('usage: node sbd-gate.cjs pre-commit|agent|ci [--base <ref>] [--repo <dir>] [--today YYYY-MM-DD]');
    return 1;
  }
  const base = opt('--base');
  if (mode === 'ci' && !base) {
    console.error('error: ci mode needs --base <ref>');
    return 1;
  }
  let repo;
  try {
    repo = opt('--repo') ? path.resolve(opt('--repo')) : findRepo(process.cwd());
  } catch {
    console.error('error: not inside a git repository');
    return 1;
  }
  let result;
  try {
    result = runGate({ mode, repo, base, today: opt('--today') });
  } catch (e) {
    console.error(`secure-by-default gate: ${e.message.split('\n')[0]}`);
    return 1;
  }
  if (result.skipped) {
    console.log('secure-by-default gate: only exempt files changed');
    return 0;
  }
  return lib.report(result, 'secure-by-default gate');
}

if (require.main === module) process.exitCode = main(process.argv);

module.exports = { runGate, changedFiles, main };
