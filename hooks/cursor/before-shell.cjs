#!/usr/bin/env node
'use strict';
// Cursor beforeShellExecution hook. When the agent is about to run `git commit`,
// runs the secure-by-default gate and denies the command if it fails.
// Reads the hook payload as JSON on stdin and answers with JSON on stdout.
// Check the field names against the current Cursor hooks documentation before
// relying on this; the gate itself (sbd-gate.cjs) does not depend on them.

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

function respond(obj) {
  process.stdout.write(JSON.stringify(obj));
  process.exit(0);
}

function findSkill(root) {
  const candidates = [
    process.env.SBD_SKILL_DIR,
    path.join(root, '.cursor', 'skills', 'secure-by-default'),
    path.join(root, '.agents', 'skills', 'secure-by-default'),
    path.join(root, 'skills', 'secure-by-default'),
    path.join(os.homedir(), '.cursor', 'skills', 'secure-by-default'),
  ];
  return candidates.find((d) => d && fs.existsSync(path.join(d, 'sbd-gate.cjs')));
}

const COMMIT_RE = /(^|[;&|(\s])git(\s+(-C\s+\S+|-c\s+\S+|--[\w-]+(=\S+)?))*\s+commit\b/;

let input = {};
try {
  input = JSON.parse(fs.readFileSync(0, 'utf8') || '{}');
} catch {
  respond({ permission: 'allow' });
}
const command = input.command || '';
if (!COMMIT_RE.test(command)) respond({ permission: 'allow' });

const cwd = input.cwd || (Array.isArray(input.workspace_roots) && input.workspace_roots[0]) || process.cwd();
const skill = findSkill(cwd);
if (!skill) {
  respond({
    permission: 'deny',
    userMessage: 'secure-by-default skill not found; commit blocked.',
    agentMessage: 'The secure-by-default skill is not installed, so this commit cannot be checked. Tell the user.',
  });
}

const r = spawnSync(process.execPath, [path.join(skill, 'sbd-gate.cjs'), 'agent'], { cwd, encoding: 'utf8' });
if (r.status === 0) respond({ permission: 'allow' });
const detail = `${r.stdout || ''}${r.stderr || ''}`.trim();
respond({
  permission: 'deny',
  userMessage: 'secure-by-default: commit blocked until secure-change.json validates.',
  agentMessage: `${detail}\nFollow SKILL.md steps 5 and 6, then commit again.`,
});
