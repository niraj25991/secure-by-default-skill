#!/usr/bin/env node
'use strict';
// Claude Code PreToolUse hook (matcher: Bash). When the agent is about to run
// `git commit`, runs the secure-by-default gate over all uncommitted changes.
// Exit 2 blocks the tool call and shows stderr to the agent.

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

function findSkill(root) {
  const candidates = [
    process.env.SBD_SKILL_DIR,
    path.join(root, '.claude', 'skills', 'secure-by-default'),
    path.join(root, '.agents', 'skills', 'secure-by-default'),
    path.join(root, 'skills', 'secure-by-default'),
    path.join(os.homedir(), '.claude', 'skills', 'secure-by-default'),
  ];
  return candidates.find((d) => d && fs.existsSync(path.join(d, 'sbd-gate.cjs')));
}

// Matches `git commit`, `git -C x commit`, `git add . && git commit -m ...`.
const COMMIT_RE = /(^|[;&|(\s])git(\s+(-C\s+\S+|-c\s+\S+|--[\w-]+(=\S+)?))*\s+commit\b/;

let input;
try {
  input = JSON.parse(fs.readFileSync(0, 'utf8'));
} catch {
  process.exit(0); // not a tool call we understand
}
const command = (input && input.tool_input && input.tool_input.command) || '';
if (!COMMIT_RE.test(command)) process.exit(0);

const cwd = input.cwd || process.env.CLAUDE_PROJECT_DIR || process.cwd();
const root = process.env.CLAUDE_PROJECT_DIR || cwd;
const skill = findSkill(root);
if (!skill) {
  process.stderr.write('secure-by-default: skill not found, so the commit cannot be checked. Install it or set SBD_SKILL_DIR.\n');
  process.exit(2);
}

const r = spawnSync(process.execPath, [path.join(skill, 'sbd-gate.cjs'), 'agent'], { cwd, encoding: 'utf8' });
if (r.status === 0) process.exit(0);
process.stderr.write(
  `${r.stdout || ''}${r.stderr || ''}\n` +
    'secure-by-default: commit blocked. Follow SKILL.md step 5 (run the audit if installed) ' +
    'and step 6 (update and validate secure-change.json), then commit again.\n',
);
process.exit(2);
