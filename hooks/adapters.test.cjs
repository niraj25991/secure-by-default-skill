'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync, spawnSync } = require('node:child_process');

const SKILL_DIR = path.join(__dirname, '..', 'skills', 'secure-by-default');
const env = { ...process.env, SBD_SKILL_DIR: SKILL_DIR, CLAUDE_PROJECT_DIR: '' };

function hasGit() {
  try {
    execFileSync('git', ['--version'], { stdio: 'ignore' });
    return true;
  } catch {
    return false;
  }
}
const skip = !hasGit() && 'git is not installed';

function repoWithChange() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sbd-hooks-'));
  const g = (...args) => execFileSync('git', ['-c', 'user.email=test@example.invalid', '-c', 'user.name=test', '-c', 'commit.gpgsign=false', ...args], { cwd: dir });
  g('init', '-q', '-b', 'main');
  fs.writeFileSync(path.join(dir, 'README.md'), '# x\n');
  g('add', '.');
  g('commit', '-q', '-m', 'base');
  fs.mkdirSync(path.join(dir, 'src'));
  fs.writeFileSync(path.join(dir, 'src', 'a.js'), 'x\n');
  return dir;
}

const run = (script, input, extraEnv = {}) =>
  spawnSync(process.execPath, [path.join(__dirname, script)], {
    input: JSON.stringify(input),
    encoding: 'utf8',
    env: { ...env, ...extraEnv },
  });

test('claude-code session-start prints the instruction', () => {
  const r = run('claude-code/session-start.cjs', { cwd: os.tmpdir() });
  assert.equal(r.status, 0);
  assert.match(r.stdout, /load and follow the\nsecure-by-default skill/);
});

test('claude-code session-start says so when the skill is missing', () => {
  const r = run('claude-code/session-start.cjs', { cwd: os.tmpdir() }, { SBD_SKILL_DIR: '/nonexistent', HOME: os.tmpdir() });
  assert.match(r.stdout, /was not found/);
});

test('claude-code pre-commit ignores commands that are not commits', () => {
  for (const command of ['ls', 'git status', 'echo commit', 'git log --grep commit']) {
    const r = run('claude-code/pre-commit.cjs', { tool_input: { command }, cwd: os.tmpdir() });
    assert.equal(r.status, 0, command);
  }
});

test('claude-code pre-commit blocks a commit without a record', { skip }, () => {
  const dir = repoWithChange();
  for (const command of ['git commit -m x', 'git add . && git commit -m x', 'git -C . commit -m x']) {
    const r = run('claude-code/pre-commit.cjs', { tool_input: { command }, cwd: dir });
    assert.equal(r.status, 2, command);
    assert.match(r.stderr, /secure-change\.json is missing/);
  }
});

test('cursor before-shell allows non-commits and denies a commit without a record', { skip }, () => {
  let r = run('cursor/before-shell.cjs', { command: 'npm test', cwd: os.tmpdir() });
  assert.deepEqual(JSON.parse(r.stdout), { permission: 'allow' });
  const dir = repoWithChange();
  r = run('cursor/before-shell.cjs', { command: 'git commit -m x', cwd: dir });
  const out = JSON.parse(r.stdout);
  assert.equal(out.permission, 'deny');
  assert.match(out.agentMessage, /secure-change\.json is missing/);
});

test('git pre-commit hook blocks a commit without a record', { skip }, () => {
  const dir = repoWithChange();
  execFileSync('git', ['add', '.'], { cwd: dir });
  const r = spawnSync('sh', [path.join(__dirname, 'git', 'pre-commit')], { cwd: dir, encoding: 'utf8', env });
  assert.equal(r.status, 1);
  assert.match(r.stderr, /secure-change\.json is missing/);
});
