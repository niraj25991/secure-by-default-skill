#!/usr/bin/env node
'use strict';
// Stack profile validator and fingerprint tool.
//
//   node validate-stack.cjs --fingerprint <repo-root>
//       Print the repo's current fingerprint.
//   node validate-stack.cjs <stack.json> [--root <repo-root>]
//       Validate the profile. With --root, also check it is fresh.
//
// Exit codes: 0 valid (and fresh, with --root), 1 invalid, 2 valid but stale.
// Reads file contents only to hash them; never follows symlinks, never reads
// .env files or anything under the excluded directories.

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const lib = require('./sbd-lib.cjs');

const SCHEMA = lib.readJson(path.join(__dirname, 'stack.schema.json'));

const EXCLUDED_DIRS = new Set([
  'node_modules', 'vendor', '.venv', 'venv', 'dist', 'build', 'target', 'bin', 'obj', '.git',
  '.secure-by-default', '.hg', '.svn', '__pycache__', '.tox', '.gradle', '.terraform',
]);

const EXACT_NAMES = new Set([
  'package.json', 'package-lock.json', 'yarn.lock', 'pnpm-lock.yaml', 'bun.lockb',
  'pom.xml', 'build.gradle', 'build.gradle.kts', 'gradle.lockfile',
  'pyproject.toml', 'setup.py', 'setup.cfg', 'Pipfile', 'Pipfile.lock', 'poetry.lock', 'uv.lock',
  'Directory.Packages.props', 'packages.lock.json',
  'go.mod', 'go.sum', 'Cargo.toml', 'Cargo.lock', 'Gemfile', 'Gemfile.lock',
  'composer.json', 'composer.lock', 'Chart.yaml', 'serverless.yml', '.terraform.lock.hcl',
  'settings.py', 'web.config', 'angular.json', 'tsconfig.json',
]);

const NAME_GLOBS = [
  'requirements*.txt', '*.csproj', '*.fsproj', '*.tf', 'Dockerfile*',
  'docker-compose*.yml', 'docker-compose*.yaml',
  'application*.yml', 'application*.yaml', 'application*.properties', 'appsettings*.json',
  'next.config.*', 'nuxt.config.*', 'vite.config.*', 'svelte.config.*',
];

const PATH_GLOBS = [
  '**/settings/*.py', '**/config/initializers/*.rb', '**/config/application.rb',
  '**/config/packages/security.yaml',
];

function isSecretLike(name) {
  return /^\.env(\..*)?$/.test(name) || /\.(pem|key|p12|pfx|jks|keystore)$/i.test(name);
}

function isFingerprintInput(rel, name) {
  if (isSecretLike(name)) return false;
  if (EXACT_NAMES.has(name)) return true;
  if (NAME_GLOBS.some((g) => lib.matchGlob(g, name))) return true;
  return PATH_GLOBS.some((g) => lib.matchGlob(g, rel));
}

function listFingerprintInputs(root) {
  const out = [];
  const stack = [''];
  while (stack.length) {
    const relDir = stack.pop();
    let entries;
    try {
      entries = fs.readdirSync(path.join(root, relDir), { withFileTypes: true });
    } catch {
      continue;
    }
    for (const ent of entries) {
      const rel = relDir ? `${relDir}/${ent.name}` : ent.name;
      if (ent.isSymbolicLink()) continue;
      if (ent.isDirectory()) {
        if (!EXCLUDED_DIRS.has(ent.name)) stack.push(rel);
      } else if (ent.isFile() && isFingerprintInput(rel, ent.name)) {
        out.push(rel);
      }
    }
  }
  return out.sort();
}

function computeFingerprint(root) {
  const files = listFingerprintInputs(root);
  const h = crypto.createHash('sha256');
  for (const rel of files) {
    h.update(rel);
    h.update('\0');
    h.update(lib.sha256(fs.readFileSync(path.join(root, rel))));
    h.update('\n');
  }
  return { fingerprint: `sha256:${h.digest('hex')}`, files };
}

function checkStack(stack) {
  const errors = [];
  const warnings = [];
  if (!lib.isPlainObject(stack)) return { errors: ['stack profile must be a JSON object'], warnings };
  const schemaErrors = lib.checkSchema(SCHEMA, stack);
  errors.push(...lib.formatSchemaErrors(schemaErrors));
  if (schemaErrors.length) return { errors, warnings };

  const seen = new Set();
  stack.units.forEach((u, i) => {
    const at = `units[${i}] (${u.path})`;
    if (seen.has(u.path)) errors.push(`${at}: duplicate unit path`);
    seen.add(u.path);
    for (const [name, s] of Object.entries(u.slots)) {
      const sat = `${at}.slots.${name}`;
      const empty = s.value === null || (Array.isArray(s.value) && s.value.length === 0) || s.value === '';
      if (s.status === 'found') {
        if (empty) errors.push(`${sat}: status found needs a value`);
        if (!s.source) errors.push(`${sat}: status found needs a source`);
        if (s.confidence === 'none') errors.push(`${sat}: status found cannot have confidence none`);
      } else if (s.status === 'absent') {
        if (!empty) errors.push(`${sat}: status absent must have an empty value`);
        if (s.confidence === 'none') errors.push(`${sat}: status absent means it was checked; confidence cannot be none`);
      } else if (s.status === 'unknown') {
        if (!empty) errors.push(`${sat}: status unknown must have an empty value`);
        if (s.confidence !== 'none') errors.push(`${sat}: status unknown needs confidence none`);
      }
      if ('auto_escape' in s && name !== 'templating') errors.push(`${sat}: auto_escape is only for the templating slot`);
    }
    const t = u.slots.templating;
    if (t.status === 'found' && (t.auto_escape === undefined || t.auto_escape === null)) {
      warnings.push(`${at}: templating found but auto_escape not determined; rules that depend on it will be unmapped`);
    }
  });
  return { errors, warnings };
}

function main(argv) {
  const args = argv.slice(2);
  const opt = (name) => {
    const i = args.indexOf(name);
    return i === -1 ? undefined : args[i + 1];
  };
  if (args.includes('--fingerprint')) {
    const root = opt('--fingerprint');
    if (!root || !fs.existsSync(root)) {
      console.error('usage: node validate-stack.cjs --fingerprint <repo-root>');
      return 1;
    }
    const { fingerprint, files } = computeFingerprint(root);
    console.log(fingerprint);
    if (args.includes('--list')) for (const f of files) console.log(`  ${f}`);
    return 0;
  }
  const file = args.find((a, i) => !a.startsWith('--') && !(i > 0 && args[i - 1] === '--root'));
  if (!file) {
    console.error('usage: node validate-stack.cjs <stack.json> [--root <repo-root>] | --fingerprint <repo-root> [--list]');
    return 1;
  }
  let stack;
  try {
    stack = JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch (e) {
    console.error(`error: cannot read ${file}: ${e.code || e.message}`);
    return 1;
  }
  const result = checkStack(stack);
  const code = lib.report(result, `stack profile ${file}`);
  if (code !== 0) return code;
  const root = opt('--root');
  if (root) {
    const { fingerprint } = computeFingerprint(root);
    if (fingerprint !== stack.fingerprint) {
      console.log(`stale: profile fingerprint ${stack.fingerprint} != current ${fingerprint}; rebuild the profile`);
      return 2;
    }
    console.log('fresh: fingerprint matches');
  }
  return 0;
}

if (require.main === module) process.exitCode = main(process.argv);

module.exports = { checkStack, computeFingerprint, listFingerprintInputs, isFingerprintInput, main };
