#!/usr/bin/env node
'use strict';
// Lints the topic rule files against the rule format in INPUT-AND-INJECTION.md.
//
//   node validate-rules.cjs [--skill-dir <dir>] [--coverage] [--allow-missing]
//
// Checks: heading and table format, required sections, prefixes, unique IDs,
// every ASVS ID exists in asvs-5.0-index.json, Level 3 citations are marked
// "(L3)", and every CWE in the 2025 CWE Top 25 is covered by at least one rule.
// --coverage also lists Level 1-2 code requirements that no rule cites.

const path = require('node:path');
const fs = require('node:fs');
const lib = require('./sbd-lib.cjs');

function lintRules({ skillDir = lib.SKILL_DIR, allowMissing = false } = {}) {
  const errors = [];
  const warnings = [];
  const { rules, errors: parseErrors, missing } = lib.loadRules(skillDir);
  errors.push(...parseErrors);
  for (const f of missing) {
    (allowMissing ? warnings : errors).push(`topic file ${f} is missing`);
  }
  const index = lib.readJson(path.join(skillDir, 'asvs-5.0-index.json'));
  const asvs = index.requirements;

  for (const r of rules.values()) {
    for (const id of r.asvs) {
      if (!(id in asvs)) {
        errors.push(`${r.file}:${r.line}: ${r.id} cites ASVS ${id}, which is not in ASVS 5.0`);
      } else if (asvs[id] === 3 && !r.asvsL3.includes(id)) {
        errors.push(`${r.file}:${r.line}: ${r.id} cites Level 3 requirement ${id} without marking it "(L3)"`);
      } else if (asvs[id] !== 3 && r.asvsL3.includes(id)) {
        errors.push(`${r.file}:${r.line}: ${r.id} marks ${id} as "(L3)" but it is Level ${asvs[id]}`);
      }
    }
  }

  const coveredCwes = new Set();
  for (const r of rules.values()) r.cwe.forEach((c) => coveredCwes.add(c));
  if (missing.length === 0) {
    for (const cwe of lib.CWE_TOP25_2025) {
      if (!coveredCwes.has(cwe)) errors.push(`CWE-${cwe} (2025 CWE Top 25) is not covered by any rule`);
    }
  }

  const cited = new Set();
  for (const r of rules.values()) r.asvs.forEach((a) => cited.add(a));
  const uncited = Object.entries(asvs)
    .filter(([id, level]) => level <= 2 && !cited.has(id))
    .filter(([id]) => !index.documentation_sections.includes(id.split('.').slice(0, 2).join('.')))
    .map(([id, level]) => `${id} (L${level})`);

  return { errors, warnings, rules, uncited };
}

function main(argv) {
  const args = argv.slice(2);
  const opt = (name) => {
    const i = args.indexOf(name);
    return i === -1 ? undefined : args[i + 1];
  };
  const skillDir = opt('--skill-dir') || lib.SKILL_DIR;
  if (!fs.existsSync(skillDir)) {
    console.error(`error: skill directory ${skillDir} not found`);
    return 1;
  }
  const result = lintRules({ skillDir, allowMissing: args.includes('--allow-missing') });
  if (args.includes('--coverage')) {
    console.log(`${result.rules.size} rules.`);
    if (result.uncited.length) {
      console.log(`Level 1-2 code requirements not cited by any rule (${result.uncited.length}):`);
      for (const u of result.uncited) console.log(`  ${u}`);
    } else {
      console.log('Every Level 1-2 code requirement is cited by at least one rule.');
    }
  }
  return lib.report(result, 'rules');
}

if (require.main === module) process.exitCode = main(process.argv);

module.exports = { lintRules, main };
