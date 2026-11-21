'use strict';
// Shared, dependency-free helpers for the secure-by-default validators.
// Node.js built-ins only. Nothing here touches the network.

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

const SKILL_DIR = __dirname;

// ---------------------------------------------------------------------------
// Topic files, rule-ID prefixes and classification keys
// ---------------------------------------------------------------------------

const TOPICS = [
  { key: 'input-and-injection', file: 'INPUT-AND-INJECTION.md', prefix: 'INJ' },
  { key: 'authn-and-authz', file: 'AUTHN-AND-AUTHZ.md', prefix: 'AUTH' },
  { key: 'secrets-and-crypto', file: 'SECRETS-AND-CRYPTO.md', prefix: 'SEC' },
  { key: 'data-protection', file: 'DATA-PROTECTION.md', prefix: 'DATA' },
  { key: 'api-and-web', file: 'API-AND-WEB.md', prefix: 'API' },
  { key: 'client-side', file: 'CLIENT-SIDE.md', prefix: 'CS' },
  { key: 'dependencies-and-supply-chain', file: 'DEPENDENCIES-AND-SUPPLY-CHAIN.md', prefix: 'DEP' },
  { key: 'ai-and-llm', file: 'AI-AND-LLM.md', prefix: 'LLM' },
  { key: 'iac-and-cloud', file: 'IAC-AND-CLOUD.md', prefix: 'IAC' },
  { key: 'logging-and-errors', file: 'LOGGING-AND-ERRORS.md', prefix: 'LOG' },
];

const STACK_SLOTS = [
  'languages', 'web_framework', 'data_access', 'authn', 'authz', 'templating',
  'validation', 'http_client', 'secrets_source', 'crypto', 'serialization',
  'logging', 'llm', 'iac', 'test_paths',
];

const RULE_ID_RE = /^[A-Z]{2,6}-\d{3}$/;

// CWE Top 25 Most Dangerous Software Weaknesses, 2025 edition (cwe.mitre.org).
const CWE_TOP25_2025 = [
  79, 89, 352, 862, 787, 22, 416, 125, 78, 94, 120, 434, 476, 121, 502,
  122, 863, 20, 284, 200, 306, 918, 77, 639, 770,
];

// ---------------------------------------------------------------------------
// Small utilities
// ---------------------------------------------------------------------------

function readJson(file) {
  return JSON.parse(fs.readFileSync(file, 'utf8'));
}

function isPlainObject(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

function toPosix(p) {
  return p.split(path.sep).join('/');
}

// A repo-relative path: no leading slash, no drive letter, no '..' segment.
function isSafeRelPath(p) {
  if (typeof p !== 'string' || p.length === 0) return false;
  if (p.startsWith('/') || p.startsWith('\\') || /^[A-Za-z]:/.test(p)) return false;
  return !p.split(/[\\/]/).includes('..');
}

function isValidDate(s) {
  if (typeof s !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(s)) return false;
  const d = new Date(s + 'T00:00:00Z');
  return !Number.isNaN(d.getTime()) && d.toISOString().slice(0, 10) === s;
}

function isValidDateTime(s) {
  if (typeof s !== 'string') return false;
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$/.test(s)) return false;
  return !Number.isNaN(new Date(s).getTime());
}

// ---------------------------------------------------------------------------
// Glob matching: '**' crosses directories, '*' and '?' do not.
// ---------------------------------------------------------------------------

const globCache = new Map();

function globToRegExp(glob) {
  if (globCache.has(glob)) return globCache.get(glob);
  let re = '';
  for (let i = 0; i < glob.length; i++) {
    const c = glob[i];
    if (c === '*') {
      if (glob[i + 1] === '*') {
        const atSegmentStart = i === 0 || glob[i - 1] === '/';
        const followedBySlash = glob[i + 2] === '/';
        if (atSegmentStart && followedBySlash) {
          re += '(?:.*/)?';
          i += 2;
        } else {
          re += '.*';
          i += 1;
        }
      } else {
        re += '[^/]*';
      }
    } else if (c === '?') {
      re += '[^/]';
    } else if ('\\^$+.()|{}[]'.includes(c)) {
      re += '\\' + c;
    } else {
      re += c;
    }
  }
  const compiled = new RegExp('^' + re + '$');
  globCache.set(glob, compiled);
  return compiled;
}

function matchGlob(glob, relPath) {
  return globToRegExp(glob).test(toPosix(relPath));
}

function matchAny(globs, relPath) {
  return (globs || []).some((g) => matchGlob(g, relPath));
}

// ---------------------------------------------------------------------------
// JSON Schema subset checker.
// Supports: type, enum, const, pattern, minLength, maxLength, minimum, maximum,
// minItems, uniqueItems, items, properties, required, additionalProperties,
// propertyNames, minProperties, format (date, date-time), $ref to #/$defs/*.
// ---------------------------------------------------------------------------

function typeOf(v) {
  if (v === null) return 'null';
  if (Array.isArray(v)) return 'array';
  if (typeof v === 'number') return Number.isInteger(v) ? 'integer' : 'number';
  return typeof v;
}

function typeMatches(expected, v) {
  const actual = typeOf(v);
  if (expected === 'number') return actual === 'number' || actual === 'integer';
  return expected === actual;
}

function checkSchema(schema, value, root = schema, at = '$', errors = []) {
  if (schema.$ref) {
    const m = /^#\/\$defs\/(.+)$/.exec(schema.$ref);
    if (!m || !root.$defs || !root.$defs[m[1]]) {
      errors.push({ path: at, message: `unresolvable $ref ${schema.$ref}` });
      return errors;
    }
    return checkSchema(root.$defs[m[1]], value, root, at, errors);
  }
  if (schema.type !== undefined) {
    const types = Array.isArray(schema.type) ? schema.type : [schema.type];
    if (!types.some((t) => typeMatches(t, value))) {
      errors.push({ path: at, message: `expected ${types.join(' or ')}, got ${typeOf(value)}` });
      return errors;
    }
  }
  if (schema.const !== undefined && value !== schema.const) {
    errors.push({ path: at, message: `must equal ${JSON.stringify(schema.const)}` });
  }
  if (schema.enum && !schema.enum.includes(value)) {
    errors.push({ path: at, message: `must be one of ${schema.enum.map((e) => JSON.stringify(e)).join(', ')}` });
  }
  if (typeof value === 'string') {
    if (schema.minLength !== undefined && value.length < schema.minLength) {
      errors.push({ path: at, message: `must be at least ${schema.minLength} character(s)` });
    }
    if (schema.maxLength !== undefined && value.length > schema.maxLength) {
      errors.push({ path: at, message: `must be at most ${schema.maxLength} characters` });
    }
    if (schema.pattern && !new RegExp(schema.pattern).test(value)) {
      errors.push({ path: at, message: `does not match pattern ${schema.pattern}` });
    }
    if (schema.format === 'date' && !isValidDate(value)) {
      errors.push({ path: at, message: 'must be a date (YYYY-MM-DD)' });
    }
    if (schema.format === 'date-time' && !isValidDateTime(value)) {
      errors.push({ path: at, message: 'must be an RFC 3339 date-time' });
    }
  }
  if (typeof value === 'number') {
    if (schema.minimum !== undefined && value < schema.minimum) {
      errors.push({ path: at, message: `must be >= ${schema.minimum}` });
    }
    if (schema.maximum !== undefined && value > schema.maximum) {
      errors.push({ path: at, message: `must be <= ${schema.maximum}` });
    }
  }
  if (Array.isArray(value)) {
    if (schema.minItems !== undefined && value.length < schema.minItems) {
      errors.push({ path: at, message: `must have at least ${schema.minItems} item(s)` });
    }
    if (schema.uniqueItems) {
      const seen = new Set();
      value.forEach((item, i) => {
        const k = JSON.stringify(item);
        if (seen.has(k)) errors.push({ path: `${at}[${i}]`, message: 'duplicate item' });
        seen.add(k);
      });
    }
    if (schema.items) {
      value.forEach((item, i) => checkSchema(schema.items, item, root, `${at}[${i}]`, errors));
    }
  }
  if (isPlainObject(value)) {
    const props = schema.properties || {};
    for (const key of schema.required || []) {
      if (!(key in value)) errors.push({ path: at, message: `missing required property "${key}"` });
    }
    if (schema.minProperties !== undefined && Object.keys(value).length < schema.minProperties) {
      errors.push({ path: at, message: `must have at least ${schema.minProperties} propert(ies)` });
    }
    for (const [key, v] of Object.entries(value)) {
      const childPath = `${at}.${key}`;
      if (schema.propertyNames) {
        checkSchema(schema.propertyNames, key, root, `${at}{${key}}`, errors);
      }
      if (key in props) {
        checkSchema(props[key], v, root, childPath, errors);
      } else if (schema.additionalProperties === false) {
        errors.push({ path: childPath, message: 'unknown property' });
      } else if (isPlainObject(schema.additionalProperties)) {
        checkSchema(schema.additionalProperties, v, root, childPath, errors);
      }
    }
  }
  return errors;
}

// ---------------------------------------------------------------------------
// YAML subset parser.
// Supports block mappings, block sequences, plain/quoted scalars, flow
// sequences of scalars, empty flow collections, block scalars (| and >),
// comments and a single leading '---'. Rejects anchors, aliases, tags,
// duplicate keys and tabs so policy files stay simple and unambiguous.
// ---------------------------------------------------------------------------

class YamlError extends Error {
  constructor(message, line) {
    super(line ? `line ${line}: ${message}` : message);
    this.line = line;
  }
}

function stripComment(text) {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (c === "'" && !inDouble) inSingle = !inSingle;
    else if (c === '"' && !inSingle && text[i - 1] !== '\\') inDouble = !inDouble;
    else if (c === '#' && !inSingle && !inDouble && (i === 0 || /\s/.test(text[i - 1]))) {
      return text.slice(0, i);
    }
  }
  return text;
}

function parseYaml(source) {
  const rawLines = source.replace(/\r\n?/g, '\n').split('\n');
  const lines = [];
  let sawContent = false;
  rawLines.forEach((raw, idx) => {
    const lineNo = idx + 1;
    if (/^\t/.test(raw) || /^ *\t/.test(raw)) throw new YamlError('tabs are not allowed for indentation', lineNo);
    if (!sawContent && raw.trim() === '---') return;
    if (raw.trim() === '---' || raw.trim() === '...') throw new YamlError('multiple documents are not supported', lineNo);
    lines.push({ raw, lineNo });
    if (raw.trim() && !raw.trim().startsWith('#')) sawContent = true;
  });

  let pos = 0;

  function indentOf(raw) {
    return raw.length - raw.trimStart().length;
  }

  function isBlank(l) {
    const t = stripComment(l.raw).trim();
    return t === '';
  }

  function skipBlank() {
    while (pos < lines.length && isBlank(lines[pos])) pos++;
  }

  function parseScalar(text, lineNo) {
    const t = text.trim();
    if (t === '') return null;
    if (/^[&*!]/.test(t)) throw new YamlError('anchors, aliases and tags are not supported', lineNo);
    if (t.startsWith('"')) {
      if (!t.endsWith('"') || t.length < 2) throw new YamlError('unterminated double-quoted string', lineNo);
      try {
        return JSON.parse(t);
      } catch {
        throw new YamlError('invalid double-quoted string', lineNo);
      }
    }
    if (t.startsWith("'")) {
      if (!t.endsWith("'") || t.length < 2) throw new YamlError('unterminated single-quoted string', lineNo);
      return t.slice(1, -1).replace(/''/g, "'");
    }
    if (t === '[]') return [];
    if (t === '{}') return {};
    if (t.startsWith('[')) {
      if (!t.endsWith(']')) throw new YamlError('unterminated flow sequence', lineNo);
      return splitFlow(t.slice(1, -1), lineNo).map((part) => parseScalar(part, lineNo));
    }
    if (t.startsWith('{')) throw new YamlError('flow mappings are not supported; use block style', lineNo);
    if (t.startsWith('|') || t.startsWith('>')) return { __block: t[0], chomp: t.slice(1) };
    if (t === 'null' || t === '~' || t === 'Null' || t === 'NULL') return null;
    if (t === 'true' || t === 'True' || t === 'TRUE') return true;
    if (t === 'false' || t === 'False' || t === 'FALSE') return false;
    if (/^-?(0|[1-9]\d*)$/.test(t)) return Number(t);
    if (/^-?(0|[1-9]\d*)\.\d+$/.test(t)) return Number(t);
    return t;
  }

  function splitFlow(inner, lineNo) {
    const parts = [];
    let cur = '';
    let q = null;
    for (const c of inner) {
      if (q) {
        cur += c;
        if (c === q) q = null;
      } else if (c === '"' || c === "'") {
        q = c;
        cur += c;
      } else if (c === '[' || c === '{') {
        throw new YamlError('nested flow collections are not supported', lineNo);
      } else if (c === ',') {
        parts.push(cur);
        cur = '';
      } else {
        cur += c;
      }
    }
    if (q) throw new YamlError('unterminated quote in flow sequence', lineNo);
    if (cur.trim() !== '' || parts.length) parts.push(cur);
    return parts.filter((p, i) => !(i === parts.length - 1 && p.trim() === ''));
  }

  function readBlockScalar(style, chomp, parentIndent) {
    const collected = [];
    let blockIndent = null;
    while (pos < lines.length) {
      const { raw } = lines[pos];
      if (raw.trim() === '') {
        collected.push('');
        pos++;
        continue;
      }
      const ind = indentOf(raw);
      if (ind <= parentIndent) break;
      if (blockIndent === null) blockIndent = ind;
      if (ind < blockIndent) break;
      collected.push(raw.slice(blockIndent));
      pos++;
    }
    while (collected.length && collected[collected.length - 1] === '') collected.pop();
    let text;
    if (style === '|') {
      text = collected.join('\n');
    } else {
      text = collected.reduce((acc, l, i) => {
        if (i === 0) return l;
        if (l === '') return acc + '\n';
        return acc.endsWith('\n') ? acc + l : acc + ' ' + l;
      }, '');
    }
    return chomp === '-' ? text : text + '\n';
  }

  function resolveValue(scalar, parentIndent) {
    if (scalar && typeof scalar === 'object' && scalar.__block) {
      return readBlockScalar(scalar.__block, scalar.chomp, parentIndent);
    }
    return scalar;
  }

  function splitKey(text, lineNo) {
    // Returns [key, rest] for "key: rest" or "key:" ; null if not a mapping entry.
    let key;
    let rest;
    if (text.startsWith('"') || text.startsWith("'")) {
      const q = text[0];
      let end = 1;
      while (end < text.length && !(text[end] === q && text[end - 1] !== '\\')) end++;
      if (end >= text.length) throw new YamlError('unterminated quoted key', lineNo);
      key = parseScalar(text.slice(0, end + 1), lineNo);
      rest = text.slice(end + 1);
      if (!/^\s*:(\s|$)/.test(rest)) return null;
      rest = rest.replace(/^\s*:/, '');
    } else {
      const m = /^([^:#]*?[^\s:])\s*:(\s+|$)(.*)$/.exec(text);
      if (!m) return null;
      key = m[1];
      rest = m[3];
    }
    return [String(key), rest];
  }

  function parseBlock(indent) {
    skipBlank();
    if (pos >= lines.length) return null;
    const first = lines[pos];
    const content = stripComment(first.raw).trim();
    if (content === '-' || content.startsWith('- ')) return parseSequence(indentOf(first.raw));
    return parseMapping(indentOf(first.raw), indent);
  }

  function parseMapping(indent) {
    const obj = {};
    while (true) {
      skipBlank();
      if (pos >= lines.length) break;
      const { raw, lineNo } = lines[pos];
      const ind = indentOf(raw);
      if (ind < indent) break;
      if (ind > indent) throw new YamlError('unexpected indentation', lineNo);
      const content = stripComment(raw).trim();
      if (content === '-' || content.startsWith('- ')) break;
      const kv = splitKey(content, lineNo);
      if (!kv) throw new YamlError(`expected "key: value", got "${content}"`, lineNo);
      const [key, rest] = kv;
      if (Object.prototype.hasOwnProperty.call(obj, key)) throw new YamlError(`duplicate key "${key}"`, lineNo);
      if (key === '__proto__' || key === 'constructor' || key === 'prototype') {
        throw new YamlError(`reserved key "${key}"`, lineNo);
      }
      pos++;
      if (rest.trim() === '') {
        skipBlank();
        if (pos < lines.length && indentOf(lines[pos].raw) > indent) {
          obj[key] = parseBlock(indentOf(lines[pos].raw));
        } else if (
          pos < lines.length &&
          indentOf(lines[pos].raw) === indent &&
          /^-(\s|$)/.test(stripComment(lines[pos].raw).trim())
        ) {
          obj[key] = parseSequence(indent);
        } else {
          obj[key] = null;
        }
      } else {
        obj[key] = resolveValue(parseScalar(rest, lineNo), indent);
      }
    }
    return obj;
  }

  function parseSequence(indent) {
    const arr = [];
    while (true) {
      skipBlank();
      if (pos >= lines.length) break;
      const { raw, lineNo } = lines[pos];
      const ind = indentOf(raw);
      if (ind < indent) break;
      if (ind > indent) throw new YamlError('unexpected indentation in sequence', lineNo);
      const content = stripComment(raw).trim();
      if (!(content === '-' || content.startsWith('- '))) break;
      const afterDash = stripComment(raw).slice(ind + 1);
      const itemText = afterDash.trim();
      const itemIndent = ind + 1 + (afterDash.length - afterDash.trimStart().length);
      if (itemText.trim() === '') {
        pos++;
        skipBlank();
        if (pos < lines.length && indentOf(lines[pos].raw) > ind) {
          arr.push(parseBlock(indentOf(lines[pos].raw)));
        } else {
          arr.push(null);
        }
        continue;
      }
      const kv = itemText.startsWith('[') ? null : splitKey(itemText, lineNo);
      if (kv) {
        // Inline mapping start: rewrite this line as the first key at itemIndent.
        lines[pos] = { raw: ' '.repeat(itemIndent) + itemText, lineNo };
        arr.push(parseMapping(itemIndent));
      } else {
        pos++;
        arr.push(resolveValue(parseScalar(itemText, lineNo), itemIndent - 1));
      }
    }
    return arr;
  }

  skipBlank();
  if (pos >= lines.length) return null;
  const result = parseBlock(0);
  skipBlank();
  if (pos < lines.length) throw new YamlError('unexpected content', lines[pos].lineNo);
  return result;
}

// ---------------------------------------------------------------------------
// Rule files: parse "### ID Title" headings and their metadata table.
// ---------------------------------------------------------------------------

const RULE_SECTIONS = [
  '**Invariant**',
  '**Applies when**',
  '**Compliant**',
  '**Non-compliant**',
  '**Not sufficient:**',
  '**Evidence:**',
];

function splitRow(line) {
  return line
    .trim()
    .replace(/^\|/, '')
    .replace(/\|$/, '')
    .split('|')
    .map((c) => c.trim());
}

function parseTopicFile(text, topic) {
  const rules = [];
  const errors = [];
  const lines = text.split('\n');
  const headingIdx = [];
  lines.forEach((l, i) => {
    if (/^### /.test(l)) headingIdx.push(i);
  });
  headingIdx.forEach((start, n) => {
    const end = n + 1 < headingIdx.length ? headingIdx[n + 1] : lines.length;
    const heading = lines[start].slice(4).trim();
    const m = /^([A-Z]{2,6}-\d{3})\s+(.+)$/.exec(heading);
    if (!m) {
      errors.push(`${topic.file}:${start + 1}: heading "${heading}" is not "<ID> <title>"`);
      return;
    }
    const [, id, title] = m;
    const body = lines.slice(start + 1, end);
    const rule = { id, title, topic: topic.key, file: topic.file, line: start + 1, asvs: [], asvsL3: [], cwe: [], waivable: null, slots: [] };
    if (!id.startsWith(topic.prefix + '-')) {
      errors.push(`${topic.file}:${start + 1}: ${id} must use prefix ${topic.prefix}-`);
    }
    const headerAt = body.findIndex((l) => /^\|\s*ASVS\s*\|/.test(l));
    if (headerAt === -1 || !body[headerAt + 2] || !/^\|/.test(body[headerAt + 2])) {
      errors.push(`${topic.file}:${start + 1}: ${id} is missing its | ASVS | CWE | Waivable by default | Stack slots | table`);
    } else {
      const header = splitRow(body[headerAt]);
      const row = splitRow(body[headerAt + 2]);
      const expected = ['ASVS', 'CWE', 'Waivable by default', 'Stack slots'];
      if (header.join('|') !== expected.join('|')) {
        errors.push(`${topic.file}:${start + 1}: ${id} table header must be ${expected.join(' | ')}`);
      } else {
        const [asvsCell, cweCell, waivCell, slotCell] = row;
        // ASVS IDs; an ID followed by "(L3)" is recorded as an L3 citation.
        const asvsRe = /(\d+\.\d+\.\d+)(\s*\(L3\))?/g;
        let am;
        while ((am = asvsRe.exec(asvsCell))) {
          rule.asvs.push(am[1]);
          if (am[2]) rule.asvsL3.push(am[1]);
        }
        rule.cwe = (cweCell.match(/CWE-\d+/g) || []).map((c) => Number(c.slice(4)));
        const w = waivCell.replace(/\*/g, '').trim().toLowerCase();
        if (w === 'yes') rule.waivable = true;
        else if (w === 'no') rule.waivable = false;
        else errors.push(`${topic.file}:${start + 1}: ${id} waivable must be "yes" or "no"`);
        rule.slots = (slotCell.match(/`([a-z_]+)`/g) || []).map((s) => s.slice(1, -1));
        if (rule.asvs.length === 0) errors.push(`${topic.file}:${start + 1}: ${id} cites no ASVS requirement`);
        if (rule.cwe.length === 0) errors.push(`${topic.file}:${start + 1}: ${id} cites no CWE`);
        for (const s of rule.slots) {
          if (!STACK_SLOTS.includes(s)) errors.push(`${topic.file}:${start + 1}: ${id} names unknown stack slot "${s}"`);
        }
      }
    }
    const bodyText = body.join('\n');
    for (const section of RULE_SECTIONS) {
      if (!bodyText.includes(section)) errors.push(`${topic.file}:${start + 1}: ${id} is missing section ${section}`);
    }
    rules.push(rule);
  });
  return { rules, errors };
}

function loadRules(skillDir = SKILL_DIR) {
  const rules = new Map();
  const errors = [];
  const missing = [];
  for (const topic of TOPICS) {
    const file = path.join(skillDir, topic.file);
    if (!fs.existsSync(file)) {
      missing.push(topic.file);
      continue;
    }
    const parsed = parseTopicFile(fs.readFileSync(file, 'utf8'), topic);
    errors.push(...parsed.errors);
    for (const r of parsed.rules) {
      if (rules.has(r.id)) errors.push(`${topic.file}:${r.line}: duplicate rule ID ${r.id}`);
      rules.set(r.id, r);
    }
  }
  return { rules, errors, missing };
}

// ---------------------------------------------------------------------------
// Reporting helpers for CLIs
// ---------------------------------------------------------------------------

function report({ errors, warnings }, label) {
  for (const w of warnings) console.error(`warning: ${w}`);
  for (const e of errors) console.error(`error: ${e}`);
  if (errors.length === 0) {
    console.log(`${label}: OK${warnings.length ? ` (${warnings.length} warning(s))` : ''}`);
    return 0;
  }
  console.error(`${label}: ${errors.length} error(s)`);
  return 1;
}

function formatSchemaErrors(errs) {
  return errs.map((e) => `${e.path}: ${e.message}`);
}

function sha256(data) {
  return crypto.createHash('sha256').update(data).digest('hex');
}

module.exports = {
  SKILL_DIR,
  TOPICS,
  STACK_SLOTS,
  RULE_ID_RE,
  CWE_TOP25_2025,
  readJson,
  isPlainObject,
  isSafeRelPath,
  isValidDate,
  isValidDateTime,
  toPosix,
  globToRegExp,
  matchGlob,
  matchAny,
  checkSchema,
  parseYaml,
  YamlError,
  parseTopicFile,
  loadRules,
  report,
  formatSchemaErrors,
  sha256,
};
