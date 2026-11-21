'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const lib = require('./sbd-lib.cjs');

test('parseYaml: mappings, sequences, scalars and comments', () => {
  const doc = lib.parseYaml(`---
# leading comment
name: "Example"   # trailing comment
count: 2
ratio: 0.5
on: true
off: false
nothing: ~
empty_list: []
empty_map: {}
list:
- a
- 'it''s'
- "hash # inside quotes"
flow: [x, "y z", 3]
nested:
  items:
    - id: one
      tags: [a, b]
    -   id: two
        value: null
`);
  assert.deepEqual(doc, {
    name: 'Example',
    count: 2,
    ratio: 0.5,
    on: true,
    off: false,
    nothing: null,
    empty_list: [],
    empty_map: {},
    list: ['a', "it's", 'hash # inside quotes'],
    flow: ['x', 'y z', 3],
    nested: { items: [{ id: 'one', tags: ['a', 'b'] }, { id: 'two', value: null }] },
  });
});

test('parseYaml: dates and versions stay strings', () => {
  const doc = lib.parseYaml('expires: 2027-03-31\nversion: 2026.11.1\n');
  assert.equal(doc.expires, '2027-03-31');
  assert.equal(doc.version, '2026.11.1');
});

test('parseYaml: block scalars', () => {
  const doc = lib.parseYaml('lit: |\n  line one\n  line two\nfold: >-\n  a\n  b\nafter: 1\n');
  assert.equal(doc.lit, 'line one\nline two\n');
  assert.equal(doc.fold, 'a b');
  assert.equal(doc.after, 1);
});

test('parseYaml: sequence directly under a key at the same indent', () => {
  assert.deepEqual(lib.parseYaml('a:\n- 1\n- 2\nb: x\n'), { a: [1, 2], b: 'x' });
});

test('parseYaml: rejects unsafe or ambiguous input', () => {
  const bad = {
    'a: &anchor 1': /anchors/,
    'a: *alias': /anchors/,
    'a: !!python/object 1': /tags/,
    'a: 1\na: 2': /duplicate key/,
    'a:\n\tb: 1': /tabs/,
    'a: {b: 1}': /flow mappings/,
    '__proto__: 1': /reserved key/,
    'a: 1\n  b: 2': /indentation/,
    'a: "unterminated': /unterminated/,
    'a: 1\n---\nb: 2': /multiple documents/,
  };
  for (const [src, re] of Object.entries(bad)) {
    assert.throws(() => lib.parseYaml(src), re, src);
  }
});

test('parseYaml: empty document is null', () => {
  assert.equal(lib.parseYaml('# only a comment\n'), null);
});

test('matchGlob', () => {
  assert.ok(lib.matchGlob('test/**', 'test/a/b.js'));
  assert.ok(lib.matchGlob('**/x.js', 'x.js'));
  assert.ok(lib.matchGlob('**/x.js', 'a/b/x.js'));
  assert.ok(lib.matchGlob('src/*.js', 'src/a.js'));
  assert.ok(!lib.matchGlob('src/*.js', 'src/a/b.js'));
  assert.ok(lib.matchGlob('**/*.test.*', 'pkg/a.test.ts'));
  assert.ok(lib.matchGlob('file?.txt', 'file1.txt'));
  assert.ok(!lib.matchGlob('file?.txt', 'file10.txt'));
  assert.ok(!lib.matchGlob('a.b', 'aXb'), 'dots are literal');
  assert.ok(lib.matchAny(['docs/**', '*.md'], 'README.md'));
});

test('isSafeRelPath', () => {
  assert.ok(lib.isSafeRelPath('src/a.js'));
  assert.ok(!lib.isSafeRelPath('/etc/passwd'));
  assert.ok(!lib.isSafeRelPath('../x'));
  assert.ok(!lib.isSafeRelPath('a/../../x'));
  assert.ok(!lib.isSafeRelPath('C:/x'));
  assert.ok(!lib.isSafeRelPath(''));
});

test('isValidDate and isValidDateTime', () => {
  assert.ok(lib.isValidDate('2026-02-28'));
  assert.ok(!lib.isValidDate('2026-02-30'));
  assert.ok(!lib.isValidDate('2026-2-3'));
  assert.ok(lib.isValidDateTime('2026-11-21T10:00:00Z'));
  assert.ok(lib.isValidDateTime('2026-11-21T10:00:00.123+01:00'));
  assert.ok(!lib.isValidDateTime('2026-11-21 10:00'));
});

test('checkSchema: core keywords', () => {
  const schema = {
    type: 'object',
    additionalProperties: false,
    required: ['id', 'tags'],
    properties: {
      id: { type: 'string', pattern: '^[A-Z]+-\\d{3}$' },
      n: { type: 'integer', minimum: 1, maximum: 3 },
      kind: { enum: ['a', 'b'] },
      v: { const: '1' },
      when: { type: 'string', format: 'date' },
      tags: { type: 'array', minItems: 1, uniqueItems: true, items: { $ref: '#/$defs/tag' } },
      opt: { type: ['string', 'null'] },
    },
    $defs: { tag: { type: 'string', minLength: 2 } },
  };
  assert.deepEqual(lib.checkSchema(schema, { id: 'AB-001', tags: ['xx'], opt: null }), []);
  const errs = lib.checkSchema(schema, {
    id: 'ab-1', n: 5, kind: 'c', v: '2', when: '2026-13-01', tags: ['x', 'x'], extra: 1, opt: 3,
  });
  const text = errs.map((e) => `${e.path} ${e.message}`).join('\n');
  for (const frag of [
    '$.id does not match', '$.n must be <=', '$.kind must be one of', '$.v must equal',
    '$.when must be a date', '$.tags[0] must be at least 2', '$.tags[1] duplicate item',
    '$.extra unknown property', '$.opt expected string or null',
  ]) {
    assert.ok(text.includes(frag), `missing "${frag}" in:\n${text}`);
  }
  assert.ok(lib.checkSchema(schema, {}).some((e) => e.message.includes('missing required property "id"')));
  assert.ok(lib.checkSchema({ type: 'integer' }, 1.5).length === 1);
  assert.ok(lib.checkSchema({ type: 'number' }, 2).length === 0);
});

const GOOD_RULE = `
### INJ-001 Parameterize queries

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 1.2.4, 1.3.12 (L3) | CWE-89, CWE-564 | **no** | \`data_access\` |

**Invariant**
x
**Applies when** x
**Compliant**
x
**Non-compliant**
x
**Not sufficient:** x
**Evidence:** x
`;

const TOPIC = lib.TOPICS[0];

test('parseTopicFile: parses a well-formed rule', () => {
  const { rules, errors } = lib.parseTopicFile(GOOD_RULE, TOPIC);
  assert.deepEqual(errors, []);
  assert.equal(rules.length, 1);
  const r = rules[0];
  assert.equal(r.id, 'INJ-001');
  assert.deepEqual(r.asvs, ['1.2.4', '1.3.12']);
  assert.deepEqual(r.asvsL3, ['1.3.12']);
  assert.deepEqual(r.cwe, [89, 564]);
  assert.equal(r.waivable, false);
  assert.deepEqual(r.slots, ['data_access']);
  assert.equal(r.topic, 'input-and-injection');
});

test('parseTopicFile: reports format problems', () => {
  const cases = [
    [GOOD_RULE.replace('INJ-001', 'SEC-001'), /must use prefix INJ-/],
    [GOOD_RULE.replace('**Evidence:** x', ''), /missing section \*\*Evidence:\*\*/],
    [GOOD_RULE.replace('**no**', 'maybe'), /waivable must be "yes" or "no"/],
    [GOOD_RULE.replace('`data_access`', '`database`'), /unknown stack slot "database"/],
    [GOOD_RULE.replace('CWE-89, CWE-564', 'none'), /cites no CWE/],
    [GOOD_RULE.replace('| ASVS | CWE |', '| Asvs | CWE |'), /missing its \| ASVS/],
    [GOOD_RULE.replace('### INJ-001 Parameterize queries', '### Parameterize queries'), /is not "<ID> <title>"/],
  ];
  for (const [text, re] of cases) {
    const { errors } = lib.parseTopicFile(text, TOPIC);
    assert.ok(errors.some((e) => re.test(e)), `expected ${re} in ${JSON.stringify(errors)}`);
  }
});
