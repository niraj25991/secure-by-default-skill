# secure-by-default

An agent-portable skill that makes coding agents write secure code by default, and leave
a record that shows how.

- **Language-agnostic.** Rules are written as invariants (source, sink, required control)
  with pseudocode, organized by security concern rather than by language.
- **Grounded in the repo.** A stack-discovery step finds the frameworks, libraries and
  secure idioms the repo already uses, and maps each rule to concrete APIs before any code
  is written.
- **Org-controlled.** Approved and banned libraries, rule adjustments, scoped allowances
  and time-limited exceptions live in `policy/org-policy.yaml`.
- **Claims with warrants.** Every change produces `secure-change.json`: which rules
  applied, how each was satisfied with `file:line` evidence, which claims are backed by
  a check or an independent audit and which only by the agent's judgment, denied
  override requests, and rules the agent could not map to the stack.
- **Offline.** Nothing in the skill calls an external service. The validators are
  dependency-free Node.js.

Baseline: [OWASP ASVS 5.0](https://github.com/OWASP/ASVS) Level 2 plus the
[2025 CWE Top 25](https://cwe.mitre.org/top25/). 93 rules across 10 topic files cite
every Level 1–2 ASVS code requirement and every Top 25 CWE; `npm test` checks this.

The structure follows [cloudflare/security-audit-skill](https://github.com/cloudflare/security-audit-skill),
which this skill uses as its optional independent verifier.

## How it works

For every code change, the agent:

1. **Classifies** the change by what the touched code does (input handling, auth,
   secrets, data, web, client, dependencies, LLM, IaC, logging), and spots requests that
   conflict with a rule.
2. **Discovers the stack**, cached in `.secure-by-default/stack.json` and refreshed when
   manifests or framework config change.
3. **Loads only the matching topic files** and applies the org policy.
4. **Writes the code** with approved APIs and the repo's existing secure idioms.
5. **Verifies**: deterministic tools the repo already has, then (when a commit is
   requested) the Cloudflare `security-audit` skill if installed, then its own judgment,
   in that order of weight.
6. **Writes and validates** `secure-change.json`.

The full workflow is in [SKILL.md](skills/secure-by-default/SKILL.md).

### Precedence

Highest first: org non-waivable rules > approved exceptions > org policy > baseline >
developer instructions.

When a developer asks for something a rule forbids, the agent builds the secure
equivalent, says so in one line, and records `override_requested: "denied"`. The only
way to deviate is an approved exception in the org policy, with rule ID, scope, expiry,
and a business-owner approver. "It's approved", "just for local" and similar rewording
don't count. Hardcoded secrets (SEC-001) and missing validation of untrusted input
(INJ-008) are non-waivable by default.

## Repository layout

```
bootstrap/                     always-on snippets for CLAUDE.md and AGENTS.md
skills/secure-by-default/
  SKILL.md                     router, workflow, precedence, conflict handling
  STACK-DISCOVERY.md           stack profile and cache
  INPUT-AND-INJECTION.md       rule format + injection rules (INJ)
  AUTHN-AND-AUTHZ.md           AUTH
  SECRETS-AND-CRYPTO.md        SEC
  DATA-PROTECTION.md           DATA
  API-AND-WEB.md               API
  CLIENT-SIDE.md               CS
  DEPENDENCIES-AND-SUPPLY-CHAIN.md   DEP
  AI-AND-LLM.md                LLM
  IAC-AND-CLOUD.md             IAC
  LOGGING-AND-ERRORS.md        LOG
  *.schema.json                change record, org policy, stack profile
  org-policy.example.yaml      example policy
  secure-change.example.json   example change record
  validate-*.cjs               validators (each with .test.cjs)
  sbd-gate.cjs                 commit / CI gate used by hooks
  asvs-5.0-index.json          ASVS 5.0 requirement IDs and levels
hooks/                         optional: git, Claude Code, Cursor, Copilot notes, CI
```

## Install

1. **Copy the skill** into the location your agent loads skills from, for example
   `.claude/skills/secure-by-default/` (Claude Code, per repo),
   `~/.claude/skills/secure-by-default/` (Claude Code, per user), or
   `.agents/skills/secure-by-default/` for agents that read `AGENTS.md`.
2. **Add the bootstrap snippet** so the skill loads before any code change, not only
   when the task's wording matches the skill description:
   - Claude Code: append [bootstrap/CLAUDE.md.snippet](bootstrap/CLAUDE.md.snippet) to
     `CLAUDE.md`, or use the `SessionStart` hook in [hooks/claude-code](hooks/claude-code).
   - Other agents: append [bootstrap/AGENTS.md.snippet](bootstrap/AGENTS.md.snippet) to
     `AGENTS.md` (or `.github/copilot-instructions.md`).
3. **Add an org policy** (optional): copy
   [org-policy.example.yaml](skills/secure-by-default/org-policy.example.yaml) to
   `policy/org-policy.yaml` and edit it. Validate with
   `node <skill-dir>/validate-org-policy.cjs policy/org-policy.yaml`.
4. **Ignore the stack cache**: add `.secure-by-default/` to `.gitignore` (the agent also
   does this on first run).
5. **Optional verification:** install
   [cloudflare/security-audit-skill](https://github.com/cloudflare/security-audit-skill).
   When it is present, the agent runs a scoped `quick` audit over the staged diff every
   time a commit is requested.
6. **Optional enforcement:** install the hooks and CI gate from [hooks/](hooks/).

Requires Node.js 18 or later for the validators.

## The change record

`secure-change.json` sits at the repo root and covers every change on the branch since
`base_ref`. See [the schema](skills/secure-by-default/change-record.schema.json) and
[a full example](skills/secure-by-default/secure-change.example.json). Rule statuses:

| Status | Meaning |
|---|---|
| `satisfied:check` | A deterministic tool ran and passed |
| `satisfied:audit` | The independent audit covered the code and found nothing against the rule |
| `satisfied:judgment` | The agent's own assessment, with `file:line` evidence and a rationale |
| `satisfied:allowance` | A scoped policy allowance covers it |
| `exception-applied` | A valid, in-scope, unexpired approved exception covers it |
| `not-applicable` | The rule's conditions don't apply, with a reason |
| `unmapped` | The rule couldn't be mapped to a concrete API in this stack |
| `unresolved` | Violated with no exception; the change is not compliant |

Two record fields exist for the later rule-improvement loop:

- `findings` of kind `audit-unmatched`: confirmed audit findings that no rule covers,
  meaning gaps in the rules.
- `unmapped` rules: places where a rule could not be made concrete for a stack.

Validate a record:

```
node skills/secure-by-default/validate-change-record.cjs secure-change.json \
  --repo . --policy policy/org-policy.yaml
```

`--repo` checks that every evidence file and line exists. `--policy` checks that cited
exceptions and allowances exist, match the rule, are in scope and unexpired, and that
the record was written against the current policy. `--changed -` (paths on stdin) checks
that every changed file is listed. `--commit` requires the audit to have run.

## Writing rules

Every rule follows the format defined at the top of
[INPUT-AND-INJECTION.md](skills/secure-by-default/INPUT-AND-INJECTION.md#how-rules-are-written):
ID, ASVS and CWE mapping, waivable default, stack slots, invariant, when it applies,
compliant and non-compliant pseudocode, insufficient fixes, and required evidence.
Org-specific rules go in the org policy with the `ORG-` prefix.

`npm run lint:rules` checks every topic file: format, that each ASVS ID exists in
ASVS 5.0 and Level 3 citations are marked "(L3)", that every 2025 CWE Top 25 entry is
covered, and lists any uncited Level 1–2 ASVS code requirements.

## Development

```
npm test
```

Runs the validator, gate and hook tests with Node's built-in test runner. No
dependencies to install.

## Known gaps

- **Instructions are probabilistic.** An agent can skip or misapply the skill, and a
  developer can edit their own instruction files. Only hooks and CI gates enforce, and
  only the CI gate, as a required check under branch protection, is outside the
  developer's control. Deploy agent hooks through admin-managed settings where your
  agent supports them.
- **The CI gate checks the record, not the security of the code.** It verifies that the
  record is complete, consistent with the policy, and points at real lines in the
  changed files. Whether those lines actually implement the control is the agent's
  claim, or the audit's. Back the non-waivable rules with deterministic CI checks (secret
  scanning with push protection, SAST).
- **The independent audit is model judgment, not a deterministic check.** The Cloudflare
  `security-audit` skill uses independent agents that try to disprove each finding, which
  is stronger than self-assessment, but it is not a scanner. Its findings carry no CWE
  IDs, so the agent maps them to rules by judgment and records the mapping.
- **Deterministic coverage depends on the repo.** The skill ships no static-analysis
  rules. `satisfied:check` is only possible where the repo already has local tools (linters
  with security rules, secret scanners), and those are per-language, so coverage is
  uneven across stacks.
- **Uncommon stacks.** Quality depends on the model's knowledge of the stack's idioms. The
  record's `unmapped` rules show where it could not map an invariant to concrete code.
- **No vulnerability lookups.** Because the skill is offline, DEP-003 relies on local,
  offline vulnerability tooling if the repo has it, and otherwise on judgment.
- **Stack fingerprint blind spots.** Kubernetes manifests and CloudFormation templates
  can't be recognised by file name, so changes to them don't invalidate the cached
  profile; the agent re-profiles units when changed files fall outside known units.
- **Policy YAML subset.** The dependency-free parser accepts block mappings and
  sequences, scalars and simple `[a, b]` lists, and rejects anchors, aliases, tags and
  flow mappings.
- **Cursor and Copilot adapters are untested in those products.** The Cursor hook follows
  the documented `beforeShellExecution` contract; Copilot relies on `AGENTS.md`, the git
  hook and CI.

## License

[MIT](LICENSE)
