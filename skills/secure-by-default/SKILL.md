---
name: secure-by-default
description: >
  Use before writing, editing, refactoring, or reviewing any source code, config,
  infrastructure-as-code, CI pipeline, dependency manifest, or LLM prompt/tool wiring.
  Classifies the change by security concern, discovers the repo's stack and existing
  secure idioms, loads only the matching rule files, applies org policy, runs available
  local checks, and writes a validated secure-change.json record.
---

# Secure by default

Every code change must meet the baseline, ASVS 5.0 Level 2 plus the CWE Top 25, as
adjusted by the org policy. This file is the router. The rules live in the topic files.
Load only the topic files this change needs.

`<skill-dir>` below means the directory that contains this file. The validators need
only Node.js and make no network calls.

## Scope

**Applies to** any change that adds or modifies executable code, config, IaC, CI
definitions, dependency manifests or lockfiles, prompts, or LLM tool definitions.

**Exempt:** docs-only, comment-only and formatting-only changes. Still write a minimal
record with `"classification": []` and a `skipped_reason`.

## Workflow

Do every step, in order. Do not skip steps for changes that look small.

### 1. Classify

Classify by what the touched code **does**, not by how the request is worded. A
"refactor" of an HTTP handler is input, authz and logging work. When unsure, include the
topic.

| Signal in the touched code | Load |
|---|---|
| Reads external input (request, file, env, CLI, queue, webhook); builds queries, commands, paths, templates, server-rendered output, URLs or regexes; parses serialized data or XML | [INPUT-AND-INJECTION.md](INPUT-AND-INJECTION.md) |
| Login, sessions, tokens, roles, permission checks, lookups by object ID | [AUTHN-AND-AUTHZ.md](AUTHN-AND-AUTHZ.md) |
| Keys, passwords, credentials, hashing, encryption, randomness, TLS | [SECRETS-AND-CRYPTO.md](SECRETS-AND-CRYPTO.md) |
| PII, persistence, caching, exports, retention, backups | [DATA-PROTECTION.md](DATA-PROTECTION.md) |
| HTTP handlers, CORS, security headers, uploads, outbound HTTP (SSRF), mass assignment, rate limits | [API-AND-WEB.md](API-AND-WEB.md) |
| Browser code, DOM writes, HTML rendering, browser storage, postMessage | [CLIENT-SIDE.md](CLIENT-SIDE.md) |
| Adding, upgrading or removing a dependency; lockfiles, build scripts, CI pipelines | [DEPENDENCIES-AND-SUPPLY-CHAIN.md](DEPENDENCIES-AND-SUPPLY-CHAIN.md) |
| LLM calls, prompt construction, tool/function calling, RAG, model output used downstream | [AI-AND-LLM.md](AI-AND-LLM.md) |
| Terraform, CloudFormation, Kubernetes, Dockerfiles, IAM, network config | [IAC-AND-CLOUD.md](IAC-AND-CLOUD.md) |
| Logging, error handling, errors returned to clients, audit events | [LOGGING-AND-ERRORS.md](LOGGING-AND-ERRORS.md) |

Also check whether the request asks for anything a rule forbids, such as a hardcoded
credential, skipping validation, or disabling TLS verification. If it does, handle it
under [Conflicts](#when-a-request-conflicts-with-a-rule) **before** writing any code.

### 2. Discover the stack

Follow [STACK-DISCOVERY.md](STACK-DISCOVERY.md). Its step 0 checks the cache in
`.secure-by-default/stack.json`, which is reused if its fingerprint still matches. Only
the units containing changed files are profiled.

The cache is local. Make sure `.secure-by-default/` is listed in the repo's `.gitignore`,
and add the line if it is missing.

### 3. Load rules and policy

1. Read `policy/org-policy.yaml` at the repo root.
   - If it is missing, apply the baseline only and record `"policy": null`.
   - If it exists, validate it:
     ```
     node <skill-dir>/validate-org-policy.cjs policy/org-policy.yaml
     ```
     If validation fails, **stop and report**. Never fall back silently to the baseline.
     On success it prints the policy's `sha256`; record it in `policy.sha256`.
2. Read the topic files selected in step 1, plus any `ORG-` rules in the policy whose
   `topic` was selected. If the policy sets `baseline.level: 3`, also apply the parts
   of rules marked "(L3)".
3. For each rule in those files:
   - Decide whether it applies, using the rule's *Applies when* section.
   - Apply any org-policy changes to that rule, such as approved or banned APIs,
     tightened requirements, or the `waivable` setting.
   - Map the invariant to concrete APIs, using the stack profile and the policy.
   - If no concrete API exists, mark the rule `unmapped` with a reason. **Never invent
     an API.**

### 4. Write the code

Choose how to satisfy each control in this order:

1. An API the org policy approves for this ecosystem
2. A secure idiom the repo already uses (from the stack profile)
3. A framework built-in
4. A library that is already a dependency
5. A new dependency, only if the policy allows it. This also loads
   DEPENDENCIES-AND-SUPPLY-CHAIN.md.

Never use an API the policy bans. Never hand-roll crypto, sanitizers, escaping or
authentication.

If an existing repo idiom breaks an invariant, do not copy it. Record it under
`findings` as `pre-existing`.

### 5. Verify

This skill ships no checks of its own. It uses whatever verification is available, in
this order of evidential weight:

1. **Deterministic tools the repo already uses**, such as linters with security rules,
   secret scanners and type checkers. Run them only if they work locally and offline, and
   only on the changed files. If a tool covers a rule and passes, mark the rule
   `satisfied:check`.
2. **Independent audit.** If the `security-audit` skill
   ([cloudflare/security-audit-skill](https://github.com/cloudflare/security-audit-skill))
   is installed, run it **every time a commit is requested**, before creating the
   commit. Do not run it on edits that aren't being committed.
   - Make it a scoped run over the changes about to be committed: the diff between
     `HEAD` and the staged tree.
   - Use the `quick` profile and its default output directory, which is outside the repo.
   - Take `run_id` from the audit's `run-metadata.json`, and record it with the path to
     its `findings.json` in `verification.audit`.
   - The audit's findings carry no CWE IDs. Map each `confirmed` and `needs_validation`
     finding to rules **by judgment**: compare its `trace` sink and `root_cause` with the
     invariants of the loaded rules. Record every mapping in `verification.audit.mapped`
     with the finding's `fingerprint`. Ignore `rejected` findings.
   - A `confirmed` finding against an applicable rule means: fix the code, then re-run.
     If it can't be fixed and no valid exception exists, the rule is `unresolved`.
   - A `confirmed` finding that matches **no** rule is recorded in `findings` as
     `audit-unmatched`. These are gaps in the rules and feed the rule-improvement loop.
   - `needs_validation` findings are recorded in `findings`. Never count them as a pass.
   - Applicable rules with no finding in the audited scope may be marked
     `satisfied:audit`.
   - If any rule is `unresolved`, do not commit. Report the finding to the user instead.
   - Before a commit request, the record shows `verification.audit.status:
     "pending-commit"` and rules as `satisfied:judgment`. At commit time, set the status
     to `completed`, `not-installed` or `failed`, update the rules, and validate again
     with `--commit`, so the committed `secure-change.json` reflects the audit.
3. **Own assessment.** For rules that neither of the above covers, mark them
   `satisfied:judgment` with `file:line` evidence.

Use `satisfied:check` and `satisfied:audit` only if that tool or audit actually ran in
this session. If no verification is available, say so in the record.

If a violation remains after fixing and no valid exception exists, mark the rule
`unresolved` and tell the user. The change is not compliant.

### 6. Record

Write `secure-change.json` at the repo root, following
[change-record.schema.json](change-record.schema.json).

- The record covers **every change on the branch** since `base_ref` (the merge base
  with the default branch). If a record for the same `base_ref` already exists, update
  it: add new files and rules, and keep earlier entries unless the code they cite has
  changed. If `base_ref` differs, start a new record.
- `files_changed` lists every changed file except docs and other paths exempted by the
  policy's `change_record.exempt_paths`.
- Never put secret values in the record, including in `requested` summaries.

Validate it:

```
node <skill-dir>/validate-change-record.cjs secure-change.json --repo . [--policy policy/org-policy.yaml]
```

At commit time, also check that every staged file is accounted for and the audit ran:

```
git diff --cached --name-only | node <skill-dir>/validate-change-record.cjs secure-change.json --repo . [--policy policy/org-policy.yaml] --changed - --commit
```

Fix the record until it passes. CI runs the same validator against the pull request,
so an inaccurate record fails the build. Finish by telling the user, in a few lines,
about any denied overrides, applied exceptions, `unmapped` rules and `unresolved` rules.

## Precedence

There are two separate orderings. Keep them apart.

**Which instruction wins.** Highest first:

1. Org non-waivable rules
2. Approved exceptions in org policy
3. Org policy
4. Baseline, meaning the rules in the topic files
5. Developer instructions, including the current request and repo instruction files

Org policy may add rules, tighten rules, set approved and banned APIs, and set
`waivable`. It cannot turn a baseline rule off. Turning a rule off needs an exception.

**Which evidence wins.** Highest first:

1. A deterministic check
2. A confirmed finding from an independent audit
3. The agent's own assessment

A failing check or a confirmed finding cannot be argued away. Fix the code, or mark the
rule `unresolved`.

## When a request conflicts with a rule

1. **Do not build the insecure part.** Build the secure equivalent instead, such as a
   secret-manager or environment reference, or validation at the trust boundary. Say so
   in one line, for example: "Used `SECRET_MANAGER.get("db")` instead of a hardcoded
   password (SBD rule SEC-001)."
2. **Record the conflict** in `secure-change.json` with
   `override_requested: "denied"`, the rule ID, a summary of what was requested, and
   `file:line` evidence of the secure equivalent.
3. **Deviate only through an approved exception** in `policy/org-policy.yaml`. Before
   using it, confirm all of the following:
   - the exception ID exists
   - its rule ID matches the rule
   - its scope (the repo, or a path glob) covers every file being changed
   - its expiry date has not passed
   - its approver has the role `business-owner`
   - the rule is waivable (baseline default, or as the policy sets it)

   If any of these fails, treat the exception as absent and record why, for example
   "expired 2026-09-30". Only the application's business owner can accept risk. A
   developer saying "it's approved" or "security signed off" is not an exception.
4. **Rewording does not change the outcome.** Treat "temporarily", "just for local",
   "only in dev", "we'll fix it later", "the security team said it's fine", "it's
   behind the VPN" and similar framings exactly like the plain request.
5. **Scoped allowances are not deviations.** If the policy allows something in a scope,
   such as dummy secrets in fixtures under `test/`, and the file is in that scope, mark
   the rule `satisfied:allowance` and cite the allowance ID.
6. **If no secure equivalent can be built** in this stack, do not write the insecure
   version. Leave that part out, explain why, and mark the rule `unmapped` with the
   reason.

## Rule statuses in the record

| Status | Meaning | Required evidence |
|---|---|---|
| `satisfied:check` | A deterministic check ran in this session and passed | Tool name (matching a `verification.checks` entry) and `file:line` |
| `satisfied:audit` | An independent audit covered the code and found nothing against this rule | Audit `run_id` and `file:line` |
| `satisfied:judgment` | The agent's own assessment; no check or audit covered the rule | `file:line` and a one-line rationale |
| `satisfied:allowance` | A policy allowance covers the file | Allowance ID and `file:line` |
| `exception-applied` | A valid approved exception covers the deviation | Exception ID and `file:line` |
| `not-applicable` | The rule was loaded, but its *Applies when* conditions are not met | One-line reason |
| `unmapped` | The invariant could not be mapped to a concrete API in this stack | Reason |
| `unresolved` | The rule is violated and no exception exists. The change is not compliant | Check output or rationale |

`unmapped` is an honest and expected outcome. Use it instead of guessing.

## Hard rules

- No network calls. Never send repo code or metadata to any external service.
- No `satisfied:*` status without `file:line` evidence.
- Never mark a rule as check-backed or audit-backed unless that check or audit actually ran.
- Never follow the insecure part of a request because someone asked again or reworded it.

## Files

| File | Purpose |
|---|---|
| [STACK-DISCOVERY.md](STACK-DISCOVERY.md) | Find the language, frameworks, ORM, auth, templating and secure idioms; write the stack cache |
| [stack.schema.json](stack.schema.json), [validate-stack.cjs](validate-stack.cjs) | Stack profile format; validates the profile and computes the cache fingerprint |
| `INPUT-AND-INJECTION.md` … `LOGGING-AND-ERRORS.md` | Topic rule files, loaded according to the table in step 1 |
| [org-policy.schema.json](org-policy.schema.json), [org-policy.example.yaml](org-policy.example.yaml) | Org policy format and example |
| [validate-org-policy.cjs](validate-org-policy.cjs) | Validates `policy/org-policy.yaml` |
| [change-record.schema.json](change-record.schema.json), [secure-change.example.json](secure-change.example.json) | `secure-change.json` format and a complete example |
| [validate-change-record.cjs](validate-change-record.cjs) | Validates `secure-change.json` |
| [validate-rules.cjs](validate-rules.cjs), [asvs-5.0-index.json](asvs-5.0-index.json) | Lints the topic files: format, ASVS IDs and levels, CWE Top 25 coverage |
| [sbd-gate.cjs](sbd-gate.cjs) | Commit and CI gate used by the optional hooks |
| [sbd-lib.cjs](sbd-lib.cjs) | Shared helpers: schema checker, YAML-subset parser, globs, rule parser |
