# Hooks and CI gate (optional)

The skill's instructions are probabilistic: an agent can skip them, and a developer can
edit their own instruction files. Hooks and CI make parts of the workflow mandatory.

All of them call one script, `skills/secure-by-default/sbd-gate.cjs`, which runs the
change-record validator against the actual changes. It blocks when code changed and
`secure-change.json` is:

- missing, invalid, or (for `git commit`) not staged
- missing a changed file in `files_changed`
- still showing the audit as `pending-commit`
- listing an `unresolved` rule
- (CI only) recording a denied override whose evidence is not part of the change

Each adapter finds the skill through `SBD_SKILL_DIR`, or the usual install locations
(`.claude/skills/`, `.agents/skills/`, `.cursor/skills/`, `skills/`, and the user-level
`~/.claude/skills/`). If it can't find the skill, it blocks rather than passing.

| Directory | What it does | Enforced against |
|---|---|---|
| [git/](git/) | `pre-commit` hook. Works for every agent and for people. | Commits on that machine (`--no-verify` skips it) |
| [claude-code/](claude-code/) | `SessionStart` hook adds the bootstrap instruction to every session; `PreToolUse` hook gates `git commit` run by the agent. | The agent |
| [cursor/](cursor/) | `beforeShellExecution` hook gates `git commit` run by the agent. | The agent |
| [copilot/](copilot/) | Notes for GitHub Copilot: bootstrap through `AGENTS.md`, enforcement through the git hook and CI. | — |
| [ci/](ci/) | GitHub Actions job that runs the gate on every pull request. | Merges, when it is a required check |

## Installing in a repo

Claude Code:

1. Copy `claude-code/session-start.cjs` and `claude-code/pre-commit.cjs` to
   `.claude/hooks/secure-by-default/`.
2. Merge `claude-code/settings.json` into `.claude/settings.json`.

Cursor:

1. Copy `cursor/before-shell.cjs` to `.cursor/hooks/secure-by-default/`.
2. Merge `cursor/hooks.json` into `.cursor/hooks.json`.
3. Check the payload and response fields against the current Cursor hooks
   documentation. The adapter was written against the documented
   `beforeShellExecution` contract (`command`/`cwd` in, `permission` out) but has not
   been tested inside Cursor.

Git: copy `git/pre-commit` to `.git/hooks/pre-commit` and make it executable, or commit
it to a hooks directory and set `git config core.hooksPath <dir>`.

CI: copy `ci/github-actions.yml` to `.github/workflows/secure-by-default.yml`, pin the
actions to commit SHAs, and make the job a required status check.

## Enforcement outside developer control

Repo files can be edited by the developer they are meant to constrain. For enforcement:

- **Deploy agent hooks through admin-managed settings**, not repo files. Claude Code
  reads managed settings that users cannot override (see "managed settings" in the
  Claude Code documentation); put the hook scripts in a system location referenced from
  there, instead of `$CLAUDE_PROJECT_DIR`. Use the equivalent managed configuration for
  other agents where it exists.
- **Make the CI job a required check under branch protection.** Local hooks can be
  skipped with `--no-verify`; a required check cannot be skipped without admin rights.
- **Back the non-waivable rules with deterministic checks in CI**: turn on secret
  scanning with push protection for SEC-001, and run your org's SAST for input
  validation (INJ-008).

## Tests

`node --test hooks/adapters.test.cjs` runs the adapters against temporary git repos.
