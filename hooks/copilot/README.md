# GitHub Copilot

This repo ships no Copilot-specific hook. Use these instead:

- **Bootstrap:** add [bootstrap/AGENTS.md.snippet](../../bootstrap/AGENTS.md.snippet) to
  the repo's `AGENTS.md`, or to `.github/copilot-instructions.md`. Copilot's coding agent
  and agent mode read repository instruction files; the snippet tells the agent to load
  the skill before any code change.
- **Enforcement:** the [git pre-commit hook](../git/pre-commit) blocks local commits
  without a valid `secure-change.json`, and the [CI gate](../ci/github-actions.yml)
  blocks merges. Copilot's coding agent works through pull requests, so the CI gate as a
  required check is the control that applies to it.

If your Copilot setup supports agent hooks, a hook that runs
`node <skill-dir>/sbd-gate.cjs agent` before `git commit` and blocks on a non-zero exit
gives the same behaviour as the Claude Code and Cursor adapters.
