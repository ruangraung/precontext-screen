# AGENTS.md

Instructions for coding agents working in this repository, including Pi, OpenCode, and Hermes. This file is public guidance: never put credentials, private hostnames, local credential paths, or personal details in it.

## Security gate (before every commit and push)

Code repositories only. Run these in order, and never skip them for speed:

1. Ensure `gitleaks` is installed (`brew install gitleaks`) and the pre-commit hook is active (see the repo's hook installer or `.githooks/`). The hook fails closed when the scanner is missing.
2. Audit `.gitignore` so `.env` files, secrets, local configs, and generated runtime data can never be staged.
3. Run a full-codebase scan, `gitleaks detect --source . --no-banner`, and confirm zero findings. A staged-only hook pass is not a substitute for the full scan before a push.
4. Only after both checks are clean, commit and push. Do not use `git commit --no-verify` to bypass the gate.

Credentials belong in environment variables or a secret manager, never in source, fixtures, tests, examples, or docs. Markdown-only notes vaults are exempt from the gitleaks scan, but keep their `.gitignore` discipline.

## Writing and code quality

Antislop is mandatory on every coding session. Apply it to code, comments, docs, commit messages, and pull request text. No em dashes in authored text, no buzzwords or fabricated claims, no invented statistics, one line of reason for each non-obvious decision, and verify the artifact by running or inspecting it before calling it done.

Markdown prose flows: one paragraph is one continuous line with blank lines between paragraphs. Lists, tables, frontmatter, and code fences are exempt. Commit messages keep the conventional 72-column wrap, describe the current state rather than the edit, and carry no internal QA checklists or chat voice.

## Operating discipline

Dry-run any script in the actual execution environment and show its output before shipping it to a scheduled job or delivery path. Ask before cloning, mirroring, downloading, unpacking, or vendoring any third-party repository, archive, or binary onto the host. Read-only API reads and checking out repositories already owned for the task do not need approval.

Before inventing a workflow for this machine, check local operator notes and repository docs for hard operational facts. Append dated sections to structured docs rather than rewriting their history, and never copy private notes into this repository.

Provider and model selection is operator-local. Keep provider endpoints, key paths, and account-specific model IDs in user-level harness config, never in this repository.

## Repository specifics

Python 3.11 or later screening harness with a Hermes adapter, fixture-based suites, and publish-hygiene checks.

- Tests: `bash scripts/run-suites.sh`.
- Lint and format: `ruff check .` and `ruff format --check .` (pinned to `ruff==0.16.10` in CI).
- Publish hygiene: `bash scripts/publish-hygiene.sh`, with personal term patterns in untracked `scripts/hygiene-patterns.local.txt`.
- Hook setup: `git config core.hooksPath .githooks` (two fail-closed gates, gitleaks on staged changes then publish hygiene).
- Full secret scan: `gitleaks detect --source . --no-banner`.
- Never commit runtime logs (`send-log.jsonl`, `screen-log.jsonl`, `alerts*.jsonl`, `probe-results-*.json`, `probe-data/`), local harness notes (`.pi/`, `_staging/`), or the local hygiene pattern file.
