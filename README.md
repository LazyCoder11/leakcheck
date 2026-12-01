<<<<<<< HEAD
# leakcheck
=======
# Env Leak / Secret Scanner CLI
>>>>>>> 133442c5cb2872c950254c016ccd464c409dc0c3

> Fast, zero-dependency secret scanner for git pre-commit hooks, CI pipelines, and AI coding agents (`npx @lazycoder11/leakcheck`).

[![npm version](https://img.shields.io/npm/v/@lazycoder11/leakcheck.svg)](https://www.npmjs.com/package/@lazycoder11/leakcheck)
[![license](https://img.shields.io/npm/l/@lazycoder11/leakcheck.svg)](LICENSE)

![leakcheck blocking an accidental secret commit](demo/demo.gif)

---

<<<<<<< HEAD
## Quick Start
=======
##  Quick Start
>>>>>>> 133442c5cb2872c950254c016ccd464c409dc0c3

Run directly without installing via `npx`:

```bash
# 1. Scan staged git changes before commit (default)
npx @lazycoder11/leakcheck

# 2. Auto-move detected secrets to .env and swap in process.env.X
npx @lazycoder11/leakcheck --fix

# 3. Audit your entire workspace for exposed secrets
npx @lazycoder11/leakcheck --all

# 4. Install git pre-commit hook
npx @lazycoder11/leakcheck --install-hook

# 5. Install AI agent guardrails (Claude Code hooks, MCP server, Cursor & Claude rules)
npx @lazycoder11/leakcheck --install-agent
```

---

<<<<<<< HEAD
## Why not gitleaks?
=======
##  Terminal Output Preview
>>>>>>> 133442c5cb2872c950254c016ccd464c409dc0c3

- `gitleaks` is a battle-tested Go binary built for deep git-history forensics and broad enterprise compliance.
- `leakcheck` is a zero-dependency Node/`npx` CLI focused on sub-second pre-commit checks, one-command `--fix` (moving keys to `.env` + `process.env.X`), and native AI-agent guardrails (Claude Code hooks + MCP).
- Use `gitleaks` when you need full-history scanning across large polyglot orgs; use `leakcheck` when you want zero-install `npx` setup, auto-remediation, and agent-level prevention.

---

## Terminal Output Preview

When an exposed key or secret is detected, `leakcheck` blocks the commit, shows a validity hint so you know what is urgent, and gives remediation commands:

```text
  SECURITY ALERT: SECRET LEAK DETECTED
Found 1 secret/credential violation(s) in staged changes:

<<<<<<< HEAD
📁 src/config/api.ts
  ● [Line 14] OpenAI Secret Key (ai, CRITICAL)
=======
 src/config/api.ts
  ● [Line 14] OpenAI Secret Key (ai)
>>>>>>> 133442c5cb2872c950254c016ccd464c409dc0c3
    Description: OpenAI API project or account secret key.
    Hint:        Scoped OpenAI project key — revoke in OpenAI project API keys.
    Detected:    sk-proj****...9821 (Entropy: 2.76)
    Code:        const apiKey = "sk-proj-98127391827398127398127398129821";

How to resolve before committing:
  1. Auto-move to .env: npx @lazycoder11/leakcheck --fix
  2. Or manually move keys to .env and reference process.env.YOUR_KEY
  3. Unstage file: git restore --staged <file>
  4. If this is a false positive, append // leakcheck-ignore to the line.
```

---

<<<<<<< HEAD
## Features
=======
##  Features
>>>>>>> 133442c5cb2872c950254c016ccd464c409dc0c3

- **Sub-Second Staged Scans**: Single-pass `git diff --staged` parsing stays well under 200ms even on large monorepos.
- **115 Tested Secret Patterns**: Covers Cloud (AWS, GCP, Azure, DigitalOcean, Alibaba, Cloudflare), AI (OpenAI, Anthropic, HuggingFace, Groq, Cohere), Payments (Stripe, PayPal, Square, Razorpay), VCS/Registries (GitHub, GitLab, NPM, PyPI, DockerHub), Messaging (Slack, Discord, Twilio, SendGrid), Databases, and Private Keys/JWTs.
- **Key Validity Hints**: Distinguishes urgent live credentials from test/sandbox keys (`sk_live_` vs `sk_test_`), long-term `AKIA` vs temporary `ASIA` STS keys, local vs remote DB URIs, and expired vs active JWTs.
- **Low False Positives**: Tuned Shannon entropy threshold (`4.2`) plus built-in skip rules for lockfiles (`package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `Cargo.lock`, `*.lock`), images/binaries, minified bundles (`*.min.js`, `*.bundle.js`), and test fixtures (`fixtures/`, `__fixtures__/`, `testdata/`, `*.snap`).
- **Auto-Remediation (`--fix`)**: Moves detected values into `.env` (and ensures `.env` is in `.gitignore`) while swapping `process.env.X` into your source code.
- **CI & GitHub Code Scanning**: Deterministic CI exit codes (`0` clean, `1` leaks found, `2` error) and `--format sarif` (SARIF v2.1.0).
- **AI Agent Layer**:
  - **Claude Code Hook (`--claude-hook`)**: `PreToolUse` hook scanning before `Bash` `git commit` and before `Write` / `Edit` / `MultiEdit` file mutations.
  - **MCP Server (`--mcp`)**: Exposes `scan_staged`, `scan_file`, `scan_all`, and `scan_content` using `--json` output.
  - **Agent Rules & Skills**: Ships Cursor (`.cursor/rules/leakcheck.mdc`) and Claude Code (`.claude/skills/leakcheck/SKILL.md`) rules, installed in one command with `--install-agent`.

---

<<<<<<< HEAD
## CLI Options & Exit Codes
=======
##  CLI Options
>>>>>>> 133442c5cb2872c950254c016ccd464c409dc0c3

```text
  --staged, -s          Scan git staged changes (default)
  --all, -a             Scan all workspace files
  --file, -f <path>     Scan specific file(s)
  --format <fmt>        Output format: text, json, sarif (default: text)
  --json                Shorthand for --format json
  --fix                 Move detected secrets into .env and swap in process.env.X
  --entropy <n>         Override generic entropy threshold (default: 4.2)
  --include-fixtures    Include test fixture directories during scan
  --quiet, -q           Suppress output when no leaks are found
  --install-hook        Install git pre-commit hook automatically
  --install-agent       Install Claude Code hook, MCP config, and Cursor/Claude rules
  --claude-hook         Run as Claude Code PreToolUse hook (reads stdin JSON)
  --mcp                 Run as stdio MCP server
  --version, -v         Show version number
  --help, -h            Show help guide
```

**Exit codes**:
- `0`: Clean scan (no secrets found)
- `1`: Secret violation(s) detected (blocks commit / fails CI)
- `2`: Invalid CLI arguments, git error, or Claude Code `PreToolUse` hook block

---

## GitHub Code Scanning (SARIF)

```yaml
- name: Run leakcheck SARIF scan
  continue-on-error: true
  run: npx @lazycoder11/leakcheck --all --format sarif > leakcheck.sarif

- name: Upload SARIF to GitHub Code Scanning
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: leakcheck.sarif
```

---

<<<<<<< HEAD
## License
=======
##  Package Info
>>>>>>> 133442c5cb2872c950254c016ccd464c409dc0c3

MIT — see [LICENSE](LICENSE).
