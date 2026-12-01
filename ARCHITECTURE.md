# Architecture Specification: leakcheck

## System Overview

`@lazycoder11/leakcheck` is a lightweight, zero-dependency secret scanner built for git pre-commit hooks, CI pipelines, and AI coding agents (Claude Code & Cursor).

### Core Objectives
1. **Pre-commit Interception**: Parses `git diff --staged --diff-filter=d -U0 --no-color` in a single process call for sub-200ms execution even on large repositories.
2. **Deterministic + Statistical Detection**: Combines 115 regex rules with Shannon entropy evaluation (`4.2` default threshold), smart skip rules (lockfiles, binaries/images, minified files, test fixtures), and key validity hints (`sk_live_` vs `sk_test_`, `AKIA` vs `ASIA`, JWT expiry, local vs remote DB URIs).
3. **Auto-Remediation & CI Output**: Supports `--fix` (moves secrets to `.env`, updates `.gitignore`, swaps `process.env.X`), `--format sarif` (SARIF v2.1.0), and deterministic CI exit codes (`0`, `1`, `2`).
4. **AI Agent Guardrails**: Ships a Claude Code `PreToolUse` hook (`--claude-hook`), a stdio MCP server (`--mcp` exposing `scan_staged`, `scan_file`, `scan_all`, `scan_content`), Cursor/Claude Code rules, and one-command setup via `--install-agent`.

## Modules

- `src/cli.ts` — CLI parser, exit codes (`0`/`1`/`2`), `--install-hook`, `--install-agent`, `--mcp`, `--claude-hook`.
- `src/git.ts` — Single-invocation multi-file staged diff parser (`getStagedDiff`, `parseMultiFileDiff`).
- `src/patterns.ts` — 115 secret detection rules across 9 categories.
- `src/entropy.ts` — Shannon entropy calculator and secret masking.
- `src/hints.ts` — Key validity and urgency hints (`getValidityHint`, `adjustSeverityForHint`).
- `src/config.ts` — `.leakcheckrc.json` / `.envscanner.json`, `.leakcheckignore` / `.envignore`, and built-in skip rules.
- `src/scanner.ts` — Core line/content/workspace scanner with deduplication (`runScan`, `scanContent`, `scanLines`).
- `src/formatter.ts` — Terminal ANSI, `--json`, and `--format sarif` (v2.1.0) formatters.
- `src/fixer.ts` — `--fix` helper moving secrets to `.env` and swapping in `process.env.X`.
- `src/claude-hook.ts` — Claude Code `PreToolUse` hook handler (`Bash`, `Write`, `Edit`, `MultiEdit`).
- `src/mcp.ts` — Zero-dependency JSON-RPC 2.0 stdio MCP server.
- `src/agent-installer.ts` — `--install-agent` setup for `.claude/settings.json`, `.mcp.json`, `.cursor/mcp.json`, `.cursor/rules/leakcheck.mdc`, and `.claude/skills/leakcheck/SKILL.md`.
