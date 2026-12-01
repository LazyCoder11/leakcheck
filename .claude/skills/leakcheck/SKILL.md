---
name: leakcheck
description: Prevent committing or writing hardcoded API keys, tokens, and credentials. Always run leakcheck before commit.
---

# Secret Security Rules

1. **Never hardcode keys, tokens, passwords, or private keys** in code, scripts, or markdown.
2. Put secret values in `.env` (ensure `.env` is in `.gitignore`) and reference `process.env.X`.
3. **Run the scanner before commit** and after editing credential-handling files:
   - `npx @lazycoder11/leakcheck --staged`
   - Or invoke MCP tools `scan_staged` / `scan_file` / `scan_content`.
4. To auto-remediate a detected secret, run `npx @lazycoder11/leakcheck --fix`.
