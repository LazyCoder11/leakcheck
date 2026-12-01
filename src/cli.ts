#!/usr/bin/env node
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';
import { runScan } from './scanner.js';
import {
  formatTerminalOutput,
  formatJsonOutput,
  formatSarifOutput
} from './formatter.js';
import { applyFixes } from './fixer.js';
import { runClaudeHook } from './claude-hook.js';
import { startMcpServer } from './mcp.js';
import { installAgentIntegrations } from './agent-installer.js';
import { OutputFormat } from './types.js';

function getPackageVersion(): string {
  try {
    const here = path.dirname(fileURLToPath(import.meta.url));
    const pkgPath = path.resolve(here, '..', 'package.json');
    const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf-8')) as { version?: string };
    return pkg.version ?? '1.1.0';
  } catch {
    return '1.1.0';
  }
}

function main() {
  const args = process.argv.slice(2);
  const version = getPackageVersion();

  if (args.includes('--claude-hook')) {
    const code = runClaudeHook();
    process.exit(code);
  }

  if (args.includes('--mcp')) {
    startMcpServer(version);
    return;
  }

  if (args.includes('--help') || args.includes('-h')) {
    printHelp(version);
    process.exit(0);
  }

  if (args.includes('--version') || args.includes('-v')) {
    console.log(`leakcheck v${version} (@lazycoder11/leakcheck)`);
    process.exit(0);
  }

  if (args.includes('--install-hook')) {
    installGitHook();
    process.exit(0);
  }

  if (args.includes('--install-agent')) {
    const report = installAgentIntegrations(process.cwd());
    console.log('\x1b[32m✔ Installed leakcheck AI agent integrations:\x1b[0m');
    for (const file of report.updatedFiles) {
      console.log(`  • ${file}`);
    }
    console.log('\nClaude Code hooks, MCP server config, and Cursor/Claude rules are ready.');
    process.exit(0);
  }

  const scanAll = args.includes('--all') || args.includes('-a');
  const quiet = args.includes('--quiet') || args.includes('-q');
  const fixMode = args.includes('--fix');
  const includeFixtures = args.includes('--include-fixtures');

  const files: string[] = [];
  let format: OutputFormat = args.includes('--json') ? 'json' : 'text';
  let minEntropy: number | undefined;

  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === '--format') {
      const val = args[++i];
      if (val !== 'text' && val !== 'json' && val !== 'sarif') {
        console.error(`\x1b[31mError: Invalid --format "${val ?? ''}". Expected text, json, or sarif.\x1b[0m`);
        process.exit(2);
      }
      format = val;
    } else if (arg.startsWith('--format=')) {
      const val = arg.split('=')[1];
      if (val !== 'text' && val !== 'json' && val !== 'sarif') {
        console.error(`\x1b[31mError: Invalid --format "${val}". Expected text, json, or sarif.\x1b[0m`);
        process.exit(2);
      }
      format = val;
    } else if (arg === '--file' || arg === '-f') {
      const val = args[++i];
      if (!val) {
        console.error('\x1b[31mError: --file requires a path argument.\x1b[0m');
        process.exit(2);
      }
      files.push(val);
    } else if (arg.startsWith('--file=')) {
      files.push(arg.slice('--file='.length));
    } else if (arg === '--entropy') {
      const raw = args[++i];
      const parsed = Number(raw);
      if (!raw || Number.isNaN(parsed)) {
        console.error(`\x1b[31mError: Invalid --entropy value "${raw ?? ''}".\x1b[0m`);
        process.exit(2);
      }
      minEntropy = parsed;
    } else if (arg.startsWith('--entropy=')) {
      const raw = arg.slice('--entropy='.length);
      const parsed = Number(raw);
      if (Number.isNaN(parsed)) {
        console.error(`\x1b[31mError: Invalid --entropy value "${raw}".\x1b[0m`);
        process.exit(2);
      }
      minEntropy = parsed;
    } else if (
      ![
        '--staged',
        '-s',
        '--all',
        '-a',
        '--json',
        '--quiet',
        '-q',
        '--fix',
        '--include-fixtures'
      ].includes(arg)
    ) {
      if (arg.startsWith('-')) {
        console.error(`\x1b[31mError: Unknown option "${arg}". Run --help for usage.\x1b[0m`);
        process.exit(2);
      }
      files.push(arg);
    }
  }

  const scopeLabel =
    files.length > 0 ? `${files.length} file(s)` : scanAll ? 'workspace' : 'staged changes';

  try {
    const violations = runScan({
      scanAll,
      files: files.length > 0 ? files : undefined,
      minEntropy,
      includeFixtures,
      format,
      quiet
    });

    if (fixMode && violations.length > 0) {
      const fixed = applyFixes(violations, process.cwd());
      if (fixed.length > 0) {
        console.log(`\x1b[32m✔ Moved ${fixed.length} secret(s) to .env and swapped in process.env.*:\x1b[0m`);
        for (const f of fixed) {
          console.log(`  • ${f.filePath}:${f.lineNumber} → process.env.${f.envVarName} (${f.maskedSecret})`);
        }
        if (!scanAll && files.length === 0) {
          console.log('\nNote: Re-stage modified file(s) with `git add <file>` before committing.');
        }
      }
      // Re-scan after fixes to check if any violations remain
      const remaining = runScan({
        scanAll,
        files: files.length > 0 ? files : undefined,
        minEntropy,
        includeFixtures,
        format,
        quiet
      });
      if (remaining.length === 0) {
        process.exit(0);
      }
      console.log(formatTerminalOutput(remaining, scopeLabel));
      process.exit(1);
    }

    if (format === 'json') {
      console.log(formatJsonOutput(violations));
    } else if (format === 'sarif') {
      console.log(formatSarifOutput(violations, version));
    } else if (!(quiet && violations.length === 0)) {
      console.log(formatTerminalOutput(violations, scopeLabel));
    }

    process.exit(violations.length > 0 ? 1 : 0);
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : String(err);
    console.error(`\x1b[31mError: ${message}\x1b[0m`);
    process.exit(2);
  }
}

function printHelp(version: string) {
  console.log(`
\x1b[1m\x1b[36mleakcheck\x1b[0m v${version} (@lazycoder11/leakcheck)
Scans staged git changes, files, or AI agent edits for hardcoded secrets before you commit.

\x1b[1mUSAGE:\x1b[0m
  $ npx @lazycoder11/leakcheck [options]
  $ leakcheck [options] [file...]

\x1b[1mOPTIONS:\x1b[0m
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
  --mcp                 Run as stdio MCP server (scan_staged, scan_file, scan_all)
  --version, -v         Show version number
  --help, -h            Show help and usage guide

\x1b[1mEXIT CODES:\x1b[0m
  0                     Clean scan (no secrets found)
  1                     Secret violation(s) detected (blocks commit / fails CI)
  2                     Execution error or Claude Code hook block

\x1b[1mINLINE SUPPRESSION:\x1b[0m
  Append \x1b[2m// leakcheck-ignore\x1b[0m to any line to ignore deliberate test tokens.
`);
}

function installGitHook() {
  const gitHooksDir = path.join(process.cwd(), '.git', 'hooks');
  if (!fs.existsSync(gitHooksDir)) {
    console.error('\x1b[31mError: .git directory not found. Initialize git first.\x1b[0m');
    process.exit(2);
  }

  const hookPath = path.join(gitHooksDir, 'pre-commit');
  const hookScript = `#!/bin/sh
# leakcheck pre-commit hook
npx @lazycoder11/leakcheck --staged
`;

  fs.writeFileSync(hookPath, hookScript, { mode: 0o755 });
  console.log('\x1b[32m✔ Git pre-commit hook installed successfully in .git/hooks/pre-commit!\x1b[0m');
}

main();
