import fs from 'fs';
import path from 'path';

export const CURSOR_RULE_CONTENT = `---
description: Never hardcode API keys or secrets; scan with leakcheck before committing
globs:
alwaysApply: true
---

# Secret Hygiene Rule (leakcheck)

- **Never hardcode API keys, tokens, passwords, private keys, or connection strings** in source files, tests, or configs.
- Store real secrets in \`.env\` (verified in \`.gitignore\`) and read them via \`process.env.KEY_NAME\` (or the language's environment variable API).
- Use placeholder strings only in \`.env.example\` or clearly marked non-secret mocks.
- **Always run the scanner before committing**:
  - Run \`npx @lazycoder11/leakcheck --staged\` (or use the \`scan_staged\` / \`scan_file\` MCP tools).
  - If a leak is flagged, run \`npx @lazycoder11/leakcheck --fix\` to move it into \`.env\` and swap in \`process.env.X\`.
`;

export const CLAUDE_SKILL_CONTENT = `---
name: leakcheck
description: Prevent committing or writing hardcoded API keys, tokens, and credentials. Always run leakcheck before commit.
---

# Secret Security Rules

1. **Never hardcode keys, tokens, passwords, or private keys** in code, scripts, or markdown.
2. Put secret values in \`.env\` (ensure \`.env\` is in \`.gitignore\`) and reference \`process.env.X\`.
3. **Run the scanner before commit** and after editing credential-handling files:
   - \`npx @lazycoder11/leakcheck --staged\`
   - Or invoke MCP tools \`scan_staged\` / \`scan_file\` / \`scan_content\`.
4. To auto-remediate a detected secret, run \`npx @lazycoder11/leakcheck --fix\`.
`;

export interface AgentInstallReport {
  updatedFiles: string[];
}

interface ClaudeHookEntry {
  matcher: string;
  hooks: Array<{ type: string; command: string }>;
}

interface ClaudeSettings {
  hooks?: {
    PreToolUse?: ClaudeHookEntry[];
    [key: string]: unknown;
  };
  [key: string]: unknown;
}

export function installAgentIntegrations(cwd: string = process.cwd()): AgentInstallReport {
  const updatedFiles: string[] = [];

  // 1. Claude Code PreToolUse hooks (.claude/settings.json)
  const claudeSettingsPath = path.join(cwd, '.claude', 'settings.json');
  const existingSettings = readJsonSafe<ClaudeSettings>(claudeSettingsPath, {});
  if (!existingSettings.hooks) existingSettings.hooks = {};
  if (!Array.isArray(existingSettings.hooks.PreToolUse)) {
    existingSettings.hooks.PreToolUse = [];
  }

  const hookCommand = 'npx -y @lazycoder11/leakcheck --claude-hook';
  const matchersToEnsure = ['Bash', 'Write|Edit|MultiEdit'];

  for (const matcher of matchersToEnsure) {
    const alreadyPresent = existingSettings.hooks.PreToolUse.some(
      entry =>
        entry.matcher === matcher &&
        Array.isArray(entry.hooks) &&
        entry.hooks.some(h => h.command && h.command.includes('leakcheck --claude-hook'))
    );
    if (!alreadyPresent) {
      existingSettings.hooks.PreToolUse.push({
        matcher,
        hooks: [{ type: 'command', command: hookCommand }]
      });
    }
  }

  writeFileEnsureDir(claudeSettingsPath, JSON.stringify(existingSettings, null, 2) + '\n');
  updatedFiles.push('.claude/settings.json');

  // 2. MCP server config (.mcp.json and .cursor/mcp.json)
  const mcpServerEntry = {
    command: 'npx',
    args: ['-y', '@lazycoder11/leakcheck', '--mcp']
  };

  for (const relMcpPath of ['.mcp.json', '.cursor/mcp.json']) {
    const mcpPath = path.join(cwd, relMcpPath);
    const existingMcp = readJsonSafe<{ mcpServers?: Record<string, unknown>; [k: string]: unknown }>(
      mcpPath,
      {}
    );
    if (!existingMcp.mcpServers || typeof existingMcp.mcpServers !== 'object') {
      existingMcp.mcpServers = {};
    }
    existingMcp.mcpServers.leakcheck = mcpServerEntry;
    writeFileEnsureDir(mcpPath, JSON.stringify(existingMcp, null, 2) + '\n');
    updatedFiles.push(relMcpPath);
  }

  // 3. Cursor rule (.cursor/rules/leakcheck.mdc)
  const cursorRulePath = path.join(cwd, '.cursor', 'rules', 'leakcheck.mdc');
  writeFileEnsureDir(cursorRulePath, CURSOR_RULE_CONTENT);
  updatedFiles.push('.cursor/rules/leakcheck.mdc');

  // 4. Claude Code skill (.claude/skills/leakcheck/SKILL.md)
  const claudeSkillPath = path.join(cwd, '.claude', 'skills', 'leakcheck', 'SKILL.md');
  writeFileEnsureDir(claudeSkillPath, CLAUDE_SKILL_CONTENT);
  updatedFiles.push('.claude/skills/leakcheck/SKILL.md');

  return { updatedFiles };
}

function readJsonSafe<T>(filePath: string, fallback: T): T {
  if (!fs.existsSync(filePath)) return fallback;
  try {
    return JSON.parse(fs.readFileSync(filePath, 'utf-8')) as T;
  } catch {
    return fallback;
  }
}

function writeFileEnsureDir(filePath: string, content: string): void {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, content, 'utf-8');
}
