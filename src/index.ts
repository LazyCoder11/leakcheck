export { runScan, scanContent, scanLines } from './scanner.js';
export { BUILTIN_PATTERNS } from './patterns.js';
export { calculateShannonEntropy, maskSecret } from './entropy.js';
export { getValidityHint, adjustSeverityForHint } from './hints.js';
export { loadConfig, isFileIgnored, isBuiltinSkippedPath } from './config.js';
export { getStagedDiff, parseMultiFileDiff, parseUnifiedDiff } from './git.js';
export {
  formatTerminalOutput,
  formatJsonOutput,
  formatSarifOutput
} from './formatter.js';
export { applyFixes, inferEnvVarName } from './fixer.js';
export { evaluateClaudeHookPayload } from './claude-hook.js';
export { handleMcpMessage, startMcpServer } from './mcp.js';
export {
  installAgentIntegrations,
  CURSOR_RULE_CONTENT,
  CLAUDE_SKILL_CONTENT
} from './agent-installer.js';
export * from './types.js';
