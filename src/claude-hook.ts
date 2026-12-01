import fs from 'fs';
import path from 'path';
import { runScan, scanContent } from './scanner.js';
import { formatTerminalOutput } from './formatter.js';
import { Violation } from './types.js';

export interface ClaudeHookInput {
  tool_name?: string;
  tool_input?: {
    command?: string;
    file_path?: string;
    content?: string;
    new_string?: string;
    edits?: Array<{ old_string?: string; new_string?: string }>;
  };
  cwd?: string;
}

export interface ClaudeHookEvaluation {
  blocked: boolean;
  message: string;
  violations: Violation[];
}

export function evaluateClaudeHookPayload(
  rawInput: string,
  defaultCwd: string = process.cwd()
): ClaudeHookEvaluation {
  if (!rawInput.trim()) {
    return { blocked: false, message: '', violations: [] };
  }

  let payload: ClaudeHookInput;
  try {
    payload = JSON.parse(rawInput) as ClaudeHookInput;
  } catch {
    return { blocked: false, message: '', violations: [] };
  }

  const cwd = payload.cwd ?? defaultCwd;
  const toolName = payload.tool_name ?? '';
  const input = payload.tool_input ?? {};

  if (toolName === 'Bash') {
    const command = input.command ?? '';
    if (/\bgit\b[^;&|\n]*\bcommit\b/.test(command)) {
      const violations = runScan({ cwd });
      if (violations.length > 0) {
        return {
          blocked: true,
          violations,
          message:
            `leakcheck blocked git commit: ${violations.length} secret(s) detected in staged changes.\n` +
            formatTerminalOutput(violations, 'staged changes')
        };
      }
    }
    return { blocked: false, message: '', violations: [] };
  }

  if (toolName === 'Write' && typeof input.file_path === 'string' && typeof input.content === 'string') {
    const relPath = toRelativePath(input.file_path, cwd);
    const violations = scanContent(relPath, input.content, { cwd });
    if (violations.length > 0) {
      return {
        blocked: true,
        violations,
        message:
          `leakcheck blocked Write to ${relPath}: secret detected. Store it in .env and reference process.env.* instead.\n` +
          formatTerminalOutput(violations, relPath)
      };
    }
    return { blocked: false, message: '', violations: [] };
  }

  if (toolName === 'Edit' && typeof input.file_path === 'string' && typeof input.new_string === 'string') {
    const relPath = toRelativePath(input.file_path, cwd);
    const violations = scanContent(relPath, input.new_string, { cwd });
    if (violations.length > 0) {
      return {
        blocked: true,
        violations,
        message:
          `leakcheck blocked Edit to ${relPath}: secret detected. Store it in .env and reference process.env.* instead.\n` +
          formatTerminalOutput(violations, relPath)
      };
    }
    return { blocked: false, message: '', violations: [] };
  }

  if (toolName === 'MultiEdit' && typeof input.file_path === 'string' && Array.isArray(input.edits)) {
    const relPath = toRelativePath(input.file_path, cwd);
    const combinedNewText = input.edits
      .map(edit => edit.new_string ?? '')
      .filter(Boolean)
      .join('\n');
    if (combinedNewText) {
      const violations = scanContent(relPath, combinedNewText, { cwd });
      if (violations.length > 0) {
        return {
          blocked: true,
          violations,
          message:
            `leakcheck blocked MultiEdit to ${relPath}: secret detected. Store it in .env and reference process.env.* instead.\n` +
            formatTerminalOutput(violations, relPath)
        };
      }
    }
  }

  return { blocked: false, message: '', violations: [] };
}

function toRelativePath(filePath: string, cwd: string): string {
  const abs = path.isAbsolute(filePath) ? filePath : path.resolve(cwd, filePath);
  const rel = path.relative(cwd, abs).replace(/\\/g, '/');
  return rel.startsWith('..') ? filePath.replace(/\\/g, '/') : rel;
}

export function runClaudeHook(): number {
  let rawInput = '';
  try {
    rawInput = fs.readFileSync(0, 'utf-8');
  } catch {
    return 0;
  }

  const evaluation = evaluateClaudeHookPayload(rawInput, process.cwd());
  if (evaluation.blocked) {
    process.stderr.write(evaluation.message + '\n');
    return 2;
  }
  return 0;
}
