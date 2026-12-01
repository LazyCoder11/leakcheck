import { execSync } from 'child_process';
import { StagedFile, DiffHunk } from './types.js';

export function getStagedDiff(cwd: string = process.cwd()): StagedFile[] {
  try {
    const rawDiff = execSync('git diff --staged --diff-filter=d -U0 --no-color', {
      cwd,
      encoding: 'utf-8',
      maxBuffer: 50 * 1024 * 1024,
      stdio: ['ignore', 'pipe', 'pipe']
    });

    if (!rawDiff.trim()) {
      return [];
    }

    return parseMultiFileDiff(rawDiff);
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : String(err);
    if (message.toLowerCase().includes('not a git repository')) {
      throw new Error('Not inside a Git repository. Run this command inside a git workspace.');
    }
    throw new Error(`Failed to inspect staged git diff: ${message}`);
  }
}

export function parseMultiFileDiff(rawDiff: string): StagedFile[] {
  const files: StagedFile[] = [];
  const sections = rawDiff.split(/^diff --git /m).filter(Boolean);

  for (const section of sections) {
    const lines = section.split('\n');
    const header = lines[0] ?? '';

    let status: StagedFile['status'] = 'modified';
    let filePath = '';

    for (const line of lines) {
      if (line.startsWith('new file mode ')) {
        status = 'added';
      } else if (line.startsWith('rename from ')) {
        status = 'renamed';
      } else if (line.startsWith('+++ ')) {
        const target = line.substring(4).trim();
        if (target === '/dev/null') {
          filePath = '';
          break;
        }
        filePath = stripGitPrefix(target);
        break;
      } else if (line.startsWith('@@ ')) {
        break;
      }
    }

    if (!filePath && header) {
      const bMatch = header.match(/\sb\/(.+)$/);
      if (bMatch) filePath = bMatch[1].trim();
    }

    if (!filePath) continue;

    const hunks = parseUnifiedDiff(section);
    if (hunks.length > 0) {
      files.push({ filePath, status, hunks });
    }
  }

  return files;
}

function stripGitPrefix(rawPath: string): string {
  let cleaned = rawPath;
  if (cleaned.startsWith('"') && cleaned.endsWith('"')) {
    cleaned = cleaned.slice(1, -1);
  }
  if (cleaned.startsWith('b/')) {
    return cleaned.slice(2);
  }
  return cleaned;
}

export function parseUnifiedDiff(rawDiff: string): DiffHunk[] {
  const hunks: DiffHunk[] = [];
  const lines = rawDiff.split('\n');

  let currentHunk: DiffHunk | null = null;
  let currentLineNumber = 1;

  for (const line of lines) {
    if (line.startsWith('@@')) {
      const match = line.match(/@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@/);
      if (match) {
        currentLineNumber = parseInt(match[1], 10);
        currentHunk = {
          content: line,
          oldStart: 0,
          oldLines: 0,
          newStart: currentLineNumber,
          newLines: match[2] ? parseInt(match[2], 10) : 1,
          addedLines: []
        };
        hunks.push(currentHunk);
      }
    } else if (currentHunk) {
      if (line.startsWith('+') && !line.startsWith('+++')) {
        currentHunk.addedLines.push({
          lineNumber: currentLineNumber,
          content: line.substring(1)
        });
        currentLineNumber++;
      } else if (!line.startsWith('-') && !line.startsWith('\\')) {
        currentLineNumber++;
      }
    }
  }

  return hunks;
}
