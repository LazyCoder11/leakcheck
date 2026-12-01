import fs from 'fs';
import path from 'path';
import { BUILTIN_PATTERNS } from './patterns.js';
import { calculateShannonEntropy, maskSecret } from './entropy.js';
import { getStagedDiff } from './git.js';
import { loadConfig, isFileIgnored, isLikelyBinaryBuffer } from './config.js';
import { getValidityHint, adjustSeverityForHint } from './hints.js';
import { Violation, ScannerOptions, Config } from './types.js';

const MAX_SCAN_LINE_LENGTH = 5000;
const SEVERITY_RANK: Record<Violation['severity'], number> = {
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1
};

export interface ScannableLine {
  lineNumber: number;
  content: string;
}

export function runScan(options: ScannerOptions = {}): Violation[] {
  const cwd = options.cwd ?? process.cwd();
  const config = loadConfig(cwd);
  const includeFixtures = options.includeFixtures ?? config.includeFixtures ?? false;

  const filesToScan: { filePath: string; lines: ScannableLine[] }[] = [];

  if (options.files && options.files.length > 0) {
    for (const rawFile of options.files) {
      const absPath = path.isAbsolute(rawFile) ? rawFile : path.resolve(cwd, rawFile);
      const relativePath = path.relative(cwd, absPath).replace(/\\/g, '/');
      if (isFileIgnored(relativePath, config, includeFixtures)) continue;
      if (!fs.existsSync(absPath)) continue;
      const stat = fs.statSync(absPath);
      if (!stat.isFile()) continue;

      const buf = fs.readFileSync(absPath);
      if (isLikelyBinaryBuffer(buf)) continue;

      const lines = buf
        .toString('utf-8')
        .split('\n')
        .map((content, idx) => ({ lineNumber: idx + 1, content }));
      filesToScan.push({ filePath: relativePath || rawFile, lines });
    }
  } else if (options.scanAll) {
    filesToScan.push(...getAllFilesToScan(cwd, config, includeFixtures));
  } else {
    const stagedFiles = getStagedDiff(cwd);
    for (const file of stagedFiles) {
      if (isFileIgnored(file.filePath, config, includeFixtures)) continue;
      const lines: ScannableLine[] = [];
      for (const hunk of file.hunks) {
        lines.push(...hunk.addedLines);
      }
      filesToScan.push({ filePath: file.filePath, lines });
    }
  }

  const violations: Violation[] = [];
  for (const file of filesToScan) {
    violations.push(...scanLines(file.filePath, file.lines, options, config));
  }

  return violations;
}

export function scanContent(
  filePath: string,
  content: string,
  options: ScannerOptions = {}
): Violation[] {
  const cwd = options.cwd ?? process.cwd();
  const config = loadConfig(cwd);
  const includeFixtures = options.includeFixtures ?? config.includeFixtures ?? false;

  if (isFileIgnored(filePath, config, includeFixtures)) {
    return [];
  }

  const lines: ScannableLine[] = content.split('\n').map((line, idx) => ({
    lineNumber: idx + 1,
    content: line
  }));

  return scanLines(filePath, lines, options, config);
}

export function scanLines(
  filePath: string,
  lines: ScannableLine[],
  options: ScannerOptions = {},
  loadedConfig?: Config
): Violation[] {
  const cwd = options.cwd ?? process.cwd();
  const config = loadedConfig ?? loadConfig(cwd);
  const defaultMinEntropy = options.minEntropy ?? config.entropyThreshold ?? 4.2;
  const ignoredRules = new Set(config.ignoreRules ?? []);
  const rawMatches: Violation[] = [];

  for (const { lineNumber, content } of lines) {
    if (!content || content.length > MAX_SCAN_LINE_LENGTH) continue;

    if (
      content.includes('leakcheck-ignore') ||
      content.includes('leakchecker-ignore') ||
      content.includes('env-scanner-ignore') ||
      content.includes('secret-ignore')
    ) {
      continue;
    }

    for (const pattern of BUILTIN_PATTERNS) {
      if (ignoredRules.has(pattern.id)) continue;

      pattern.regex.lastIndex = 0;
      let match: RegExpExecArray | null;

      while ((match = pattern.regex.exec(content)) !== null) {
        const secretMatch = match[1] || match[0];
        if (!secretMatch) continue;

        const entropy = calculateShannonEntropy(secretMatch);
        const effectiveThreshold =
          pattern.id === 'generic-high-entropy-assignment'
            ? defaultMinEntropy
            : pattern.entropyThreshold;

        if (effectiveThreshold !== undefined && entropy < effectiveThreshold) {
          continue;
        }

        const validityHint = getValidityHint(pattern.id, secretMatch, content);
        const severity = adjustSeverityForHint(pattern.severity, pattern.id, secretMatch);

        rawMatches.push({
          filePath,
          lineNumber,
          lineContent: content.trim(),
          matchedSecret: secretMatch,
          maskedSecret: maskSecret(secretMatch),
          patternId: pattern.id,
          patternName: pattern.name,
          category: pattern.category,
          severity,
          description: pattern.description,
          validityHint,
          entropy
        });
      }
    }
  }

  return deduplicateLineViolations(rawMatches);
}

function deduplicateLineViolations(violations: Violation[]): Violation[] {
  const bestByKey = new Map<string, Violation>();

  for (const v of violations) {
    const key = `${v.filePath}:${v.lineNumber}:${v.matchedSecret}`;
    const existing = bestByKey.get(key);
    if (!existing) {
      bestByKey.set(key, v);
      continue;
    }

    // Prefer specific non-generic rules and higher severity
    const existingScore =
      SEVERITY_RANK[existing.severity] * 10 + (existing.patternId.startsWith('generic-') ? 0 : 5);
    const nextScore =
      SEVERITY_RANK[v.severity] * 10 + (v.patternId.startsWith('generic-') ? 0 : 5);

    if (nextScore > existingScore) {
      bestByKey.set(key, v);
    }
  }

  return Array.from(bestByKey.values());
}

function getAllFilesToScan(
  cwd: string,
  config: Config,
  includeFixtures: boolean
): { filePath: string; lines: ScannableLine[] }[] {
  const result: { filePath: string; lines: ScannableLine[] }[] = [];

  function walk(dir: string) {
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }

    for (const entry of entries) {
      const fullPath = path.join(dir, entry.name);
      const relativePath = path.relative(cwd, fullPath).replace(/\\/g, '/');

      if (entry.isDirectory()) {
        if (isFileIgnored(relativePath + '/', config, includeFixtures)) continue;
        walk(fullPath);
      } else if (entry.isFile()) {
        if (isFileIgnored(relativePath, config, includeFixtures)) continue;
        try {
          const buf = fs.readFileSync(fullPath);
          if (isLikelyBinaryBuffer(buf)) continue;
          const fileContent = buf.toString('utf-8');
          const lines = fileContent.split('\n').map((content, idx) => ({
            lineNumber: idx + 1,
            content
          }));
          result.push({ filePath: relativePath, lines });
        } catch {
          // Skip unreadable files
        }
      }
    }
  }

  walk(cwd);
  return result;
}
