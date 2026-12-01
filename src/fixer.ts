import fs from 'fs';
import path from 'path';
import { FixResult, Violation } from './types.js';

export function applyFixes(violations: Violation[], cwd: string = process.cwd()): FixResult[] {
  const envPath = path.join(cwd, '.env');
  const existingEnv = parseEnvFile(envPath);
  const newEnvEntries: string[] = [];
  const results: FixResult[] = [];

  const byFile = new Map<string, Violation[]>();
  for (const v of violations) {
    const baseName = path.basename(v.filePath);
    if (baseName === '.env' || baseName.startsWith('.env.')) {
      continue;
    }
    const list = byFile.get(v.filePath) ?? [];
    list.push(v);
    byFile.set(v.filePath, list);
  }

  for (const [relPath, fileViolations] of byFile.entries()) {
    const absPath = path.isAbsolute(relPath) ? relPath : path.resolve(cwd, relPath);
    if (!fs.existsSync(absPath)) continue;

    const original = fs.readFileSync(absPath, 'utf-8');
    const lineEnding = original.includes('\r\n') ? '\r\n' : '\n';
    const lines = original.split(/\r?\n/);
    let modified = false;

    for (const v of fileViolations) {
      const idx = v.lineNumber - 1;
      const line = lines[idx];
      if (line === undefined || !line.includes(v.matchedSecret)) continue;

      const envVarName = resolveEnvVarName(v, line, existingEnv);
      if (!existingEnv.has(envVarName)) {
        existingEnv.set(envVarName, v.matchedSecret);
        newEnvEntries.push(`${envVarName}=${formatEnvValue(v.matchedSecret)}`);
      }

      const updatedLine = replaceSecretInLine(line, v.matchedSecret, envVarName);
      if (updatedLine !== line) {
        lines[idx] = updatedLine;
        modified = true;
        results.push({
          filePath: relPath,
          lineNumber: v.lineNumber,
          envVarName,
          patternId: v.patternId,
          maskedSecret: v.maskedSecret
        });
      }
    }

    if (modified) {
      fs.writeFileSync(absPath, lines.join(lineEnding), 'utf-8');
    }
  }

  if (newEnvEntries.length > 0) {
    const prefix =
      fs.existsSync(envPath) && !fs.readFileSync(envPath, 'utf-8').endsWith('\n') ? '\n' : '';
    fs.appendFileSync(envPath, `${prefix}${newEnvEntries.join('\n')}\n`, 'utf-8');
    ensureEnvInGitignore(cwd);
  }

  return results;
}

function parseEnvFile(envPath: string): Map<string, string> {
  const map = new Map<string, string>();
  if (!fs.existsSync(envPath)) return map;

  const content = fs.readFileSync(envPath, 'utf-8');
  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const eqIdx = line.indexOf('=');
    if (eqIdx <= 0) continue;
    const key = line.slice(0, eqIdx).trim();
    let val = line.slice(eqIdx + 1).trim();
    if (
      (val.startsWith('"') && val.endsWith('"')) ||
      (val.startsWith("'") && val.endsWith("'"))
    ) {
      val = val.slice(1, -1);
    }
    map.set(key, val);
  }
  return map;
}

function resolveEnvVarName(
  v: Violation,
  line: string,
  existingEnv: Map<string, string>
): string {
  // Reuse existing key if the exact secret is already stored in .env
  for (const [k, existingVal] of existingEnv.entries()) {
    if (existingVal === v.matchedSecret) {
      return k;
    }
  }

  const baseName = inferEnvVarName(line, v.patternId);
  if (!existingEnv.has(baseName)) {
    return baseName;
  }

  let counter = 2;
  while (existingEnv.has(`${baseName}_${counter}`)) {
    counter++;
  }
  return `${baseName}_${counter}`;
}

export function inferEnvVarName(line: string, patternId: string): string {
  // Try extracting variable/property name on the LHS of = or :
  const assignMatch = line.match(
    /(?:(?:const|let|var|export)\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*[:=]/
  );
  if (assignMatch && assignMatch[1]) {
    const raw = assignMatch[1];
    // Ignore generic JS wrapper names like "Authorization" or "value" or "token" alone if pattern is more specific
    const normalized = toUpperSnakeCase(raw);
    if (
      normalized.length >= 3 &&
      !['DEFAULT', 'VALUE', 'CONFIG', 'HEADERS', 'AUTHORIZATION'].includes(normalized)
    ) {
      return normalized;
    }
  }

  return patternId.toUpperCase().replace(/[^A-Z0-9]+/g, '_');
}

function toUpperSnakeCase(identifier: string): string {
  return identifier
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .replace(/[^A-Za-z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '')
    .toUpperCase();
}

function replaceSecretInLine(line: string, secret: string, envVarName: string): string {
  const idx = line.indexOf(secret);
  if (idx === -1) return line;

  const before = line.slice(0, idx);
  const after = line.slice(idx + secret.length);
  const replacement = `process.env.${envVarName}`;

  // If the entire quoted string is just the secret (e.g., "sk-..." or 'sk-...')
  const prevChar = before.slice(-1);
  const nextChar = after.slice(0, 1);
  if (
    (prevChar === '"' && nextChar === '"') ||
    (prevChar === "'" && nextChar === "'") ||
    (prevChar === '`' && nextChar === '`')
  ) {
    return `${before.slice(0, -1)}${replacement}${after.slice(1)}`;
  }

  // If embedded inside a backtick template literal (e.g., `Bearer sk-...`)
  const lastBacktick = before.lastIndexOf('`');
  const nextBacktick = after.indexOf('`');
  if (lastBacktick !== -1 && nextBacktick !== -1) {
    return `${before}\${${replacement}}${after}`;
  }

  // If embedded inside a single or double quoted string (e.g., "Bearer sk-..." or "https://...secret...")
  const quoteChar = findEnclosingQuote(before, after);
  if (quoteChar) {
    const qStart = before.lastIndexOf(quoteChar);
    const qEnd = after.indexOf(quoteChar);
    const fullLiteralBefore = before.slice(qStart + 1);
    const fullLiteralAfter = after.slice(0, qEnd);
    return `${before.slice(0, qStart)}\`${fullLiteralBefore}\${${replacement}}${fullLiteralAfter}\`${after.slice(qEnd + 1)}`;
  }

  return `${before}${replacement}${after}`;
}

function findEnclosingQuote(before: string, after: string): '"' | "'" | null {
  for (const q of ['"', "'"] as const) {
    if (before.lastIndexOf(q) !== -1 && after.indexOf(q) !== -1) {
      return q;
    }
  }
  return null;
}

function formatEnvValue(val: string): string {
  if (/[\s#"'\\]/.test(val)) {
    return `"${val.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;
  }
  return val;
}

function ensureEnvInGitignore(cwd: string): void {
  const gitignorePath = path.join(cwd, '.gitignore');
  if (!fs.existsSync(gitignorePath)) return;

  const content = fs.readFileSync(gitignorePath, 'utf-8');
  const lines = content.split(/\r?\n/).map(l => l.trim());
  if (lines.includes('.env') || lines.includes('.env*')) {
    return;
  }

  const prefix = content.endsWith('\n') || content.length === 0 ? '' : '\n';
  fs.appendFileSync(gitignorePath, `${prefix}.env\n`, 'utf-8');
}
