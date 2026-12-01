import { BUILTIN_PATTERNS } from './patterns.js';
import { Violation } from './types.js';

// ANSI terminal color codes
const RED = '\x1b[31m';
const YELLOW = '\x1b[33m';
const GREEN = '\x1b[32m';
const CYAN = '\x1b[36m';
const BOLD = '\x1b[1m';
const DIM = '\x1b[2m';
const RESET = '\x1b[0m';
const BG_RED = '\x1b[41m\x1b[37m';

export function formatTerminalOutput(
  violations: Violation[],
  scopeLabel = 'staged changes'
): string {
  if (violations.length === 0) {
    return `${GREEN}${BOLD}✔ No secret leaks or unhandled environment credentials detected in ${scopeLabel}!${RESET}\n`;
  }

  let out = `\n${BG_RED}${BOLD}  SECURITY ALERT: SECRET LEAK DETECTED  ${RESET}\n`;
  out += `${RED}${BOLD}Found ${violations.length} secret/credential violation(s) in ${scopeLabel}:${RESET}\n\n`;

  const groupedByFile = new Map<string, Violation[]>();
  for (const v of violations) {
    const list = groupedByFile.get(v.filePath) || [];
    list.push(v);
    groupedByFile.set(v.filePath, list);
  }

  for (const [filePath, fileViolations] of groupedByFile.entries()) {
    out += `${CYAN}${BOLD}📁 ${filePath}${RESET}\n`;

    for (const v of fileViolations) {
      const sevColor =
        v.severity === 'CRITICAL' ? RED : v.severity === 'LOW' ? CYAN : YELLOW;
      out += `  ${sevColor}● [Line ${v.lineNumber}] ${BOLD}${v.patternName}${RESET} ${DIM}(${v.category}, ${v.severity})${RESET}\n`;
      out += `    ${DIM}Description:${RESET} ${v.description}\n`;
      if (v.validityHint) {
        out += `    ${DIM}Hint:${RESET}        ${YELLOW}${v.validityHint}${RESET}\n`;
      }
      out += `    ${DIM}Detected:${RESET}    ${RED}${BOLD}${v.maskedSecret}${RESET}`;
      if (v.entropy !== undefined) {
        out += ` ${DIM}(Entropy: ${v.entropy})${RESET}`;
      }
      out += `\n`;
      out += `    ${DIM}Code:${RESET}        ${highlightLine(v.lineContent, v.matchedSecret)}\n\n`;
    }
  }

  out += `${BOLD}How to resolve before committing:${RESET}\n`;
  out += `  1. Auto-move to .env: ${CYAN}npx @lazycoder11/leakcheck --fix${RESET}\n`;
  out += `  2. Or manually move keys to ${CYAN}.env${RESET} and reference ${CYAN}process.env.YOUR_KEY${RESET}\n`;
  out += `  3. Unstage file: ${CYAN}git restore --staged <file>${RESET}\n`;
  out += `  4. If this is a false positive, append ${DIM}// leakcheck-ignore${RESET} to the line.\n`;

  return out;
}

function highlightLine(line: string, secret: string): string {
  if (!secret) return line;
  const idx = line.indexOf(secret);
  if (idx === -1) return line;

  const before = line.substring(0, idx);
  const matched = line.substring(idx, idx + secret.length);
  const after = line.substring(idx + secret.length);

  return `${DIM}${before}${RESET}${RED}${BOLD}${matched}${RESET}${DIM}${after}${RESET}`;
}

export function formatJsonOutput(violations: Violation[]): string {
  return JSON.stringify(violations, null, 2);
}

function toSarifLevel(severity: Violation['severity']): 'error' | 'warning' | 'note' {
  switch (severity) {
    case 'CRITICAL':
    case 'HIGH':
      return 'error';
    case 'MEDIUM':
      return 'warning';
    case 'LOW':
      return 'note';
  }
}

function toSecuritySeverityScore(severity: Violation['severity']): string {
  switch (severity) {
    case 'CRITICAL':
      return '9.5';
    case 'HIGH':
      return '8.0';
    case 'MEDIUM':
      return '5.5';
    case 'LOW':
      return '3.0';
  }
}

export function formatSarifOutput(violations: Violation[], version = '1.1.0'): string {
  const triggeredRuleIds = new Set(violations.map(v => v.patternId));
  const patternById = new Map(BUILTIN_PATTERNS.map(p => [p.id, p]));

  const rules = Array.from(triggeredRuleIds).map(ruleId => {
    const p = patternById.get(ruleId);
    const severity = p?.severity ?? 'HIGH';
    return {
      id: ruleId,
      name: p?.name ?? ruleId,
      shortDescription: {
        text: p?.name ?? ruleId
      },
      fullDescription: {
        text: p?.description ?? 'Potential hardcoded secret or credential detected.'
      },
      defaultConfiguration: {
        level: toSarifLevel(severity)
      },
      properties: {
        tags: ['security', 'secrets', ...(p ? [p.category] : [])],
        'security-severity': toSecuritySeverityScore(severity)
      }
    };
  });

  const results = violations.map(v => ({
    ruleId: v.patternId,
    level: toSarifLevel(v.severity),
    message: {
      text: v.validityHint
        ? `${v.patternName} detected (${v.maskedSecret}). ${v.validityHint}`
        : `${v.patternName} detected (${v.maskedSecret}).`
    },
    locations: [
      {
        physicalLocation: {
          artifactLocation: {
            uri: v.filePath.replace(/\\/g, '/')
          },
          region: {
            startLine: v.lineNumber
          }
        }
      }
    ],
    properties: {
      category: v.category,
      severity: v.severity,
      entropy: v.entropy,
      validityHint: v.validityHint
    }
  }));

  const sarif = {
    $schema:
      'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'leakcheck',
            fullName: '@lazycoder11/leakcheck',
            version,
            informationUri: 'https://github.com/LazyCoder11/leakcheck',
            rules
          }
        },
        results
      }
    ]
  };

  return JSON.stringify(sarif, null, 2);
}
