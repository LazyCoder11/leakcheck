export interface SecretPattern {
  id: string;
  name: string;
  category:
    | 'cloud'
    | 'ai'
    | 'payment'
    | 'vcs'
    | 'auth'
    | 'generic'
    | 'private_key'
    | 'messaging'
    | 'devops'
    | 'database'
    | 'social'
    | 'paas';
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  regex: RegExp;
  entropyThreshold?: number;
  description: string;
}

export interface DiffHunk {
  content: string;
  oldStart: number;
  oldLines: number;
  newStart: number;
  newLines: number;
  addedLines: { lineNumber: number; content: string }[];
}

export interface StagedFile {
  filePath: string;
  status: 'added' | 'modified' | 'renamed';
  hunks: DiffHunk[];
}

export interface Violation {
  filePath: string;
  lineNumber: number;
  lineContent: string;
  matchedSecret: string;
  maskedSecret: string;
  patternId: string;
  patternName: string;
  category: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  description: string;
  validityHint?: string;
  entropy?: number;
}

export type OutputFormat = 'text' | 'json' | 'sarif';

export interface ScannerOptions {
  cwd?: string;
  stagedOnly?: boolean;
  scanAll?: boolean;
  files?: string[];
  minEntropy?: number;
  ignorePatterns?: string[];
  includeFixtures?: boolean;
  jsonOutput?: boolean;
  format?: OutputFormat;
  quiet?: boolean;
}

export interface Config {
  ignoreFiles?: string[];
  ignoreRules?: string[];
  entropyThreshold?: number;
  includeFixtures?: boolean;
}

export interface FixResult {
  filePath: string;
  lineNumber: number;
  envVarName: string;
  patternId: string;
  maskedSecret: string;
}
