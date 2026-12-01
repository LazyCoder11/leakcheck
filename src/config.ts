import fs from 'fs';
import path from 'path';
import { Config } from './types.js';

const CONFIG_FILENAMES = ['.leakcheckrc.json', '.leakcheckerrc.json', '.envscanner.json'];
const IGNORE_FILENAMES = ['.leakcheckignore', '.leakcheckerignore', '.envignore'];

export const DEFAULT_SKIP_DIRS = new Set([
  'node_modules',
  '.git',
  'dist',
  'dist-test',
  'build',
  '.next',
  '.nuxt',
  '.output',
  'out',
  'coverage',
  'vendor',
  '__pycache__',
  '.venv',
  'venv',
  'target',
  'graphify-out'
]);

export const FIXTURE_DIRS = new Set([
  'fixtures',
  '__fixtures__',
  'testdata',
  '__snapshots__',
  'snapshots'
]);

export const LOCKFILE_NAMES = new Set([
  'package-lock.json',
  'yarn.lock',
  'pnpm-lock.yaml',
  'bun.lock',
  'bun.lockb',
  'cargo.lock',
  'gemfile.lock',
  'poetry.lock',
  'pipfile.lock',
  'composer.lock',
  'go.sum',
  'flake.lock',
  'npm-shrinkwrap.json',
  'shrinkwrap.yaml',
  'pdm.lock',
  'uv.lock',
  'mix.lock',
  'pubspec.lock'
]);

export const BINARY_OR_IMAGE_EXTENSIONS = new Set([
  // Images
  '.png', '.jpg', '.jpeg', '.gif', '.webp', '.ico', '.svg', '.bmp', '.tiff', '.tif', '.avif', '.heic',
  // Fonts
  '.woff', '.woff2', '.ttf', '.eot', '.otf',
  // Audio / Video
  '.mp3', '.mp4', '.wav', '.ogg', '.webm', '.avi', '.mov', '.flac', '.m4a',
  // Archives & Binaries
  '.pdf', '.zip', '.tar', '.gz', '.tgz', '.bz2', '.7z', '.rar', '.xz',
  '.wasm', '.exe', '.dll', '.so', '.dylib', '.bin', '.dat', '.pyc', '.class', '.jar',
  '.db', '.sqlite', '.sqlite3', '.lockb', '.map'
]);

const MINIFIED_FILE_RE = /\.(?:min|bundle|chunk)\.(?:js|mjs|cjs|css)$/i;
const FIXTURE_FILE_RE = /\.(?:snap|fixture\.\w+|fixtures\.\w+)$/i;

export function loadConfig(cwd: string = process.cwd()): Config {
  const config: Config = {
    ignoreFiles: ['.env.example', '.env.sample', '.env.template'],
    ignoreRules: [],
    entropyThreshold: 4.2,
    includeFixtures: false
  };

  for (const filename of CONFIG_FILENAMES) {
    const configPath = path.join(cwd, filename);
    if (fs.existsSync(configPath)) {
      try {
        const userConfig = JSON.parse(fs.readFileSync(configPath, 'utf-8')) as Partial<Config>;
        if (Array.isArray(userConfig.ignoreFiles)) config.ignoreFiles?.push(...userConfig.ignoreFiles);
        if (Array.isArray(userConfig.ignoreRules)) config.ignoreRules?.push(...userConfig.ignoreRules);
        if (typeof userConfig.entropyThreshold === 'number') {
          config.entropyThreshold = userConfig.entropyThreshold;
        }
        if (typeof userConfig.includeFixtures === 'boolean') {
          config.includeFixtures = userConfig.includeFixtures;
        }
      } catch {
        // Ignore invalid config formatting
      }
      break;
    }
  }

  for (const filename of IGNORE_FILENAMES) {
    const ignorePath = path.join(cwd, filename);
    if (fs.existsSync(ignorePath)) {
      try {
        const ignoreLines = fs.readFileSync(ignorePath, 'utf-8')
          .split('\n')
          .map(l => l.trim())
          .filter(l => l && !l.startsWith('#'));
        config.ignoreFiles?.push(...ignoreLines);
      } catch {
        // Ignore reading errors
      }
    }
  }

  return config;
}

export function isBuiltinSkippedPath(relativePath: string, includeFixtures = false): boolean {
  const normalized = relativePath.replace(/\\/g, '/').replace(/^\.\//, '');
  const segments = normalized.split('/');
  const baseName = (segments[segments.length - 1] ?? '').toLowerCase();

  // Check skipped directories
  for (let i = 0; i < segments.length - 1; i++) {
    const seg = segments[i].toLowerCase();
    if (DEFAULT_SKIP_DIRS.has(seg)) return true;
    if (!includeFixtures && FIXTURE_DIRS.has(seg)) return true;
  }

  // Check if path itself is a skipped directory
  if (DEFAULT_SKIP_DIRS.has(baseName)) return true;
  if (!includeFixtures && FIXTURE_DIRS.has(baseName)) return true;

  // Lockfiles
  if (LOCKFILE_NAMES.has(baseName) || baseName.endsWith('.lock')) return true;

  // Minified / bundled assets
  if (MINIFIED_FILE_RE.test(baseName)) return true;

  // Images, fonts, archives, binaries, source maps
  const ext = path.extname(baseName);
  if (ext && BINARY_OR_IMAGE_EXTENSIONS.has(ext)) return true;

  // Test fixtures
  if (!includeFixtures) {
    if (FIXTURE_FILE_RE.test(baseName)) return true;
    if (/(?:^|\/)test(?:s|data)?\/fixtures?\//i.test(normalized)) return true;
  }

  return false;
}

export function isFileIgnored(
  filePath: string,
  config: Config,
  includeFixtures = config.includeFixtures ?? false
): boolean {
  const normalized = filePath.replace(/\\/g, '/').replace(/^\.\//, '');

  if (isBuiltinSkippedPath(normalized, includeFixtures)) {
    return true;
  }

  if (!config.ignoreFiles) return false;
  return config.ignoreFiles.some(rawPattern => {
    const pattern = rawPattern.replace(/\\/g, '/').replace(/^\.\//, '');
    if (pattern.endsWith('/')) {
      return normalized.startsWith(pattern) || normalized.includes('/' + pattern);
    }
    if (pattern.startsWith('*.')) {
      return normalized.endsWith(pattern.slice(1));
    }
    return normalized === pattern || normalized.endsWith('/' + pattern);
  });
}

export function isLikelyBinaryBuffer(buf: Buffer): boolean {
  const sampleLen = Math.min(buf.length, 8192);
  for (let i = 0; i < sampleLen; i++) {
    if (buf[i] === 0) return true;
  }
  return false;
}
