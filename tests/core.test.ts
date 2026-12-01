import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { calculateShannonEntropy, maskSecret } from '../src/entropy.js';
import { isBuiltinSkippedPath } from '../src/config.js';
import { getValidityHint, adjustSeverityForHint } from '../src/hints.js';
import { formatSarifOutput } from '../src/formatter.js';
import { applyFixes } from '../src/fixer.js';
import { runScan, scanContent } from '../src/scanner.js';
import { parseMultiFileDiff } from '../src/git.js';

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function makeFakeSecret(prefix: string, bodyLen: number): string {
  const chars = 'aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789';
  let body = '';
  for (let i = 0; i < bodyLen; i++) {
    body += chars[(i * 7 + 5) % chars.length];
  }
  return prefix + body;
}

describe('entropy & masking', () => {
  it('computes low entropy for repetitive strings and high entropy for random keys', () => {
    assert.ok(calculateShannonEntropy('aaaaaaaaaa') < 1);
    assert.ok(calculateShannonEntropy(makeFakeSecret('sk-proj-', 40)) >= 4.2);
  });

  it('masks secrets safely', () => {
    assert.equal(maskSecret('short'), 'sh****');
    assert.equal(maskSecret('sk_live_abcdefgh1234'), 'sk_live****...1234');
  });
});

describe('skip rules for lockfiles, images, minified files, and test fixtures', () => {
  it('skips lockfiles, images, minified bundles, and fixtures by default', () => {
    assert.equal(isBuiltinSkippedPath('package-lock.json'), true);
    assert.equal(isBuiltinSkippedPath('yarn.lock'), true);
    assert.equal(isBuiltinSkippedPath('pnpm-lock.yaml'), true);
    assert.equal(isBuiltinSkippedPath('Cargo.lock'), true);
    assert.equal(isBuiltinSkippedPath('assets/logo.png'), true);
    assert.equal(isBuiltinSkippedPath('fonts/inter.woff2'), true);
    assert.equal(isBuiltinSkippedPath('public/vendor.min.js'), true);
    assert.equal(isBuiltinSkippedPath('public/app.bundle.js'), true);
    assert.equal(isBuiltinSkippedPath('tests/__fixtures__/keys.ts'), true);
    assert.equal(isBuiltinSkippedPath('test/fixtures/sample.json'), true);
    assert.equal(isBuiltinSkippedPath('src/index.ts'), false);
  });

  it('allows fixtures when includeFixtures is true', () => {
    assert.equal(isBuiltinSkippedPath('tests/__fixtures__/keys.ts', true), false);
    assert.equal(isBuiltinSkippedPath('package-lock.json', true), true);
  });
});

describe('key validity hints', () => {
  it('distinguishes live vs test Stripe keys', () => {
    const live = makeFakeSecret('sk_live_', 28);
    const test = makeFakeSecret('sk_test_', 28);

    const liveHint = getValidityHint('stripe-secret-key', live, `const k = "${live}";`);
    const testHint = getValidityHint('stripe-secret-key', test, `const k = "${test}";`);

    assert.ok(liveHint && liveHint.includes('LIVE Stripe'));
    assert.ok(testHint && testHint.includes('TEST/sandbox'));
    assert.equal(adjustSeverityForHint('CRITICAL', 'stripe-secret-key', live), 'CRITICAL');
    assert.equal(adjustSeverityForHint('CRITICAL', 'stripe-secret-key', test), 'LOW');
  });

  it('identifies AWS live vs temporary STS keys and local vs remote DB URIs', () => {
    const iamHint = getValidityHint('aws-access-key', 'AKIA' + 'ABCDEFGH12345678', '');
    const stsHint = getValidityHint('aws-access-key', 'ASIA' + 'ABCDEFGH12345678', '');
    assert.ok(iamHint?.includes('Long-term IAM'));
    assert.ok(stsHint?.includes('Temporary AWS STS'));

    const localDb = getValidityHint(
      'postgres-uri-credentials',
      'postgres://dev:pass@' + 'localhost:5432/app',
      'postgres://dev:pass@' + 'localhost:5432/app'
    );
    const remoteDb = getValidityHint(
      'postgres-uri-credentials',
      'postgres://prod:pass@' + 'db.acme.io:5432/app',
      'postgres://prod:pass@' + 'db.acme.io:5432/app'
    );
    assert.ok(localDb?.includes('Local/container'));
    assert.ok(remoteDb?.includes('Remote database'));
  });
});

describe('SARIF output & CI exit codes', () => {
  it('produces valid SARIF v2.1.0 output', () => {
    const fakeStripe = makeFakeSecret('sk_live_', 28);
    const violations = scanContent('src/pay.ts', `const stripeKey = "${fakeStripe}";`);
    assert.equal(violations.length, 1);

    const sarif = JSON.parse(formatSarifOutput(violations, '1.1.0')) as {
      version: string;
      runs: Array<{
        tool: { driver: { name: string; rules: Array<{ id: string }> } };
        results: Array<{ ruleId: string; level: string; locations: unknown[] }>;
      }>;
    };

    assert.equal(sarif.version, '2.1.0');
    assert.equal(sarif.runs[0].tool.driver.name, 'leakcheck');
    assert.equal(sarif.runs[0].tool.driver.rules[0].id, 'stripe-secret-key');
    assert.equal(sarif.runs[0].results.length, 1);
    assert.equal(sarif.runs[0].results[0].level, 'error');
  });

  it('returns CI exit code 0 when clean, 1 when secret found, and 2 on CLI error', () => {
    const tmpDir = makeTempDir('leakchecker-ci-');
    try {
      const cliPath = path.resolve(process.cwd(), 'dist', 'cli.js');
      const cleanFile = path.join(tmpDir, 'clean.ts');
      const dirtyFile = path.join(tmpDir, 'dirty.ts');
      fs.writeFileSync(cleanFile, 'export const ok = process.env.API_KEY;\n');
      fs.writeFileSync(dirtyFile, `export const key = "${makeFakeSecret('ghp_', 36)}";\n`);

      const cleanRes = spawnSync(process.execPath, [cliPath, '--file', cleanFile, '--format', 'sarif'], {
        cwd: tmpDir,
        encoding: 'utf-8'
      });
      assert.equal(cleanRes.status, 0);
      assert.equal(JSON.parse(cleanRes.stdout).runs[0].results.length, 0);

      const dirtyRes = spawnSync(process.execPath, [cliPath, '--file', dirtyFile, '--format', 'sarif'], {
        cwd: tmpDir,
        encoding: 'utf-8'
      });
      assert.equal(dirtyRes.status, 1);
      assert.equal(JSON.parse(dirtyRes.stdout).runs[0].results.length, 1);

      const errRes = spawnSync(process.execPath, [cliPath, '--format', 'xml'], {
        cwd: tmpDir,
        encoding: 'utf-8'
      });
      assert.equal(errRes.status, 2);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});

describe('--fix helper', () => {
  it('moves detected secrets into .env, updates .gitignore, and swaps in process.env.X', () => {
    const tmpDir = makeTempDir('leakchecker-fix-');
    try {
      const target = path.join(tmpDir, 'config.ts');
      const fakeOpenAi = makeFakeSecret('sk-proj-', 40);
      const fakeStripe = makeFakeSecret('sk_live_', 28);
      fs.writeFileSync(
        target,
        `export const openaiKey = "${fakeOpenAi}";\nexport const stripeKey = '${fakeStripe}';\n`
      );
      fs.writeFileSync(path.join(tmpDir, '.gitignore'), 'node_modules/\n');

      const violations = runScan({ cwd: tmpDir, files: ['config.ts'] });
      assert.equal(violations.length, 2);

      const fixed = applyFixes(violations, tmpDir);
      assert.equal(fixed.length, 2);

      const updatedCode = fs.readFileSync(target, 'utf-8');
      assert.equal(
        updatedCode,
        'export const openaiKey = process.env.OPENAI_KEY;\nexport const stripeKey = process.env.STRIPE_KEY;\n'
      );

      const envContent = fs.readFileSync(path.join(tmpDir, '.env'), 'utf-8');
      assert.ok(envContent.includes(`OPENAI_KEY=${fakeOpenAi}`));
      assert.ok(envContent.includes(`STRIPE_KEY=${fakeStripe}`));

      const gitignore = fs.readFileSync(path.join(tmpDir, '.gitignore'), 'utf-8');
      assert.ok(gitignore.includes('.env'));

      // Re-scan should now be clean
      const remaining = runScan({ cwd: tmpDir, files: ['config.ts'] });
      assert.equal(remaining.length, 0);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});

describe('multi-file staged diff parsing & git staged scan', () => {
  it('parses multi-file diff hunks accurately', () => {
    const sampleDiff = [
      'diff --git a/src/a.ts b/src/a.ts',
      'new file mode 100644',
      '--- /dev/null',
      '+++ b/src/a.ts',
      '@@ -0,0 +1,2 @@',
      '+const x = 1;',
      '+const y = 2;',
      'diff --git a/src/b.ts b/src/b.ts',
      '--- a/src/b.ts',
      '+++ b/src/b.ts',
      '@@ -10,0 +11 @@',
      '+const z = 3;'
    ].join('\n');

    const files = parseMultiFileDiff(sampleDiff);
    assert.equal(files.length, 2);
    assert.equal(files[0].filePath, 'src/a.ts');
    assert.equal(files[0].status, 'added');
    assert.equal(files[0].hunks[0].addedLines[1].lineNumber, 2);
    assert.equal(files[1].filePath, 'src/b.ts');
    assert.equal(files[1].hunks[0].addedLines[0].lineNumber, 11);
  });

  it('detects staged secrets in an actual git repo', () => {
    const tmpDir = makeTempDir('leakchecker-git-');
    try {
      execFileSync('git', ['init'], { cwd: tmpDir, stdio: 'ignore' });
      const fakeGh = makeFakeSecret('ghp_', 36);
      fs.writeFileSync(path.join(tmpDir, 'index.ts'), `const token = "${fakeGh}";\n`);
      execFileSync('git', ['add', 'index.ts'], { cwd: tmpDir, stdio: 'ignore' });

      const violations = runScan({ cwd: tmpDir });
      assert.equal(violations.length, 1);
      assert.equal(violations[0].patternId, 'github-personal-token');
      assert.equal(violations[0].filePath, 'index.ts');
      assert.equal(violations[0].lineNumber, 1);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
