import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawn } from 'node:child_process';
import { evaluateClaudeHookPayload } from '../src/claude-hook.js';
import { handleMcpMessage } from '../src/mcp.js';
import { installAgentIntegrations } from '../src/agent-installer.js';

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function makeFakeSecret(prefix: string, bodyLen: number): string {
  const chars = 'aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789';
  let body = '';
  for (let i = 0; i < bodyLen; i++) {
    body += chars[(i * 11 + 3) % chars.length];
  }
  return prefix + body;
}

describe('Claude Code hook', () => {
  it('blocks Write when content contains a secret', () => {
    const fakeKey = makeFakeSecret('sk-proj-', 40);
    const payload = JSON.stringify({
      tool_name: 'Write',
      tool_input: {
        file_path: 'src/api.ts',
        content: `export const key = "${fakeKey}";\n`
      }
    });

    const res = evaluateClaudeHookPayload(payload);
    assert.equal(res.blocked, true);
    assert.equal(res.violations.length, 1);
    assert.ok(res.message.includes('blocked Write'));
  });

  it('blocks Edit and MultiEdit when new_string contains a secret', () => {
    const fakeStripe = makeFakeSecret('sk_live_', 28);
    const editRes = evaluateClaudeHookPayload(
      JSON.stringify({
        tool_name: 'Edit',
        tool_input: {
          file_path: 'src/pay.ts',
          new_string: `const s = "${fakeStripe}";`
        }
      })
    );
    assert.equal(editRes.blocked, true);

    const multiRes = evaluateClaudeHookPayload(
      JSON.stringify({
        tool_name: 'MultiEdit',
        tool_input: {
          file_path: 'src/pay.ts',
          edits: [{ old_string: 'a', new_string: `const s = "${fakeStripe}";` }]
        }
      })
    );
    assert.equal(multiRes.blocked, true);
  });

  it('blocks Bash git commit when staged changes contain a secret', () => {
    const tmpDir = makeTempDir('leakchecker-hook-');
    try {
      execFileSync('git', ['init'], { cwd: tmpDir, stdio: 'ignore' });
      const fakeGh = makeFakeSecret('ghp_', 36);
      fs.writeFileSync(path.join(tmpDir, 'secret.ts'), `const gh = "${fakeGh}";\n`);
      execFileSync('git', ['add', 'secret.ts'], { cwd: tmpDir, stdio: 'ignore' });

      const commitRes = evaluateClaudeHookPayload(
        JSON.stringify({
          tool_name: 'Bash',
          tool_input: { command: 'git commit -m "test"' },
          cwd: tmpDir
        })
      );
      assert.equal(commitRes.blocked, true);
      assert.equal(commitRes.violations.length, 1);

      const safeBashRes = evaluateClaudeHookPayload(
        JSON.stringify({
          tool_name: 'Bash',
          tool_input: { command: 'git status' },
          cwd: tmpDir
        })
      );
      assert.equal(safeBashRes.blocked, false);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});

describe('MCP server', () => {
  it('handles initialize, tools/list, scan_file, scan_staged, and scan_content', () => {
    const init = handleMcpMessage({ jsonrpc: '2.0', id: 1, method: 'initialize' }, '1.1.0');
    assert.ok(init?.result);

    const list = handleMcpMessage({ jsonrpc: '2.0', id: 2, method: 'tools/list' });
    const tools = (list?.result as { tools: Array<{ name: string }> }).tools;
    assert.ok(tools.some(t => t.name === 'scan_staged'));
    assert.ok(tools.some(t => t.name === 'scan_file'));
    assert.ok(tools.some(t => t.name === 'scan_all'));
    assert.ok(tools.some(t => t.name === 'scan_content'));

    const tmpDir = makeTempDir('leakchecker-mcp-');
    try {
      execFileSync('git', ['init'], { cwd: tmpDir, stdio: 'ignore' });
      const fakeKey = makeFakeSecret('hf_', 34);
      fs.writeFileSync(path.join(tmpDir, 'hf.ts'), `export const hf = "${fakeKey}";\n`);
      execFileSync('git', ['add', 'hf.ts'], { cwd: tmpDir, stdio: 'ignore' });

      const scanFileRes = handleMcpMessage({
        jsonrpc: '2.0',
        id: 3,
        method: 'tools/call',
        params: { name: 'scan_file', arguments: { filePath: 'hf.ts', cwd: tmpDir } }
      });
      const fileText = (scanFileRes?.result as { content: Array<{ text: string }> }).content[0].text;
      const parsedFile = JSON.parse(fileText) as Array<{ patternId: string }>;
      assert.equal(parsedFile.length, 1);
      assert.equal(parsedFile[0].patternId, 'huggingface-user-access-token');

      const scanStagedRes = handleMcpMessage({
        jsonrpc: '2.0',
        id: 4,
        method: 'tools/call',
        params: { name: 'scan_staged', arguments: { cwd: tmpDir } }
      });
      const stagedText = (scanStagedRes?.result as { content: Array<{ text: string }> }).content[0].text;
      const parsedStaged = JSON.parse(stagedText) as Array<{ patternId: string }>;
      assert.equal(parsedStaged.length, 1);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('responds over stdio JSON-RPC when launched with --mcp', async () => {
    const cliPath = path.resolve(process.cwd(), 'dist', 'cli.js');
    const child = spawn(process.execPath, [cliPath, '--mcp'], {
      stdio: ['pipe', 'pipe', 'pipe']
    });

    const response = await new Promise<string>((resolve, reject) => {
      let out = '';
      const timer = setTimeout(() => reject(new Error('MCP stdio timeout')), 5000);
      child.stdout.on('data', (chunk: Buffer) => {
        out += chunk.toString('utf-8');
        if (out.includes('\n')) {
          clearTimeout(timer);
          resolve(out.trim());
        }
      });
      child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }) + '\n');
    });

    child.kill();
    const parsed = JSON.parse(response) as { result: { tools: Array<{ name: string }> } };
    assert.ok(parsed.result.tools.some(t => t.name === 'scan_staged'));
  });
});

describe('--install-agent', () => {
  it('installs Claude hooks, MCP configs, Cursor rules, and Claude skill idempotently', () => {
    const tmpDir = makeTempDir('leakchecker-install-');
    try {
      fs.writeFileSync(
        path.join(tmpDir, '.mcp.json'),
        JSON.stringify({ mcpServers: { existing: { command: 'echo' } } })
      );

      const first = installAgentIntegrations(tmpDir);
      assert.equal(first.updatedFiles.length, 5);

      const settings = JSON.parse(
        fs.readFileSync(path.join(tmpDir, '.claude', 'settings.json'), 'utf-8')
      ) as { hooks: { PreToolUse: Array<{ matcher: string }> } };
      assert.equal(settings.hooks.PreToolUse.length, 2);

      const mcp = JSON.parse(fs.readFileSync(path.join(tmpDir, '.mcp.json'), 'utf-8')) as {
        mcpServers: Record<string, unknown>;
      };
      assert.ok(mcp.mcpServers.existing);
      assert.ok(mcp.mcpServers.leakcheck);

      assert.ok(fs.existsSync(path.join(tmpDir, '.cursor', 'rules', 'leakcheck.mdc')));
      assert.ok(fs.existsSync(path.join(tmpDir, '.claude', 'skills', 'leakcheck', 'SKILL.md')));

      // Run a second time to verify idempotency (no duplicate hooks)
      installAgentIntegrations(tmpDir);
      const settings2 = JSON.parse(
        fs.readFileSync(path.join(tmpDir, '.claude', 'settings.json'), 'utf-8')
      ) as { hooks: { PreToolUse: Array<{ matcher: string }> } };
      assert.equal(settings2.hooks.PreToolUse.length, 2);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
