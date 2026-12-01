import { runScan, scanContent } from './scanner.js';
import { formatJsonOutput } from './formatter.js';

export interface JsonRpcRequest {
  jsonrpc: '2.0';
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

export interface JsonRpcResponse {
  jsonrpc: '2.0';
  id: string | number | null;
  result?: unknown;
  error?: {
    code: number;
    message: string;
  };
}

const MCP_TOOLS = [
  {
    name: 'scan_staged',
    description:
      'Scan staged git changes for accidentally committed API keys, tokens, or secrets. Returns the --json violation report.',
    inputSchema: {
      type: 'object',
      properties: {
        cwd: {
          type: 'string',
          description: 'Repository working directory (defaults to current working directory).'
        }
      }
    }
  },
  {
    name: 'scan_file',
    description:
      'Scan a specific file on disk for hardcoded secrets or credentials. Returns the --json violation report.',
    inputSchema: {
      type: 'object',
      properties: {
        filePath: {
          type: 'string',
          description: 'Path to the file to scan (absolute or relative to cwd).'
        },
        cwd: {
          type: 'string',
          description: 'Base working directory (defaults to current working directory).'
        }
      },
      required: ['filePath']
    }
  },
  {
    name: 'scan_all',
    description:
      'Audit all non-ignored files in a workspace for hardcoded secrets. Returns the --json violation report.',
    inputSchema: {
      type: 'object',
      properties: {
        cwd: {
          type: 'string',
          description: 'Workspace directory to audit (defaults to current working directory).'
        },
        includeFixtures: {
          type: 'boolean',
          description: 'Include test fixtures directories when scanning.'
        }
      }
    }
  },
  {
    name: 'scan_content',
    description:
      'Scan in-memory code or text content before writing it to a file. Returns the --json violation report.',
    inputSchema: {
      type: 'object',
      properties: {
        filePath: {
          type: 'string',
          description: 'Target file path (used for ignore and skip rules).'
        },
        content: {
          type: 'string',
          description: 'Raw file content to scan.'
        },
        cwd: {
          type: 'string',
          description: 'Base working directory for config/ignore resolution.'
        }
      },
      required: ['filePath', 'content']
    }
  }
];

export function handleMcpMessage(
  request: JsonRpcRequest,
  version = '1.1.0'
): JsonRpcResponse | null {
  // Notifications do not have an id and expect no response
  if (request.id === undefined) {
    return null;
  }

  const id = request.id;

  switch (request.method) {
    case 'initialize':
      return {
        jsonrpc: '2.0',
        id,
        result: {
          protocolVersion: '2024-11-05',
          capabilities: {
            tools: {}
          },
          serverInfo: {
            name: 'leakcheck',
            version
          }
        }
      };

    case 'ping':
      return {
        jsonrpc: '2.0',
        id,
        result: {}
      };

    case 'tools/list':
      return {
        jsonrpc: '2.0',
        id,
        result: {
          tools: MCP_TOOLS
        }
      };

    case 'tools/call':
      return handleToolCall(id, request.params ?? {});

    default:
      return {
        jsonrpc: '2.0',
        id,
        error: {
          code: -32601,
          message: `Method not found: ${request.method}`
        }
      };
  }
}

function handleToolCall(
  id: string | number | null,
  params: Record<string, unknown>
): JsonRpcResponse {
  const toolName = typeof params.name === 'string' ? params.name : '';
  const args =
    typeof params.arguments === 'object' && params.arguments !== null
      ? (params.arguments as Record<string, unknown>)
      : {};

  try {
    const cwd = typeof args.cwd === 'string' && args.cwd ? args.cwd : process.cwd();

    if (toolName === 'scan_staged') {
      const violations = runScan({ cwd });
      return {
        jsonrpc: '2.0',
        id,
        result: {
          content: [{ type: 'text', text: formatJsonOutput(violations) }],
          isError: false
        }
      };
    }

    if (toolName === 'scan_file') {
      const filePath = typeof args.filePath === 'string' ? args.filePath : '';
      if (!filePath) {
        return {
          jsonrpc: '2.0',
          id,
          result: {
            content: [{ type: 'text', text: JSON.stringify({ error: 'filePath is required' }) }],
            isError: true
          }
        };
      }
      const violations = runScan({ cwd, files: [filePath] });
      return {
        jsonrpc: '2.0',
        id,
        result: {
          content: [{ type: 'text', text: formatJsonOutput(violations) }],
          isError: false
        }
      };
    }

    if (toolName === 'scan_all') {
      const includeFixtures = args.includeFixtures === true;
      const violations = runScan({ cwd, scanAll: true, includeFixtures });
      return {
        jsonrpc: '2.0',
        id,
        result: {
          content: [{ type: 'text', text: formatJsonOutput(violations) }],
          isError: false
        }
      };
    }

    if (toolName === 'scan_content') {
      const filePath = typeof args.filePath === 'string' ? args.filePath : 'untitled.txt';
      const content = typeof args.content === 'string' ? args.content : '';
      const violations = scanContent(filePath, content, { cwd });
      return {
        jsonrpc: '2.0',
        id,
        result: {
          content: [{ type: 'text', text: formatJsonOutput(violations) }],
          isError: false
        }
      };
    }

    return {
      jsonrpc: '2.0',
      id,
      error: {
        code: -32602,
        message: `Unknown tool: ${toolName}`
      }
    };
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : String(err);
    return {
      jsonrpc: '2.0',
      id,
      result: {
        content: [{ type: 'text', text: JSON.stringify({ error: message }) }],
        isError: true
      }
    };
  }
}

export function startMcpServer(version = '1.1.0'): void {
  let buffer = '';
  process.stdin.setEncoding('utf-8');

  process.stdin.on('data', (chunk: string) => {
    buffer += chunk;
    let newlineIdx: number;
    while ((newlineIdx = buffer.indexOf('\n')) !== -1) {
      const line = buffer.slice(0, newlineIdx).trim();
      buffer = buffer.slice(newlineIdx + 1);
      if (!line) continue;

      try {
        const msg = JSON.parse(line) as JsonRpcRequest;
        const response = handleMcpMessage(msg, version);
        if (response) {
          process.stdout.write(JSON.stringify(response) + '\n');
        }
      } catch {
        const parseError: JsonRpcResponse = {
          jsonrpc: '2.0',
          id: null,
          error: { code: -32700, message: 'Parse error' }
        };
        process.stdout.write(JSON.stringify(parseError) + '\n');
      }
    }
  });
}
