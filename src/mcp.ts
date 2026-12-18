import {
  DEMO_HEADER_BLOCK,
  InputError,
  RULE_RANGE,
  asObject,
  auditCsp,
  buildStrictCspFromScripts,
  normalizeAlgorithm,
  type StrictFromScriptsOptions,
} from './engine/index.ts';

interface JsonRpcRequest {
  jsonrpc?: string;
  id?: string | number | null;
  method?: string;
  params?: unknown;
}

type Json = Record<string, unknown>;

const AUDIT_NONCE = 'MCP_REPLACE_WITH_FRESH_NONCE';

function send(message: Json): void {
  process.stdout.write(`${JSON.stringify(message)}\n`);
}

function sendResult(id: string | number | null, result: Json): void {
  send({ jsonrpc: '2.0', id, result });
}

function sendError(id: string | number | null, code: number, message: string): void {
  send({ jsonrpc: '2.0', id, error: { code, message } });
}

const TOOLS = [
  {
    name: 'audit_csp_policy',
    description:
      `Audit a Content-Security-Policy and HTTP security header set against CSPForge rules ${RULE_RANGE}. Returns an A-F grade, findings with evidence and remediation, header checks, and a strict CSP Level 3 hardened rewrite.`,
    inputSchema: {
      type: 'object',
      properties: {
        headers: {
          type: 'string',
          description: 'Full HTTP response header block or raw Content-Security-Policy value.',
        },
        csp: {
          type: 'string',
          description: 'Content-Security-Policy header value only (alias for headers).',
        },
        policy: {
          type: 'string',
          description: 'Raw CSP policy string (alias for headers).',
        },
        header: {
          type: 'string',
          description: 'Raw header or CSP value alias for headers.',
        },
        input: {
          type: 'string',
          description: 'Raw header or CSP value alias for headers.',
        },
        demo: {
          type: 'boolean',
          description: 'Audit the built-in vulnerable SaaS demo policy.',
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'build_strict_csp',
    description:
      'Build a strict CSP Level 3 policy with a fresh nonce, strict-dynamic, object-src none, base-uri none, frame-ancestors none, companion HTTP security headers, and optional SHA-256/SHA-384 hashes for inline scripts and styles.',
    inputSchema: {
      type: 'object',
      properties: {
        nonce: {
          type: 'string',
          description: 'Optional base64/base64url nonce value. A fresh 128-bit nonce is generated when omitted.',
        },
        scripts: {
          type: 'array',
          items: { type: 'string' },
          description: 'Exact inline script texts to hash and add to script-src.',
        },
        script: {
          type: 'string',
          description: 'Single inline script text to hash (alias for scripts).',
        },
        styles: {
          type: 'array',
          items: { type: 'string' },
          description: 'Exact inline style texts to hash and add to style-src.',
        },
        style: {
          type: 'string',
          description: 'Single inline style text to hash (alias for styles).',
        },
        algorithm: {
          type: 'string',
          enum: ['sha256', 'sha384'],
          description: 'Hash algorithm for inline scripts and styles. Defaults to sha256.',
        },
        report_uri: {
          type: 'string',
          description: 'Optional report-uri directive value.',
        },
        include_trusted_types: {
          type: 'boolean',
          description: 'Add require-trusted-types-for script and trusted-types default directives.',
        },
        upgrade_insecure_requests: {
          type: 'boolean',
          description: 'Include upgrade-insecure-requests. Defaults to true.',
        },
        allow_unsafe_inline_styles: {
          type: 'boolean',
          description: 'Allow unsafe-inline in style-src. Not recommended.',
        },
      },
      additionalProperties: false,
    },
  },
];

function resolveAuditInput(args: unknown): string | Record<string, unknown> {
  if (args === undefined || args === null) return DEMO_HEADER_BLOCK;
  if (typeof args === 'string') return args;
  const obj = asObject(args);
  if (!obj) throw new InputError('Tool arguments must be an object');
  if (typeof obj.headers === 'string') return obj.headers;
  if (typeof obj.csp === 'string') return obj.csp;
  if (typeof obj.policy === 'string') return obj.policy;
  if (typeof obj.header === 'string') return obj.header;
  if (typeof obj.input === 'string') return obj.input;
  if (obj.demo === true) return DEMO_HEADER_BLOCK;
  if (typeof obj['Content-Security-Policy'] === 'string' || typeof obj['content-security-policy'] === 'string') {
    return obj;
  }
  if (Object.keys(obj).length === 0) return DEMO_HEADER_BLOCK;
  throw new InputError('Provide headers, csp, policy, or demo: true');
}

function resolveBuildOptions(args: unknown): StrictFromScriptsOptions {
  if (args === undefined || args === null) return {};
  const obj = asObject(args);
  if (!obj) throw new InputError('Tool arguments must be an object');
  const options: StrictFromScriptsOptions = {};
  if (obj.nonce !== undefined) {
    if (typeof obj.nonce !== 'string') throw new InputError('nonce must be a string');
    options.nonce = obj.nonce;
  }
  if (obj.scripts !== undefined || typeof obj.script === 'string') {
    if (obj.script !== undefined && typeof obj.script !== 'string') throw new InputError('script must be a string');
    if (obj.scripts !== undefined && (!Array.isArray(obj.scripts) || obj.scripts.some((item) => typeof item !== 'string'))) {
      throw new InputError('scripts must be an array of strings');
    }
    options.scripts = [
      ...(typeof obj.script === 'string' ? [obj.script] : []),
      ...((obj.scripts as string[] | undefined) ?? []),
    ];
  }
  if (obj.styles !== undefined || typeof obj.style === 'string') {
    if (obj.style !== undefined && typeof obj.style !== 'string') throw new InputError('style must be a string');
    if (obj.styles !== undefined && (!Array.isArray(obj.styles) || obj.styles.some((item) => typeof item !== 'string'))) {
      throw new InputError('styles must be an array of strings');
    }
    options.styles = [
      ...(typeof obj.style === 'string' ? [obj.style] : []),
      ...((obj.styles as string[] | undefined) ?? []),
    ];
  }
  if (obj.algorithm !== undefined) {
    options.algorithm = normalizeAlgorithm(obj.algorithm);
  }
  const reportUri = obj.report_uri ?? obj.reportUri;
  if (reportUri !== undefined) {
    if (typeof reportUri !== 'string') throw new InputError('report_uri must be a string');
    options.reportUri = reportUri;
  }
  const trustedTypes = obj.include_trusted_types ?? obj.includeTrustedTypes;
  if (trustedTypes !== undefined) {
    if (typeof trustedTypes !== 'boolean') throw new InputError('include_trusted_types must be a boolean');
    options.includeTrustedTypes = trustedTypes;
  }
  const upgrade = obj.upgrade_insecure_requests ?? obj.upgradeInsecureRequests;
  if (upgrade !== undefined) {
    if (typeof upgrade !== 'boolean') throw new InputError('upgrade_insecure_requests must be a boolean');
    options.upgradeInsecureRequests = upgrade;
  }
  const unsafeStyles = obj.allow_unsafe_inline_styles ?? obj.allowUnsafeInlineStyles;
  if (unsafeStyles !== undefined) {
    if (typeof unsafeStyles !== 'boolean') throw new InputError('allow_unsafe_inline_styles must be a boolean');
    options.allowUnsafeInlineStyles = unsafeStyles;
  }
  return options;
}

function textResult(value: unknown, isError = false): Json {
  const text = typeof value === 'string' ? value : JSON.stringify(value, null, 2);
  return { content: [{ type: 'text', text }], isError };
}

async function callTool(name: string, args: unknown): Promise<Json> {
  if (name === 'audit_csp_policy') {
    const input = resolveAuditInput(args);
    return textResult(auditCsp(input, { nonce: AUDIT_NONCE }));
  }
  if (name === 'build_strict_csp') {
    const options = resolveBuildOptions(args);
    return textResult(await buildStrictCspFromScripts(options));
  }
  throw new InputError(`Unknown tool: ${name}`);
}

async function handleRequest(request: JsonRpcRequest): Promise<void> {
  const id = request.id;
  const isNotification = id === undefined;
  const method = request.method;
  if (typeof method !== 'string') {
    if (!isNotification) sendError(id ?? null, -32600, 'Invalid Request');
    return;
  }
  if (isNotification) return;
  const reqId = id ?? null;
  const params = asObject(request.params) ?? {};

  if (method === 'initialize') {
    const protocolVersion = typeof params.protocolVersion === 'string' ? params.protocolVersion : '2024-11-05';
    sendResult(reqId, {
      protocolVersion,
      capabilities: { tools: { listChanged: false } },
      serverInfo: { name: 'cspforge', version: '1.0.0' },
      instructions:
        'CSPForge CSP Level 3 and HTTP security header auditor. Call audit_csp_policy with a header block or demo:true, and build_strict_csp with inline scripts/styles to hash.',
    });
    return;
  }
  if (method === 'ping') {
    sendResult(reqId, {});
    return;
  }
  if (method === 'tools/list') {
    sendResult(reqId, { tools: TOOLS });
    return;
  }
  if (method === 'tools/call') {
    const name = params.name;
    if (typeof name !== 'string') {
      sendError(reqId, -32602, 'Tool name is required');
      return;
    }
    if (!TOOLS.some((tool) => tool.name === name)) {
      sendError(reqId, -32602, `Unknown tool: ${name}`);
      return;
    }
    try {
      const result = await callTool(name, params.arguments);
      sendResult(reqId, result);
    } catch (error) {
      const message = error instanceof Error ? error.message : 'Tool execution failed';
      sendResult(reqId, textResult(message, true));
    }
    return;
  }
  if (method === 'resources/list') {
    sendResult(reqId, { resources: [] });
    return;
  }
  if (method === 'prompts/list') {
    sendResult(reqId, { prompts: [] });
    return;
  }
  sendError(reqId, -32601, 'Method not found');
}

async function handleLine(line: string): Promise<void> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(line);
  } catch {
    sendError(null, -32700, 'Parse error');
    return;
  }
  if (Array.isArray(parsed)) {
    for (const item of parsed) {
      if (asObject(item)) await handleRequest(item as JsonRpcRequest);
    }
    return;
  }
  if (!asObject(parsed)) {
    sendError(null, -32600, 'Invalid Request');
    return;
  }
  await handleRequest(parsed as JsonRpcRequest);
}

let started = false;

export function runMcp(): void {
  if (started) return;
  started = true;
  let buffer = '';
  let chain: Promise<void> = Promise.resolve();
  const enqueue = (line: string) => {
    chain = chain
      .then(() => handleLine(line))
      .catch(() => {
        sendError(null, -32603, 'Internal error');
      });
  };
  process.stdin.setEncoding('utf8');
  process.stdin.on('data', (chunk: string) => {
    buffer += chunk;
    for (;;) {
      if (/^content-length:/i.test(buffer)) {
        const headerEnd = buffer.indexOf('\r\n\r\n');
        if (headerEnd < 0) return;
        const header = buffer.slice(0, headerEnd);
        const match = /content-length:\s*(\d+)/i.exec(header);
        if (!match) {
          buffer = buffer.slice(headerEnd + 4);
          continue;
        }
        const length = Number(match[1]);
        const start = headerEnd + 4;
        if (buffer.length < start + length) return;
        const body = buffer.slice(start, start + length);
        buffer = buffer.slice(start + length);
        enqueue(body);
        continue;
      }
      const newline = buffer.indexOf('\n');
      if (newline < 0) return;
      const line = buffer.slice(0, newline).trim();
      buffer = buffer.slice(newline + 1);
      if (line) enqueue(line);
    }
  });
  process.stdin.on('end', () => {
    const remaining = buffer.trim();
    buffer = '';
    if (remaining) enqueue(remaining);
  });
}

const entry = process.argv[1] ?? '';
if (/(?:^|\/)mcp\.(?:ts|js|mjs)$/.test(entry)) {
  runMcp();
}
