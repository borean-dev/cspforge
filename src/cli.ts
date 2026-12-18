#!/usr/bin/env bun
import { readFileSync, writeFileSync } from 'node:fs';
import { basename } from 'node:path';
import {
  DEMO_HEADER_BLOCK,
  RULES,
  auditCsp,
  buildStrictCspFromScripts,
  formatAudit,
  generateNonce,
  hashInlineScript,
  normalizeAlgorithm,
  resultMeetsThreshold,
  type OutputFormat,
  type Severity,
} from './engine/index.ts';
import { runMcp } from './mcp.ts';

function usage(): string {
  return `CSPForge CLI — Content-Security-Policy Level 3 & HTTP security header auditor

Usage:
  cspforge check <headers.txt|-> [--format text|json|markdown|sarif|github] [--fail-on critical|high|medium|low|none] [--nonce <value>] [-o report]
  cspforge demo [--format text|json|markdown|sarif|github]
  cspforge hash <file|-> [--algorithm sha256|sha384] [--json]
  cspforge build [--script <file>]... [--style <file>]... [--nonce <value>] [--algorithm sha256|sha384] [--report-uri <url>] [--format header|policy|json]
  cspforge list-rules
  cspforge mcp

Examples:
  cspforge check headers.txt --format markdown --fail-on high
  cspforge check headers.txt --format github --fail-on high
  cspforge check headers.txt --format sarif --fail-on high > cspforge.sarif
  cspforge hash inline-script.js --algorithm sha384
`;
}

type FlagValue = string | true | string[];

interface Args {
  positional: string[];
  flags: Record<string, FlagValue>;
}

function parseArgs(argv: string[]): Args {
  const positional: string[] = [];
  const flags: Record<string, FlagValue> = Object.create(null);
  const addFlag = (key: string, value: string | true) => {
    const existing = flags[key];
    if (key === 'format' || key === 'fail-on') {
      if (value === true || existing !== undefined) throw new Error(`--${key} requires exactly one value`);
    }
    if (existing === undefined) {
      flags[key] = value;
    } else if (Array.isArray(existing)) {
      if (typeof value === 'string') existing.push(value);
    } else if (typeof existing === 'string' && typeof value === 'string') {
      flags[key] = [existing, value];
    } else if (typeof value === 'string') {
      flags[key] = [value];
    }
  };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--') {
      positional.push(...argv.slice(i + 1));
      break;
    }
    if (arg === '-o') {
      const next = argv[++i];
      if (next === undefined) throw new Error('-o requires a path');
      addFlag('output', next);
      continue;
    }
    if (arg.startsWith('--')) {
      const eq = arg.indexOf('=');
      if (eq > 2) {
        addFlag(arg.slice(2, eq), arg.slice(eq + 1));
        continue;
      }
      const key = arg.slice(2);
      const next = argv[i + 1];
      if (next !== undefined && !next.startsWith('-')) {
        addFlag(key, next);
        i++;
      } else {
        addFlag(key, true);
      }
      continue;
    }
    positional.push(arg);
  }
  return { positional, flags };
}

function stringFlag(args: Args, key: string): string | undefined {
  const value = args.flags[key];
  return typeof value === 'string' ? value : undefined;
}

function listFlag(args: Args, key: string): string[] {
  const value = args.flags[key];
  if (typeof value === 'string') return [value];
  if (Array.isArray(value)) return value;
  return [];
}

function booleanFlag(args: Args, key: string): boolean {
  return args.flags[key] === true || args.flags[key] === 'true';
}

function readText(source: string): string {
  return readFileSync(source === '-' ? 0 : source, 'utf8');
}

const FORMATS: Record<string, OutputFormat> = {
  text: 'text',
  json: 'json',
  markdown: 'markdown',
  md: 'markdown',
  sarif: 'sarif',
  github: 'github',
  annotations: 'github',
};

const FAIL_ON: Record<string, Severity | 'none'> = {
  critical: 'critical',
  high: 'high',
  medium: 'medium',
  low: 'low',
  none: 'none',
};

function outputText(text: string, args: Args): void {
  const output = stringFlag(args, 'output');
  if (output) {
    writeFileSync(output, text);
    return;
  }
  process.stdout.write(text);
}

async function runCheck(args: Args, demo: boolean): Promise<void> {
  const formatRaw = (stringFlag(args, 'format') ?? 'text').toLowerCase();
  if (!Object.hasOwn(FORMATS, formatRaw)) throw new Error(`Unknown format: ${formatRaw}`);
  const format = FORMATS[formatRaw];
  const failOnRaw = (stringFlag(args, 'fail-on') ?? 'high').toLowerCase();
  if (!Object.hasOwn(FAIL_ON, failOnRaw)) throw new Error(`Unknown fail-on threshold: ${failOnRaw}`);
  const failOn = FAIL_ON[failOnRaw];

  let input = DEMO_HEADER_BLOCK;
  let filename = 'headers.txt';
  if (!demo) {
    const source = args.positional[0] ?? stringFlag(args, 'file');
    if (!source) throw new Error('A headers file is required (or use "cspforge demo")');
    input = readText(source);
    filename = source === '-' ? 'headers.txt' : basename(source);
  }
  const nonce = stringFlag(args, 'nonce') ?? generateNonce();
  const result = auditCsp(input, { nonce });
  const text = formatAudit(result, format, { filename, toolUri: 'https://cspforge.dev', version: '1.0.0' });
  outputText(text, args);
  if (resultMeetsThreshold(result, failOn)) {
    process.exitCode = 1;
    process.stderr.write(
      `CSPForge gate failed: findings at or above "${failOn}" severity (grade ${result.grade.letter}, score ${result.grade.score}).\n`,
    );
  }
}

async function runHash(args: Args): Promise<void> {
  const source = args.positional[0] ?? stringFlag(args, 'file');
  if (!source) throw new Error('A script file or - is required');
  const text = readText(source);
  const algorithm = normalizeAlgorithm(stringFlag(args, 'algorithm') ?? 'sha256');
  const hash = await hashInlineScript(text, algorithm);
  const token = `'${hash}'`;
  if (booleanFlag(args, 'json') || stringFlag(args, 'format') === 'json') {
    process.stdout.write(`${JSON.stringify({ algorithm, hash, token }, null, 2)}\n`);
  } else {
    process.stdout.write(`${token}\n`);
  }
}

async function runBuild(args: Args): Promise<void> {
  const scripts = listFlag(args, 'script').map((file) => readText(file));
  const styles = listFlag(args, 'style').map((file) => readText(file));
  const algorithm = normalizeAlgorithm(stringFlag(args, 'algorithm') ?? 'sha256');
  const nonce = stringFlag(args, 'nonce');
  const reportUri = stringFlag(args, 'report-uri');
  const result = await buildStrictCspFromScripts({
    scripts,
    styles,
    algorithm,
    ...(nonce ? { nonce } : {}),
    ...(reportUri ? { reportUri } : {}),
    ...(booleanFlag(args, 'no-upgrade-insecure-requests') ? { upgradeInsecureRequests: false } : {}),
    ...(booleanFlag(args, 'include-trusted-types') ? { includeTrustedTypes: true } : {}),
    ...(booleanFlag(args, 'allow-unsafe-inline-styles') ? { allowUnsafeInlineStyles: true } : {}),
  });
  const format = (stringFlag(args, 'format') ?? 'header').toLowerCase();
  let text: string;
  if (format === 'json') {
    text = `${JSON.stringify(result, null, 2)}\n`;
  } else if (format === 'policy' || format === 'csp') {
    text = `${result.policy}\n`;
  } else if (format === 'header' || format === 'headers') {
    text = `${result.headerBlock}\n`;
  } else {
    throw new Error(`Unknown build format: ${format}`);
  }
  outputText(text, args);
}

async function main(): Promise<void> {
  const argv = process.argv.slice(2);
  if (argv.length === 0 || argv[0] === '--help' || argv[0] === '-h' || argv[0] === 'help') {
    process.stdout.write(usage());
    return;
  }
  if (argv[0] === '--version' || argv[0] === '-v') {
    process.stdout.write('1.0.0\n');
    return;
  }
  const command = argv[0];
  const args = parseArgs(argv.slice(1));

  if (command === 'check') {
    await runCheck(args, false);
    return;
  }
  if (command === 'demo') {
    await runCheck(args, true);
    return;
  }
  if (command === 'hash') {
    await runHash(args);
    return;
  }
  if (command === 'build' || command === 'strict') {
    await runBuild(args);
    return;
  }
  if (command === 'list-rules') {
    for (const rule of RULES) {
      process.stdout.write(`${rule.id}\t${rule.severity}\t/rules/${rule.slug}\t${rule.title}\n`);
    }
    return;
  }
  if (command === 'mcp') {
    runMcp();
    return;
  }
  process.stderr.write(`Unknown command: ${command}\n\n${usage()}`);
  process.exitCode = 1;
}

main().catch((error) => {
  process.stderr.write(`Error: ${error instanceof Error ? error.message : String(error)}\n`);
  process.exitCode = 1;
});
