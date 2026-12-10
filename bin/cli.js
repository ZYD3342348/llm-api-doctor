#!/usr/bin/env node
'use strict';

const { runLocalDoctor, runEndpointProbe, scrubText } = require('../src');
const pkg = require('../package.json');

class UsageError extends Error {
  constructor(message) {
    super(message);
    this.name = 'UsageError';
  }
}

function takeValue(argv, index, flagName) {
  const next = argv[index + 1];
  if (next === undefined || next.startsWith('-')) {
    throw new UsageError(`Option ${flagName} requires a value.`);
  }
  return next;
}

function parseArgs(argv) {
  const args = {
    command: 'doctor',
    json: false,
    noColor: false,
    strict: false,
    help: false,
    version: false,
    protocol: 'auto',
    authHeader: 'x-api-key',
    allowInsecureHttp: false,
    verifyCache: false,
    verifyThinking: true,
    timeoutMs: 25000,
  };

  let i = 0;
  if (argv[0] && !argv[0].startsWith('-')) {
    args.command = argv[0];
    i = 1;
  }

  for (; i < argv.length; i += 1) {
    const token = argv[i];
    if (token === '-h' || token === '--help') {
      args.help = true;
    } else if (token === '-v' || token === '--version') {
      args.version = true;
    } else if (token === '--json') {
      args.json = true;
    } else if (token === '--no-color') {
      args.noColor = true;
    } else if (token === '--strict') {
      args.strict = true;
    } else if (token === '--verify-cache') {
      args.verifyCache = true;
    } else if (token === '--no-thinking') {
      args.verifyThinking = false;
    } else if (token === '--allow-insecure-http') {
      args.allowInsecureHttp = true;
    } else if (token === '--base-url') {
      args.baseUrl = takeValue(argv, i, '--base-url');
      i += 1;
    } else if (token.startsWith('--base-url=')) {
      args.baseUrl = token.slice('--base-url='.length);
    } else if (token === '--api-key-env') {
      args.apiKeyEnv = takeValue(argv, i, '--api-key-env');
      i += 1;
    } else if (token.startsWith('--api-key-env=')) {
      args.apiKeyEnv = token.slice('--api-key-env='.length);
    } else if (token === '--api-key') {
      args.apiKey = takeValue(argv, i, '--api-key');
      i += 1;
    } else if (token.startsWith('--api-key=')) {
      args.apiKey = token.slice('--api-key='.length);
    } else if (token === '--model') {
      args.model = takeValue(argv, i, '--model');
      i += 1;
    } else if (token.startsWith('--model=')) {
      args.model = token.slice('--model='.length);
    } else if (token === '--protocol') {
      args.protocol = takeValue(argv, i, '--protocol');
      i += 1;
    } else if (token.startsWith('--protocol=')) {
      args.protocol = token.slice('--protocol='.length);
    } else if (token === '--auth-header') {
      args.authHeader = takeValue(argv, i, '--auth-header');
      i += 1;
    } else if (token.startsWith('--auth-header=')) {
      args.authHeader = token.slice('--auth-header='.length);
    } else if (token === '--timeout') {
      const raw = takeValue(argv, i, '--timeout');
      i += 1;
      args.timeoutMs = parseTimeoutMs(raw);
    } else if (token.startsWith('--timeout=')) {
      args.timeoutMs = parseTimeoutMs(token.slice('--timeout='.length));
    } else {
      throw new UsageError(`Unknown option "${token}". Run with --help for usage.`);
    }
  }

  return args;
}

function parseTimeoutMs(raw) {
  if (!/^\d+$/.test(String(raw).trim())) {
    throw new UsageError(`Invalid --timeout "${raw}" (expected integer milliseconds between 500 and 120000).`);
  }
  const n = Number(raw);
  if (!Number.isSafeInteger(n) || n < 500 || n > 120000) {
    throw new UsageError(`--timeout "${raw}" out of range (500..120000 ms).`);
  }
  return n;
}

function createPainter(enabled) {
  if (!enabled) {
    return {
      bold: (s) => s,
      red: (s) => s,
      yellow: (s) => s,
      green: (s) => s,
      cyan: (s) => s,
      dim: (s) => s,
    };
  }
  return {
    bold: (s) => `\x1b[1m${s}\x1b[0m`,
    red: (s) => `\x1b[31m${s}\x1b[0m`,
    yellow: (s) => `\x1b[33m${s}\x1b[0m`,
    green: (s) => `\x1b[32m${s}\x1b[0m`,
    cyan: (s) => `\x1b[36m${s}\x1b[0m`,
    dim: (s) => `\x1b[2m${s}\x1b[0m`,
  };
}

function printHelp(c) {
  console.log(`${c.bold(`llm-api-doctor v${pkg.version}`)} — Local CLI config doctor & LLM protocol compatibility probe

${c.bold('Usage:')}
  npx llm-api-doctor [doctor] [--json] [--strict]
  LLM_API_KEY=... npx llm-api-doctor probe --base-url <HTTPS_URL> [options]

${c.bold('Commands:')}
  doctor    Offline inspection of Claude Code (~/.claude/settings.json), Codex CLI ($CODEX_HOME/config.toml),
            duplicate /v1 URLs, local proxy port reachability, and Windows PowerShell ExecutionPolicy.
  probe     Live protocol probe for OpenAI /v1/responses, /v1/chat/completions, and Anthropic /v1/messages
            (thinking block / signature field presence & two-turn Prompt Cache usage counters).

${c.bold('Probe Options:')}
  --base-url <url>          Explicit target gateway URL (HTTPS required for non-loopback hosts)
  --api-key-env <VAR>       Read API key from named env var (default: LLM_API_KEY; avoids keys in shell history)
  --api-key <key>           Explicit API key (prefer LLM_API_KEY or --api-key-env on shared machines)
  --protocol <mode>         auto | responses | anthropic | openai (default: auto)
  --auth-header <mode>      x-api-key | bearer for Anthropic /v1/messages (default: x-api-key)
  --model <id>              Override test model ID (e.g. gpt-5.4 or claude-sonnet-4-6)
  --verify-cache            Send 2 prefix-aligned turns (>4k tokens) to inspect Turn-2 cache_read_input_tokens
  --no-thinking             Skip Anthropic thinking parameter probe
  --allow-insecure-http     Allow cleartext http:// for non-loopback private lab hosts
  --timeout <ms>            Per-request timeout in ms, 500..120000 (default: 25000)
  --strict                  Exit with code 1 on warnings as well as errors
  --json                    Emit machine-readable JSON (credentials always redacted)
  --no-color                Disable ANSI colors
`);
}

function formatBadge(severity, c) {
  switch (severity) {
    case 'error':
    case 'fail':
      return c.red('[FAIL]');
    case 'warn':
      return c.yellow('[WARN]');
    case 'pass':
      return c.green('[PASS]');
    default:
      return c.cyan('[INFO]');
  }
}

function resolveProbeCredential(args, env = process.env) {
  if (args.apiKey !== undefined) {
    return args.apiKey;
  }
  if (args.apiKeyEnv) {
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(args.apiKeyEnv)) {
      throw new UsageError(`Invalid --api-key-env variable name "${args.apiKeyEnv}".`);
    }
    const val = env[args.apiKeyEnv];
    if (!val || !val.trim()) {
      throw new UsageError(`Environment variable "${args.apiKeyEnv}" specified by --api-key-env is empty.`);
    }
    return val.trim();
  }
  if (env.LLM_API_KEY && env.LLM_API_KEY.trim()) {
    return env.LLM_API_KEY.trim();
  }
  throw new UsageError(
    'No probe credential provided. Pass LLM_API_KEY=... or --api-key-env <VAR_NAME> (ambient OPENAI_API_KEY / ANTHROPIC_API_KEY are never sent implicitly to --base-url).'
  );
}

async function main() {
  const wantJson = process.argv.includes('--json');
  let args;
  try {
    args = parseArgs(process.argv.slice(2));
  } catch (err) {
    if (wantJson) {
      console.log(JSON.stringify({ ok: false, error: scrubText(err.message) }, null, 2));
    } else {
      console.error(`[USAGE] ${scrubText(err.message)}`);
    }
    process.exitCode = 2;
    return;
  }

  const useColor = Boolean(process.stdout.isTTY && !process.env.NO_COLOR && !args.noColor);
  const c = createPainter(useColor);

  if (args.version) {
    console.log(pkg.version);
    return;
  }
  if (args.help) {
    printHelp(c);
    return;
  }
  if (!['doctor', 'probe'].includes(args.command)) {
    if (args.json) {
      console.log(JSON.stringify({ ok: false, error: `Unknown command "${scrubText(args.command)}"` }, null, 2));
    } else {
      console.error(`[USAGE] Unknown command "${scrubText(args.command)}". Expected "doctor" or "probe".`);
      printHelp(c);
    }
    process.exitCode = 2;
    return;
  }

  if (args.command === 'doctor') {
    const report = await runLocalDoctor();
    const strictFail = args.strict && report.counts.warn > 0;
    const ok = report.ok && !strictFail;

    if (args.json) {
      console.log(JSON.stringify({ ...report, ok }, null, 2));
    } else {
      console.log(`${c.bold(`llm-api-doctor v${pkg.version}`)} ${c.dim(`(local diagnostics · node ${report.nodeVersion})`)}`);
      console.log('');
      for (const f of report.findings) {
        console.log(`${formatBadge(f.severity, c)} ${c.bold(f.title)}`);
        if (f.detail) console.log(`       ${f.detail}`);
        if (f.fix) console.log(`       ${c.cyan('Fix:')}  ${f.fix}`);
      }
      console.log('');
      console.log(
        `Summary: ${report.counts.error} error(s), ${report.counts.warn} warning(s), ${report.counts.pass} passed.`
      );
    }
    process.exitCode = ok ? 0 : 1;
    return;
  }

  // probe mode — require explicit --base-url and explicit credential binding
  let apiKey = '';
  try {
    if (!args.baseUrl || !args.baseUrl.trim()) {
      throw new UsageError('probe requires an explicit --base-url <https://gateway.example>.');
    }
    if (!['x-api-key', 'bearer'].includes(args.authHeader)) {
      throw new UsageError(`Invalid --auth-header "${args.authHeader}" (expected x-api-key | bearer).`);
    }
    apiKey = resolveProbeCredential(args);
    const report = await runEndpointProbe({
      baseUrl: args.baseUrl,
      apiKey,
      authHeader: args.authHeader,
      allowInsecureHttp: args.allowInsecureHttp,
      protocol: args.protocol,
      model: args.model,
      verifyThinking: args.verifyThinking,
      verifyCache: args.verifyCache,
      timeoutMs: args.timeoutMs,
    });
    const hasWarn = report.results.some((r) => r.status === 'warn');
    const ok = report.ok && !(args.strict && hasWarn);

    if (args.json) {
      console.log(JSON.stringify({ ...report, ok }, null, 2));
    } else {
      console.log(
        `${c.bold(`llm-api-doctor v${pkg.version}`)} ${c.dim(
          `(endpoint probe · origin=${report.targetOrigin} · key=${report.redactedKey})`
        )}`
      );
      console.log('');
      for (const r of report.results) {
        console.log(`${formatBadge(r.status, c)} ${c.bold(r.check)} ${c.dim(`(${r.url})`)}`);
        console.log(`       ${r.summary}`);
        if (Array.isArray(r.warnings)) {
          for (const w of r.warnings) {
            console.log(`       ${c.yellow('Note:')} ${w}`);
          }
        }
      }
    }
    process.exitCode = ok ? 0 : 1;
  } catch (err) {
    const isUsage = err instanceof UsageError || /^Invalid |^Missing |^Refusing |^Do not embed|^--base-url/.test(err.message || '');
    const safeMsg = scrubText((err && err.message) || String(err), apiKey ? [apiKey] : []);
    if (args.json) {
      console.log(JSON.stringify({ ok: false, error: safeMsg }, null, 2));
    } else {
      console.error(`[${isUsage ? 'USAGE' : 'FAIL'}] ${safeMsg}`);
    }
    process.exitCode = isUsage ? 2 : 1;
  }
}

main();
