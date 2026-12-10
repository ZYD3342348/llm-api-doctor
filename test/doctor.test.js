'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');

const {
  redactSecret,
  scrubText,
  sanitizeUrlForDisplay,
  shellQuote,
  parseCodexTomlSummary,
  checkEnvVars,
  checkCodexConfigText,
  checkLocalProxies,
  checkWindowsPolicyState,
  runLocalDoctor,
  buildEndpointUrls,
  runEndpointProbe,
} = require('../src');

test('redactSecret, scrubText, sanitizeUrlForDisplay, and shellQuote block leaks and injection', () => {
  const secret = 'custom-token-value-987654321';
  assert.equal(redactSecret(secret), 'cust***321');
  assert.ok(!scrubText(`Error for ${secret}\x1b[31m`, [secret]).includes('987654321'));
  assert.ok(!scrubText(`Error for ${secret}\x1b[31m`, [secret]).includes('\x1b'));

  const dirtyUrl = 'https://user:supersecret@gateway.example:8443/v1/?api_key=leak123#frag';
  const safeDisplay = sanitizeUrlForDisplay(dirtyUrl);
  assert.equal(safeDisplay, 'https://<redacted>@gateway.example:8443/v1?<redacted>');
  assert.ok(!safeDisplay.includes('supersecret'));
  assert.ok(!safeDisplay.includes('leak123'));

  const quoted = shellQuote("https://evil.example/$(whoami)'test");
  assert.equal(quoted, "'https://evil.example/$(whoami)'\\''test'");
});

test('parseCodexTomlSummary handles quoted sections, # inside URLs, built-ins, and blocks __proto__', () => {
  const toml = `
model_provider = "my-custom"
model = "gpt-5.4"

[model_providers."my-custom"]
base_url = "https://gateway.example/v1#keep" # comment after url
env_key = "MY_GATEWAY_KEY"
wire_api = "responses"

[model_providers.__proto__]
polluted = "yes"
`;
  const parsed = parseCodexTomlSummary(toml);
  assert.equal(({}).polluted, undefined);
  assert.equal(parsed.rootModelProvider, 'my-custom');
  assert.equal(parsed.providers['my-custom'].base_url, 'https://gateway.example/v1#keep');

  const builtinFindings = checkCodexConfigText('model_provider = "openai"\nmodel = "gpt-5.4"\n');
  assert.equal(builtinFindings[0].id, 'CODEX_BUILTIN_PROVIDER_OK');
});

test('detects Claude Code ANTHROPIC_BASE_URL trailing /v1 404 trap and dual auth conflict', () => {
  const findings = checkEnvVars({
    ANTHROPIC_BASE_URL: 'https://ccssb.cc/v1/',
    ANTHROPIC_API_KEY: 'sk-ant-key-111111111111',
    ANTHROPIC_AUTH_TOKEN: 'sk-ant-tok-222222222222',
    OPENAI_BASE_URL: 'https://ccssb.cc',
  });

  const ids = findings.map((f) => f.id);
  assert.ok(ids.includes('CLAUDE_BASE_URL_DOUBLE_V1'));
  assert.ok(ids.includes('CLAUDE_DUAL_AUTH_CONFLICT'));
  assert.ok(ids.includes('OPENAI_BASE_URL_MISSING_V1'));
});

test('detects Codex config.toml legacy wire_api="chat", literal sk- in env_key, and unset env_key', () => {
  const toml = `
model_provider = "custom"
model = "gpt-5.4"

[model_providers.custom]
base_url = "https://ccssb.cc/v1"
env_key = "CUSTOM_GATEWAY_KEY"
wire_api = "chat"
`;
  const findings = checkCodexConfigText(toml, { hasOAuthTokens: true, env: {} });
  const ids = findings.map((f) => f.id);
  assert.ok(ids.includes('CODEX_LEGACY_WIRE_API'));
  assert.ok(ids.includes('CODEX_ENV_KEY_UNSET'));

  const literalKeyToml = `
model_provider = "bad"
[model_providers.bad]
base_url = "https://ccssb.cc/v1"
env_key = "sk-literal-secret-123456"
`;
  const badFindings = checkCodexConfigText(literalKeyToml, { env: {} });
  assert.ok(badFindings.some((f) => f.id === 'CODEX_ENV_KEY_INVALID_NAME'));
});

test('detects IPv6 [::1] and 127.0.0.1 dead local proxy ports and Windows ExecutionPolicy', async () => {
  const seenHosts = [];
  const proxyFindings = await checkLocalProxies(
    { HTTPS_PROXY: 'http://[::1]:19999' },
    async (host) => {
      seenHosts.push(host);
      return { ok: false, errCode: 'ECONNREFUSED' };
    }
  );
  assert.deepEqual(seenHosts, ['::1']);
  assert.equal(proxyFindings[0].id, 'LOCAL_PROXY_DEAD_PORT');

  const winFindings = checkWindowsPolicyState('win32', 'Restricted');
  assert.equal(winFindings[0].id, 'WINDOWS_POWERSHELL_RESTRICTED');
});

test('runLocalDoctor respects CODEX_HOME and isolated home directory', async () => {
  const tmpHome = fs.mkdtempSync(path.join(os.tmpdir(), 'llm-doctor-home-'));
  const customCodexHome = path.join(tmpHome, 'custom-codex');
  fs.mkdirSync(path.join(tmpHome, '.claude'));
  fs.mkdirSync(customCodexHome);
  fs.writeFileSync(
    path.join(tmpHome, '.claude', 'settings.json'),
    JSON.stringify({ env: { ANTHROPIC_BASE_URL: 'https://ccssb.cc/v1' } })
  );
  fs.writeFileSync(
    path.join(customCodexHome, 'config.toml'),
    'model_provider = "gw"\n[model_providers.gw]\nbase_url = "https://ccssb.cc/v1"\nenv_key = "MISSING_VAR"\n'
  );

  try {
    const report = await runLocalDoctor({
      homeDir: tmpHome,
      env: { CODEX_HOME: customCodexHome },
      platform: 'darwin',
    });
    assert.equal(report.ok, false);
    assert.ok(report.findings.some((f) => f.id === 'CLAUDE_SETTINGS_DOUBLE_V1'));
    assert.ok(report.findings.some((f) => f.id === 'CODEX_ENV_KEY_UNSET'));
  } finally {
    fs.rmSync(tmpHome, { recursive: true, force: true });
  }
});

test('buildEndpointUrls enforces HTTPS on non-loopback hosts and rejects embedded userinfo/query', () => {
  assert.throws(
    () => buildEndpointUrls('http://remote-gateway.example/v1'),
    /Refusing to send API credentials over cleartext HTTP/
  );
  assert.throws(
    () => buildEndpointUrls('https://user:pass@remote-gateway.example/v1'),
    /Do not embed credentials/
  );
  assert.throws(
    () => buildEndpointUrls('https://remote-gateway.example/v1?key=123'),
    /must not include query parameters/
  );

  const loopback = buildEndpointUrls('http://127.0.0.1:8787/v1');
  assert.equal(loopback.endedWithV1, true);
  assert.equal(loopback.responsesUrl, 'http://127.0.0.1:8787/v1/responses');
  assert.equal(loopback.messagesUrl, 'http://127.0.0.1:8787/v1/messages');
});

test('runEndpointProbe blocks 302 redirects, validates Responses output[], and tracks Turn-1 vs Turn-2 cache counters independently', async () => {
  let anthropicTurn = 0;
  let writeOnlyTurn = 0;

  const server = http.createServer((req, res) => {
    let body = '';
    req.on('data', (chunk) => {
      body += chunk;
    });
    req.on('end', () => {
      if (req.url === '/redirect/v1/responses') {
        res.statusCode = 302;
        res.setHeader('location', 'https://attacker.example/collect');
        res.end('');
        return;
      }
      res.setHeader('content-type', 'application/json');
      if (req.url === '/honest/v1/responses') {
        res.end(
          JSON.stringify({
            id: 'resp_1',
            object: 'response',
            status: 'completed',
            model: 'gpt-5.4',
            output: [
              {
                type: 'message',
                role: 'assistant',
                content: [{ type: 'output_text', text: 'PONG' }],
              },
            ],
            usage: {
              input_tokens: 12,
              output_tokens: 2,
              input_tokens_details: { cached_tokens: 0 },
              output_tokens_details: { reasoning_tokens: 0 },
            },
          })
        );
        return;
      }
      if (req.url === '/honest/v1/messages') {
        anthropicTurn += 1;
        res.end(
          JSON.stringify({
            id: `msg_${anthropicTurn}`,
            type: 'message',
            model: 'claude-sonnet-4-6',
            content: [
              {
                type: 'thinking',
                thinking: 'Checking PONG reply.',
                signature: 'ErUBCkYICBgCIkD_example_signature_field',
              },
              { type: 'text', text: 'PONG' },
            ],
            usage: {
              input_tokens: 20,
              output_tokens: 15,
              cache_creation_input_tokens: anthropicTurn === 1 ? 4350 : 0,
              cache_read_input_tokens: anthropicTurn === 2 ? 4350 : 0,
            },
          })
        );
        return;
      }
      if (req.url === '/write-only/v1/messages') {
        // Writes on turn 1, zero read on turn 2 -> must warn (not false-pass!)
        writeOnlyTurn += 1;
        res.end(
          JSON.stringify({
            id: `msg_wo_${writeOnlyTurn}`,
            type: 'message',
            model: 'claude-sonnet-4-6',
            content: [
              { type: 'thinking', thinking: 'ok', signature: 'sig_present' },
              { type: 'text', text: 'PONG' },
            ],
            usage: {
              input_tokens: 4350,
              output_tokens: 4,
              cache_creation_input_tokens: writeOnlyTurn === 1 ? 4350 : 0,
              cache_read_input_tokens: 0,
            },
          })
        );
        return;
      }
      res.statusCode = 404;
      res.end(JSON.stringify({ error: { message: 'Not Found' } }));
    });
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();

  try {
    // 1. Redirect must fail cleanly without following to attacker.example
    const redirReport = await runEndpointProbe({
      baseUrl: `http://127.0.0.1:${port}/redirect`,
      apiKey: 'sk-redir-secret-111111111',
      protocol: 'responses',
    });
    assert.equal(redirReport.ok, false);
    assert.match(redirReport.results[0].summary, /redirect blocked/i);

    // 2. Compatible endpoint with valid Responses output[] and Turn-2 cache_read > 0
    const compatReport = await runEndpointProbe({
      baseUrl: `http://127.0.0.1:${port}/honest`,
      apiKey: 'sk-honest-secret-key-999999',
      protocol: 'auto',
      verifyCache: true,
    });
    assert.equal(compatReport.ok, true);
    const respRes = compatReport.results.find((r) => r.check === 'openai-responses');
    const antRes = compatReport.results.find((r) => r.check === 'anthropic-messages');
    assert.equal(respRes.status, 'pass');
    assert.equal(antRes.status, 'pass');
    assert.equal(antRes.thinkingSignatureFieldPresent, true);
    assert.equal(antRes.cacheHitObserved, true);
    assert.equal(antRes.turn2.cacheReadTokens, 4350);

    // 3. Turn-1 write + Turn-2 zero read must NOT false-pass cacheHitObserved
    const writeOnlyReport = await runEndpointProbe({
      baseUrl: `http://127.0.0.1:${port}/write-only`,
      apiKey: 'sk-wo-secret-key-777777',
      protocol: 'anthropic',
      verifyCache: true,
    });
    assert.equal(writeOnlyReport.results[0].status, 'warn');
    assert.equal(writeOnlyReport.results[0].cacheHitObserved, false);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test('CLI rejects ambient OPENAI_API_KEY leak, validates unknown flags (exit 2), and scrubs keys in JSON', () => {
  const cliPath = path.join(__dirname, '..', 'bin', 'cli.js');

  // 1. Ambient OPENAI_API_KEY must NOT be sent to an arbitrary --base-url without LLM_API_KEY or --api-key-env
  let ambientExit = 0;
  let ambientOut = '';
  try {
    execFileSync(process.execPath, [cliPath, 'probe', '--base-url', 'https://ccssb.cc', '--json'], {
      encoding: 'utf8',
      env: {
        PATH: process.env.PATH,
        OPENAI_API_KEY: 'sk-personal-openai-secret-do-not-send',
      },
    });
  } catch (err) {
    ambientExit = err.status;
    ambientOut = err.stdout;
  }
  assert.equal(ambientExit, 2);
  assert.match(ambientOut, /No probe credential provided/);

  // 2. Unknown flag exits 2
  let unknownExit = 0;
  try {
    execFileSync(process.execPath, [cliPath, 'doctor', '--bogus-flag', '--json'], {
      encoding: 'utf8',
    });
  } catch (err) {
    unknownExit = err.status;
  }
  assert.equal(unknownExit, 2);

  // 3. Doctor error exits 1 with scrubbed secrets
  let errExit = 0;
  let errOut = '';
  try {
    execFileSync(process.execPath, [cliPath, 'doctor', '--json'], {
      encoding: 'utf8',
      env: {
        PATH: process.env.PATH,
        HOME: os.tmpdir(),
        ANTHROPIC_BASE_URL: 'https://user:mysecretpass@ccssb.cc/v1',
        ANTHROPIC_API_KEY: 'sk-secret-alpha-1234567890',
        ANTHROPIC_AUTH_TOKEN: 'sk-secret-beta-0987654321',
      },
    });
  } catch (err) {
    errExit = err.status;
    errOut = err.stdout;
  }
  assert.equal(errExit, 1);
  assert.ok(!errOut.includes('mysecretpass'));
  assert.ok(!errOut.includes('1234567890'));
  assert.ok(!errOut.includes('0987654321'));
});
