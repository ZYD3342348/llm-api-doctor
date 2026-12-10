'use strict';

const fs = require('node:fs');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const {
  stripControlChars,
  redactSecret,
  scrubText,
  sanitizeUrlForDisplay,
  shellQuote,
} = require('./redact');

const BUILTIN_CODEX_PROVIDERS = new Set([
  'openai',
  'oss',
  'ollama',
  'lmstudio',
  'azure',
  'openrouter',
  'gemini',
  'mistral',
  'deepseek',
  'xai',
  'groq',
  'arceeai',
]);

/**
 * Strips inline TOML `#` comments only when outside single or double quoted strings.
 */
function stripTomlComment(rawLine) {
  let inSingle = false;
  let inDouble = false;
  let escaped = false;
  for (let i = 0; i < rawLine.length; i += 1) {
    const ch = rawLine[i];
    if (escaped) {
      escaped = false;
      continue;
    }
    if (inDouble && ch === '\\') {
      escaped = true;
      continue;
    }
    if (!inDouble && ch === "'") {
      inSingle = !inSingle;
      continue;
    }
    if (!inSingle && ch === '"') {
      inDouble = !inDouble;
      continue;
    }
    if (!inSingle && !inDouble && ch === '#') {
      return rawLine.slice(0, i).trim();
    }
  }
  return rawLine.trim();
}

function unquoteTomlKeyOrVal(raw) {
  const s = raw.trim();
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
    return s.slice(1, -1);
  }
  return s;
}

function parseProviderSectionName(sectionHeader) {
  const prefix = 'model_providers.';
  if (!sectionHeader.startsWith(prefix)) return null;
  const rest = unquoteTomlKeyOrVal(sectionHeader.slice(prefix.length));
  if (!rest || rest === '__proto__' || rest === 'constructor' || rest === 'prototype') {
    return null;
  }
  return rest;
}

/**
 * Minimal prototype-safe TOML inspector for Codex config.toml diagnostics.
 */
function parseCodexTomlSummary(tomlText) {
  const lines = String(tomlText || '').split(/\r?\n/);
  let currentSection = '';
  let rootModelProvider = null;
  let rootModel = null;
  const providers = Object.create(null);

  for (const rawLine of lines) {
    const line = stripTomlComment(rawLine);
    if (!line) continue;

    const secMatch = line.match(/^\[([^\]]+)\]$/);
    if (secMatch) {
      currentSection = secMatch[1].trim();
      const pName = parseProviderSectionName(currentSection);
      if (pName && !providers[pName]) {
        providers[pName] = Object.create(null);
      }
      continue;
    }

    const eqIdx = line.indexOf('=');
    if (eqIdx <= 0) continue;
    const key = unquoteTomlKeyOrVal(line.slice(0, eqIdx));
    const val = unquoteTomlKeyOrVal(line.slice(eqIdx + 1));
    if (!key || key === '__proto__') continue;

    if (!currentSection) {
      if (key === 'model_provider') rootModelProvider = val;
      if (key === 'model') rootModel = val;
    } else {
      const pName = parseProviderSectionName(currentSection);
      if (pName) {
        if (!providers[pName]) providers[pName] = Object.create(null);
        providers[pName][key] = val;
      }
    }
  }

  return { rootModelProvider, rootModel, providers };
}

function inspectCodexAuthJson(authPath) {
  if (!fs.existsSync(authPath)) {
    return { exists: false, hasOAuthTokens: false };
  }
  try {
    const parsed = JSON.parse(fs.readFileSync(authPath, 'utf8'));
    const hasOAuthTokens = Boolean(
      parsed &&
        typeof parsed === 'object' &&
        (parsed.tokens || parsed.access_token || parsed.refresh_token || parsed.id_token)
    );
    return { exists: true, hasOAuthTokens };
  } catch {
    return { exists: true, hasOAuthTokens: false, invalidJson: true };
  }
}

function checkEnvVars(env = process.env) {
  const findings = [];

  const anthropicBase = env.ANTHROPIC_BASE_URL;
  if (anthropicBase && anthropicBase.trim()) {
    let parsedUrl = null;
    try {
      parsedUrl = new URL(anthropicBase.trim());
    } catch {
      parsedUrl = null;
    }

    if (!parsedUrl) {
      findings.push({
        id: 'CLAUDE_BASE_URL_INVALID',
        severity: 'error',
        title: 'ANTHROPIC_BASE_URL is not a valid URL',
        detail: `Current value: ${sanitizeUrlForDisplay(anthropicBase)}.`,
        fix: 'Set ANTHROPIC_BASE_URL to an HTTPS origin without trailing /v1 (e.g. https://api.anthropic.com).',
      });
    } else {
      const cleanDisplay = sanitizeUrlForDisplay(anthropicBase);
      const cleanPath = parsedUrl.pathname.replace(/\/+$/, '');
      if (/\/v1$/i.test(cleanPath)) {
        const fixedOriginPath = `${parsedUrl.origin}${cleanPath.replace(/\/v1$/i, '')}`;
        findings.push({
          id: 'CLAUDE_BASE_URL_DOUBLE_V1',
          severity: 'error',
          title: 'ANTHROPIC_BASE_URL ends with /v1 (triggers POST /v1/v1/messages 404)',
          detail: `Current ANTHROPIC_BASE_URL=${cleanDisplay}. Anthropic SDKs & Claude Code append "/v1/messages" automatically.`,
          fix: `Remove trailing "/v1": export ANTHROPIC_BASE_URL=${shellQuote(fixedOriginPath)}`,
        });
      } else {
        findings.push({
          id: 'CLAUDE_BASE_URL_OK',
          severity: 'pass',
          title: 'ANTHROPIC_BASE_URL path format is valid',
          detail: `ANTHROPIC_BASE_URL=${cleanDisplay} (no duplicate /v1 suffix).`,
        });
      }
    }
  }

  const hasAnthropicKey = Boolean(env.ANTHROPIC_API_KEY && env.ANTHROPIC_API_KEY.trim());
  const hasAnthropicToken = Boolean(env.ANTHROPIC_AUTH_TOKEN && env.ANTHROPIC_AUTH_TOKEN.trim());
  if (
    hasAnthropicKey &&
    hasAnthropicToken &&
    env.ANTHROPIC_API_KEY.trim() !== env.ANTHROPIC_AUTH_TOKEN.trim()
  ) {
    findings.push({
      id: 'CLAUDE_DUAL_AUTH_CONFLICT',
      severity: 'warn',
      title: 'Both ANTHROPIC_API_KEY and ANTHROPIC_AUTH_TOKEN are set with different values',
      detail: `ANTHROPIC_API_KEY=${redactSecret(env.ANTHROPIC_API_KEY)} vs ANTHROPIC_AUTH_TOKEN=${redactSecret(env.ANTHROPIC_AUTH_TOKEN)}. Mixed headers (x-api-key vs Bearer) frequently cause 401/403.`,
      fix: 'Keep only one credential variable in your shell and ~/.claude/settings.json, and unset the stale one.',
    });
  }

  const openaiBase = env.OPENAI_BASE_URL;
  if (openaiBase && openaiBase.trim()) {
    try {
      const parsed = new URL(openaiBase.trim());
      const cleanPath = parsed.pathname.replace(/\/+$/, '');
      if (!cleanPath) {
        findings.push({
          id: 'OPENAI_BASE_URL_MISSING_V1',
          severity: 'warn',
          title: 'OPENAI_BASE_URL has no /v1 path suffix',
          detail: `Current OPENAI_BASE_URL=${sanitizeUrlForDisplay(openaiBase)}. Most OpenAI SDKs, Codex CLI, Cursor, and Cline append "/responses" or "/chat/completions" and expect "/v1".`,
          fix: `Set export OPENAI_BASE_URL=${shellQuote(`${parsed.origin}/v1`)} unless your gateway mounts routes at root.`,
        });
      }
    } catch {
      findings.push({
        id: 'OPENAI_BASE_URL_INVALID',
        severity: 'error',
        title: 'OPENAI_BASE_URL is not a valid URL',
        detail: `Current value: ${sanitizeUrlForDisplay(openaiBase)}.`,
        fix: 'Provide a full HTTPS URL such as https://api.openai.com/v1.',
      });
    }
  }

  return findings;
}

function checkClaudeSettingsText(jsonText, env = process.env) {
  const findings = [];
  let parsed;
  try {
    parsed = JSON.parse(jsonText);
  } catch (err) {
    findings.push({
      id: 'CLAUDE_SETTINGS_INVALID_JSON',
      severity: 'error',
      title: '~/.claude/settings.json contains invalid JSON',
      detail: scrubText(err.message),
      fix: 'Fix trailing commas or syntax errors in ~/.claude/settings.json.',
    });
    return findings;
  }

  const settingsEnv = (parsed && typeof parsed === 'object' && parsed.env) || {};
  const settingsBase = settingsEnv.ANTHROPIC_BASE_URL;
  if (typeof settingsBase === 'string' && settingsBase.trim()) {
    const cleanSettingsDisplay = sanitizeUrlForDisplay(settingsBase);
    let fixedTarget = cleanSettingsDisplay.replace(/\/v1$/i, '');
    let hasDoubleV1 = /\/v1\/?$/i.test(settingsBase.trim());
    try {
      const u = new URL(settingsBase.trim());
      const p = u.pathname.replace(/\/+$/, '');
      hasDoubleV1 = /\/v1$/i.test(p);
      fixedTarget = `${u.origin}${p.replace(/\/v1$/i, '')}`;
    } catch {
      // handled below
    }

    if (hasDoubleV1) {
      findings.push({
        id: 'CLAUDE_SETTINGS_DOUBLE_V1',
        severity: 'error',
        title: '~/.claude/settings.json env.ANTHROPIC_BASE_URL ends with /v1',
        detail: `Found ${cleanSettingsDisplay} in settings.json -> triggers 404 Not Found on /v1/v1/messages.`,
        fix: `Update env.ANTHROPIC_BASE_URL in ~/.claude/settings.json to "${stripControlChars(fixedTarget)}".`,
      });
    } else {
      findings.push({
        id: 'CLAUDE_SETTINGS_OK',
        severity: 'pass',
        title: '~/.claude/settings.json ANTHROPIC_BASE_URL path format is valid',
        detail: `Configured endpoint: ${cleanSettingsDisplay}.`,
      });
    }

    if (
      env.ANTHROPIC_BASE_URL &&
      sanitizeUrlForDisplay(env.ANTHROPIC_BASE_URL) !== cleanSettingsDisplay
    ) {
      findings.push({
        id: 'CLAUDE_ENV_OVERRIDES_SETTINGS',
        severity: 'warn',
        title: 'Shell ANTHROPIC_BASE_URL differs from ~/.claude/settings.json',
        detail: `Shell=${sanitizeUrlForDisplay(env.ANTHROPIC_BASE_URL)} vs settings.json=${cleanSettingsDisplay}.`,
        fix: 'Run `/status` inside Claude Code to verify which endpoint and credential took precedence.',
      });
    }
  }

  return findings;
}

function checkCodexConfigText(tomlText, { hasAuthJson = false, hasOAuthTokens = false, env = process.env } = {}) {
  const findings = [];
  const summary = parseCodexTomlSummary(tomlText);
  const oauthPresent = Boolean(hasOAuthTokens || hasAuthJson);

  if (!summary.rootModelProvider) {
    if (oauthPresent) {
      findings.push({
        id: 'CODEX_DEFAULT_OAUTH_MODE',
        severity: 'info',
        title: 'Codex CLI uses default provider with auth.json present',
        detail: 'No custom root `model_provider` set in config.toml.',
        fix: 'If switching to a custom API gateway and hitting 401, declare `model_provider = "<name>"` and `[model_providers.<name>]` with `wire_api = "responses"`.',
      });
    }
    return findings;
  }

  const activeName = stripControlChars(summary.rootModelProvider);
  const activeProv = summary.providers[activeName];

  if (!activeProv) {
    if (BUILTIN_CODEX_PROVIDERS.has(activeName.toLowerCase())) {
      findings.push({
        id: 'CODEX_BUILTIN_PROVIDER_OK',
        severity: 'pass',
        title: `Codex config.toml uses built-in provider "${activeName}"`,
        detail: 'Built-in Codex provider selected.',
      });
      return findings;
    }
    findings.push({
      id: 'CODEX_PROVIDER_SECTION_MISSING',
      severity: 'error',
      title: `Codex config.toml references model_provider="${activeName}" without [model_providers.${activeName}]`,
      detail: `Root model_provider is "${activeName}", but matching section was not found.`,
      fix: `Add [model_providers.${activeName}] with base_url, env_key, and wire_api = "responses".`,
    });
    return findings;
  }

  if (activeProv.wire_api && activeProv.wire_api !== 'responses') {
    findings.push({
      id: 'CODEX_LEGACY_WIRE_API',
      severity: 'error',
      title: `Codex provider "${activeName}" uses legacy wire_api="${stripControlChars(activeProv.wire_api)}"`,
      detail: 'Current Codex CLI releases expect native OpenAI Responses API (`wire_api = "responses"`).',
      fix: `Set wire_api = "responses" under [model_providers.${activeName}].`,
    });
  } else {
    findings.push({
      id: 'CODEX_WIRE_API_OK',
      severity: 'pass',
      title: `Codex provider "${activeName}" is configured for Responses API`,
      detail: `base_url=${activeProv.base_url ? sanitizeUrlForDisplay(activeProv.base_url) : '<default>'}, wire_api=${stripControlChars(activeProv.wire_api || 'responses (default)')}.`,
    });
  }

  if (activeProv.base_url) {
    let missingV1 = !/\/v1\/?$/i.test(activeProv.base_url.trim());
    try {
      const u = new URL(activeProv.base_url.trim());
      missingV1 = !/\/v1$/i.test(u.pathname.replace(/\/+$/, ''));
    } catch {
      // keep regex result
    }
    if (missingV1) {
      findings.push({
        id: 'CODEX_BASE_URL_NO_V1',
        severity: 'warn',
        title: `Codex provider "${activeName}" base_url does not end with /v1`,
        detail: `base_url=${sanitizeUrlForDisplay(activeProv.base_url)}. Codex appends "/responses", so most gateways expect ".../v1".`,
        fix: 'Ensure base_url ends with "/v1".',
      });
    }
  }

  if (activeProv.env_key) {
    const envKeyName = stripControlChars(activeProv.env_key.trim());
    const validEnvIdent = /^[A-Za-z_][A-Za-z0-9_]*$/.test(envKeyName);
    const secretVal = validEnvIdent ? env[envKeyName] : undefined;
    if (!validEnvIdent) {
      findings.push({
        id: 'CODEX_ENV_KEY_INVALID_NAME',
        severity: 'error',
        title: `Codex env_key "${envKeyName}" is not a valid environment variable name`,
        detail: 'Note: `env_key` expects an environment variable name (e.g. "OPENAI_API_KEY"), NOT a raw "sk-..." secret!',
        fix: 'Replace env_key with an uppercase env variable name and store the actual key in your shell profile.',
      });
    } else if (!secretVal || !String(secretVal).trim()) {
      findings.push({
        id: 'CODEX_ENV_KEY_UNSET',
        severity: 'error',
        title: `Codex env_key "${envKeyName}" is empty in current shell`,
        detail: `config.toml expects ${envKeyName}, which is unset -> triggers "401 Missing bearer or basic authentication in header".`,
        fix: `Export ${envKeyName} in your shell profile before launching codex.`,
      });
    } else {
      findings.push({
        id: 'CODEX_ENV_KEY_PRESENT',
        severity: 'pass',
        title: `Codex env_key "${envKeyName}" is present in shell`,
        detail: `${envKeyName}=${redactSecret(secretVal)}.`,
      });
    }
  } else if (oauthPresent) {
    findings.push({
      id: 'CODEX_AUTH_JSON_SHADOW_RISK',
      severity: 'warn',
      title: 'Custom Codex provider omits env_key while auth.json exists',
      detail: 'Stale ChatGPT OAuth credentials in auth.json can collide with custom gateway auth and trigger 401.',
      fix: `Add env_key = "YOUR_GATEWAY_API_KEY" under [model_providers.${activeName}] or run \`codex logout\`.`,
    });
  }

  return findings;
}

function normalizeLoopbackHost(hostname) {
  const bare = String(hostname || '').replace(/^\[|\]$/g, '').toLowerCase();
  if (bare === '127.0.0.1' || bare === 'localhost' || bare === '::1') {
    return bare === '::1' ? '::1' : bare;
  }
  return null;
}

function testTcpPort(host, port, timeoutMs = 800) {
  return new Promise((resolve) => {
    const socket = new net.Socket();
    let settled = false;
    const finish = (ok, errCode) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve({ ok, errCode });
    };
    socket.setTimeout(timeoutMs);
    socket.once('connect', () => finish(true, null));
    socket.once('timeout', () => finish(false, 'ETIMEDOUT'));
    socket.once('error', (err) => finish(false, err.code || err.message));
    socket.connect({ port, host });
  });
}

async function checkLocalProxies(env = process.env, tcpProbe = testTcpPort) {
  const findings = [];
  const proxyKeys = ['HTTPS_PROXY', 'https_proxy', 'HTTP_PROXY', 'http_proxy', 'ALL_PROXY', 'all_proxy'];
  const seen = new Set();

  for (const key of proxyKeys) {
    const raw = env[key];
    if (!raw || !raw.trim()) continue;
    const val = raw.trim();
    const displayVal = sanitizeUrlForDisplay(val.includes('://') ? val : `http://${val}`);
    if (seen.has(displayVal)) continue;
    seen.add(displayVal);

    let parsed;
    try {
      parsed = new URL(val.includes('://') ? val : `http://${val}`);
    } catch {
      findings.push({
        id: 'PROXY_INVALID_URL',
        severity: 'warn',
        title: `Proxy variable ${key} has malformed URL`,
        detail: `${key}=${displayVal}`,
        fix: `Fix or unset ${key}.`,
      });
      continue;
    }

    const loopbackHost = normalizeLoopbackHost(parsed.hostname);
    const port = Number(parsed.port || (parsed.protocol === 'https:' ? 443 : 80));
    if (loopbackHost) {
      const res = await tcpProbe(loopbackHost, port, 800);
      if (!res.ok) {
        findings.push({
          id: 'LOCAL_PROXY_DEAD_PORT',
          severity: 'error',
          title: `Active proxy ${key} points to closed local port ${loopbackHost}:${port}`,
          detail: `TCP connect failed (${stripControlChars(String(res.errCode))}). CLI tools honoring ${key} will fail with ECONNREFUSED.`,
          fix: `Start your local proxy on port ${port}, or run: unset HTTPS_PROXY HTTP_PROXY ALL_PROXY https_proxy http_proxy all_proxy`,
        });
      } else {
        findings.push({
          id: 'LOCAL_PROXY_REACHABLE',
          severity: 'info',
          title: `Local proxy ${loopbackHost}:${port} (${key}) is accepting TCP connections`,
          detail: `NO_PROXY=${stripControlChars(env.NO_PROXY || env.no_proxy || '<unset>')}. If Codex logs "Falling back from WebSockets to HTTPS transport", your HTTP proxy may strip WebSocket Upgrade headers.`,
        });
      }
    }
  }

  return findings;
}

function checkWindowsPolicyState(platform, policyText) {
  if (platform !== 'win32' || !policyText) return [];
  const clean = stripControlChars(String(policyText).trim());
  if (/^(Restricted|AllSigned)$/i.test(clean)) {
    return [
      {
        id: 'WINDOWS_POWERSHELL_RESTRICTED',
        severity: 'error',
        title: `Windows PowerShell ExecutionPolicy is "${clean}" (blocks claude.ps1 / codex.ps1)`,
        detail: 'npm global shims on Windows use .ps1 scripts and fail with PSSecurityException under Restricted/AllSigned policy.',
        fix: 'Run in PowerShell: Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned',
      },
    ];
  }
  return [];
}

async function runLocalDoctor(options = {}) {
  const env = options.env || process.env;
  const homeDir = options.homeDir || os.homedir();
  const codexHome = options.codexHome || env.CODEX_HOME || path.join(homeDir, '.codex');
  const platform = options.platform || process.platform;
  const findings = [];

  findings.push(...checkEnvVars(env));

  const claudeSettingsPath = path.join(homeDir, '.claude', 'settings.json');
  if (fs.existsSync(claudeSettingsPath)) {
    const content = fs.readFileSync(claudeSettingsPath, 'utf8');
    findings.push(...checkClaudeSettingsText(content, env));
  }

  const codexConfigPath = path.join(codexHome, 'config.toml');
  const codexAuthInfo = inspectCodexAuthJson(path.join(codexHome, 'auth.json'));
  if (codexAuthInfo.invalidJson) {
    findings.push({
      id: 'CODEX_AUTH_INVALID_JSON',
      severity: 'warn',
      title: 'Codex auth.json contains malformed JSON',
      detail: `Checked path: ${stripControlChars(path.join(codexHome, 'auth.json'))}`,
      fix: 'Run `codex logout` and re-authenticate or configure env_key in config.toml.',
    });
  }
  if (fs.existsSync(codexConfigPath)) {
    const toml = fs.readFileSync(codexConfigPath, 'utf8');
    findings.push(
      ...checkCodexConfigText(toml, {
        hasAuthJson: codexAuthInfo.exists,
        hasOAuthTokens: codexAuthInfo.hasOAuthTokens,
        env,
      })
    );
  }

  const proxyFindings = await checkLocalProxies(env, options.tcpProbe);
  findings.push(...proxyFindings);

  if (platform === 'win32') {
    let policyText = options.windowsPolicyText;
    if (policyText === undefined) {
      try {
        policyText = execFileSync(
          'powershell.exe',
          ['-NoProfile', '-Command', 'Get-ExecutionPolicy'],
          { encoding: 'utf8', timeout: 2500, stdio: ['ignore', 'pipe', 'ignore'] }
        ).trim();
      } catch {
        policyText = '';
      }
    }
    findings.push(...checkWindowsPolicyState(platform, policyText));
  }

  if (findings.length === 0) {
    findings.push({
      id: 'LOCAL_ENV_CLEAN',
      severity: 'pass',
      title: 'No conflicting local proxy, Claude Code, or Codex CLI settings detected',
      detail: 'Use `LLM_API_KEY=... npx llm-api-doctor probe --base-url <HTTPS_URL>` to test live endpoint compatibility.',
    });
  }

  const counts = {
    error: findings.filter((f) => f.severity === 'error').length,
    warn: findings.filter((f) => f.severity === 'warn').length,
    pass: findings.filter((f) => f.severity === 'pass').length,
    info: findings.filter((f) => f.severity === 'info').length,
  };

  return {
    mode: 'local-doctor',
    platform,
    nodeVersion: process.version,
    counts,
    ok: counts.error === 0,
    findings,
  };
}

module.exports = {
  stripTomlComment,
  parseCodexTomlSummary,
  checkEnvVars,
  checkClaudeSettingsText,
  checkCodexConfigText,
  checkLocalProxies,
  checkWindowsPolicyState,
  runLocalDoctor,
};
