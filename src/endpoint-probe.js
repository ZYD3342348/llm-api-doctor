'use strict';

const { performance } = require('node:perf_hooks');
const { stripControlChars, redactSecret, scrubText } = require('./redact');

function isLoopbackHostname(hostname) {
  const bare = String(hostname || '').replace(/^\[|\]$/g, '').toLowerCase();
  return bare === '127.0.0.1' || bare === 'localhost' || bare === '::1';
}

/**
 * Normalizes a gateway base URL for OpenAI (/v1/*) and Anthropic (/v1/messages) routes.
 * Enforces HTTPS on non-loopback hosts unless allowInsecureHttp is explicitly enabled,
 * and rejects embedded URL credentials or query strings.
 */
function buildEndpointUrls(rawBaseUrl, { allowInsecureHttp = false } = {}) {
  let parsed;
  try {
    parsed = new URL(String(rawBaseUrl).trim());
  } catch {
    throw new Error('Invalid --base-url (must be a valid https:// URL)');
  }

  if (parsed.username || parsed.password) {
    throw new Error('Do not embed credentials inside --base-url userinfo; pass credentials via LLM_API_KEY or --api-key-env.');
  }
  if (parsed.search || parsed.hash) {
    throw new Error('--base-url must not include query parameters or hash fragments.');
  }
  if (!['http:', 'https:'].includes(parsed.protocol)) {
    throw new Error(`Unsupported URL scheme "${stripControlChars(parsed.protocol)}" (expected https:)`);
  }
  if (parsed.protocol === 'http:' && !isLoopbackHostname(parsed.hostname) && !allowInsecureHttp) {
    throw new Error(
      `Refusing to send API credentials over cleartext HTTP to non-loopback host "${stripControlChars(parsed.hostname)}". Use https:// (or pass --allow-insecure-http for private test networks).`
    );
  }

  const cleanPath = parsed.pathname.replace(/\/+$/, '');
  const endedWithV1 = /\/v1$/i.test(cleanPath);
  const rootPath = endedWithV1 ? cleanPath.replace(/\/v1$/i, '') : cleanPath;
  const v1Base = `${parsed.origin}${rootPath}/v1`;
  const anthropicRoot = `${parsed.origin}${rootPath}`;

  return {
    origin: parsed.origin,
    endedWithV1,
    v1Base,
    anthropicRoot,
    responsesUrl: `${v1Base}/responses`,
    chatUrl: `${v1Base}/chat/completions`,
    messagesUrl: `${anthropicRoot}/v1/messages`,
  };
}

function classifyHttpError(status, contentType, bodySnippet, protocolLabel, knownSecrets) {
  const safeSnippet = scrubText(bodySnippet || '', knownSecrets).slice(0, 160);
  const isHtml = /text\/html/i.test(contentType || '') || /<!DOCTYPE html/i.test(bodySnippet || '');
  if (isHtml) {
    return `HTTP ${status} returned an HTML page instead of JSON (WAF challenge or non-API origin)`;
  }
  if (status >= 300 && status < 400) {
    return `HTTP ${status} redirect blocked (probe refuses to forward API credentials across redirects)`;
  }
  if (status === 401 || status === 403) {
    return `HTTP ${status} authentication or model-group permission rejected (${safeSnippet})`;
  }
  if (status === 404 || status === 405) {
    return `HTTP ${status} on ${protocolLabel} (route not implemented or requested model not found: ${safeSnippet})`;
  }
  if (status === 429 || status === 529 || status === 502 || status === 503) {
    return `HTTP ${status} rate-limit or upstream overload (${safeSnippet})`;
  }
  return `HTTP ${status}: ${safeSnippet}`;
}

async function fetchJsonWithTiming(
  url,
  { method = 'POST', headers, body, timeoutMs = 25000, fetchImpl = fetch, knownSecrets = [] }
) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const t0 = performance.now();

  try {
    const res = await fetchImpl(url, {
      method,
      headers,
      body: JSON.stringify(body),
      redirect: 'manual',
      signal: controller.signal,
    });
    const tHeaders = Math.round(performance.now() - t0);

    // Refuse redirects so credentials are never replayed to another location
    if (res.status >= 300 && res.status < 400) {
      return {
        ok: false,
        status: res.status,
        contentType: res.headers.get('content-type') || '',
        ttfbMs: tHeaders,
        totalMs: tHeaders,
        rawText: 'Redirect blocked for credential safety',
        json: null,
      };
    }

    const rawText = await res.text();
    const totalMs = Math.round(performance.now() - t0);
    const contentType = res.headers.get('content-type') || '';

    let json = null;
    try {
      json = JSON.parse(rawText);
    } catch {
      json = null;
    }

    return {
      ok: res.ok,
      status: res.status,
      contentType,
      ttfbMs: tHeaders,
      totalMs,
      rawText,
      json,
    };
  } catch (err) {
    const totalMs = Math.round(performance.now() - t0);
    const msg = err && err.name === 'AbortError'
      ? `Request timed out after ${timeoutMs}ms`
      : scrubText((err && err.message) || String(err), knownSecrets);
    return {
      ok: false,
      status: 0,
      networkError: msg,
      contentType: '',
      ttfbMs: totalMs,
      totalMs,
      rawText: msg,
      json: null,
    };
  } finally {
    clearTimeout(timer);
  }
}

async function probeResponsesEndpoint(urls, { apiKey, model, timeoutMs, fetchImpl }) {
  const targetModel = stripControlChars(model || 'gpt-5.4');
  const knownSecrets = [apiKey];
  const res = await fetchJsonWithTiming(urls.responsesUrl, {
    headers: {
      'content-type': 'application/json',
      authorization: `Bearer ${apiKey}`,
    },
    body: {
      model: targetModel,
      input: 'Reply with the single word PONG.',
      max_output_tokens: 32,
    },
    timeoutMs,
    fetchImpl,
    knownSecrets,
  });

  if (res.networkError) {
    return {
      check: 'openai-responses',
      status: 'fail',
      url: urls.responsesUrl,
      model: targetModel,
      latencyMs: res.totalMs,
      summary: `Network error: ${res.networkError}`,
    };
  }

  if (!res.ok || !res.json) {
    return {
      check: 'openai-responses',
      status: 'fail',
      url: urls.responsesUrl,
      model: targetModel,
      latencyMs: res.totalMs,
      summary: classifyHttpError(res.status, res.contentType, res.rawText, '/v1/responses', knownSecrets),
    };
  }

  const hasValidEnvelope = res.json.object === 'response' && Array.isArray(res.json.output);
  const respStatus = typeof res.json.status === 'string' ? stripControlChars(res.json.status) : 'completed';
  const hasErrorPayload = Boolean(res.json.error);
  const isCompletedOk = hasValidEnvelope && !hasErrorPayload && respStatus !== 'failed' && respStatus !== 'incomplete';

  const usage = res.json.usage || {};
  const cachedTokens =
    usage?.input_tokens_details?.cached_tokens ??
    usage?.prompt_tokens_details?.cached_tokens ??
    null;
  const reasoningTokens =
    usage?.output_tokens_details?.reasoning_tokens ??
    usage?.completion_tokens_details?.reasoning_tokens ??
    null;
  const reportedModel = scrubText(String(res.json.model || targetModel), knownSecrets);

  return {
    check: 'openai-responses',
    status: isCompletedOk ? 'pass' : 'warn',
    url: urls.responsesUrl,
    model: reportedModel,
    latencyMs: res.totalMs,
    ttfbMs: res.ttfbMs,
    nativeEnvelope: hasValidEnvelope,
    responseStatus: respStatus,
    cachedTokensFieldPresent: cachedTokens !== null,
    reasoningTokensFieldPresent: reasoningTokens !== null,
    summary: isCompletedOk
      ? `/v1/responses compatible (${res.totalMs}ms, model="${reportedModel}", status="${respStatus}", cache_field=${cachedTokens !== null ? 'present' : 'absent'})`
      : `HTTP 200 JSON returned, but envelope/status was non-standard (object="${stripControlChars(String(res.json.object || ''))}", hasOutputArray=${Array.isArray(res.json.output)}, status="${respStatus}")`,
  };
}

async function probeChatEndpoint(urls, { apiKey, model, timeoutMs, fetchImpl }) {
  const targetModel = stripControlChars(model || 'gpt-5.4');
  const knownSecrets = [apiKey];
  const headers = {
    'content-type': 'application/json',
    authorization: `Bearer ${apiKey}`,
  };

  let res = await fetchJsonWithTiming(urls.chatUrl, {
    headers,
    body: {
      model: targetModel,
      messages: [{ role: 'user', content: 'Reply with the single word PONG.' }],
      max_completion_tokens: 32,
    },
    timeoutMs,
    fetchImpl,
    knownSecrets,
  });

  // Fallback to legacy max_tokens only if a non-OpenAI-modern backend explicitly rejects max_completion_tokens
  if (!res.networkError && res.status === 400 && /max_completion_tokens/i.test(res.rawText || '')) {
    res = await fetchJsonWithTiming(urls.chatUrl, {
      headers,
      body: {
        model: targetModel,
        messages: [{ role: 'user', content: 'Reply with the single word PONG.' }],
        max_tokens: 32,
      },
      timeoutMs,
      fetchImpl,
      knownSecrets,
    });
  }

  if (res.networkError) {
    return {
      check: 'openai-chat',
      status: 'fail',
      url: urls.chatUrl,
      model: targetModel,
      latencyMs: res.totalMs,
      summary: `Network error: ${res.networkError}`,
    };
  }

  if (!res.ok || !res.json) {
    return {
      check: 'openai-chat',
      status: 'fail',
      url: urls.chatUrl,
      model: targetModel,
      latencyMs: res.totalMs,
      summary: classifyHttpError(res.status, res.contentType, res.rawText, '/v1/chat/completions', knownSecrets),
    };
  }

  const firstChoice = Array.isArray(res.json.choices) ? res.json.choices[0] : null;
  const validCompletion = Boolean(firstChoice && firstChoice.message && !res.json.error);
  const usage = res.json.usage || {};
  const cachedTokens = usage?.prompt_tokens_details?.cached_tokens ?? null;
  const reportedModel = scrubText(String(res.json.model || targetModel), knownSecrets);

  return {
    check: 'openai-chat',
    status: validCompletion ? 'pass' : 'warn',
    url: urls.chatUrl,
    model: reportedModel,
    latencyMs: res.totalMs,
    ttfbMs: res.ttfbMs,
    cachedTokensFieldPresent: cachedTokens !== null,
    summary: validCompletion
      ? `/v1/chat/completions compatible (${res.totalMs}ms, model="${reportedModel}", cache_field=${cachedTokens !== null ? 'present' : 'absent'})`
      : 'HTTP 200 returned without standard `choices[0].message` completion envelope.',
  };
}

/**
 * Generates >4,200 tokens of deterministic text so two-turn Prompt Cache checks
 * exceed the 1,024 / 2,048 / 4,096 minimum cacheable thresholds across Claude model families.
 */
function buildCacheablePrefixBlock() {
  const paragraphs = [];
  for (let i = 1; i <= 180; i += 1) {
    paragraphs.push(
      `[Section ${i}] Deterministic protocol compatibility specification block for Anthropic Messages Prompt Caching inspection: preserve prefix token alignment across consecutive turns to observe gateway-reported cache_creation_input_tokens on turn 1 and cache_read_input_tokens on turn 2.`
    );
  }
  return paragraphs.join('\n');
}

async function probeAnthropicMessages(
  urls,
  {
    apiKey,
    authHeader = 'x-api-key',
    model,
    verifyThinking = true,
    verifyCache = false,
    timeoutMs,
    fetchImpl,
  }
) {
  const targetModel = stripControlChars(model || 'claude-sonnet-4-6');
  const knownSecrets = [apiKey];
  const headers = {
    'content-type': 'application/json',
    'anthropic-version': '2023-06-01',
  };
  if (authHeader === 'bearer') {
    headers.authorization = `Bearer ${apiKey}`;
  } else {
    headers['x-api-key'] = apiKey;
  }

  const userContent = verifyCache
    ? [
        {
          type: 'text',
          text: buildCacheablePrefixBlock(),
          cache_control: { type: 'ephemeral' },
        },
        {
          type: 'text',
          text: 'Reply with the single word PONG.',
        },
      ]
    : 'Reply with the single word PONG.';

  const baseBody = {
    model: targetModel,
    max_tokens: verifyThinking ? 1280 : 64,
    messages: [{ role: 'user', content: userContent }],
  };
  if (verifyThinking) {
    baseBody.thinking = { type: 'enabled', budget_tokens: 1024 };
  }

  let res1 = await fetchJsonWithTiming(urls.messagesUrl, {
    headers,
    body: baseBody,
    timeoutMs,
    fetchImpl,
    knownSecrets,
  });

  // If gateway requires Authorization: Bearer instead of x-api-key (common on unified gateways)
  if (!res1.networkError && authHeader === 'x-api-key' && res1.status === 401) {
    headers.authorization = `Bearer ${apiKey}`;
    delete headers['x-api-key'];
    res1 = await fetchJsonWithTiming(urls.messagesUrl, {
      headers,
      body: baseBody,
      timeoutMs,
      fetchImpl,
      knownSecrets,
    });
  }

  let thinkingRejectionNote = null;
  let activeBody = baseBody;
  if (
    !res1.networkError &&
    !res1.ok &&
    verifyThinking &&
    (res1.status === 400 || res1.status === 422) &&
    /thinking|adaptive|budget_tokens/i.test(res1.rawText || '')
  ) {
    thinkingRejectionNote = `Manual thinking parameter rejected with HTTP ${res1.status} (${scrubText(res1.rawText, knownSecrets).slice(0, 110)}); retried without manual thinking.`;
    activeBody = {
      model: targetModel,
      max_tokens: 64,
      messages: [{ role: 'user', content: userContent }],
    };
    res1 = await fetchJsonWithTiming(urls.messagesUrl, {
      headers,
      body: activeBody,
      timeoutMs,
      fetchImpl,
      knownSecrets,
    });
  }

  if (res1.networkError) {
    return {
      check: 'anthropic-messages',
      status: 'fail',
      url: urls.messagesUrl,
      model: targetModel,
      latencyMs: res1.totalMs,
      summary: `Network error: ${res1.networkError}`,
    };
  }

  if (!res1.ok || !res1.json) {
    return {
      check: 'anthropic-messages',
      status: 'fail',
      url: urls.messagesUrl,
      model: targetModel,
      latencyMs: res1.totalMs,
      summary: classifyHttpError(res1.status, res1.contentType, res1.rawText, '/v1/messages', knownSecrets),
    };
  }

  const blocks = Array.isArray(res1.json.content) ? res1.json.content : [];
  const thinkingBlock = blocks.find((b) => b && b.type === 'thinking');
  const thinkingBlockPresent = Boolean(thinkingBlock);
  const thinkingSignaturePresent = Boolean(
    thinkingBlock && typeof thinkingBlock.signature === 'string' && thinkingBlock.signature.trim().length > 0
  );

  const usage1 = res1.json.usage || {};
  const hasCacheFields =
    Object.prototype.hasOwnProperty.call(usage1, 'cache_creation_input_tokens') ||
    Object.prototype.hasOwnProperty.call(usage1, 'cache_read_input_tokens');
  const turn1CacheWrite = Number(usage1.cache_creation_input_tokens || 0);
  const turn1CacheRead = Number(usage1.cache_read_input_tokens || 0);

  let turn2 = null;
  let cacheHitObserved = false;
  const warnings = [];
  if (thinkingRejectionNote) {
    warnings.push(thinkingRejectionNote);
  }
  if (urls.endedWithV1) {
    warnings.push(
      'Input --base-url ended with "/v1"; omit "/v1" in Claude Code ANTHROPIC_BASE_URL to avoid POST /v1/v1/messages 404.'
    );
  }
  if (verifyThinking && !thinkingRejectionNote && !thinkingSignaturePresent) {
    warnings.push(
      'Thinking was requested, but response content did not include a `thinking` block with a non-empty `signature` field.'
    );
  }
  if (!hasCacheFields) {
    warnings.push(
      'Turn 1 `usage` omitted `cache_creation_input_tokens` and `cache_read_input_tokens` fields.'
    );
  }

  if (verifyCache) {
    const res2 = await fetchJsonWithTiming(urls.messagesUrl, {
      headers,
      body: activeBody,
      timeoutMs,
      fetchImpl,
      knownSecrets,
    });
    if (res2.networkError || !res2.ok || !res2.json) {
      turn2 = {
        ok: false,
        status: res2.status,
        error: res2.networkError || classifyHttpError(res2.status, res2.contentType, res2.rawText, '/v1/messages (turn 2)', knownSecrets),
      };
      warnings.push(`Turn 2 cache verification call failed: ${turn2.error}`);
    } else {
      const u2 = res2.json.usage || {};
      const t2Write = Number(u2.cache_creation_input_tokens || 0);
      const t2Read = Number(u2.cache_read_input_tokens || 0);
      turn2 = {
        ok: true,
        status: res2.status,
        cacheWriteTokens: t2Write,
        cacheReadTokens: t2Read,
      };
      cacheHitObserved = t2Read > 0;
      if (!cacheHitObserved) {
        warnings.push(
          `Turn 2 completed with cache_read_input_tokens=${t2Read} (turn1 write=${turn1CacheWrite}, read=${turn1CacheRead}) — no gateway-reported Prompt Cache read hit observed.`
        );
      }
    }
  }

  const reportedModel = scrubText(String(res1.json.model || targetModel), knownSecrets);
  const status = warnings.length === 0 ? 'pass' : 'warn';
  const summaryParts = [
    `/v1/messages compatible (${res1.totalMs}ms, model="${reportedModel}")`,
    `thinking_signature_field=${thinkingSignaturePresent ? 'present' : thinkingRejectionNote ? 'unsupported-param' : 'absent'}`,
    `cache_usage_fields=${hasCacheFields ? 'present' : 'absent'}`,
  ];
  if (verifyCache && turn2 && turn2.ok) {
    summaryParts.push(
      `turn1(write=${turn1CacheWrite},read=${turn1CacheRead}) -> turn2(write=${turn2.cacheWriteTokens},read=${turn2.cacheReadTokens})`
    );
  }

  return {
    check: 'anthropic-messages',
    status,
    url: urls.messagesUrl,
    model: reportedModel,
    latencyMs: res1.totalMs,
    ttfbMs: res1.ttfbMs,
    thinkingBlockPresent,
    thinkingSignatureFieldPresent: thinkingSignaturePresent,
    hasCacheFields,
    turn1CacheWriteTokens: turn1CacheWrite,
    turn1CacheReadTokens: turn1CacheRead,
    turn2,
    cacheHitObserved: verifyCache ? cacheHitObserved : null,
    warnings,
    summary: summaryParts.join(' | '),
  };
}

async function runEndpointProbe(options = {}) {
  const {
    baseUrl,
    apiKey,
    authHeader = 'x-api-key',
    allowInsecureHttp = false,
    protocol = 'auto',
    model,
    verifyThinking = true,
    verifyCache = false,
    timeoutMs = 25000,
    fetchImpl = fetch,
  } = options;

  if (!baseUrl || !String(baseUrl).trim()) {
    throw new Error('Missing required --base-url <https://gateway.example>');
  }
  if (!apiKey || !String(apiKey).trim()) {
    throw new Error(
      'Missing API credential. Set LLM_API_KEY in your environment or pass --api-key-env <VAR_NAME>.'
    );
  }
  if (!['auto', 'responses', 'openai', 'anthropic'].includes(protocol)) {
    throw new Error(`Invalid --protocol "${stripControlChars(String(protocol))}" (expected auto | responses | openai | anthropic)`);
  }
  if (!Number.isInteger(timeoutMs) || timeoutMs < 500 || timeoutMs > 120000) {
    throw new Error(`Invalid --timeout "${timeoutMs}" (expected integer milliseconds between 500 and 120000)`);
  }

  const urls = buildEndpointUrls(baseUrl, { allowInsecureHttp });
  const results = [];

  if (protocol === 'responses') {
    results.push(await probeResponsesEndpoint(urls, { apiKey, model, timeoutMs, fetchImpl }));
  } else if (protocol === 'openai') {
    results.push(await probeChatEndpoint(urls, { apiKey, model, timeoutMs, fetchImpl }));
  } else if (protocol === 'anthropic') {
    results.push(
      await probeAnthropicMessages(urls, {
        apiKey,
        authHeader,
        model,
        verifyThinking,
        verifyCache,
        timeoutMs,
        fetchImpl,
      })
    );
  } else {
    const lowerModel = String(model || '').toLowerCase();
    if (lowerModel.startsWith('claude')) {
      results.push(
        await probeAnthropicMessages(urls, {
          apiKey,
          authHeader,
          model,
          verifyThinking,
          verifyCache,
          timeoutMs,
          fetchImpl,
        })
      );
    } else if (lowerModel.startsWith('gpt') || /^o[134]/.test(lowerModel)) {
      results.push(await probeResponsesEndpoint(urls, { apiKey, model, timeoutMs, fetchImpl }));
      results.push(await probeChatEndpoint(urls, { apiKey, model, timeoutMs, fetchImpl }));
    } else {
      results.push(await probeResponsesEndpoint(urls, { apiKey, model, timeoutMs, fetchImpl }));
      results.push(
        await probeAnthropicMessages(urls, {
          apiKey,
          authHeader,
          model,
          verifyThinking,
          verifyCache,
          timeoutMs,
          fetchImpl,
        })
      );
    }
  }

  const anyFailed = results.some((r) => r.status === 'fail');
  return {
    mode: 'endpoint-probe',
    targetOrigin: urls.origin,
    redactedKey: redactSecret(apiKey),
    protocol,
    ok: !anyFailed,
    results,
  };
}

module.exports = {
  isLoopbackHostname,
  buildEndpointUrls,
  probeResponsesEndpoint,
  probeChatEndpoint,
  probeAnthropicMessages,
  runEndpointProbe,
};
