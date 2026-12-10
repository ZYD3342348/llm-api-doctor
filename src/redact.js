'use strict';

/**
 * Strips terminal control characters (including ANSI CSI/OSC sequences) from untrusted strings.
 */
function stripControlChars(text) {
  if (typeof text !== 'string') {
    return '';
  }
  return text
    .replace(/\x1b\[[0-9;?]*[A-Za-z]/g, '')
    .replace(/\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)/g, '')
    .replace(/[\x00-\x08\x0B-\x1F\x7F-\x9F]/g, '');
}

/**
 * Redacts API keys and bearer tokens so secrets never leak in terminal logs or JSON reports.
 */
function redactSecret(value) {
  if (typeof value !== 'string' || value.length === 0) {
    return '<unset>';
  }
  const trimmed = stripControlChars(value.trim());
  if (trimmed.length <= 12) {
    return '<redacted>';
  }
  const prefix = trimmed.slice(0, 4);
  const suffix = trimmed.slice(-3);
  return `${prefix}***${suffix}`;
}

/**
 * Scrubs known secrets, URL userinfo/query tokens, and common key patterns from arbitrary text.
 */
function scrubText(text, knownSecrets = []) {
  if (typeof text !== 'string') {
    return '';
  }
  let out = stripControlChars(text);
  for (const sec of knownSecrets) {
    if (typeof sec === 'string' && sec.trim().length >= 4) {
      out = out.split(sec.trim()).join('<redacted>');
    }
  }
  return out
    .replace(/([a-z][a-z0-9+.-]*:\/\/)([^/\s@]+)@/gi, '$1<redacted>@')
    .replace(/([?&](?:api[_-]?key|key|token|access[_-]?token|secret)=)[^&\s]+/gi, '$1<redacted>')
    .replace(/\b(sk-[A-Za-z0-9_-]{3})[A-Za-z0-9_-]{6,}([A-Za-z0-9_-]{3})\b/g, '$1***$2')
    .replace(/\b(Bearer\s+)[A-Za-z0-9._~+/=-]{6,}\b/gi, '$1<redacted>');
}

/**
 * Formats a URL safely for terminal/JSON output without exposing userinfo or query parameters.
 */
function sanitizeUrlForDisplay(rawUrl) {
  if (typeof rawUrl !== 'string' || !rawUrl.trim()) {
    return '<empty>';
  }
  try {
    const u = new URL(rawUrl.trim());
    const cleanPath = u.pathname.replace(/\/+$/, '');
    const authTag = u.username || u.password ? '<redacted>@' : '';
    const queryTag = u.search ? '?<redacted>' : '';
    return stripControlChars(`${u.protocol}//${authTag}${u.host}${cleanPath}${queryTag}`);
  } catch {
    return scrubText(rawUrl.trim()).slice(0, 120);
  }
}

/**
 * POSIX-safe single-quote shell escaping to prevent command substitution when users copy suggestions.
 */
function shellQuote(value) {
  const clean = stripControlChars(String(value ?? ''));
  return `'${clean.replace(/'/g, `'\\''`)}'`;
}

module.exports = {
  stripControlChars,
  redactSecret,
  scrubText,
  sanitizeUrlForDisplay,
  shellQuote,
};
