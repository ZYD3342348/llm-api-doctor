# llm-api-doctor

**Zero-dependency CLI config doctor & protocol compatibility probe for Claude Code, OpenAI Codex CLI (`/v1/responses`), Anthropic Messages (`thinking` blocks & Prompt Cache usage fields), Cline, and Cursor.**

零依赖开源诊断与协议兼容性探测工具：离线排查 **Claude Code / Codex CLI** 本地环境陷阱（双 `/v1` 导致 404、`auth.json` 与 `config.toml` 鉴权冲突导致 401、死端口代理、PowerShell 脚本执行策略拦截），并按需探测任意 HTTPS 网关端点的 **`/v1/responses` 信封兼容性**、**Anthropic `thinking` / `signature` 字段返回情况**与**两轮前缀缓存计数（`cache_creation_input_tokens` / `cache_read_input_tokens`）**。

- **Zero runtime dependencies** (`node >= 18`, 100% built-in Node.js modules)
- **Strict credential safety**:
  - Offline by default (`npx llm-api-doctor` makes zero remote HTTP requests)
  - Never sends ambient `OPENAI_API_KEY` or `ANTHROPIC_API_KEY` implicitly to `--base-url` (requires explicit `LLM_API_KEY` or `--api-key-env <VAR>`)
  - Enforces `https://` on non-loopback hosts, blocks HTTP redirects (`redirect: "manual"`) so headers never leak cross-origin, and scrubs secrets/control characters from all terminal & JSON output
- **MIT Licensed**

---

## Quick Start / 快速上手（零 `npm install`，克隆即跑）

Because `llm-api-doctor` uses **zero external dependencies**, you do not even need `npm install` (immune to `node_modules` supply-chain risk):

```bash
git clone --depth 1 https://github.com/ZYD3342348/llm-api-doctor.git
cd llm-api-doctor

# 1. Offline Local Environment Doctor（纯本地离线排雷）
node bin/cli.js
```

Or open the zero-backend browser config & command inspector: **https://zyd3342348.github.io/llm-api-doctor/**

### 2. Live Endpoint Protocol & Prompt Cache Probe（端点协议与缓存字段探测）

Pass credentials via `LLM_API_KEY` or `--api-key-env` so secrets never enter shell argv / `ps` output:

```bash
# Auto-probe OpenAI /v1/responses
LLM_API_KEY="$YOUR_GATEWAY_KEY" node bin/cli.js probe \
  --base-url https://api.openai.com/v1 \
  --protocol responses \
  --model gpt-5.4

# Two-turn deterministic >4k-token prefix probe to observe Turn-2 cache_read_input_tokens
node bin/cli.js probe \
  --base-url https://api.anthropic.com \
  --api-key-env ANTHROPIC_API_KEY \
  --protocol anthropic \
  --model claude-sonnet-4-6 \
  --verify-cache
```

---

## What It Inspects / 核心检测规则

| Rule / Check | Common Symptom | What `llm-api-doctor` Verifies | Protocol Spec / Reference |
| :--- | :--- | :--- | :--- |
| `CLAUDE_BASE_URL_DOUBLE_V1` | `404 Not Found` on `POST /v1/v1/messages` | `ANTHROPIC_BASE_URL` or `~/.claude/settings.json` has a trailing `/v1` | [Anthropic Messages API](https://platform.claude.com/docs/en/api/messages) · [Windows/WSL Guide](https://ccssb.cc/docs/claude-code-windows-wsl/) |
| `CODEX_ENV_KEY_UNSET` / `CODEX_ENV_KEY_INVALID_NAME` | `401 Unauthorized: Missing bearer or basic authentication in header` | Custom `[model_providers.*]` references an unset `env_key` or literal `sk-...` instead of env var name | [OpenAI Codex Config](https://developers.openai.com/codex) · [Codex 401 Guide](https://ccssb.cc/docs/codex-responses-401/) |
| `CODEX_LEGACY_WIRE_API` | Degraded tool loops or route errors in Codex CLI | Provider block still uses `wire_api = "chat"` instead of `"responses"` | [OpenAI Responses Spec](https://developers.openai.com/api/reference/resources/responses/methods/create) |
| `LOCAL_PROXY_DEAD_PORT` | CLI hangs or `Falling back from WebSockets to HTTPS transport` | `HTTPS_PROXY` / `ALL_PROXY` points to a closed loopback port (`ECONNREFUSED`) | [WebSocket Proxy Fallback Guide](https://ccssb.cc/docs/codex-websocket-https-fallback/) |
| `WINDOWS_POWERSHELL_RESTRICTED` | `PSSecurityException` on `claude.ps1` / `codex.ps1` | Windows `ExecutionPolicy` is `Restricted` or `AllSigned` | [PowerShell ExecutionPolicy Fix](https://ccssb.cc/docs/powershell-executionpolicy-npm/) |
| `anthropic-messages` (`--verify-cache`) | High input token usage across multi-turn coding sessions | Observes `thinking` + `signature` field presence and Turn-1 write vs Turn-2 `cache_read_input_tokens > 0` across a >4,200-token static prefix | [Anthropic Prompt Caching](https://platform.claude.com/docs/en/build-with-claude/prompt-caching) · [Cache Tuning Notes](https://ccssb.cc/docs/prompt-caching-cost-saving/) |

---

## 2026 AI Coding CLI Wire Protocol Quick Matrix

| Client / Agent Tool | Wire Endpoint | Base URL Suffix Rule | Gateway-Reported Cache Counter | Reasoning / Thinking Field |
| :--- | :--- | :--- | :--- | :--- |
| **OpenAI Codex CLI** | `POST /v1/responses` (`wire_api = "responses"`) | **Include `/v1`** (e.g. `https://host/v1`) | `usage.input_tokens_details.cached_tokens` | `usage.output_tokens_details.reasoning_tokens` |
| **Claude Code CLI** | `POST /v1/messages` | **Omit `/v1`** (e.g. `https://host`) | `cache_creation_input_tokens` & `cache_read_input_tokens` | `content[].type == "thinking"` + `signature` field |
| **Cline / Roo Code** | `/v1/messages` or `/v1/chat/completions` | Omit `/v1` (Anthropic mode); include `/v1` (OpenAI mode) | Protocol-dependent | Protocol-dependent |
| **Cursor IDE** (Custom Key) | `POST /v1/chat/completions` | **Include `/v1`** in *Override OpenAI Base URL* | `prompt_tokens_details.cached_tokens` | Model-dependent |

> **Scope of measurements**: `probe` validates wire-level HTTP envelopes and gateway-reported usage counters (`object: "response"`, `output[]`, `thinking` / `signature` field presence, and Turn-2 `cache_read_input_tokens`). Cryptographic verification of provider signatures and actual wallet billing rates depend on the upstream provider and your account ledger.

---

## Exit Codes & CI JSON Output

- `0`: All executed checks passed (warnings exit `0` unless `--strict` is passed)
- `1`: One or more checks reported `error` / `fail` (or `warn` with `--strict`)
- `2`: Invalid CLI flag, missing `--base-url`, cleartext HTTP rejected, or missing credential variable

```bash
node bin/cli.js doctor --json
node bin/cli.js probe --base-url https://ccssb.cc --api-key-env CCSSB_API_KEY --json
```

---

## Attribution & License

Maintained as a vendor-agnostic MIT open-source diagnostic utility alongside the [CCSSB CLI Troubleshooting Docs](https://ccssb.cc/docs/). Works with official OpenAI / Anthropic endpoints, LiteLLM / New API self-hosted gateways, and any compatible provider.

[MIT](./LICENSE)
