# personal-pin

Use Claude Code with a work or client account while keeping all your Artifacts (`/artifacts`, `Claude_Docs`) and Remote Control (`/rc`, `rc`) consolidated on your personal Claude account — without burning personal usage limits or causing thinking-signature mismatches between accounts.

`personal-pin` is a **[Claude Code mod](https://code.claude.com/docs/en/plugins/mods/overview)** (packaged as a plugin with an in-process hooks module `hooks/hooks.json`) paired with a selective local MITM proxy (`127.0.0.1:43118`): inference (`POST /v1/messages`) stays untouched on the active session account, while Artifact and Remote Control routes are pinned to your configured `targetAccount`.

## Quick Start

1. **Install the mod** (inside Claude Code `>= 2.1.275`, or load from a local clone):
   ```bash
   # Inside Claude Code:
   /plugin install personal-pin --marketplace flaviomartil/personal-pin
   ```
   Or test directly from a local clone:
   ```bash
   git clone https://github.com/flaviomartil/personal-pin.git
   cd personal-pin
   claude --plugin-dir .
   ```

2. **Trust the local CA once**:
   - **Installed via `/plugin install`**: open Claude Code (your first session stays in safe pass-through mode without breaking TLS) and run:
     ```text
     /personal-pin setup
     ```
     Copy and run the printed `node ... setup --shell` (or `--system`) command in your terminal, then **restart your terminal and Claude Code**.
   - **Running from a local clone**: trust the CA before starting (or restart afterward):
     ```bash
     node ./bin/pin-daemon.mjs setup --shell   # adds NODE_EXTRA_CA_CERTS to ~/.zshrc or ~/.bashrc
     # Or install into the OS trust store:
     node ./bin/pin-daemon.mjs setup --system
     ```
     Then **restart your terminal and Claude Code** so Node.js picks up the trusted CA.

3. **Run 2 accounts natively**:
   Keep your personal account logged in as `default` (`~/.claude`, the default `targetAccount`), and launch work or client sessions with `CLAUDE_CONFIG_DIR`:
   ```bash
   CLAUDE_CONFIG_DIR=~/.claude/accounts/work claude
   ```
   Your `work` session uses your work quota and organization for `POST /v1/messages`, while Artifacts and Remote Control (`/rc` or typing `rc`) stay pinned to `default`.

## Everyday Commands

Run these inside any Claude Code session:

| Command | Action |
| :--- | :--- |
| `/personal-pin status` | Show live proxy state, pinned account, CA trust status, and route counters. |
| `/personal-pin all-to-one` | Pin Artifact writes to `targetAccount`; fall back across accounts on reads *(default)*. |
| `/personal-pin all-to-all` | Keep Artifact writes on the active session account; fall back across accounts on reads. |
| `/personal-pin one-to-one` | Strictly use `targetAccount` for both Artifact reads and writes (no fallback). |
| `/personal-pin read-only` | Opt-in: keep Artifact reads working; block Artifact writes, shares, and `/v1/files` uploads locally (`HTTP 403`). |
| `/personal-pin block` | Opt-in: block all Artifact reads, writes, shares, and `/v1/files` uploads locally (`HTTP 403`; `/rc` still pins if enabled). |
| `/personal-pin off` | Pass-through Artifact routes on the active session account (keeps `/rc` pinned if enabled). |
| `/personal-pin models` | List the unified multi-harness model catalog or sync models to `/model` (`--sync`, `--clear`, `--replace`, `--models ...`). |
| `/personal-pin accounts [--harness <harness>]` | List multi-harness account connections (`agy`, `kimi`, `claude`, `codex`) with quota/cooldown state — never exposes tokens or secrets. |
| `/personal-pin failover` | Show quota failover state: rotations, active/previous account per harness, and resume hints. |
| `/personal-pin sync-ai-harness [--accounts-root <dir>] [--dry-run]` | Discover logged-in harness accounts and update the local YAML config — never writes tokens or secrets. |
| `/personal-pin setup` | Print non-mutating CA trust checks and copy-paste terminal `setup` commands. |
| `/personal-pin restart` | Restart the daemon with current `userConfig` and enable proxy routing when CA is trusted. |
| `rc` *(or `/rc`)* | Type `rc` alone in chat (or `/personal-pin rc` / `/rc`) to launch Remote Control on `targetAccount`. |

Also available: `/personal-pin mode [mode]`, `/personal-pin trust-ca`, `/personal-pin json`, and `/personal-pin help` (flags starting with `-` are rejected in chat).

**Artifact modes at a glance** *(default is `all-to-one`; nothing is blocked unless you explicitly opt in to `read-only` or `block` via `/personal-pin`, the CLI, or `userConfig`)*:
- **`all-to-one`** *(default)* — reads fall back across accounts on `403`/`404`; writes stay strictly on `targetAccount` (failing closed with `503` if pinned credentials are missing).
- **`all-to-all`** — reads fall back across accounts on `403`/`404`; writes stay on the active session account.
- **`one-to-one`** — both reads and writes use only `targetAccount` with no fallback.
- **`read-only`** *(opt-in)* — reads still work (`targetAccount` with fallback), while artifact writes, deployments, shares, and `/v1/files` uploads are blocked locally (`HTTP 403`).
- **`block`** *(opt-in)* — blocks all artifact reads, writes, shares, and `/v1/files` uploads locally (`HTTP 403`); `/rc` still pins if enabled.
- **`off`** — pass-through for all Artifact routes on the active session account (keeps `/rc` pinned if enabled).

> **Enforcement Scope** *(opt-in `read-only` and `block` modes only; `all-to-one` remains default)*
> - **`read-only`** blocks artifact writes, deployments, shares, and `/v1/files` uploads locally (`HTTP 403`) before anything leaves your machine, while keeping artifact reads working.
> - **`block`** blocks all artifact reads, writes, shares, and `/v1/files` uploads locally (`HTTP 403`) with zero upstream traffic.
> - **Normal chat inference** (`POST /v1/messages`, including local files read into chat context via Claude Code tools like `Read`) is not blocked, so coding sessions continue normally.

> **How to tell it's working**
> 1. **Live status line under the prompt:** Look directly below the Claude Code prompt for `personal-pin: <account> · all-to-one` (updates live when you switch modes with `/personal-pin <mode>`, appends `· llm:<host>` when an optional custom inference endpoint is active or `· llm:!key` if its API key failed to load, and shows `personal-pin: setup needed (/personal-pin setup)` before the local CA is trusted).
> 2. **Live route counters:** Run `/personal-pin status` inside Claude Code to inspect real-time `inference`, `inference_custom`, `artifacts`, `artifacts_blocked`, and `rc` request counters, CA trust state, and pinned account details.

![Live personal-pin status line and /personal-pin status output inside Claude Code](docs/images/claude-status-line.png)

*Example isolated session: `/personal-pin status` confirms the active loopback proxy, pinned account, CA trust state, and route counters; `/personal-pin read-only` switches enforcement live and updates the status line below the prompt immediately.*

## Optional: Custom Inference Endpoint (Keep `/rc` with Kimi, GLM, LiteLLM, etc.)

By default, custom inference routing is **OFF** (`inferenceUrl: ""`) and `POST /v1/messages` stays untouched on your active Anthropic session account.

**Why configure it inside `personal-pin` instead of `ANTHROPIC_BASE_URL`?**  
Claude Code hides Remote Control (`/rc`) whenever `ANTHROPIC_BASE_URL`, `ANTHROPIC_API_KEY`, or `ANTHROPIC_AUTH_TOKEN` are set in the client environment. Configuring your endpoint inside `personal-pin` keeps Claude Code authenticated via Anthropic OAuth — so `/rc`, `/artifacts`, and Anthropic session endpoints continue working — while `personal-pin` forwards **only** `POST /v1/messages*` to your Anthropic-compatible provider (such as Kimi, GLM, or a local LiteLLM gateway).

### Setup

1. **Leave client override env vars unset** when starting Claude Code so `/rc` stays visible:
   ```bash
   unset ANTHROPIC_BASE_URL ANTHROPIC_API_KEY ANTHROPIC_AUTH_TOKEN
   ```
   *(If any of these are set alongside custom inference, `personal-pin` warns you on session start. When using proxy environment variables manually in shells, keep loopback bypass enabled with `NO_PROXY=localhost,127.0.0.1,::1`.)*

2. **Supply your API key outside `settings.json`** using either an environment variable or a `0600` key file:
   ```bash
   # Option A: Default environment variable (or pick a custom name via inferenceApiKeyEnv)
   export PERSONAL_PIN_INFERENCE_API_KEY="<your-api-key>"

   # Option B: Dedicated 0600 key file (non-symlink, owner-readable only)
   install -m 600 /dev/null ~/.config/personal-pin/inference.key
   ```
   > **Security Warning:** **NEVER** store raw API keys in `settings.json` (`pluginConfigs`), `config.json`, or CLI flags. Only put the env var *name* (`inferenceApiKeyEnv`) or the `0600` file *path* (`inferenceApiKeyFile`) in config.

3. **Enable `inferenceUrl` and optional `inferenceModel` in `userConfig`** (`/config` or `settings.json` under `pluginConfigs["personal-pin@personal-pin"].options`, or via `PERSONAL_PIN_INFERENCE_*` env vars), then start a new session or run `/personal-pin restart`:
   ```json
   {
     "inferenceUrl": "https://api.kimi.com/coding",
     "inferenceModel": "kimi-for-coding",
     "inferenceAuthHeader": "x-api-key",
     "inferenceApiKeyEnv": "PERSONAL_PIN_INFERENCE_API_KEY"
   }
   ```
   - `inferenceModel` is optional: pass a single model name (e.g. `kimi-for-coding`) or a comma-separated tier mapping (`opus=...,sonnet=...,haiku=...,default=...`) matched case-insensitively against the requested model.
   - `inferenceAuthHeader` supports `"x-api-key"` *(default)* or `"bearer"`.
   - Local loopback HTTP endpoints (such as `http://127.0.0.1:4000` for LiteLLM or `llama-server`) are allowed without an API key when no key env/file is configured; non-loopback endpoints require `https://` and a valid key.

![Custom inference reply routed to a custom endpoint while /rc remains available in Claude Code](docs/images/custom-inference-with-rc.png)

*Custom inference active in Claude Code: `POST /v1/messages` routes to the configured endpoint (`· llm:127.0.0.1:43999 (kimi-for-coding)` in the status bar) with OAuth headers stripped, while `/remote-control` (`/rc`) stays visible and pinned on your Anthropic account.*

### Showing Custom Models in Claude Code's `/model` Picker

- **Automatic single-model entry:** When custom inference is active with an unambiguous default model (a single `inferenceModel` without `=`, or a `default=...` entry in a tier map), `hooks/register.ts` sets `ANTHROPIC_CUSTOM_MODEL_OPTION`, `ANTHROPIC_CUSTOM_MODEL_OPTION_NAME`, and `ANTHROPIC_CUSTOM_MODEL_OPTION_DESCRIPTION` for the session (only when `ANTHROPIC_CUSTOM_MODEL_OPTION` is unset) so the custom model appears directly in `/model`. When custom inference is OFF, these variables are left untouched.
- **Multi-model discovery & `/model` sync:** Use `personal-pin models` (or `/personal-pin models` in chat) to query `GET <inferenceUrl>/v1/models` and populate `modelPicker` in `~/.claude/settings.json` (always writing a `0600` timestamped `.bak-*` backup before every change). When the local YAML config declares `harnesses.*.models`, the same command instead lists (and syncs) the **unified multi-harness catalog** with `<harness>/<model>` IDs:
  ```bash
  # Discover available models from the configured custom endpoint
  node ./bin/pin-daemon.mjs models

  # Add discovered models (or an explicit --models csv) to ~/.claude/settings.json modelPicker
  node ./bin/pin-daemon.mjs models --sync                     # behavesAs defaults to claude-sonnet-4-6
  node ./bin/pin-daemon.mjs models --sync --behaves-as claude-opus-4-6
  node ./bin/pin-daemon.mjs models --sync --replace           # set replaceBuiltInOptions=true (hide built-ins)

  # Remove only [personal-pin]-managed modelPicker entries cleanly
  node ./bin/pin-daemon.mjs models --clear
  ```
  - **`--behaves-as <model>`** sets the Anthropic capability profile (`claude-sonnet-4-6` by default) so Claude Code knows which thinking/effort UI features to expose for synced entries.
  - **`--replace`** sets `modelPicker.replaceBuiltInOptions = true` when you want `/model` to list only your custom options; omit it to keep built-in Claude models alongside custom ones.
  - **`--clear`** strips only `[personal-pin]`-tagged entries, preserving any manual `modelPicker.options` you added yourself (and removes `modelPicker` entirely if none remain).

![Discovering custom models and syncing them into settings.json modelPicker](docs/images/models-sync-cli.png)

- **Model ID passthrough vs. tier mapping:** When `inferenceUrl` is enabled, `GET /v1/models*` routes to your custom endpoint. Non-Claude model IDs selected via `/model` (for example `kimi-k2-thinking`, `glm-4.7`, or `deepseek-reasoner`) pass through unchanged, while Claude Code's built-in `claude-*` / Haiku / Sonnet subagent calls map automatically according to `inferenceModel`.

![Custom models listed alongside built-in Claude models in the /model picker](docs/images/claude-model-picker.png)

### Secret Isolation & Fail-Closed Guarantees

- **Zero OAuth leakage:** Custom `POST /v1/messages*` requests strip `authorization` (in `x-api-key` mode), `x-organization-uuid`, `x-trusted-device-token`, `x-anthropic-billing-header`, `cookie`, and `oauth-*` tokens from `anthropic-beta`.
- **Zero custom-key leakage:** Your custom inference API key is **never** sent to `api.anthropic.com` (`/v1/oauth/*`, `/api/claude_code/*`, `/v1/sessions*`, `/v1/artifacts*`, `/v1/files*`), and is never written to `config.json`, CLI arguments, logs, or `/__personal_pin_health`.
- **Fail-closed (`HTTP 503`):** If the API key is missing for an external HTTPS endpoint, or if `inferenceApiKeyFile` is a symlink or has permissions looser than `0600`, `personal-pin` returns `503` locally and **never** falls back to Anthropic OAuth or Anthropic billing.

## Optional: Automatic Quota Failover & Multi-Harness Accounts

Quota failover is **OFF by default** (100% backward compatible). When enabled, an inference request that hits `HTTP 429` — or an error body of type `rate_limit` / `quota_exceeded` / `usage_limit`, or an account already at 100% quota — automatically rotates to another connected account of the same harness:

- The request is **transparently resent** with the failover account's credential (auth headers rewritten safely, cross-account `cookie` / org / device headers stripped, body and conversation intact). Artifacts and Remote Control stay **strictly pinned** to `targetAccount` at all times.
- The exhausted account is put in cooldown (honoring `Retry-After` / reset hints when present, otherwise the configurable default cooldown), each eligible account is tried **at most once per request**, and when every account is exhausted the **last 429/error is returned unchanged** (no hangs, no silent swallowing).
- Rotation metadata (active account, previous account, per-harness resume hint such as `claude --resume`) is exposed in `/personal-pin failover`, `/personal-pin status`, and the authenticated control plane — **never** including tokens or key material.

### Activating

```bash
# CLI (one-shot, persisted to config.json via ensure/restart)
node ./bin/pin-daemon.mjs ensure --quota-failover
node ./bin/pin-daemon.mjs ensure --no-quota-failover          # explicit off
node ./bin/pin-daemon.mjs ensure --quota-failover-cooldown-ms 600000

# Environment
export PERSONAL_PIN_QUOTA_FAILOVER=1
export PERSONAL_PIN_QUOTA_FAILOVER_COOLDOWN_MS=600000

# Claude Code userConfig (/config or settings.json), then /personal-pin restart
{ "quotaFailover": true }

# Live hot-reload on the running daemon (authenticated control plane)
curl -X POST http://127.0.0.1:43118/__personal_pin_config \
  -H "Authorization: Bearer $(jq -r .token ~/.local/state/personal-pin/control.token)" \
  -H "Content-Type: application/json" \
  -d '{"quotaFailover": true}'
```

The status line appends `· fo:on` while failover is active (e.g. `default · all-to-one · fo:on`).

### Multi-harness accounts (`agy`, `kimi`, `claude`, `codex`)

Connections are discovered in the **ai-harness layout** `<accounts-root>/<harness>/<account>` (default accounts root: `~/.local/share/ai-harness/accounts`, override with `PERSONAL_PIN_ACCOUNTS_ROOT`). `agy` and `antigravity` are accepted as synonyms everywhere (`agy` is canonical). The legacy Claude accounts dir (`PERSONAL_PIN_ACCOUNTS_DIR` / `CLAUDE_ACCOUNTS_DIR`, default `~/.claude/accounts`) remains supported for the `claude` harness, and explicit connections can be registered with strict path-traversal/symlink protection:

```bash
node ./bin/pin-daemon.mjs ensure \
  --harness-accounts "claude:work=/home/you/.claude/accounts/work/.credentials.json,antigravity:pers=/home/you/.local/share/ai-harness/accounts/antigravity/pers/.gemini/antigravity-oauth-token"
# or via env: PERSONAL_PIN_HARNESS_ACCOUNTS="claude:work=/abs/path,agy:pers=/abs/path"
```

Credential markers per harness: `claude` → `.credentials.json`, `codex` → `auth.json`, `kimi` → `credentials/kimi-code.json`, `agy` → `.gemini/antigravity-oauth-token`. Accounts also honor the ai-harness local quota store (`<accounts-root>/quota-usage/*.json`), so an account already at 100% quota is skipped proactively. Discovery and listing skip symlinks, invalid names, and directories without credentials — the same protection level as the Claude account discovery.

```bash
# Inspect pools and failover state (tokens/keys are never printed)
node ./bin/pin-daemon.mjs accounts                 # all 4 harnesses
node ./bin/pin-daemon.mjs accounts --harness agy   # agy/antigravity alias works
node ./bin/pin-daemon.mjs failover                 # rotations + resume hints
```

### Local YAML config (`~/.config/personal-pin/config.yaml`)

`personal-pin` reads an optional local YAML config that lives **outside the repo** (default `~/.config/personal-pin/config.yaml`, overridable with `--config <path>` or `PERSONAL_PIN_CONFIG`). It is parsed by a zero-dependency YAML subset parser and holds **no secrets** — accounts are folder-name references resolved under `accountsRoot`:

```yaml
account: account-a                 # pinned Claude account for Remote Control (/rc) + Artifacts
email: user@example.com            # optional display label
quotaFailover: true                # automatic inference quota failover
quotaFailoverCooldownMs: 300000    # per-account cooldown after quota exhaustion
accountsRoot: ~/.local/share/ai-harness/accounts

harnesses:
  codex:
    endpoint: https://api.openai.com/v1
    protocol: openai               # openai (Chat Completions) | anthropic (Messages API passthrough)
    accounts: [account-a]          # folders under <accountsRoot>/codex/<account>
    models:
      - id: gpt-5-codex
        alias: codex               # optional short alias usable as the /model id
  kimi:
    endpoint: https://api.kimi.com/coding
    protocol: anthropic
    accounts: [account-b]
    models:
      - id: kimi-k2-thinking
```

Precedence: explicit CLI flags/env vars > local YAML config > persisted `config.json`. Remote Control (`/rc`, control-plane, `worker_jwt`) and Artifacts **always** stay pinned to the YAML `account` (a Claude account) — no matter which harness serves inference.

Generate or refresh the file from your logged-in ai-harness accounts with:

```bash
node ./bin/pin-daemon.mjs sync-ai-harness [--accounts-root <dir>] [--config <path>] [--dry-run] [--json]
```

The command discovers accounts in the ai-harness layout (skipping symlinks, invalid names, and directories without credentials), updates the per-harness `accounts` lists, and **preserves manual customizations** (endpoints, protocols, aliases, failover knobs). It writes with `0600` (directory `0700`) and never stores tokens, cookies, or passwords. Only the generic, placeholder-only [`config.example.yaml`](config.example.yaml) is committed to the repo; real configs are gitignored.

### Unified model catalog & multi-harness inference routing

When the YAML config declares `harnesses.*.models`, `personal-pin` exposes a **unified catalog** of every configured harness's models:

- `GET /v1/models` on `api.anthropic.com` is answered locally by the proxy (Anthropic shape, unless a custom `inferenceUrl` passthrough is active).
- `GET /__personal_pin_models` on the authenticated control plane returns the catalog plus per-harness protocol metadata.
- `node ./bin/pin-daemon.mjs models` (or `/personal-pin models`) lists it, and `models --sync` writes the prefixed model IDs into Claude Code's `/model` picker via the existing `modelPicker` sync mechanism.

Requesting a catalog model routes **only inference** (`POST /v1/messages`, `/v1/messages/count_tokens`) to that harness's endpoint and one of its connected accounts' credentials:

- Model IDs are requested as `<harness>/<model>` (e.g. `kimi/kimi-k2-thinking`, `agy/gemini-3-pro`, `codex/gpt-5-codex`) or via a configured `alias`. `claude/<model>` strips the prefix and keeps normal Anthropic routing.
- `protocol: anthropic` forwards the Messages API request/response (JSON or SSE) after stripping OAuth/session headers and injecting the harness account token.
- `protocol: openai` translates Anthropic Messages ↔ OpenAI Chat Completions: `system`/`user`/`assistant` messages, `tool_use`/`tool_result` ↔ `tool_calls`/`tool` messages, `tools`, `tool_choice`, `max_tokens`, `temperature`, `stop_sequences`, JSON responses, and SSE streaming (Anthropic `message_start` / `content_block_*` / `message_delta` / `message_stop` events are synthesized from OpenAI chunks).
- With `--quota-failover` active, quota exhaustion (`HTTP 429`, `rate_limit`/`quota_exceeded`/`usage_limit`/`insufficient_quota`) rotates between that harness's accounts with per-account cooldowns; with it off, a single account is attempted and quota errors are returned unchanged.
- Harness endpoints get the same SSRF DNS/IP validation as custom inference, harness tokens are never sent to any other host, and tokens never appear in logs, health output, or the YAML.

**Protocol limitations (handled cleanly, without crashing or corrupting streams):**

- OpenAI-compatible targets: image/document blocks inside messages are dropped (text, tools, and tool results are translated); `POST /v1/messages/count_tokens` returns a clean `HTTP 400` for `protocol: openai` harnesses; non-Claude harness tokens are read from their credential files but are not auto-refreshed (no OAuth refresh for third-party harnesses).
- Mid-stream upstream errors terminate the translated SSE stream with an Anthropic `error` event followed by `message_stop`.
- Harnesses with a model catalog but no `endpoint` return a clean `HTTP 503 configuration_error` instead of crashing.

## Support & Requirements

| Platform / Runtime | Status | Details |
| :--- | :--- | :--- |
| **Linux** | ✅ Supported | Reads `.credentials.json` + XDG state (`~/.local/state/personal-pin`); trusts the local CA via `NODE_EXTRA_CA_CERTS`, `trust anchor` (Arch/Fedora/RHEL), or `update-ca-certificates` (Debian/Ubuntu). |
| **macOS** | ✅ Supported | Keychain auto-read/refresh (`"Claude Code-credentials"`) works for the `default` account; named `CLAUDE_CONFIG_DIR` accounts on macOS require `.credentials.json` or pinning `default`. Trusts CA via `NODE_EXTRA_CA_CERTS` or `~/Library/Keychains/login.keychain-db`. |
| **Windows** | ❌ Not supported | Fails cleanly on `win32` (`setup` reports unsupported platform). |
| **Runtime** | Required | **Node.js `>= 22.21.0`** (`NODE_USE_ENV_PROXY=1`), **`openssl`** on `PATH`, and **Claude Code CLI `>= 2.1.293`** (local CLI mod only; `claude.ai` web catalog disallows `bin/`). |

## Technical Reference

<details>
<summary>Architecture, request routing, and sequence diagrams</summary>

### Architecture

```mermaid
flowchart LR
    subgraph Session["Claude Code Session (any active account)"]
        CC["Claude Code CLI\n(default / work / client-a / personal)"]
        HOOK["hooks/register.ts\n(session.start + prompt.submit + command.run)"]
    end

    subgraph Proxy["Local Selective MITM Proxy"]
        PIN["bin/pin-daemon.mjs\n127.0.0.1:43118\n(HTTPS_PROXY / HTTP_PROXY)"]
        UP["Optional Upstream HTTP Proxy\n(--upstream-proxy-port, disabled by default)"]
    end

    subgraph Creds["Local Credential Stores"]
        DEF["~/.claude/.credentials.json\n(+ macOS Keychain for default)"]
        MULTI["$CLAUDE_ACCOUNTS_DIR/<account>/\n.credentials.json + .claude.json"]
    end

    subgraph Anthropic["Anthropic & Optional Custom Inference"]
        API_MSG["api.anthropic.com\nPOST /v1/messages (default)"]
        CUSTOM_MSG["Optional Custom Endpoint\n(inferenceUrl, POST /v1/messages*)"]
        API_RC["api.anthropic.com\n/v1/environments/bridge\n/v1/sessions\n/v2/session_ingress"]
        MCP["mcp-proxy.anthropic.com\nArtifacts / Claude_Docs"]
        OAUTH["platform.claude.com\nPOST /v1/oauth/token"]
    end

    HOOK -->|"Sets HTTPS_PROXY & HTTP_PROXY when CA is trusted"| CC
    CC -->|"CONNECT api.anthropic.com / mcp-proxy.anthropic.com"| PIN
    DEF -.->|"Pinned & fallback tokens"| PIN
    MULTI -.->|"Named account tokens"| PIN
    PIN -->|"Direct TLS (default OFF)"| API_MSG
    PIN -->|"Opt-in inferenceUrl (custom key, stripped OAuth)"| CUSTOM_MSG
    PIN -->|"Direct TLS (pinned Bearer)"| API_RC
    PIN -->|"Direct TLS (pinned / fallback Bearer)"| MCP
    PIN -.->|"OAuth refresh"| OAUTH
    PIN -.->|"If --upstream-proxy-port > 0"| UP
    UP -.->|"Chained CONNECT"| API_MSG
```

### Request Routing Flow

```mermaid
flowchart TD
    START(["Session Input or Network Request"]) --> TIPO{"Event Type?"}

    TIPO -->|"Chat prompt"| PROMPT_CHECK{"Trimmed text is 'rc'?"}
    PROMPT_CHECK -->|"Yes"| SPAWN_RC["prompt.submit hook:\nCalls $.command.run({ command: 'remote-control' })"]
    SPAWN_RC --> DROP["Drops prompt before model turn\nand shows toast"]
    PROMPT_CHECK -->|"No"| NORMAL_REQ["Continues normal session turn"]

    TIPO -->|"HTTPS traffic via 127.0.0.1:43118"| HOST_CHECK{"Target host and route?"}

    HOST_CHECK -->|"Artifact or /v1/files route\nwhen artifactMode = block"| LOCAL_403["Return local HTTP 403\n(zero upstream traffic)"]

    HOST_CHECK -->|"Artifact write, /v1/files upload,\nnon-read/batch MCP POST, or WS upgrade\nwhen artifactMode = read-only"| LOCAL_403

    HOST_CHECK -->|"Artifact write / MCP mutation\n(all-to-one, all-to-all, one-to-one, off)"| SWAP_ART["Route per artifactMode\n(pinned targetAccount, session, or pass-through)"]
    SWAP_ART --> UPSTREAM["Forward direct upstream\n(or via --upstream-proxy-port)"]

    HOST_CHECK -->|"Artifact read / MCP read\n(GET/HEAD or read-only tools/call)"| READ_ART["Route per artifactMode:\nall-to-one | all-to-all | one-to-one | read-only | off"]
    READ_ART --> UPSTREAM

    HOST_CHECK -->|"api.anthropic.com\n/v1/environments/bridge\n/v1/sessions /v2/session_ingress"| SWAP_RC["Inject pinned account Bearer\n(fail closed 503 if creds missing)"]
    SWAP_RC --> UPSTREAM

    HOST_CHECK -->|"api.anthropic.com\nPOST /v1/messages*"| INFER_CHECK{"inferenceUrl configured?"}
    INFER_CHECK -->|"No (default)"| KEEP_TOKEN["Keep original session Authorization\nand active org headers"]
    INFER_CHECK -->|"Yes (opt-in)"| CUSTOM_INF["Strip OAuth headers, rewrite model if set,\ninject custom key (fail closed 503 if invalid)"]
    CUSTOM_INF --> CUSTOM_DEST(["Custom Anthropic-Compatible Endpoint"])

    HOST_CHECK -->|"api.anthropic.com pass-through\n(including GET/HEAD /v1/files unless block)"| KEEP_TOKEN
    KEEP_TOKEN --> UPSTREAM

    UPSTREAM --> DEST(["Anthropic Cloud"])
```

### Session & Request Sequence

```mermaid
sequenceDiagram
    autonumber
    actor User as User
    participant CC as Claude Code (active: work)
    participant Hook as hooks/register.ts
    participant Pin as pin-daemon.mjs (127.0.0.1:43118)
    participant Anth as Anthropic (API & MCP Proxy)

    User->>CC: Start session (work)
    CC->>Hook: session.start
    Hook->>Pin: bin/pin-daemon.mjs ensure --json
    Pin-->>Hook: Health JSON (ok: true, caCertPath, caTrusted)
    alt CA is trusted in env or OS store
        Hook->>CC: Set HTTPS_PROXY, HTTP_PROXY, NODE_USE_ENV_PROXY=1
    else CA not trusted yet
        Hook-->>CC: Skip proxy env (safe pass-through) + toast/transcript setup command
    end

    User->>CC: Ask coding question (POST /v1/messages)
    CC->>Pin: POST api.anthropic.com/v1/messages (Bearer work)
    Pin->>Anth: Forward with Bearer work untouched
    Anth-->>CC: Response + Thinking preserved in work org

    User->>CC: Create Artifact (/artifacts)
    CC->>Pin: POST mcp-proxy.anthropic.com/... (Bearer work)
    Pin->>Pin: Swap Bearer to default (targetAccount)
    Pin->>Anth: POST mcp-proxy.anthropic.com/... (Bearer default)
    Anth-->>CC: Artifact created in targetAccount

    User->>CC: Type "rc" (or "/rc")
    CC->>Hook: prompt.submit (bare "rc") -> remote-control
    CC->>Pin: POST /v1/environments/bridge (Bearer work)
    Pin->>Pin: Swap Bearer to default (targetAccount)
    Pin->>Anth: POST /v1/environments/bridge (Bearer default)
    Anth-->>CC: Remote Control session created under targetAccount
```

</details>

<details>
<summary>Manual CA trust & multi-account credentials</summary>

### Manual CA Trust

On first start (or on `setup` / `trust-ca`), `pin-daemon.mjs` generates an EC P-256 Certificate Authority at:

```text
$XDG_STATE_HOME/personal-pin/certs/ca.pem   (default: ~/.local/state/personal-pin/certs/ca.pem)
```

Because Node.js reads `NODE_EXTRA_CA_CERTS` at process startup, `hooks/register.ts` keeps the first session in safe pass-through (leaving `HTTPS_PROXY`/`HTTP_PROXY`/`NODE_USE_ENV_PROXY` unset) if the CA is not trusted yet, and propagates `NODE_EXTRA_CA_CERTS` to child tools/MCP servers once trust is configured.

Manual shell profile line (`~/.zshrc` or `~/.bashrc`):

```bash
export NODE_EXTRA_CA_CERTS="${XDG_STATE_HOME:-$HOME/.local/state}/personal-pin/certs/ca.pem"
```

Manual OS trust store commands:

- **macOS (login Keychain)**:
  ```bash
  security add-trusted-cert -d -r trustRoot -k ~/Library/Keychains/login.keychain-db ~/.local/state/personal-pin/certs/ca.pem
  ```
- **Linux (Debian/Ubuntu)**:
  ```bash
  sudo cp ~/.local/state/personal-pin/certs/ca.pem /usr/local/share/ca-certificates/personal-pin.crt
  sudo update-ca-certificates
  ```
- **Linux (Fedora/RHEL/Arch)**:
  ```bash
  sudo trust anchor ~/.local/state/personal-pin/certs/ca.pem
  ```

### Multi-Account Credentials

- **`default` account**: Reads `~/.claude/.credentials.json` and `~/.claude.json`. On macOS (`darwin`), when `~/.claude/.credentials.json` is absent, `pin-daemon.mjs` automatically reads and refreshes credentials from the macOS Keychain service `"Claude Code-credentials"`.
- **Named accounts** (for example `work`, `client-a`, `personal`): Resolved under `PERSONAL_PIN_ACCOUNTS_DIR` or `CLAUDE_ACCOUNTS_DIR` (default `~/.claude/accounts/<account>/.credentials.json` and `.claude.json`). On macOS, named `CLAUDE_CONFIG_DIR` accounts require a `.credentials.json` file in that directory to be read or pinned (if using Keychain-only storage, keep your personal account as `default` and launch other sessions via `CLAUDE_CONFIG_DIR=... claude`).
- **Dynamic reload & OAuth refresh**: Watches `.credentials.json` (and macOS Keychain for `default`) for changes and performs single-flight OAuth token refresh against `https://platform.claude.com/v1/oauth/token` with automatic `401` recovery.
- **Validation**: Account names must match `/^[a-z0-9][a-z0-9._-]{0,63}$/i`. Symlinks inside account directories and credential files are rejected.

</details>

<details>
<summary>Mod configuration (<code>userConfig</code>)</summary>

Configure in Claude Code (`/config` or `settings.json` under `pluginConfigs["personal-pin"]`):

| Field | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `targetAccount` | `string` | `"default"` | Account name under `CLAUDE_ACCOUNTS_DIR` (or `"default"`) used for Artifacts and `/rc`. |
| `targetEmail` | `string` | `""` | Optional display email label (for example `you@example.com`). |
| `proxyPort` | `number` | `43118` | Local loopback port (`1..65535`) for the selective MITM proxy. |
| `artifactMode` | `string` | `"all-to-one"` | One of `"all-to-one"` *(default)*, `"all-to-all"`, `"one-to-one"`, `"read-only"` *(opt-in)*, `"block"` *(opt-in)*, or `"off"`. |
| `pinArtifacts` | `boolean` | `true` | Enable/disable artifact pinning (`false` sets `"off"`, except explicit `"read-only"` or `"block"`). |
| `artifactReadFallback` | `boolean` | `true` | Fall back on `403`/`404` artifact reads across session and discovered accounts (`false` narrows `"all-to-one"` to `"one-to-one"`). |
| `pinRemoteControl` | `boolean` | `true` | Pin Remote Control routes (`/v1/environments/bridge`, `/v1/sessions*`, `/v2/session_ingress*`, `/v1/code/*` excluding `worker_jwt`) to `targetAccount`. |
| `quotaFailover` | `boolean` | `false` | Opt-in automatic quota failover for inference: on `HTTP 429` or `rate_limit`/`quota_exceeded`/`usage_limit` errors (or a pooled account already at 100% quota), rotate to another connected account of the same harness while keeping the conversation body intact. Artifacts and Remote Control stay strictly pinned. |
| `inferenceUrl` | `string` | `""` | Opt-in Anthropic-compatible inference base URL (`https://...` or loopback `http://...`). Leave `""` for standard Anthropic inference. Never embed username/password. |
| `inferenceModel` | `string` | `""` | Optional single model name (`kimi-for-coding`) or tier mapping (`opus=...,sonnet=...,haiku=...,default=...`). |
| `inferenceAuthHeader` | `string` | `"x-api-key"` | Auth header sent to the custom inference endpoint (`"x-api-key"` or `"bearer"`). |
| `inferenceApiKeyEnv` | `string` | `"PERSONAL_PIN_INFERENCE_API_KEY"` | Environment variable name (`^[A-Z_][A-Z0-9_]{0,63}$`) holding the custom API key (never put the key itself in `settings.json`). |
| `inferenceApiKeyFile` | `string` | `""` | Optional path to a `0600` non-symlink file containing the custom inference API key. |

</details>

<details>
<summary>Terminal CLI & flags</summary>

```bash
# Interactive mode selector (TTY) or usage
node ./bin/pin-daemon.mjs

# CA trust setup (interactive in TTY, or explicit mode)
node ./bin/pin-daemon.mjs setup
node ./bin/pin-daemon.mjs setup --shell
node ./bin/pin-daemon.mjs setup --shell --rc ~/.zshrc
node ./bin/pin-daemon.mjs setup --system --yes
node ./bin/pin-daemon.mjs setup --print

# Daemon lifecycle & diagnostics
node ./bin/pin-daemon.mjs ensure --account default --email you@example.com --port 43118
node ./bin/pin-daemon.mjs ensure --inference-url https://api.kimi.com/coding --inference-model kimi-for-coding --inference-api-key-env PERSONAL_PIN_INFERENCE_API_KEY
node ./bin/pin-daemon.mjs ensure --quota-failover --quota-failover-cooldown-ms 600000
node ./bin/pin-daemon.mjs restart
node ./bin/pin-daemon.mjs status
node ./bin/pin-daemon.mjs json
node ./bin/pin-daemon.mjs accounts [--harness agy|kimi|claude|codex] [--json]
node ./bin/pin-daemon.mjs failover [--json]
node ./bin/pin-daemon.mjs sync-ai-harness [--accounts-root <dir>] [--config <path>] [--dry-run] [--json]
node ./bin/pin-daemon.mjs trust-ca
node ./bin/pin-daemon.mjs serve

# Live mode switching without restarting active sessions
node ./bin/pin-daemon.mjs mode all-to-one
node ./bin/pin-daemon.mjs all-to-all
node ./bin/pin-daemon.mjs read-only
node ./bin/pin-daemon.mjs block

# Custom inference /model picker discovery and settings.json sync
node ./bin/pin-daemon.mjs models
node ./bin/pin-daemon.mjs models --sync --behaves-as claude-sonnet-4-6
node ./bin/pin-daemon.mjs models --clear
```

Add `--json` to `ensure`, `restart`, `status`, `setup`, or `trust-ca` for machine-readable output.

| Flag | Values | Description |
| :--- | :--- | :--- |
| `--shell` | Flag (`setup` only) | Idempotently append `export NODE_EXTRA_CA_CERTS=...` to `~/.zshrc` or `~/.bashrc` (or `--rc`). |
| `--system` | Flag (`setup` only) | Install the CA into the OS trust store (`login.keychain-db` on macOS with `--yes` or prompt; prints/applies `trust anchor` or `update-ca-certificates` on Linux). |
| `--print` | Flag (`setup` only) | Non-mutating check: print platform/Node/`openssl` status, CA trust state, and copy-paste commands. |
| `--rc <path>` | File path inside `$HOME` | Target shell profile path for `setup --shell` (non-symlink inside `$HOME`). |
| `--yes` / `-y` | Flag (`setup` only) | Confirm non-interactive OS trust store installation for `setup --system` when supported. |
| `--account <name>` | Validated identifier | Pinned account name (`default` or under `CLAUDE_ACCOUNTS_DIR`). |
| `--email <email>` | String (allows `""`) | Optional display email label. |
| `--port <port>` | `1..65535` | Local proxy listen port (default `43118`). |
| `--artifact-mode <mode>` | `all-to-one \| all-to-all \| one-to-one \| read-only \| block \| off` | Override persisted mode on startup (`read-only` and `block` are opt-in). |
| `--pin-artifacts <0\|1>` | `0` or `1` | Enable or disable artifact pinning. |
| `--artifact-read-fallback <0\|1>` | `0` or `1` | Enable or disable `403`/`404` read fallback. |
| `--pin-rc <0\|1>` | `0` or `1` | Enable or disable Remote Control pinning. |
| `--upstream-direct <0\|1>` | `0` or `1` | Connect directly to Anthropic (`1`, default) or chain through `--upstream-proxy-port` (`0`). |
| `--upstream-proxy-port <port>` | `0..65535` | Optional upstream HTTP `CONNECT` proxy port (`0` disables chaining). |
| `--inference-url <url>` | `https://...` or loopback `http://...` | Opt-in custom Anthropic-compatible inference base URL (`""` disables). |
| `--inference-model <spec>` | String or `opus=...,sonnet=...,haiku=...` | Optional single model override or comma-separated tier mapping. |
| `--inference-auth-header <hdr>` | `x-api-key \| bearer` | Auth header sent to the custom inference endpoint (default `x-api-key`). |
| `--inference-api-key-env <var>` | Env var name | Name of the env var holding the custom inference API key (default `PERSONAL_PIN_INFERENCE_API_KEY`). |
| `--inference-api-key-file <path>` | File path (`0600`) | Optional path to a `0600` non-symlink file holding the custom inference API key. |
| `--quota-failover [0\|1]` | Flag or `0`/`1` | Enable/disable automatic inference quota failover (default: off). `--no-quota-failover` disables explicitly. |
| `--quota-failover-cooldown-ms <n>` | `1000..86400000` | Default per-account cooldown after quota exhaustion (default: `300000`). |
| `--harness-accounts <spec>` | `harness:account=/abs/path` | Register an extra connection (repeatable; also `PERSONAL_PIN_HARNESS_ACCOUNTS`). |
| `--harness <id>` | `agy \| antigravity \| kimi \| claude \| codex` | Filter `accounts`/`failover` output to one harness. |
| `--config <path>` | YAML file path | Local config path (default: `PERSONAL_PIN_CONFIG` or `~/.config/personal-pin/config.yaml`). |
| `--accounts-root <dir>` | Directory (`sync-ai-harness`) | Override the ai-harness accounts root used for discovery. |
| `--dry-run` | Flag (`sync-ai-harness`) | Print the planned YAML update without writing. |
| `--sync` | Flag (`models` only) | Sync discovered (or `--models`) custom models into `modelPicker.options` in `settings.json` (creates `0600` backup). |
| `--clear` | Flag (`models` only) | Remove `[personal-pin]`-managed rows from `modelPicker.options` in `settings.json` (creates `0600` backup). |
| `--replace` | Flag (`models --sync`) | Set `modelPicker.replaceBuiltInOptions = true` when syncing models. |
| `--models <csv>` | Comma-separated IDs (`models --sync`) | Explicit model ID list instead of querying `/v1/models`. |
| `--behaves-as <model>` | Model ID (`models --sync`) | Anthropic capability hint for synced custom models (default `claude-sonnet-4-6`). |
| `--filter <substr>` | Substring (`models`) | Filter discovered models case-insensitively by ID/name. |
| `--limit <n>` | `1..100` (`models`) | Maximum models to sync (default `25`, max `100`). |
| `--settings <path>` | File path (`models`) | Target `settings.json` path for `--sync` / `--clear` (default `~/.claude/settings.json`). |
| `--json` | Flag | Output JSON from `ensure`, `restart`, `status`, `setup`, or `trust-ca`. |

</details>

<details>
<summary>Environment variables</summary>

| Variable | Default | Description |
| :--- | :--- | :--- |
| `PERSONAL_PIN_STATE_DIR` | `$XDG_STATE_HOME/personal-pin` or `~/.local/state/personal-pin` | Directory for PID file, lockfile, control token, `config.json`, logs, and `certs/`. |
| `PERSONAL_PIN_ACCOUNTS_DIR` / `CLAUDE_ACCOUNTS_DIR` | `~/.claude/accounts` | Base directory containing named account subdirectories (`<name>/.credentials.json`). |
| `PERSONAL_PIN_ACCOUNT` | `default` | Default pinned account name. |
| `PERSONAL_PIN_EMAIL` | `""` | Optional pinned account email label. |
| `PERSONAL_PIN_PORT` | `43118` | Default local proxy port (`1..65535`). |
| `PERSONAL_PIN_ARTIFACT_MODE` | `all-to-one` | Default artifact mode (`all-to-one`, `all-to-all`, `one-to-one`, `read-only`, `block`, or `off`). |
| `PERSONAL_PIN_RC` | `1` | Set `0` to disable Remote Control pinning. |
| `PERSONAL_PIN_UPSTREAM_DIRECT` | `1` | Set `0` to route through an upstream HTTP proxy when `--upstream-proxy-port` is configured. |
| `PERSONAL_PIN_UPSTREAM_PROXY_PORT` / `UPSTREAM_PROXY_PORT` | `0` | Optional upstream HTTP proxy port (`0` = disabled). |
| `PERSONAL_PIN_UPSTREAM_CA_CERT` / `PERSONAL_PIN_UPSTREAM_CA_KEY` | unset | Optional custom upstream/MITM CA certificate and key paths. |
| `PERSONAL_PIN_NODE` | unset | Explicit path to `node` if not on the GUI session `PATH`. |
| `PERSONAL_PIN_INFERENCE_URL` | `""` | Opt-in custom Anthropic-compatible inference base URL (default off). |
| `PERSONAL_PIN_INFERENCE_MODEL` | `""` | Optional model override or `opus=...,sonnet=...,haiku=...,default=...` tier mapping. |
| `PERSONAL_PIN_INFERENCE_AUTH_HEADER` | `x-api-key` | Custom inference auth header (`x-api-key` or `bearer`). |
| `PERSONAL_PIN_INFERENCE_API_KEY_ENV` | `PERSONAL_PIN_INFERENCE_API_KEY` | Env var name holding the custom inference API key. |
| `PERSONAL_PIN_INFERENCE_API_KEY_FILE` | `""` | Optional `0600` file path holding the custom inference API key. |
| `PERSONAL_PIN_INFERENCE_API_KEY` | unset | Default env var read for the custom inference API key (never persisted). |
| `PERSONAL_PIN_ALLOW_PRIVATE_INFERENCE` | `0` | Set `1` to allow RFC1918/ULA `https://` custom inference targets (link-local/IMDS always blocked). |
| `PERSONAL_PIN_QUOTA_FAILOVER` | `0` | Set `1` to enable automatic inference quota failover (default off for backward compatibility). |
| `PERSONAL_PIN_QUOTA_FAILOVER_COOLDOWN_MS` | `300000` | Default per-account cooldown after quota exhaustion (integer ms, `1000..86400000`). |
| `PERSONAL_PIN_ACCOUNTS_ROOT` | `~/.local/share/ai-harness/accounts` | ai-harness accounts root used for `<harness>/<account>` discovery of `agy`, `kimi`, `claude`, and `codex` connections (plus the local quota store). |
| `PERSONAL_PIN_HARNESS_ACCOUNTS` | unset | Comma-separated extra connections: `harness:account=/abs/creds/path` (paths validated; symlinks rejected). |
| `PERSONAL_PIN_CONFIG` | `~/.config/personal-pin/config.yaml` | Local YAML config (pinned account, failover knobs, per-harness endpoints/model catalogs). Never stores secrets. |
| `NODE_EXTRA_CA_CERTS` | unset | Path to the local CA PEM so Node.js/Claude Code trusts the MITM certificate. |

</details>

<details>
<summary>Security model</summary>

- **Authenticated local control plane**: `/__personal_pin_health` (sensitive details) and `POST /__personal_pin_config` require a per-boot CSPRNG bearer token stored `0600` in the state directory (`timingSafeEqual`), `Host` allowlisting (`127.0.0.1:<port>`, `localhost:<port>`, `[::1]:<port>`), `Content-Type: application/json`, and `Origin` / `Sec-Fetch-Site` CSRF checks.
- **Port-squatter & PID protection**: `ensure` / `restart` verify control-plane token ownership and inspect `PID_FILE` + process command line before signaling (`pid > 1`), refusing to route through an unverified listener.
- **SSRF & tunnel isolation**: Non-intercepted `CONNECT` tunnels validate port `1..65535`, parse bracketed IPv6, and block loopback, link-local/IMDS (`169.254.0.0/16`), RFC1918, and ULA targets by default. Inner `Host` headers must match the `CONNECT` target and `INTERCEPT_HOSTS`.
- **Canonical route matching & fail-closed pinning**: Paths are URL-decoded and normalized before classification; `..` traversal and ambiguous MCP tool names are rejected; pinned writes and `/rc` fail closed (`503`) if pinned credentials are unavailable rather than leaking active session tokens.
- **Header & key hygiene**: `cookie`, foreign `x-organization-uuid`, and cross-account `x-trusted-device-token` headers are stripped on pinned requests; private keys are created `0600` inside `0700` directories; standalone local CA certificates are never added to upstream TLS trust roots.
- **Custom inference isolation & SSRF defense**: When `inferenceUrl` is configured, embedded URL credentials and non-loopback `http://` targets are rejected, DNS resolutions are verified against SSRF ranges (`169.254.0.0/16`, `fe80::/10`, unspecified, and private ranges unless `PERSONAL_PIN_ALLOW_PRIVATE_INFERENCE=1`), OAuth headers (`authorization`, `x-organization-uuid`, `x-trusted-device-token`, `x-anthropic-billing-header`, `cookie`, and `oauth-*` tokens in `anthropic-beta`) are stripped before forwarding to the custom endpoint, `inferenceApiKeyFile` enforces non-symlink regular file + `0600` permissions, external endpoints fail closed (`503`) without falling back to Anthropic billing, and custom API keys are never sent to `api.anthropic.com` or exposed in `config.json`, CLI args, logs, or health responses.
- **Multi-harness isolation**: Harness account tokens are read from their own credential files at request time, injected only into requests to that harness's configured endpoint (validated with the same SSRF DNS/IP checks, with test-friendly dependency injection), and never logged, persisted, sent to `api.anthropic.com`, or written to the local YAML config. The local YAML file is secret-free by construction and written `0600` inside a `0700` directory.

</details>

<details>
<summary>Project structure, mod validation & testing</summary>

```text
personal-pin/
├── .claude-plugin/
│   ├── marketplace.json      # Marketplace manifest
│   └── plugin.json           # Plugin manifest, network.hosts, and userConfig
├── bin/
│   └── pin-daemon.mjs        # Selective MITM proxy daemon and CLI
├── docs/
│   └── images/               # Screenshots embedded in README.md
├── hooks/
│   ├── hooks.json            # In-process hooks module entrypoint
│   └── register.ts           # session.start, prompt.submit, and /personal-pin hooks
├── test/
│   └── pin-daemon.test.mjs   # Automated test suite
├── LICENSE
├── package.json
├── README.md
└── tsconfig.json
```

Validate the plugin manifest and hooks module:

```bash
claude plugin validate .
```

> **Note**: `claude plugin validate` prints informational warnings that `claude.ai` catalog submissions disallow `bin/` and expect a PNG/JPEG `icon`. Claude Code CLI loads `bin/pin-daemon.mjs` normally as a local CLI mod.

Run the automated test suite (`Node.js >= 22.21.0`):

```bash
npm test
```

Type-check `hooks/register.ts` (`.claude-plugin/types/` is gitignored and generated locally by Claude Code `>= 2.1.293` when loading via `claude --plugin-dir .`):

```bash
npx tsc --noEmit -p tsconfig.json
npx tsc --noEmit -p .claude-plugin/types/tsconfig.json
```

</details>

## Contributing

Contributions are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) for setup, test commands, how to pick an issue, and pull request guidelines.
