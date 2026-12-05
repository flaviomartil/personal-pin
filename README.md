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
> 1. **Live status line under the prompt:** Look directly below the Claude Code prompt for `personal-pin: <account> · all-to-one` (updates live when you switch modes with `/personal-pin <mode>`, or shows `personal-pin: setup needed (/personal-pin setup)` before the local CA is trusted).
> 2. **Live route counters:** Run `/personal-pin status` inside Claude Code to inspect real-time `inference`, `artifacts`, `artifacts_blocked`, and `rc` request counters.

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

    subgraph Anthropic["Anthropic Endpoints"]
        API_MSG["api.anthropic.com\nPOST /v1/messages"]
        API_RC["api.anthropic.com\n/v1/environments/bridge\n/v1/sessions\n/v2/session_ingress"]
        MCP["mcp-proxy.anthropic.com\nArtifacts / Claude_Docs"]
        OAUTH["platform.claude.com\nPOST /v1/oauth/token"]
    end

    HOOK -->|"Sets HTTPS_PROXY & HTTP_PROXY when CA is trusted"| CC
    CC -->|"CONNECT api.anthropic.com / mcp-proxy.anthropic.com"| PIN
    DEF -.->|"Pinned & fallback tokens"| PIN
    MULTI -.->|"Named account tokens"| PIN
    PIN -->|"Direct TLS (default)"| API_MSG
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

    HOST_CHECK -->|"api.anthropic.com\nPOST /v1/messages and pass-through\n(including GET/HEAD /v1/files unless block)"| KEEP_TOKEN["Keep original session Authorization\nand active org headers"]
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
node ./bin/pin-daemon.mjs restart
node ./bin/pin-daemon.mjs status
node ./bin/pin-daemon.mjs json
node ./bin/pin-daemon.mjs trust-ca
node ./bin/pin-daemon.mjs serve

# Live mode switching without restarting active sessions
node ./bin/pin-daemon.mjs mode all-to-one
node ./bin/pin-daemon.mjs all-to-all
node ./bin/pin-daemon.mjs read-only
node ./bin/pin-daemon.mjs block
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
| `NODE_EXTRA_CA_CERTS` | unset | Path to the local CA PEM so Node.js/Claude Code trusts the MITM certificate. |

</details>

<details>
<summary>Security model</summary>

- **Authenticated local control plane**: `/__personal_pin_health` (sensitive details) and `POST /__personal_pin_config` require a per-boot CSPRNG bearer token stored `0600` in the state directory (`timingSafeEqual`), `Host` allowlisting (`127.0.0.1:<port>`, `localhost:<port>`, `[::1]:<port>`), `Content-Type: application/json`, and `Origin` / `Sec-Fetch-Site` CSRF checks.
- **Port-squatter & PID protection**: `ensure` / `restart` verify control-plane token ownership and inspect `PID_FILE` + process command line before signaling (`pid > 1`), refusing to route through an unverified listener.
- **SSRF & tunnel isolation**: Non-intercepted `CONNECT` tunnels validate port `1..65535`, parse bracketed IPv6, and block loopback, link-local/IMDS (`169.254.0.0/16`), RFC1918, and ULA targets by default. Inner `Host` headers must match the `CONNECT` target and `INTERCEPT_HOSTS`.
- **Canonical route matching & fail-closed pinning**: Paths are URL-decoded and normalized before classification; `..` traversal and ambiguous MCP tool names are rejected; pinned writes and `/rc` fail closed (`503`) if pinned credentials are unavailable rather than leaking active session tokens.
- **Header & key hygiene**: `cookie`, foreign `x-organization-uuid`, and cross-account `x-trusted-device-token` headers are stripped on pinned requests; private keys are created `0600` inside `0700` directories; standalone local CA certificates are never added to upstream TLS trust roots.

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
