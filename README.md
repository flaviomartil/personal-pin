# personal-pin

Claude Code plugin and selective local MITM proxy that pins **Artifacts** (`/artifacts`, `claude-artifacts`, `Claude_Docs`) and **Remote Control** (`/rc`, `rc`, `--remote-control`) to one configured Claude account, while keeping **inference** (`POST /v1/messages`) and token quotas on the active session account (`work`, `client-a`, `personal`, or `default`).

Keeping inference on the session account avoids cross-organization thinking-signature errors (`Claude can't use thinking from another organization`) and preserves per-account usage limits, while keeping all your shared Artifacts and Remote Control sessions consolidated under one account.

## Support & Compatibility Matrix

| Platform / Runtime | Status | Details |
| :--- | :--- | :--- |
| **Linux** | Supported | Reads `.credentials.json` + XDG state (`~/.local/state/personal-pin`); trusts the local CA via `trust anchor` (Arch/Fedora/RHEL), `update-ca-certificates` (Debian/Ubuntu), or `NODE_EXTRA_CA_CERTS`. |
| **macOS** | Supported | Auto-reads and refreshes Keychain credentials (`"Claude Code-credentials"`) for the `default` account; named `CLAUDE_CONFIG_DIR` accounts on macOS require `.credentials.json` or pinning `default`; trusts the local CA via `~/Library/Keychains/login.keychain-db` or `NODE_EXTRA_CA_CERTS`. |
| **Windows** | Not supported | Fails cleanly on `win32` (`setup` reports unsupported platform). |
| **Runtime** | Required | **Node.js `>= 22.21.0`** (`NODE_USE_ENV_PROXY=1`), **`openssl`** on `PATH`, and **Claude Code CLI `>= 2.1.293`** (local CLI plugin; `claude.ai` web catalog disallows `bin/`). |

## Prerequisites

- **Node.js `>= 22.21.0`** (required for `NODE_USE_ENV_PROXY=1` built-in proxy support)
- **`openssl`** available on `PATH` (used to generate the local EC P-256 CA and leaf certificates)
- **Claude Code CLI `>= 2.1.293`** (required for `hooks/hooks.json` `modules` plugin hooks; single-step `/plugin install` requires `>= 2.1.275`; local CLI plugin only — `claude.ai` web catalog disallows `bin/`)
- **Linux or macOS** (Windows is not supported)

## Quick Start (2-minute setup)

1. **Install the plugin**:
   ```bash
   # Inside Claude Code (>= 2.1.275)
   /plugin install personal-pin --marketplace flaviomartil/personal-pin
   ```
   Or load directly from a local clone:
   ```bash
   git clone https://github.com/flaviomartil/personal-pin.git
   cd personal-pin
   claude --plugin-dir .
   ```

2. **Trust the local MITM CA in one command**:
   Run the one-command setup in your terminal (choose `--shell` to add `NODE_EXTRA_CA_CERTS` to `~/.zshrc` or `~/.bashrc`, or `--system` for the OS trust store):
   ```bash
   node ./bin/pin-daemon.mjs setup --shell
   # Or, if personal-pin is linked on PATH:
   personal-pin setup --shell
   # Or install into the OS trust store (macOS login Keychain / Linux CA store instructions):
   node ./bin/pin-daemon.mjs setup --system
   ```
   Then **restart your terminal and Claude Code** so the parent process picks up the CA trust. Inside any Claude Code session, you can also run `/personal-pin setup` to print copy-paste setup commands without modifying files.

3. **Run 2 accounts natively without external wrappers**:
   Keep your personal Claude account logged in as `default` in `~/.claude` (`targetAccount: "default"` is the plugin default), and launch work sessions with `CLAUDE_CONFIG_DIR`:
   ```bash
   CLAUDE_CONFIG_DIR=~/.claude/accounts/work claude
   ```
   Your `work` session sends inference (`POST /v1/messages`) on your work quota and organization, while Artifacts and Remote Control (`/rc` or typing `rc`) stay pinned to your `default` personal account.

## Plugin Validation

Validate the plugin manifest and hook module locally with:

```bash
claude plugin validate .
```

> **Note on `claude.ai` directory validation**: `claude plugin validate` reports informational warnings that `claude.ai` catalog submissions disallow `bin/` (`bin/pin-daemon.mjs`) and expect a PNG/JPEG `icon`. Claude Code CLI loads `bin/pin-daemon.mjs` normally as a local CLI plugin without moving it.

## Trusting the Local MITM CA

On first start (or when running `setup` / `trust-ca`), `pin-daemon.mjs` generates a standalone local EC P-256 Certificate Authority at:

```text
$XDG_STATE_HOME/personal-pin/certs/ca.pem   (default: ~/.local/state/personal-pin/certs/ca.pem)
```

Because Node.js reads `NODE_EXTRA_CA_CERTS` at process startup, use `setup` to configure trust before starting Claude Code (or install the CA into your OS trust store):

```bash
# Recommended: check prerequisites/CA status and append NODE_EXTRA_CA_CERTS to ~/.zshrc or ~/.bashrc
node ./bin/pin-daemon.mjs setup --shell

# Or configure/inspect OS trust store installation (macOS login.keychain-db, Linux trust anchor / update-ca-certificates)
node ./bin/pin-daemon.mjs setup --system

# Non-mutating check + copy-paste commands (also invoked by /personal-pin setup)
node ./bin/pin-daemon.mjs setup --print

# Print the CA path, trust status, and manual commands
node ./bin/pin-daemon.mjs trust-ca
```

Manual shell profile line (`~/.zshrc` or `~/.bashrc`) if you prefer adding it by hand:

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

At `session.start`, `hooks/register.ts` also propagates `NODE_EXTRA_CA_CERTS` (if not already set) to child Bash tools and MCP servers spawned inside the session, checks whether the CA is trusted in either the environment (`caTrustedInEnv`) or the OS trust store (`caTrustedInOs`), and surfaces a toast/log hint recommending `personal-pin setup --shell` (or `/personal-pin setup`) if neither is configured.

## Features

- **4 Artifact Routing Modes (with live hot-reload)**:
  - `all-to-one` (default): reads (`GET`/`HEAD` and read-only MCP `tools/call` payloads) try the pinned account first and automatically fall back on `403`/`404` to the active session token and other discovered logged-in accounts; writes, deployments, uploads, and shares (`POST`/`PUT`/`PATCH`/`DELETE` and mutating MCP calls) are strictly pinned to `targetAccount` (failing closed with `503` if pinned credentials are missing).
  - `all-to-all`: reads try the active session account first and fall back on `403`/`404` to the pinned account and other discovered accounts; writes stay on the active session account.
  - `one-to-one`: both reads and writes use only the pinned account, with no fallback.
  - `off`: pass-through for all artifact routes on the active session account (while still pinning `/rc` if `pinRemoteControl` is enabled).
- **Remote Control Pinning (`/rc` and `rc`)**: Remote Control routes (`/v1/environments/bridge`, `/v1/environments/*`, `/v1/sessions*`, `/v2/session_ingress*`, `/v1/code/*` excluding `worker_jwt` worker transport) are authenticated with the pinned account so you can open and control sessions from your personal Claude web/mobile app (`you@example.com`).
- **Chat `rc` Shortcut**: Typing `rc` as a prompt is intercepted by `prompt.submit`, launches `/remote-control` via `$.command.run`, and drops the prompt before it reaches the model. (`/rc` and `/remote-control` work natively as Claude Code slash commands.)
- **Inference Quota & Thinking Preservation**: `POST /v1/messages` always keeps the original active session `Authorization` header untouched.
- **Dynamic Credential Reload & OAuth Single-Flight Refresh**: Reloads `.credentials.json` (and macOS Keychain on `darwin` for `default`) automatically on change and performs single-flight OAuth token refresh against `https://platform.claude.com/v1/oauth/token` with automatic `401` recovery.
- **Direct Upstream by Default + Optional Proxy Chaining**: Connects directly to Anthropic upstream servers by default (`upstreamDirect: true`), with optional HTTP `CONNECT` upstream proxy chaining via `--upstream-proxy-port` / `UPSTREAM_PROXY_PORT`.

## Architecture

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
        DEF["~/.claude/.credentials.json\n(+ macOS Keychain fallback)"]
        MULTI["$CLAUDE_ACCOUNTS_DIR/<account>/\n.credentials.json + .claude.json"]
    end

    subgraph Anthropic["Anthropic Endpoints"]
        API_MSG["api.anthropic.com\nPOST /v1/messages"]
        API_RC["api.anthropic.com\n/v1/environments/bridge\n/v1/sessions\n/v2/session_ingress"]
        MCP["mcp-proxy.anthropic.com\nArtifacts / Claude_Docs"]
        OAUTH["platform.claude.com\nPOST /v1/oauth/token"]
    end

    HOOK -->|"Sets HTTPS_PROXY & HTTP_PROXY = 127.0.0.1:43118"| CC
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

## Request Routing Flow

```mermaid
flowchart TD
    START(["Session Input or Network Request"]) --> TIPO{"Event Type?"}

    TIPO -->|"Chat prompt"| PROMPT_CHECK{"Trimmed text is 'rc'?"}
    PROMPT_CHECK -->|"Yes"| SPAWN_RC["prompt.submit hook:\nCalls $.command.run({ command: 'remote-control' })"]
    SPAWN_RC --> DROP["Drops prompt before model turn\nand shows toast"]
    PROMPT_CHECK -->|"No"| NORMAL_REQ["Continues normal session turn"]

    TIPO -->|"HTTPS traffic via 127.0.0.1:43118"| HOST_CHECK{"Target host and route?"}

    HOST_CHECK -->|"Artifact write / MCP mutation\n(POST/PUT/PATCH/DELETE)"| SWAP_ART["Inject pinned account Bearer\n(fail closed 503 if creds missing)"]
    SWAP_ART --> UPSTREAM["Forward direct upstream\n(or via --upstream-proxy-port)"]

    HOST_CHECK -->|"Artifact read / MCP read\n(GET/HEAD or read-only tools/call)"| READ_ART["Route per artifactMode:\nall-to-one | all-to-all | one-to-one | off"]
    READ_ART --> UPSTREAM

    HOST_CHECK -->|"api.anthropic.com\n/v1/environments/bridge\n/v1/sessions /v2/session_ingress"| SWAP_RC["Inject pinned account Bearer\n(fail closed 503 if creds missing)"]
    SWAP_RC --> UPSTREAM

    HOST_CHECK -->|"api.anthropic.com\nPOST /v1/messages and pass-through"| KEEP_TOKEN["Keep original session Authorization\nand active org headers"]
    KEEP_TOKEN --> UPSTREAM

    UPSTREAM --> DEST(["Anthropic Cloud"])
```

## Sequence Diagram (Artifacts and Remote Control)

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
    Hook->>CC: Set HTTPS_PROXY, HTTP_PROXY, NODE_USE_ENV_PROXY=1

    User->>CC: Ask coding question (POST /v1/messages)
    CC->>Pin: POST api.anthropic.com/v1/messages (Bearer work)
    Pin->>Anth: Forward with Bearer work untouched
    Anth-->>CC: Response + Thinking preserved in work org

    User->>CC: Create Artifact (/artifacts)
    CC->>Pin: POST mcp-proxy.anthropic.com/... (Bearer work)
    Pin->>Pin: Swap Bearer to personal (targetAccount)
    Pin->>Anth: POST mcp-proxy.anthropic.com/... (Bearer personal)
    Anth-->>CC: Artifact created in personal account

    User->>CC: Type "rc" (or "/rc")
    CC->>Hook: prompt.submit (bare "rc") -> remote-control
    CC->>Pin: POST /v1/environments/bridge (Bearer work)
    Pin->>Pin: Swap Bearer to personal (targetAccount)
    Pin->>Anth: POST /v1/environments/bridge (Bearer personal)
    Anth-->>CC: Remote Control session created under personal
```

## Multi-Account Credentials

- **`default` account**: Reads `~/.claude/.credentials.json` and `~/.claude.json`. On macOS (`darwin`), if `~/.claude/.credentials.json` is missing, `pin-daemon.mjs` automatically reads and refreshes credentials stored in the macOS Keychain under service `"Claude Code-credentials"`.
- **Named accounts** (for example `personal`, `work`, `client-a`): Resolved under `PERSONAL_PIN_ACCOUNTS_DIR` or `CLAUDE_ACCOUNTS_DIR` (defaults to `~/.claude/accounts/<account>/.credentials.json` and `.claude.json`). On macOS, named `CLAUDE_CONFIG_DIR` accounts require a `.credentials.json` file in that directory to be read or pinned (if you use Keychain-only storage, keep your personal account as `default` and launch other sessions via `CLAUDE_CONFIG_DIR=... claude`).
- **Account naming rule**: Account names must match `/^[a-z0-9][a-z0-9._-]{0,63}$/i`. Symlinks inside account directories and credential files are rejected.

## Plugin Configuration (`userConfig`)

Configure these fields in Claude Code (`/config` or `settings.json` under `pluginConfigs["personal-pin"]`):

| Field | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `targetAccount` | `string` | `"default"` | Account name under `CLAUDE_ACCOUNTS_DIR` (or `"default"`) used for Artifacts and `/rc`. |
| `targetEmail` | `string` | `""` | Optional display email label (for example `you@example.com`). |
| `proxyPort` | `number` | `43118` | Local loopback port (`1..65535`) for the selective MITM proxy. |
| `artifactMode` | `string` | `"all-to-one"` | One of `"all-to-one"`, `"all-to-all"`, `"one-to-one"`, or `"off"`. |
| `pinArtifacts` | `boolean` | `true` | Enable/disable artifact pinning (`false` forces `"off"`). |
| `artifactReadFallback` | `boolean` | `true` | Fall back on `403`/`404` artifact reads across session and discovered accounts (`false` narrows `"all-to-one"` to `"one-to-one"`). |
| `pinRemoteControl` | `boolean` | `true` | Pin Remote Control routes (`/v1/environments/bridge`, `/v1/sessions*`, `/v2/session_ingress*`) to `targetAccount`. |

## CLI and Slash Commands

### Terminal CLI

```bash
# Interactive mode selector (when running in a TTY)
node ./bin/pin-daemon.mjs

# One-command CA trust setup (interactive in TTY, or explicit mode)
node ./bin/pin-daemon.mjs setup
node ./bin/pin-daemon.mjs setup --shell
node ./bin/pin-daemon.mjs setup --shell --rc ~/.zshrc
node ./bin/pin-daemon.mjs setup --system --yes
node ./bin/pin-daemon.mjs setup --print

# Ensure daemon is running / restart / inspect status
node ./bin/pin-daemon.mjs ensure --account personal --email you@example.com --port 43118
node ./bin/pin-daemon.mjs restart
node ./bin/pin-daemon.mjs status
node ./bin/pin-daemon.mjs json
node ./bin/pin-daemon.mjs trust-ca

# Switch artifact mode live without restarting active sessions
node ./bin/pin-daemon.mjs all-to-one
node ./bin/pin-daemon.mjs all-to-all
node ./bin/pin-daemon.mjs one-to-one
node ./bin/pin-daemon.mjs off
```

Add `--json` to `ensure`, `restart`, `status`, `setup`, or `trust-ca` for machine-readable JSON output.

### CLI Flags

| Flag | Values | Description |
| :--- | :--- | :--- |
| `--shell` | Flag (`setup` only) | Idempotently write `export NODE_EXTRA_CA_CERTS=...` to your shell profile (`~/.zshrc` or `~/.bashrc`, or `--rc`). |
| `--system` | Flag (`setup` only) | Install the CA into the OS trust store (`login.keychain-db` on macOS with `--yes` or prompt; prints/applies `trust anchor` or `update-ca-certificates` on Linux). |
| `--print` | Flag (`setup` only) | Non-mutating check: print platform/Node/`openssl` status, CA trust state, and copy-paste commands. |
| `--rc <path>` | File path inside `$HOME` | Target shell profile path for `setup --shell` (non-symlink inside `$HOME`). |
| `--yes` / `-y` | Flag (`setup` only) | Confirm non-interactive OS trust store installation for `setup --system` when supported. |
| `--account <name>` | Validated identifier | Pinned account name (`default` or under `CLAUDE_ACCOUNTS_DIR`). |
| `--email <email>` | String (allows `""`) | Optional display email label. |
| `--port <port>` | `1..65535` | Local proxy listen port (default `43118`). |
| `--artifact-mode <mode>` | `all-to-one \| all-to-all \| one-to-one \| off` | Override persisted mode on startup. |
| `--pin-artifacts <0\|1>` | `0` or `1` | Enable or disable artifact pinning. |
| `--artifact-read-fallback <0\|1>` | `0` or `1` | Enable or disable `403`/`404` read fallback. |
| `--pin-rc <0\|1>` | `0` or `1` | Enable or disable Remote Control pinning. |
| `--upstream-direct <0\|1>` | `0` or `1` | Send pinned RC/artifacts directly without upstream proxy (`1`, default) or route them via `--upstream-proxy-port` (`0`). |
| `--upstream-proxy-port <port>` | `0..65535` | Optional upstream HTTP `CONNECT` proxy port (`0` disables chaining). |
| `--json` | Flag | Output JSON from `ensure`, `restart`, `status`, `setup`, or `trust-ca`. |

### Claude Code Slash Command (`/personal-pin`) and `rc`

Inside any Claude Code session:

- `/personal-pin status` — show live daemon status, CA trust info, and counters
- `/personal-pin setup` — print non-mutating CA trust checks and copy-paste `setup --shell` / `--system` commands (`pin-daemon.mjs setup --print`)
- `/personal-pin json` — print raw health JSON
- `/personal-pin mode` — list artifact modes
- `/personal-pin all-to-one` | `all-to-all` | `one-to-one` | `off` — switch mode live
- `/personal-pin restart` — restart the daemon with current `userConfig`
- `/personal-pin trust-ca` — print CA certificate path and trust commands
- `/personal-pin rc` — trigger `/remote-control`
- `/personal-pin help` — show slash-command help
- Type `rc` (or `/rc`) in chat to trigger Remote Control on the pinned account.

> For security, `/personal-pin` accepts positional subcommands only and rejects any argument starting with `-`.

## Environment Variables

| Variable | Default | Description |
| :--- | :--- | :--- |
| `PERSONAL_PIN_STATE_DIR` | `$XDG_STATE_HOME/personal-pin` or `~/.local/state/personal-pin` | Directory for PID file, lockfile, control token, `config.json`, logs, and `certs/`. |
| `PERSONAL_PIN_ACCOUNTS_DIR` / `CLAUDE_ACCOUNTS_DIR` | `~/.claude/accounts` | Base directory containing named account subdirectories (`<name>/.credentials.json`). |
| `PERSONAL_PIN_ACCOUNT` | `default` | Default pinned account name. |
| `PERSONAL_PIN_EMAIL` | `""` | Optional pinned account email label. |
| `PERSONAL_PIN_PORT` | `43118` | Default local proxy port (`1..65535`). |
| `PERSONAL_PIN_ARTIFACT_MODE` | `all-to-one` | Default artifact mode. |
| `PERSONAL_PIN_RC` | `1` | Set `0` to disable Remote Control pinning. |
| `PERSONAL_PIN_UPSTREAM_DIRECT` | `1` | Set `0` to route through an upstream HTTP proxy when `--upstream-proxy-port` is configured. |
| `PERSONAL_PIN_UPSTREAM_PROXY_PORT` / `UPSTREAM_PROXY_PORT` | `0` | Optional upstream HTTP proxy port (`0` = disabled). |
| `PERSONAL_PIN_UPSTREAM_CA_CERT` / `PERSONAL_PIN_UPSTREAM_CA_KEY` | unset | Optional custom upstream/MITM CA certificate and key paths. |
| `PERSONAL_PIN_NODE` | unset | Explicit path to the `node` binary if `node` is not on the GUI session `PATH`. |
| `NODE_EXTRA_CA_CERTS` | unset | Path to the local CA PEM so Node.js/Claude Code trusts the local MITM certificate. |

## Security Model

- **Authenticated local control plane**: `/__personal_pin_health` (sensitive details) and `POST /__personal_pin_config` require a per-boot CSPRNG bearer token stored with `0600` permissions in the state directory (`timingSafeEqual` verification), `Host` allowlisting (`127.0.0.1:<port>`, `localhost:<port>`, `[::1]:<port>`), `Content-Type: application/json`, and `Origin` / `Sec-Fetch-Site` CSRF rejection.
- **Port-squatter & PID protection**: `ensure` / `restart` verify control-plane token ownership and inspect `PID_FILE` + process command line before signaling (`pid > 1`), refusing to route through an unverified listener on the configured port.
- **SSRF & tunnel isolation**: Non-intercepted `CONNECT` tunnels validate port `1..65535`, parse bracketed IPv6, and block loopback, link-local/IMDS (`169.254.0.0/16`), RFC1918, and ULA targets by default. Inside MITM TLS connections, inner `Host` headers must match the `CONNECT` target and `INTERCEPT_HOSTS`.
- **Canonical route matching & fail-closed pinning**: Paths are URL-decoded and normalized before classification; `..` traversal and ambiguous MCP tool names are rejected; pinned writes and `/rc` fail closed (`503`) if pinned credentials are unavailable rather than leaking active session tokens.
- **Header & key hygiene**: `cookie`, foreign `x-organization-uuid`, and cross-account `x-trusted-device-token` headers are stripped on pinned requests; private keys are created `0600` inside `0700` directories; standalone local CA certificates are never added to upstream TLS trust roots.

## Project Structure

```text
personal-pin/
├── .claude-plugin/
│   ├── marketplace.json      # Marketplace manifest
│   └── plugin.json           # Plugin manifest, network.hosts, and userConfig
├── bin/
│   └── pin-daemon.mjs        # Selective MITM proxy daemon and CLI
├── hooks/
│   ├── hooks.json            # Plugin hook module entrypoint
│   └── register.ts           # session.start, prompt.submit, and /personal-pin hooks
├── test/
│   └── pin-daemon.test.mjs   # Automated test suite
├── LICENSE
├── package.json
├── README.md
└── tsconfig.json
```

## Development and Testing

Run the daemon test suite with Node.js `>= 22.21.0`:

```bash
npm test
```

Type-check `hooks/register.ts`:

> `.claude-plugin/types/` is gitignored and generated locally by Claude Code (`>= 2.1.293`) when it loads the plugin. Load the plugin once with `claude --plugin-dir .` to generate `.claude-plugin/types/`, then run:

```bash
npx tsc --noEmit
```
