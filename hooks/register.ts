import type { CommandRunResult, CoreEngineInterface, PluginOptions, ProcessRunResult, Register } from "claude-code";

const ACCOUNT_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/i;
const CONTROL_CHARS_RE = /[\x00-\x1f\x7f]/;
const CONTROL_CHARS_GLOBAL_RE = /[\x00-\x1f\x7f]/g;

const MODE_ALIASES: Readonly<Record<string, string>> = {
  "all-to-one": "all-to-one",
  "read-all-write-one": "all-to-one",
  "todas-pra-uma": "all-to-one",
  "todas-para-uma": "all-to-one",
  "all-to-all": "all-to-all",
  each: "all-to-all",
  "read-all-write-session": "all-to-all",
  "todas-pra-todas": "all-to-all",
  "todas-para-todas": "all-to-all",
  "one-to-one": "one-to-one",
  strict: "one-to-one",
  "pinned-only": "one-to-one",
  "uma-pra-uma": "one-to-one",
  "uma-para-uma": "one-to-one",
  "read-only": "read-only",
  readonly: "read-only",
  ro: "read-only",
  "so-ver": "read-only",
  "somente-leitura": "read-only",
  "no-upload": "read-only",
  block: "block",
  blocked: "block",
  deny: "block",
  none: "block",
  bloqueado: "block",
  bloquear: "block",
  nenhum: "block",
  off: "off",
  native: "off",
  desligado: "off",
  nativo: "off",
  "por-conta": "off",
};

const COMMAND_USAGE = [
  "[personal-pin] Usage: /personal-pin <subcommand>",
  "Subcommands:",
  "  status                         Show proxy status, pinned account, and counters",
  "  setup                          Show copy-paste commands to trust the local MITM CA",
  "  json                           Output machine-readable daemon health JSON",
  "  mode                           Show available artifact modes",
  "  mode <mode> | <mode>           Switch artifact mode live (all-to-one | all-to-all | one-to-one | read-only | block | off)",
  "  restart                        Restart the local daemon with current plugin settings",
  "  trust-ca                       Show the local CA path and trust instructions",
  "  rc                             Start Remote Control (/rc) on the pinned account",
  "  help                           Show this help message",
].join("\n");

type ParsedPluginConfig = {
  targetAccount: string;
  targetEmail: string;
  proxyPort: number;
  pinArtifacts: boolean;
  artifactReadFallback: boolean;
  pinRemoteControl: boolean;
  effectiveArtifactMode: string;
  configError: string;
  proxyUrl: string;
  targetLabel: string;
};

const STATUS_INACTIVE = "personal-pin: inactive (/personal-pin status)";
const STATUS_SETUP_NEEDED = "personal-pin: setup needed (/personal-pin setup)";

type RuntimeState = {
  nodeBin: string;
  proxyActive: boolean;
  activeMode: string;
};

function sanitizeOneLine(value: string): string {
  return value.replace(CONTROL_CHARS_GLOBAL_RE, " ").replace(/\s+/g, " ").trim();
}

function shellQuote(value: string): string {
  return `'${value.replace(/'/g, "'\\''")}'`;
}

function parseHealthJson(rawStdout: string): Record<string, unknown> | null {
  try {
    const parsed: unknown = JSON.parse(rawStdout || "{}");
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      return parsed as Record<string, unknown>;
    }
  } catch {
    // Ignore invalid JSON; caller handles null health explicitly.
  }
  return null;
}

function normalizeArtifactMode(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  const key = raw.trim().toLowerCase().replace(/[\s_]+/g, "-");
  if (!key) return null;
  return MODE_ALIASES[key] ?? null;
}

function canonicalModeFromCommand(parts: readonly string[]): string | null {
  if (parts.length === 1) {
    return normalizeArtifactMode(parts[0]);
  }
  if (parts.length === 2) {
    const head = (parts[0] || "").toLowerCase();
    if (head === "mode" || head === "modo") {
      return normalizeArtifactMode(parts[1]);
    }
  }
  return null;
}

function formatStatusBadge(cfg: ParsedPluginConfig, mode: string): string {
  const targetShort = sanitizeOneLine(cfg.targetEmail || cfg.targetAccount);
  if (mode === "block") {
    return cfg.pinRemoteControl ? "personal-pin: block (rc pinned)" : "personal-pin: block";
  }
  if (mode === "off") {
    return cfg.pinRemoteControl ? `personal-pin: ${targetShort} · off (rc pinned)` : "personal-pin: off";
  }
  return `personal-pin: ${targetShort} · ${mode}`;
}

function setPluginStatus($: CoreEngineInterface, text: string | undefined): void {
  try {
    $.ui.status(text);
  } catch {
    // Minimal mocks or surfaces without ui.status support must never break hook execution.
  }
}

function markProxyInactive($: CoreEngineInterface, runtimeState: RuntimeState): void {
  runtimeState.proxyActive = false;
  setPluginStatus($, STATUS_INACTIVE);
}

function isNotFoundError(err: unknown): boolean {
  const msg = String(err ?? "").toLowerCase();
  return msg.includes("enoent") || msg.includes("not found") || msg.includes("no such file");
}

function parseSemverTuple(name: string): [number, number, number] {
  const m = /^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?/.exec(name);
  if (!m) return [0, 0, 0];
  return [Number(m[1] || 0), Number(m[2] || 0), Number(m[3] || 0)];
}

function compareSemverDesc(a: string, b: string): number {
  const ta = parseSemverTuple(a);
  const tb = parseSemverTuple(b);
  for (let i = 0; i < 3; i += 1) {
    const diff = (tb[i] ?? 0) - (ta[i] ?? 0);
    if (diff !== 0) return diff;
  }
  return b.localeCompare(a);
}

function parsePluginConfig(options: PluginOptions | undefined): ParsedPluginConfig {
  const configErrors: string[] = [];

  let targetAccount = "default";
  if (options?.targetAccount !== undefined) {
    if (typeof options.targetAccount !== "string") {
      configErrors.push("targetAccount must be a string.");
    } else {
      const trimmed = options.targetAccount.trim();
      if (trimmed !== "") {
        if (ACCOUNT_RE.test(trimmed)) {
          targetAccount = trimmed;
        } else {
          configErrors.push(
            `Invalid targetAccount "${sanitizeOneLine(trimmed)}": must match /^[a-z0-9][a-z0-9._-]{0,63}$/i.`,
          );
        }
      }
    }
  }

  let targetEmail = "";
  if (options?.targetEmail !== undefined) {
    if (typeof options.targetEmail !== "string") {
      configErrors.push("targetEmail must be a string.");
    } else {
      const trimmed = options.targetEmail.trim();
      if (CONTROL_CHARS_RE.test(trimmed)) {
        configErrors.push("targetEmail contains unsupported control characters.");
      } else {
        targetEmail = trimmed;
      }
    }
  }

  let proxyPort = 43118;
  if (options?.proxyPort !== undefined) {
    if (
      typeof options.proxyPort === "number" &&
      Number.isInteger(options.proxyPort) &&
      options.proxyPort >= 1 &&
      options.proxyPort <= 65535
    ) {
      proxyPort = options.proxyPort;
    } else {
      configErrors.push(
        `Invalid proxyPort "${sanitizeOneLine(String(options.proxyPort))}": expected an integer between 1 and 65535.`,
      );
    }
  }

  let configuredArtifactMode = "";
  if (options?.artifactMode !== undefined) {
    if (typeof options.artifactMode !== "string") {
      configErrors.push("artifactMode must be a string.");
    } else {
      const trimmed = options.artifactMode.trim();
      if (trimmed !== "") {
        const normalized = normalizeArtifactMode(trimmed);
        if (normalized) {
          configuredArtifactMode = normalized;
        } else {
          configErrors.push(
            `Invalid artifactMode "${sanitizeOneLine(trimmed)}": expected all-to-one, all-to-all, one-to-one, read-only, block, or off.`,
          );
        }
      }
    }
  }

  const pinArtifacts = options?.pinArtifacts !== false;
  const artifactReadFallback = options?.artifactReadFallback !== false;
  const pinRemoteControl = options?.pinRemoteControl !== false;
  const effectiveArtifactMode =
    configuredArtifactMode === "read-only" || configuredArtifactMode === "block"
      ? configuredArtifactMode
      : !pinArtifacts
        ? "off"
        : configuredArtifactMode !== ""
          ? configuredArtifactMode === "all-to-one" && !artifactReadFallback
            ? "one-to-one"
            : configuredArtifactMode
          : !artifactReadFallback
            ? "one-to-one"
            : "";

  return {
    targetAccount,
    targetEmail,
    proxyPort,
    pinArtifacts,
    artifactReadFallback,
    pinRemoteControl,
    effectiveArtifactMode,
    configError: configErrors.join(" "),
    proxyUrl: `http://127.0.0.1:${proxyPort}`,
    targetLabel: targetEmail ? `${targetAccount} (${targetEmail})` : targetAccount,
  };
}

function buildLifecycleArgs(cfg: ParsedPluginConfig, subcommand: "ensure" | "restart", includeJson: boolean): string[] {
  const args: string[] = [subcommand];
  if (includeJson) args.push("--json");
  args.push(
    "--account",
    cfg.targetAccount,
    "--email",
    cfg.targetEmail,
    "--port",
    String(cfg.proxyPort),
    "--pin-artifacts",
    cfg.pinArtifacts ? "1" : "0",
    "--artifact-read-fallback",
    cfg.artifactReadFallback ? "1" : "0",
    "--pin-rc",
    cfg.pinRemoteControl ? "1" : "0",
  );
  if (cfg.effectiveArtifactMode !== "") {
    args.push("--artifact-mode", cfg.effectiveArtifactMode);
  }
  return args;
}

async function collectNodeCandidates($: CoreEngineInterface): Promise<string[]> {
  const candidates: string[] = [];
  const seen = new Set<string>();
  const add = (p: string | undefined) => {
    if (!p || CONTROL_CHARS_RE.test(p)) return;
    const trimmed = p.trim();
    if (!trimmed || seen.has(trimmed)) return;
    seen.add(trimmed);
    candidates.push(trimmed);
  };

  add(await $.env.get("PERSONAL_PIN_NODE").catch(() => undefined));

  const rawNvmBin = await $.env.get("NVM_BIN").catch(() => undefined);
  if (rawNvmBin && !CONTROL_CHARS_RE.test(rawNvmBin)) {
    const nvmBin = rawNvmBin.trim();
    if (nvmBin) add(`${nvmBin.replace(/\/+$/, "")}/node`);
  }

  const rawHome = await $.env.get("HOME").catch(() => undefined);
  const home = rawHome && !CONTROL_CHARS_RE.test(rawHome) ? rawHome.trim() : "";
  if (home && home.startsWith("/")) {
    const base = home.replace(/\/+$/, "");
    add(`${base}/.nvm/current/bin/node`);
    add(`${base}/.local/share/mise/shims/node`);
    add(`${base}/.asdf/shims/node`);
    add(`${base}/.volta/bin/node`);
    add(`${base}/.fnm/current/bin/node`);

    try {
      const nvmDir = `${base}/.nvm/versions/node`;
      const entries = await $.fs.list(nvmDir);
      const dirs = entries
        .filter((entry) => entry.kind === "dir" && !entry.name.startsWith("."))
        .map((entry) => entry.name)
        .sort(compareSemverDesc);
      for (const ver of dirs) {
        add(`${nvmDir}/${ver}/bin/node`);
      }
    } catch {
      // $.fs.list may fail if ~/.nvm/versions/node does not exist or in minimal mocks.
    }
  }

  add("/opt/homebrew/bin/node");
  add("/usr/local/bin/node");
  add("/usr/bin/node");
  add("/bin/node");

  return candidates;
}

async function runDaemon(
  $: CoreEngineInterface,
  daemonPath: string,
  daemonArgs: readonly string[],
  runtimeState: RuntimeState,
): Promise<ProcessRunResult> {
  const currentBin = runtimeState.nodeBin;
  try {
    return await $.process.run([currentBin, daemonPath, ...daemonArgs]);
  } catch (firstErr) {
    if (!isNotFoundError(firstErr)) throw firstErr;
    const candidates = await collectNodeCandidates($);
    for (const candidate of candidates) {
      if (candidate === currentBin) continue;
      if (candidate.startsWith("/")) {
        let shouldTry = true;
        try {
          shouldTry = await $.fs.exists(candidate);
        } catch {
          shouldTry = true;
        }
        if (!shouldTry) continue;
      }
      try {
        const res = await $.process.run([candidate, daemonPath, ...daemonArgs]);
        runtimeState.nodeBin = candidate;
        return res;
      } catch (err) {
        if (!isNotFoundError(err)) throw err;
      }
    }
    throw new Error(
      "Could not find a Node.js (>=22.21.0) executable on PATH or standard install locations. Install Node.js >=22.21.0 or set PERSONAL_PIN_NODE.",
    );
  }
}

async function applyProxyEnvIfTrusted(
  $: CoreEngineInterface,
  cfg: ParsedPluginConfig,
  health: Record<string, unknown>,
): Promise<{ trusted: boolean; caCertPath: string }> {
  const caCertPath = typeof health.caCertPath === "string" ? health.caCertPath : "";
  const existingExtraCa = (await $.env.get("NODE_EXTRA_CA_CERTS").catch(() => undefined))?.trim() || "";
  const existingSslCertFile = (await $.env.get("SSL_CERT_FILE").catch(() => undefined))?.trim() || "";

  const caTrustedInSession =
    health.caTrusted === undefined ||
    health.caTrusted === true ||
    health.caTrustedInOs === true ||
    health.caTrustedInEnv === true ||
    (caCertPath !== "" && (existingExtraCa === caCertPath || existingSslCertFile === caCertPath));

  if (health.caTrusted === false && !caTrustedInSession && caCertPath) {
    return { trusted: false, caCertPath };
  }

  await $.env.set("HTTPS_PROXY", cfg.proxyUrl);
  await $.env.set("HTTP_PROXY", cfg.proxyUrl);
  await $.env.set("NODE_USE_ENV_PROXY", "1");
  if (!existingExtraCa && caCertPath) {
    await $.env.set("NODE_EXTRA_CA_CERTS", caCertPath);
  }
  return { trusted: true, caCertPath };
}

async function runTextCommand(
  $: CoreEngineInterface,
  runtimeState: RuntimeState,
  label: string,
  args: readonly string[],
  onSuccess?: (res: ProcessRunResult, daemonPath: string) => Promise<string | void>,
  onFailure?: () => void,
): Promise<CommandRunResult> {
  const daemonPath = `${$.plugin.root}/bin/pin-daemon.mjs`;
  try {
    const res = await runDaemon($, daemonPath, args, runtimeState);
    const output = (res.stdout || res.stderr || "").trim();
    if (res.exitCode !== 0) {
      onFailure?.();
      return { text: output || `[personal-pin] Command "${label}" failed with exit code ${res.exitCode}.` };
    }
    if (onSuccess) {
      const customText = await onSuccess(res, daemonPath);
      if (customText !== undefined) return { text: customText };
    }
    return { text: output || "[personal-pin] No response from daemon." };
  } catch (err) {
    onFailure?.();
    const errMsg = `[personal-pin] Failed to run "${label}": ${sanitizeOneLine(String(err))}`;
    $.ui.log(errMsg, { to: "debug" });
    return { text: errMsg };
  }
}

function triggerRemoteControl($: CoreEngineInterface): void {
  $.command.run({ command: "remote-control" }).catch((err) => {
    const errMsg = `[personal-pin] Failed to start Remote Control (/rc): ${sanitizeOneLine(String(err))}`;
    $.ui.toast(errMsg, { timeoutMs: 6000 });
    $.ui.log(errMsg, { to: "debug" });
  });
}

export const register: Register = (on, options) => {
  const cfg = parsePluginConfig(options);
  const runtimeState: RuntimeState = {
    nodeBin: "node",
    proxyActive: false,
    activeMode: cfg.effectiveArtifactMode || "all-to-one",
  };

  on("session.start", async ($, event, next) => {
    await $.command.register({
      name: "personal-pin",
      description: `Status and control for pinned Artifacts and Remote Control (/rc) on ${cfg.targetLabel}`,
      argumentHint: "[status|setup|mode|all-to-one|all-to-all|one-to-one|read-only|block|off|rc|restart|trust-ca|json|help]",
    });

    if (cfg.configError) {
      markProxyInactive($, runtimeState);
      const msg = `[personal-pin] Invalid plugin configuration: ${cfg.configError}`;
      $.ui.toast(msg, { timeoutMs: 8000 });
      $.ui.log(msg, { to: "transcript" });
      return next(event);
    }

    const daemonPath = `${$.plugin.root}/bin/pin-daemon.mjs`;
    try {
      const res = await runDaemon($, daemonPath, buildLifecycleArgs(cfg, "ensure", true), runtimeState);
      if (res.exitCode !== 0) {
        markProxyInactive($, runtimeState);
        const detail = sanitizeOneLine(res.stderr || res.stdout || `exit code ${res.exitCode}`);
        const msg = `[personal-pin] Failed to start local proxy on 127.0.0.1:${cfg.proxyPort}: ${detail}`;
        $.ui.toast(msg, { timeoutMs: 8000 });
        $.ui.log(msg, { to: "transcript" });
        return next(event);
      }

      const health = parseHealthJson(res.stdout);
      if (!health || health.ok !== true) {
        markProxyInactive($, runtimeState);
        const msg = `[personal-pin] Local proxy health check failed on 127.0.0.1:${cfg.proxyPort}; proxy environment variables were not set.`;
        $.ui.toast(msg, { timeoutMs: 8000 });
        $.ui.log(msg, { to: "transcript" });
        return next(event);
      }

      const trust = await applyProxyEnvIfTrusted($, cfg, health);
      if (!trust.trusted) {
        runtimeState.proxyActive = false;
        setPluginStatus($, STATUS_SETUP_NEEDED);
        const caMsg = `[personal-pin] Local CA is not trusted yet; proxy skipped for this session to avoid TLS errors. Run in your terminal: node ${shellQuote(daemonPath)} setup --shell (or /personal-pin setup), then restart Claude Code.`;
        $.ui.toast(caMsg, { timeoutMs: 8000 });
        $.ui.log(caMsg, { to: "transcript" });
      } else {
        runtimeState.proxyActive = true;
        runtimeState.activeMode =
          normalizeArtifactMode(health.artifactMode) || cfg.effectiveArtifactMode || "all-to-one";
        setPluginStatus($, formatStatusBadge(cfg, runtimeState.activeMode));
      }
    } catch (err) {
      markProxyInactive($, runtimeState);
      const msg = `[personal-pin] Failed to start local proxy: ${sanitizeOneLine(String(err))}`;
      $.ui.toast(msg, { timeoutMs: 8000 });
      $.ui.log(msg, { to: "transcript" });
    }

    return next(event);
  });

  on("prompt.submit", async ($, event, next) => {
    const trimmed = event.text.trim().toLowerCase();
    if (trimmed === "rc") {
      if (cfg.configError) {
        const errMsg = `[personal-pin] Cannot start Remote Control (/rc): ${cfg.configError}`;
        $.ui.toast(errMsg, { timeoutMs: 6000 });
        return { drop: errMsg };
      }
      $.ui.toast(`Starting Remote Control (/rc) for ${cfg.targetLabel}`, { timeoutMs: 5000 });
      triggerRemoteControl($);
      return { drop: `Remote Control (/rc) triggered for ${cfg.targetLabel}` };
    }
    return next(event);
  }).catch(($, event, next) => {
    try {
      $.ui.log(
        `[personal-pin] prompt.submit error (${next.error.kind}): ${sanitizeOneLine(next.error.message || "unknown")}`,
        { to: "debug" },
      );
    } catch {
      // Ignore logging failures when hook recovery cannot call $.
    }
    return next(event);
  });

  on("command.run", { command: "personal-pin" }, async ($, event) => {
    const rawArgs = (event.args || "status").trim();
    const parts = rawArgs.split(/\s+/).filter(Boolean);
    if (parts.some((token) => token.startsWith("-"))) {
      return {
        text: `[personal-pin] CLI flags starting with "-" are not allowed in /personal-pin. Use positional subcommands only.\n\n${COMMAND_USAGE}`,
      };
    }

    const headRaw = (parts[0] || "status").toLowerCase();
    if (headRaw === "help") {
      if (parts.length > 1) {
        return { text: `[personal-pin] Unexpected extra arguments after "help".\n\n${COMMAND_USAGE}` };
      }
      return { text: COMMAND_USAGE };
    }

    if (headRaw === "rc") {
      if (parts.length > 1) {
        return { text: `[personal-pin] Unexpected extra arguments after "rc".\n\n${COMMAND_USAGE}` };
      }
      if (cfg.configError) {
        return { text: `[personal-pin] Cannot start Remote Control (/rc): ${cfg.configError}` };
      }
      triggerRemoteControl($);
      return { text: `[personal-pin] Remote Control (/rc) triggered for ${cfg.targetLabel}.` };
    }

    if (cfg.configError) {
      return { text: `[personal-pin] Invalid plugin configuration: ${cfg.configError}` };
    }

    const applyCommandModeStatus = async () => {
      const nextMode = canonicalModeFromCommand(parts);
      if (nextMode) {
        runtimeState.activeMode = nextMode;
        if (runtimeState.proxyActive) {
          setPluginStatus($, formatStatusBadge(cfg, runtimeState.activeMode));
        }
      }
    };

    if (headRaw === "mode" || headRaw === "modo") {
      if (parts.length > 2) {
        return {
          text: `[personal-pin] Unexpected extra arguments after "${sanitizeOneLine(parts[0] || "")}".\n\n${COMMAND_USAGE}`,
        };
      }
      const modeArgs = ["mode"];
      if (parts.length === 2) {
        const canonical = normalizeArtifactMode(parts[1]);
        if (!canonical) {
          return {
            text: `[personal-pin] Unknown artifact mode "${sanitizeOneLine(parts[1] || "")}". Valid modes: all-to-one, all-to-all, one-to-one, read-only, block, off.`,
          };
        }
        modeArgs.push(canonical);
      }
      modeArgs.push("--port", String(cfg.proxyPort));
      return runTextCommand($, runtimeState, "mode", modeArgs, applyCommandModeStatus);
    }

    const directMode = normalizeArtifactMode(headRaw);
    if (directMode) {
      if (parts.length > 1) {
        return {
          text: `[personal-pin] Unexpected extra arguments after mode "${sanitizeOneLine(parts[0] || "")}".\n\n${COMMAND_USAGE}`,
        };
      }
      return runTextCommand(
        $,
        runtimeState,
        directMode,
        [directMode, "--port", String(cfg.proxyPort)],
        applyCommandModeStatus,
      );
    }

    if (
      headRaw !== "status" &&
      headRaw !== "setup" &&
      headRaw !== "json" &&
      headRaw !== "restart" &&
      headRaw !== "trust-ca"
    ) {
      return {
        text: `[personal-pin] Unknown subcommand "${sanitizeOneLine(parts[0] || "")}".\n\n${COMMAND_USAGE}`,
      };
    }

    if (parts.length > 1) {
      return {
        text: `[personal-pin] Unexpected extra arguments after "${headRaw}".\n\n${COMMAND_USAGE}`,
      };
    }

    if (headRaw === "restart") {
      return runTextCommand(
        $,
        runtimeState,
        "restart",
        buildLifecycleArgs(cfg, "restart", true),
        async (res, daemonPath) => {
          const health = parseHealthJson(res.stdout);
          if (!health || health.ok !== true) {
            markProxyInactive($, runtimeState);
            return `[personal-pin] Local proxy health check failed on 127.0.0.1:${cfg.proxyPort}; proxy environment variables were not set.`;
          }
          const trust = await applyProxyEnvIfTrusted($, cfg, health);
          if (!trust.trusted) {
            runtimeState.proxyActive = false;
            setPluginStatus($, STATUS_SETUP_NEEDED);
            return `[personal-pin] Daemon restarted on ${cfg.proxyUrl}, but local CA is not trusted yet; proxy skipped for this session to avoid TLS errors. Run in your terminal: node ${shellQuote(daemonPath)} setup --shell (or /personal-pin setup), then restart Claude Code.`;
          }
          runtimeState.proxyActive = true;
          runtimeState.activeMode =
            normalizeArtifactMode(health.artifactMode) || runtimeState.activeMode || cfg.effectiveArtifactMode || "all-to-one";
          setPluginStatus($, formatStatusBadge(cfg, runtimeState.activeMode));
          return `[personal-pin] Daemon restarted and active on ${cfg.proxyUrl} (${cfg.targetLabel}).`;
        },
        () => markProxyInactive($, runtimeState),
      );
    }

    const actionArgs =
      headRaw === "setup"
        ? ["setup", "--print"]
        : headRaw === "trust-ca"
          ? ["trust-ca", "--port", String(cfg.proxyPort)]
          : [
              headRaw,
              "--account",
              cfg.targetAccount,
              "--email",
              cfg.targetEmail,
              "--port",
              String(cfg.proxyPort),
            ];

    return runTextCommand($, runtimeState, headRaw, actionArgs);
  });
};
