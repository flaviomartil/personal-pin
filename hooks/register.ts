import type { CommandRunResult, CoreEngineInterface, PluginOptions, ProcessRunResult, Register } from "claude-code";

const ACCOUNT_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/i;
const ENV_VAR_NAME_RE = /^[A-Z_][A-Z0-9_]{0,63}$/;
const INFERENCE_AUTH_HEADERS = new Set(["x-api-key", "bearer"]);
const INFERENCE_TIER_KEYS = new Set(["opus", "sonnet", "haiku", "default"]);
const MODELS_BOOL_FLAGS = new Set(["--sync", "--clear", "--replace", "--json"]);
const MODELS_VALUE_FLAGS = new Set(["--models", "--behaves-as", "--filter", "--limit", "--settings"]);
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
  "  models [options]               List the unified multi-harness model catalog or sync models to /model (--sync, --clear, --replace, --models, --behaves-as, --filter, --limit, --settings)",
  "  accounts [--harness <harness>] List multi-harness account connections (agy, kimi, claude, codex)",
  "  failover                       Show quota failover state, rotations, and resume hints",
  "  sync-ai-harness [--accounts-root <dir>] [--config <path>] [--dry-run]",
  "                                 Discover logged-in harness accounts and update the local YAML config (never writes secrets)",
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
  quotaFailover: boolean;
  effectiveArtifactMode: string;
  inferenceUrl: string;
  inferenceModel: string;
  inferenceAuthHeader: string;
  inferenceApiKeyEnv: string;
  inferenceApiKeyFile: string;
  hasInferenceOptions: boolean;
  inferenceAuthHeaderExplicit: boolean;
  inferenceApiKeyEnvExplicit: boolean;
  configError: string;
  proxyUrl: string;
  targetLabel: string;
};

type ResolvedInferenceConfig = {
  inferenceUrl: string;
  inferenceModel: string;
  inferenceAuthHeader: string;
  inferenceApiKeyEnv: string;
  inferenceApiKeyFile: string;
  shouldPassFlags: boolean;
  configError: string;
};

const STATUS_INACTIVE = "inactive (/personal-pin status)";
const STATUS_SETUP_NEEDED = "setup needed (/personal-pin setup)";

type RuntimeState = {
  nodeBin: string;
  proxyActive: boolean;
  activeMode: string;
  lastHealth: Record<string, unknown> | null;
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

function isLoopbackHostname(hostname: string): boolean {
  const bare = hostname.trim().toLowerCase().replace(/^\[|\]$/g, "");
  if (bare === "localhost" || bare === "127.0.0.1" || bare === "::1") return true;
  const ipv4Parts = bare.split(".");
  if (ipv4Parts.length === 4 && ipv4Parts[0] === "127") {
    return ipv4Parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) <= 255);
  }
  return false;
}

function isInferenceLoopback(ic: Record<string, unknown> | null | undefined, fallbackUrl = ""): boolean {
  if (ic?.isLoopback === true) return true;
  const origin = typeof ic?.origin === "string" ? ic.origin.trim() : "";
  const host = typeof ic?.host === "string" ? ic.host.trim() : "";
  const candidate = origin || (host ? `https://${host}` : "") || fallbackUrl.trim();
  if (!candidate) return false;
  try {
    return isLoopbackHostname(new URL(candidate).hostname);
  } catch {
    return false;
  }
}

function getInferenceCustomHealth(health: Record<string, unknown> | null | undefined): Record<string, unknown> | null {
  const raw = health?.inferenceCustom;
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  return raw as Record<string, unknown>;
}

function formatInferenceLabel(ic: Record<string, unknown>): string {
  let host = sanitizeOneLine(typeof ic.host === "string" ? ic.host : "");
  if (!host && typeof ic.origin === "string" && ic.origin.trim()) {
    try {
      host = sanitizeOneLine(new URL(ic.origin.trim()).host);
    } catch {
      host = "";
    }
  }
  const model = sanitizeOneLine(typeof ic.model === "string" ? ic.model : "");
  const isShortSingleModel = model !== "" && !model.includes("=") && model.length <= 24;
  if (host && isShortSingleModel) return `${host} (${model})`;
  if (host) return host;
  if (isShortSingleModel) return model;
  return "custom";
}

export function formatStatusBadge(
  cfg: ParsedPluginConfig,
  mode: string,
  health?: Record<string, unknown> | null,
): string {
  const targetShort = sanitizeOneLine(cfg.targetEmail || cfg.targetAccount);
  let base: string;
  if (mode === "block") {
    base = cfg.pinRemoteControl ? "block (rc pinned)" : "block";
  } else if (mode === "off") {
    base = cfg.pinRemoteControl ? `${targetShort} · off (rc pinned)` : "off";
  } else {
    base = `${targetShort} · ${mode}`;
  }

  const failoverEnabled =
    health?.quotaFailover && typeof health.quotaFailover === "object"
      ? (health.quotaFailover as Record<string, unknown>).enabled === true
      : false;
  if (failoverEnabled) {
    base = `${base} · fo:on`;
  }

  const ic = getInferenceCustomHealth(health);
  if (!ic || ic.enabled !== true) return base;

  const isLoopback = isInferenceLoopback(ic, cfg.inferenceUrl);
  if (ic.keySource === "error" || (ic.keyConfigured === false && !isLoopback)) {
    return `${base} · llm:!key`;
  }
  return `${base} · llm:${formatInferenceLabel(ic)}`;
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

function validateInferenceUrlValue(raw: string, proxyPort: number): { value: string; error?: string } {
  if (CONTROL_CHARS_RE.test(raw)) {
    return { value: "", error: "inferenceUrl contains unsupported control characters." };
  }
  const trimmed = raw.trim();
  if (!trimmed) return { value: "" };

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { value: "", error: `Invalid inferenceUrl "${sanitizeOneLine(trimmed)}": expected a valid URL.` };
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    return {
      value: "",
      error: `Invalid inferenceUrl "${sanitizeOneLine(trimmed)}": protocol must be https:// or loopback http://.`,
    };
  }
  if (parsed.username !== "" || parsed.password !== "") {
    return { value: "", error: "inferenceUrl must not embed username or password credentials." };
  }
  const hostBare = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  const loopback = isLoopbackHostname(hostBare);
  if (parsed.protocol === "http:" && !loopback) {
    return {
      value: "",
      error: `Invalid inferenceUrl "${sanitizeOneLine(trimmed)}": http:// is only allowed on loopback hosts; use https://.`,
    };
  }
  if (
    hostBare === "0.0.0.0" ||
    hostBare === "::" ||
    hostBare.startsWith("169.254.") ||
    hostBare.startsWith("fe80:") ||
    hostBare.startsWith("::ffff:") ||
    hostBare.startsWith("64:ff9b:")
  ) {
    return {
      value: "",
      error: `Invalid inferenceUrl "${sanitizeOneLine(trimmed)}": link-local, unspecified, or IPv4-embedded IPv6 hosts are not allowed.`,
    };
  }
  const effectivePort = parsed.port ? Number(parsed.port) : parsed.protocol === "https:" ? 443 : 80;
  if (loopback && effectivePort === proxyPort) {
    return {
      value: "",
      error: `Invalid inferenceUrl "${sanitizeOneLine(trimmed)}": cannot target personal-pin proxyPort ${proxyPort}.`,
    };
  }
  return { value: trimmed };
}

function validateInferenceModelValue(raw: string): { value: string; error?: string } {
  if (CONTROL_CHARS_RE.test(raw)) {
    return { value: "", error: "inferenceModel contains unsupported control characters." };
  }
  const trimmed = raw.trim();
  if (!trimmed || !trimmed.includes("=")) return { value: trimmed };

  for (const part of trimmed.split(",")) {
    const seg = part.trim();
    if (!seg) {
      return { value: "", error: "Invalid inferenceModel tier mapping: empty segment." };
    }
    const eqIdx = seg.indexOf("=");
    if (eqIdx <= 0) {
      return {
        value: "",
        error: `Invalid inferenceModel tier mapping "${sanitizeOneLine(seg)}": expected tier=model.`,
      };
    }
    const tier = seg.slice(0, eqIdx).trim().toLowerCase();
    const target = seg.slice(eqIdx + 1).trim();
    if (!INFERENCE_TIER_KEYS.has(tier) || !target) {
      return {
        value: "",
        error: `Invalid inferenceModel tier "${sanitizeOneLine(tier)}": expected opus, sonnet, haiku, or default with a model name.`,
      };
    }
  }
  return { value: trimmed };
}

function validateInferenceAuthHeaderValue(raw: string): { value: string; error?: string } {
  if (CONTROL_CHARS_RE.test(raw)) {
    return { value: "x-api-key", error: "inferenceAuthHeader contains unsupported control characters." };
  }
  const trimmed = raw.trim().toLowerCase();
  if (!trimmed) return { value: "x-api-key" };
  if (!INFERENCE_AUTH_HEADERS.has(trimmed)) {
    return {
      value: "x-api-key",
      error: `Invalid inferenceAuthHeader "${sanitizeOneLine(trimmed)}": expected x-api-key or bearer.`,
    };
  }
  return { value: trimmed };
}

function validateInferenceApiKeyEnvValue(raw: string): { value: string; error?: string } {
  if (CONTROL_CHARS_RE.test(raw)) {
    return { value: "", error: "inferenceApiKeyEnv contains unsupported control characters." };
  }
  const trimmed = raw.trim();
  if (!trimmed) return { value: "" };
  if (!ENV_VAR_NAME_RE.test(trimmed)) {
    return {
      value: "",
      error: `Invalid inferenceApiKeyEnv "${sanitizeOneLine(trimmed)}": must match /^[A-Z_][A-Z0-9_]{0,63}$/.`,
    };
  }
  return { value: trimmed };
}

function validateInferenceApiKeyFileValue(raw: string): { value: string; error?: string } {
  if (CONTROL_CHARS_RE.test(raw)) {
    return { value: "", error: "inferenceApiKeyFile contains unsupported control characters." };
  }
  return { value: raw.trim() };
}

export function parsePluginConfig(options: PluginOptions | undefined): ParsedPluginConfig {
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
  let quotaFailover = false;
  if (options?.quotaFailover !== undefined) {
    if (typeof options.quotaFailover !== "boolean") {
      configErrors.push("quotaFailover must be a boolean.");
    } else {
      quotaFailover = options.quotaFailover;
    }
  }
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

  let inferenceUrl = "";
  if (options?.inferenceUrl !== undefined) {
    if (typeof options.inferenceUrl !== "string") {
      configErrors.push("inferenceUrl must be a string.");
    } else {
      const checked = validateInferenceUrlValue(options.inferenceUrl, proxyPort);
      if (checked.error) configErrors.push(checked.error);
      else inferenceUrl = checked.value;
    }
  }

  let inferenceModel = "";
  if (options?.inferenceModel !== undefined) {
    if (typeof options.inferenceModel !== "string") {
      configErrors.push("inferenceModel must be a string.");
    } else {
      const checked = validateInferenceModelValue(options.inferenceModel);
      if (checked.error) configErrors.push(checked.error);
      else inferenceModel = checked.value;
    }
  }

  let inferenceAuthHeader = "x-api-key";
  let inferenceAuthHeaderExplicit = false;
  if (options?.inferenceAuthHeader !== undefined) {
    if (typeof options.inferenceAuthHeader !== "string") {
      configErrors.push("inferenceAuthHeader must be a string.");
    } else {
      inferenceAuthHeaderExplicit = options.inferenceAuthHeader.trim() !== "";
      const checked = validateInferenceAuthHeaderValue(options.inferenceAuthHeader);
      if (checked.error) configErrors.push(checked.error);
      else inferenceAuthHeader = checked.value;
    }
  }

  let inferenceApiKeyEnv = "PERSONAL_PIN_INFERENCE_API_KEY";
  let inferenceApiKeyEnvExplicit = false;
  if (options?.inferenceApiKeyEnv !== undefined) {
    if (typeof options.inferenceApiKeyEnv !== "string") {
      configErrors.push("inferenceApiKeyEnv must be a string.");
    } else {
      inferenceApiKeyEnvExplicit = true;
      const checked = validateInferenceApiKeyEnvValue(options.inferenceApiKeyEnv);
      if (checked.error) configErrors.push(checked.error);
      else inferenceApiKeyEnv = checked.value || "PERSONAL_PIN_INFERENCE_API_KEY";
    }
  }

  let inferenceApiKeyFile = "";
  if (options?.inferenceApiKeyFile !== undefined) {
    if (typeof options.inferenceApiKeyFile !== "string") {
      configErrors.push("inferenceApiKeyFile must be a string.");
    } else {
      const checked = validateInferenceApiKeyFileValue(options.inferenceApiKeyFile);
      if (checked.error) configErrors.push(checked.error);
      else inferenceApiKeyFile = checked.value;
    }
  }

  const hasInferenceOptions =
    options?.inferenceUrl !== undefined ||
    options?.inferenceModel !== undefined ||
    options?.inferenceAuthHeader !== undefined ||
    options?.inferenceApiKeyEnv !== undefined ||
    options?.inferenceApiKeyFile !== undefined;

  return {
    targetAccount,
    targetEmail,
    proxyPort,
    pinArtifacts,
    artifactReadFallback,
    pinRemoteControl,
    quotaFailover,
    effectiveArtifactMode,
    inferenceUrl,
    inferenceModel,
    inferenceAuthHeader,
    inferenceApiKeyEnv,
    inferenceApiKeyFile,
    hasInferenceOptions,
    inferenceAuthHeaderExplicit,
    inferenceApiKeyEnvExplicit,
    configError: configErrors.join(" "),
    proxyUrl: `http://127.0.0.1:${proxyPort}`,
    targetLabel: targetEmail ? `${targetAccount} (${targetEmail})` : targetAccount,
  };
}

async function resolveInferenceWithEnv(
  $: CoreEngineInterface,
  cfg: ParsedPluginConfig,
): Promise<ResolvedInferenceConfig> {
  const [rawEnvUrl, rawEnvModel, rawEnvAuthHeader, rawEnvApiKeyEnv, rawEnvApiKeyFile] = await Promise.all([
    $.env.get("PERSONAL_PIN_INFERENCE_URL").catch(() => undefined),
    $.env.get("PERSONAL_PIN_INFERENCE_MODEL").catch(() => undefined),
    $.env.get("PERSONAL_PIN_INFERENCE_AUTH_HEADER").catch(() => undefined),
    $.env.get("PERSONAL_PIN_INFERENCE_API_KEY_ENV").catch(() => undefined),
    $.env.get("PERSONAL_PIN_INFERENCE_API_KEY_FILE").catch(() => undefined),
  ]);

  const errors: string[] = [];
  let inferenceUrl = cfg.inferenceUrl;
  const envUrlTrimmed = (rawEnvUrl ?? "").trim();
  if (!inferenceUrl && envUrlTrimmed) {
    const checked = validateInferenceUrlValue(rawEnvUrl ?? "", cfg.proxyPort);
    if (checked.error) errors.push(checked.error);
    else inferenceUrl = checked.value;
  }

  let inferenceModel = cfg.inferenceModel;
  const envModelTrimmed = (rawEnvModel ?? "").trim();
  if (!inferenceModel && envModelTrimmed) {
    const checked = validateInferenceModelValue(rawEnvModel ?? "");
    if (checked.error) errors.push(checked.error);
    else inferenceModel = checked.value;
  }

  let inferenceAuthHeader = cfg.inferenceAuthHeader;
  const envAuthTrimmed = (rawEnvAuthHeader ?? "").trim();
  if ((!cfg.inferenceAuthHeaderExplicit || cfg.inferenceAuthHeader === "x-api-key") && envAuthTrimmed) {
    const checked = validateInferenceAuthHeaderValue(rawEnvAuthHeader ?? "");
    if (checked.error) errors.push(checked.error);
    else inferenceAuthHeader = checked.value;
  }

  let inferenceApiKeyEnv = cfg.inferenceApiKeyEnv;
  const envKeyEnvTrimmed = (rawEnvApiKeyEnv ?? "").trim();
  if ((!cfg.inferenceApiKeyEnvExplicit || cfg.inferenceApiKeyEnv === "PERSONAL_PIN_INFERENCE_API_KEY") && envKeyEnvTrimmed) {
    const checked = validateInferenceApiKeyEnvValue(rawEnvApiKeyEnv ?? "");
    if (checked.error) errors.push(checked.error);
    else inferenceApiKeyEnv = checked.value || "PERSONAL_PIN_INFERENCE_API_KEY";
  }

  let inferenceApiKeyFile = cfg.inferenceApiKeyFile;
  const envKeyFileTrimmed = (rawEnvApiKeyFile ?? "").trim();
  if (!inferenceApiKeyFile && envKeyFileTrimmed) {
    const checked = validateInferenceApiKeyFileValue(rawEnvApiKeyFile ?? "");
    if (checked.error) errors.push(checked.error);
    else inferenceApiKeyFile = checked.value;
  }

  const shouldPassFlags =
    cfg.hasInferenceOptions ||
    Boolean(envUrlTrimmed || envModelTrimmed || envAuthTrimmed || envKeyEnvTrimmed || envKeyFileTrimmed);

  return {
    inferenceUrl,
    inferenceModel,
    inferenceAuthHeader,
    inferenceApiKeyEnv,
    inferenceApiKeyFile,
    shouldPassFlags,
    configError: errors.join(" "),
  };
}

function appendInferenceFlags(args: string[], inference: ResolvedInferenceConfig): void {
  if (!inference.shouldPassFlags) return;
  args.push(
    "--inference-url",
    inference.inferenceUrl,
    "--inference-model",
    inference.inferenceModel,
    "--inference-auth-header",
    inference.inferenceAuthHeader,
    "--inference-api-key-env",
    inference.inferenceApiKeyEnv,
    "--inference-api-key-file",
    inference.inferenceApiKeyFile,
  );
}

function buildLifecycleArgs(
  cfg: ParsedPluginConfig,
  subcommand: "ensure" | "restart",
  includeJson: boolean,
  resolvedInference?: ResolvedInferenceConfig,
): string[] {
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
    "--quota-failover",
    cfg.quotaFailover ? "1" : "0",
  );
  if (cfg.effectiveArtifactMode !== "") {
    args.push("--artifact-mode", cfg.effectiveArtifactMode);
  }
  const inference = resolvedInference ?? {
    inferenceUrl: cfg.inferenceUrl,
    inferenceModel: cfg.inferenceModel,
    inferenceAuthHeader: cfg.inferenceAuthHeader,
    inferenceApiKeyEnv: cfg.inferenceApiKeyEnv,
    inferenceApiKeyFile: cfg.inferenceApiKeyFile,
    shouldPassFlags: cfg.hasInferenceOptions,
    configError: "",
  };
  appendInferenceFlags(args, inference);
  return args;
}

function extractDefaultCustomModel(modelSpec: string): string {
  const trimmed = modelSpec.trim();
  if (!trimmed) return "";
  if (!trimmed.includes("=")) return sanitizeOneLine(trimmed);
  for (const part of trimmed.split(",")) {
    const seg = part.trim();
    const eqIdx = seg.indexOf("=");
    if (eqIdx <= 0) continue;
    const tier = seg.slice(0, eqIdx).trim().toLowerCase();
    const target = seg.slice(eqIdx + 1).trim();
    if (tier === "default" && target) {
      return sanitizeOneLine(target);
    }
  }
  return "";
}

function resolveInferenceHostLabel(
  ic: Record<string, unknown> | null,
  fallbackUrl: string,
): string {
  const host = sanitizeOneLine(typeof ic?.host === "string" ? ic.host : "");
  if (host) return host;
  const origin = typeof ic?.origin === "string" ? ic.origin.trim() : "";
  const candidate = origin || fallbackUrl.trim();
  if (candidate) {
    try {
      const parsedHost = sanitizeOneLine(new URL(candidate).host);
      if (parsedHost) return parsedHost;
    } catch {
      // Ignore invalid URL and use fallback label below.
    }
  }
  return "custom endpoint";
}

function parseModelsCommandArgs(tokens: readonly string[]): { args: string[]; error?: string } {
  const parsed: string[] = [];
  for (let i = 0; i < tokens.length; i += 1) {
    const tok = tokens[i] || "";
    if (CONTROL_CHARS_RE.test(tok)) {
      return { args: [], error: "[personal-pin] Model command arguments contain unsupported control characters." };
    }
    if (MODELS_BOOL_FLAGS.has(tok)) {
      parsed.push(tok);
      continue;
    }
    if (MODELS_VALUE_FLAGS.has(tok)) {
      const nextTok = tokens[i + 1];
      if (!nextTok || nextTok.startsWith("-") || CONTROL_CHARS_RE.test(nextTok)) {
        return { args: [], error: `[personal-pin] Missing or invalid value for ${tok}.` };
      }
      parsed.push(tok, nextTok);
      i += 1;
      continue;
    }
    return {
      args: [],
      error: `[personal-pin] Unsupported argument "${sanitizeOneLine(tok)}" for /personal-pin models.`,
    };
  }
  return { args: parsed };
}

const SYNC_HARNESS_BOOL_FLAGS = new Set(["--dry-run", "--json"]);
const SYNC_HARNESS_VALUE_FLAGS = new Set(["--accounts-root", "--config"]);

function parseSyncAiHarnessArgs(tokens: readonly string[]): { args: string[]; error?: string } {
  const parsed: string[] = [];
  for (let i = 0; i < tokens.length; i += 1) {
    const tok = tokens[i] || "";
    if (CONTROL_CHARS_RE.test(tok)) {
      return { args: [], error: "[personal-pin] sync-ai-harness arguments contain unsupported control characters." };
    }
    if (SYNC_HARNESS_BOOL_FLAGS.has(tok)) {
      parsed.push(tok);
      continue;
    }
    if (SYNC_HARNESS_VALUE_FLAGS.has(tok)) {
      const nextTok = tokens[i + 1];
      if (!nextTok || nextTok.startsWith("-") || CONTROL_CHARS_RE.test(nextTok)) {
        return { args: [], error: `[personal-pin] Missing or invalid value for ${tok}.` };
      }
      parsed.push(tok, nextTok);
      i += 1;
      continue;
    }
    return {
      args: [],
      error: `[personal-pin] Unsupported argument "${sanitizeOneLine(tok)}" for /personal-pin sync-ai-harness.`,
    };
  }
  return { args: parsed };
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

async function applyCustomModelOptionIfNeeded(
  $: CoreEngineInterface,
  resolved: ResolvedInferenceConfig,
  health: Record<string, unknown> | null,
): Promise<void> {
  const ic = getInferenceCustomHealth(health);
  const customEnabled = ic?.enabled === true || resolved.inferenceUrl !== "";
  if (!customEnabled) return;

  const healthModel = typeof ic?.model === "string" ? ic.model : "";
  const defaultModel = extractDefaultCustomModel(resolved.inferenceModel || healthModel);
  if (!defaultModel) return;

  const existing = (await $.env.get("ANTHROPIC_CUSTOM_MODEL_OPTION").catch(() => undefined))?.trim() || "";
  if (existing) return;

  const host = resolveInferenceHostLabel(ic, resolved.inferenceUrl);
  await $.env.set("ANTHROPIC_CUSTOM_MODEL_OPTION", defaultModel);
  await $.env.set("ANTHROPIC_CUSTOM_MODEL_OPTION_NAME", defaultModel);
  await $.env.set("ANTHROPIC_CUSTOM_MODEL_OPTION_DESCRIPTION", `Custom inference via ${host}`);
}

async function warnInferenceRuntimeIssues(
  $: CoreEngineInterface,
  resolved: ResolvedInferenceConfig,
  health: Record<string, unknown> | null,
): Promise<void> {
  const ic = getInferenceCustomHealth(health);
  const customEnabled = resolved.inferenceUrl !== "" || ic?.enabled === true;
  if (!customEnabled) return;

  const [rawBaseUrl, rawApiKey, rawAuthToken] = await Promise.all([
    $.env.get("ANTHROPIC_BASE_URL").catch(() => undefined),
    $.env.get("ANTHROPIC_API_KEY").catch(() => undefined),
    $.env.get("ANTHROPIC_AUTH_TOKEN").catch(() => undefined),
  ]);

  const conflicts: string[] = [];
  const baseUrl = (rawBaseUrl ?? "").trim();
  if (baseUrl !== "" && baseUrl.replace(/\/+$/, "").toLowerCase() !== "https://api.anthropic.com") {
    conflicts.push("ANTHROPIC_BASE_URL");
  }
  if ((rawApiKey ?? "").trim() !== "") conflicts.push("ANTHROPIC_API_KEY");
  if ((rawAuthToken ?? "").trim() !== "") conflicts.push("ANTHROPIC_AUTH_TOKEN");

  if (conflicts.length > 0) {
    const conflictMsg = `[personal-pin] Detected ${conflicts.join(", ")} in the session environment. Claude Code hides /rc when ANTHROPIC_BASE_URL, ANTHROPIC_API_KEY, or ANTHROPIC_AUTH_TOKEN are set; unset them in your shell and keep the custom endpoint configured inside personal-pin.`;
    $.ui.toast(conflictMsg, { timeoutMs: 10000 });
    $.ui.log(conflictMsg, { to: "transcript" });
  }

  if (ic?.enabled === true) {
    const keyEnvLabel = resolved.inferenceApiKeyEnv || "PERSONAL_PIN_INFERENCE_API_KEY";
    if (ic.keySource === "error") {
      const errMsg = `[personal-pin] Custom inference API key could not be loaded (check inferenceApiKeyFile 0600 permissions or ${keyEnvLabel}); /v1/messages will fail closed (HTTP 503).`;
      $.ui.toast(errMsg, { timeoutMs: 8000 });
      $.ui.log(errMsg, { to: "transcript" });
    } else if (ic.keyConfigured === false && !isInferenceLoopback(ic, resolved.inferenceUrl)) {
      const hostLabel = sanitizeOneLine(typeof ic.host === "string" ? ic.host : "") || "custom endpoint";
      const missingMsg = `[personal-pin] Custom inference endpoint (${hostLabel}) has no API key configured (set ${keyEnvLabel} or a 0600 inferenceApiKeyFile); /v1/messages will fail closed (HTTP 503).`;
      $.ui.toast(missingMsg, { timeoutMs: 8000 });
      $.ui.log(missingMsg, { to: "transcript" });
    }
  }
}

export const register: Register = (on, options) => {
  const cfg = parsePluginConfig(options);
  const runtimeState: RuntimeState = {
    nodeBin: "node",
    proxyActive: false,
    activeMode: cfg.effectiveArtifactMode || "all-to-one",
    lastHealth: null,
  };

  on("session.start", async ($, event, next) => {
    await $.command.register({
      name: "personal-pin",
      description: `Status and control for pinned Artifacts and Remote Control (/rc) on ${cfg.targetLabel}`,
      argumentHint:
        "[status|setup|mode|all-to-one|all-to-all|one-to-one|read-only|block|off|models|accounts|failover|sync-ai-harness|rc|restart|trust-ca|json|help]",
    });

    if (cfg.configError) {
      markProxyInactive($, runtimeState);
      const msg = `[personal-pin] Invalid plugin configuration: ${cfg.configError}`;
      $.ui.toast(msg, { timeoutMs: 8000 });
      $.ui.log(msg, { to: "transcript" });
      return next(event);
    }

    const resolvedInference = await resolveInferenceWithEnv($, cfg);
    if (resolvedInference.configError) {
      markProxyInactive($, runtimeState);
      const msg = `[personal-pin] Invalid plugin configuration: ${resolvedInference.configError}`;
      $.ui.toast(msg, { timeoutMs: 8000 });
      $.ui.log(msg, { to: "transcript" });
      return next(event);
    }

    const daemonPath = `${$.plugin.root}/bin/pin-daemon.mjs`;
    try {
      const res = await runDaemon(
        $,
        daemonPath,
        buildLifecycleArgs(cfg, "ensure", true, resolvedInference),
        runtimeState,
      );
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

      runtimeState.lastHealth = health;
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
        setPluginStatus($, formatStatusBadge(cfg, runtimeState.activeMode, health));
        await applyCustomModelOptionIfNeeded($, resolvedInference, health);
      }

      await warnInferenceRuntimeIssues($, resolvedInference, health);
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
    const headRaw = (parts[0] || "status").toLowerCase();
    const allowsFlags = headRaw === "models" || headRaw === "accounts" || headRaw === "sync-ai-harness";
    if (!allowsFlags && parts.some((token) => token.startsWith("-"))) {
      return {
        text: `[personal-pin] CLI flags starting with "-" are not allowed in /personal-pin. Use positional subcommands only.\n\n${COMMAND_USAGE}`,
      };
    }
    if (headRaw === "accounts") {
      const tokens = parts.slice(1);
      if (tokens.some((token) => token.startsWith("-") && token !== "--harness")) {
        return {
          text: `[personal-pin] Unsupported flag for /personal-pin accounts (only --harness <agy|kimi|claude|codex> is allowed).\n\n${COMMAND_USAGE}`,
        };
      }
      const harnessIdx = tokens.indexOf("--harness");
      if (harnessIdx !== -1 && (harnessIdx + 1 >= tokens.length || tokens[harnessIdx + 1]?.startsWith("-"))) {
        return { text: `[personal-pin] Missing or invalid value for --harness.\n\n${COMMAND_USAGE}` };
      }
      if (harnessIdx === -1 && tokens.length > 0) {
        return { text: `[personal-pin] Unexpected extra arguments after "accounts".\n\n${COMMAND_USAGE}` };
      }
      if (tokens.length > 2) {
        return { text: `[personal-pin] Unexpected extra arguments after --harness value.\n\n${COMMAND_USAGE}` };
      }
    }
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
          setPluginStatus($, formatStatusBadge(cfg, runtimeState.activeMode, runtimeState.lastHealth));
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

    if (headRaw === "models") {
      const parsedModels = parseModelsCommandArgs(parts.slice(1));
      if (parsedModels.error) {
        return { text: `${parsedModels.error}\n\n${COMMAND_USAGE}` };
      }
      const resolvedInference = await resolveInferenceWithEnv($, cfg);
      if (resolvedInference.configError) {
        return { text: `[personal-pin] Invalid plugin configuration: ${resolvedInference.configError}` };
      }
      const modelsArgs = ["models", ...parsedModels.args, "--port", String(cfg.proxyPort)];
      appendInferenceFlags(modelsArgs, resolvedInference);
      return runTextCommand($, runtimeState, "models", modelsArgs);
    }

    if (headRaw === "sync-ai-harness") {
      const parsedSync = parseSyncAiHarnessArgs(parts.slice(1));
      if (parsedSync.error) {
        return { text: `${parsedSync.error}\n\n${COMMAND_USAGE}` };
      }
      return runTextCommand($, runtimeState, "sync-ai-harness", ["sync-ai-harness", ...parsedSync.args]);
    }

    if (headRaw === "accounts" || headRaw === "failover") {
      if (cfg.configError) {
        return { text: `[personal-pin] Invalid plugin configuration: ${cfg.configError}` };
      }
      if (headRaw === "failover" && parts.length > 1) {
        return { text: `[personal-pin] Unexpected extra arguments after "failover".\n\n${COMMAND_USAGE}` };
      }
      const subArgs = [headRaw];
      const harnessIdx = parts.indexOf("--harness");
      if (harnessIdx !== -1 && parts[harnessIdx + 1]) {
        subArgs.push("--harness", parts[harnessIdx + 1]);
      }
      subArgs.push("--port", String(cfg.proxyPort));
      return runTextCommand($, runtimeState, headRaw, subArgs);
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
      const resolvedInference = await resolveInferenceWithEnv($, cfg);
      if (resolvedInference.configError) {
        markProxyInactive($, runtimeState);
        return { text: `[personal-pin] Invalid plugin configuration: ${resolvedInference.configError}` };
      }
      return runTextCommand(
        $,
        runtimeState,
        "restart",
        buildLifecycleArgs(cfg, "restart", true, resolvedInference),
        async (res, daemonPath) => {
          const health = parseHealthJson(res.stdout);
          if (!health || health.ok !== true) {
            markProxyInactive($, runtimeState);
            return `[personal-pin] Local proxy health check failed on 127.0.0.1:${cfg.proxyPort}; proxy environment variables were not set.`;
          }
          runtimeState.lastHealth = health;
          const trust = await applyProxyEnvIfTrusted($, cfg, health);
          if (!trust.trusted) {
            runtimeState.proxyActive = false;
            setPluginStatus($, STATUS_SETUP_NEEDED);
            return `[personal-pin] Daemon restarted on ${cfg.proxyUrl}, but local CA is not trusted yet; proxy skipped for this session to avoid TLS errors. Run in your terminal: node ${shellQuote(daemonPath)} setup --shell (or /personal-pin setup), then restart Claude Code.`;
          }
          runtimeState.proxyActive = true;
          runtimeState.activeMode =
            normalizeArtifactMode(health.artifactMode) || runtimeState.activeMode || cfg.effectiveArtifactMode || "all-to-one";
          setPluginStatus($, formatStatusBadge(cfg, runtimeState.activeMode, health));
          await applyCustomModelOptionIfNeeded($, resolvedInference, health);
          await warnInferenceRuntimeIssues($, resolvedInference, health);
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
