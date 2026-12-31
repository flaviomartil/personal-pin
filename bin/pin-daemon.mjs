#!/usr/bin/env node
import { spawn, spawnSync } from "node:child_process";
import { createHash, createHmac, randomBytes, timingSafeEqual, X509Certificate } from "node:crypto";
import { lookup as dnsLookup } from "node:dns/promises";
import {
  accessSync,
  appendFileSync,
  chmodSync,
  closeSync,
  constants as fsConstants,
  existsSync,
  fstatSync,
  lstatSync,
  mkdirSync,
  openSync,
  readdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  statSync,
  truncateSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import { homedir } from "node:os";
import { basename, dirname, isAbsolute, join, posix as posixPath, relative, resolve, sep } from "node:path";
import { createInterface } from "node:readline";
import { Transform } from "node:stream";
import tls from "node:tls";
import { fileURLToPath } from "node:url";

const HOME = process.env.HOME || homedir();

/** Resolve state directory using PERSONAL_PIN_STATE_DIR or XDG Base Directory defaults. */
export function resolveStateDir(env = process.env) {
  if (typeof env.PERSONAL_PIN_STATE_DIR === "string" && env.PERSONAL_PIN_STATE_DIR.trim()) {
    return env.PERSONAL_PIN_STATE_DIR.trim();
  }
  if (typeof env.XDG_STATE_HOME === "string" && env.XDG_STATE_HOME.trim()) {
    return join(env.XDG_STATE_HOME.trim(), "personal-pin");
  }
  const homeDir = env.HOME || HOME;
  return join(homeDir, ".local", "state", "personal-pin");
}

/** Resolve multi-account directory using PERSONAL_PIN_ACCOUNTS_DIR, CLAUDE_ACCOUNTS_DIR, or ~/.claude/accounts. */
export function resolveAccountsDir(env = process.env) {
  if (typeof env.PERSONAL_PIN_ACCOUNTS_DIR === "string" && env.PERSONAL_PIN_ACCOUNTS_DIR.trim()) {
    return env.PERSONAL_PIN_ACCOUNTS_DIR.trim();
  }
  if (typeof env.CLAUDE_ACCOUNTS_DIR === "string" && env.CLAUDE_ACCOUNTS_DIR.trim()) {
    return env.CLAUDE_ACCOUNTS_DIR.trim();
  }
  const homeDir = env.HOME || HOME;
  return join(homeDir, ".claude", "accounts");
}

export const HARNESS_IDS = ["claude", "codex", "kimi", "agy"];

export const HARNESS_META = {
  claude: { dir: "claude", credentialFiles: [".credentials.json"], resumeHint: "claude --resume" },
  codex: { dir: "codex", credentialFiles: ["auth.json"], resumeHint: "codex exec resume" },
  kimi: { dir: "kimi", credentialFiles: [join("credentials", "kimi-code.json")], resumeHint: "kimi --resume" },
  agy: { dir: "antigravity", credentialFiles: [join(".gemini", "antigravity-oauth-token")], resumeHint: "agy --resume" },
};

const HARNESS_ALIASES = new Map([
  ["claude", "claude"],
  ["codex", "codex"],
  ["kimi", "kimi"],
  ["kimi-code", "kimi"],
  ["agy", "agy"],
  ["antigravity", "agy"],
]);

export const DEFAULT_QUOTA_FAILOVER_COOLDOWN_MS = 300_000;
const QUOTA_USAGE_MAX_AGE_MS = 15 * 60_000;
const QUOTA_BODY_TYPES = new Set(["rate_limit", "quota_exceeded", "usage_limit", "insufficient_quota"]);

/** Normalize a harness id, accepting 'agy' and 'antigravity' as synonyms. Returns null when unknown. */
export function normalizeHarnessId(raw) {
  if (typeof raw !== "string") return null;
  const key = raw.trim().toLowerCase();
  if (!key) return null;
  return HARNESS_ALIASES.get(key) || null;
}

/** Resolve the ai-harness accounts root (<root>/<harness>/<account>) honoring PERSONAL_PIN_ACCOUNTS_ROOT. */
export function resolveAccountsRoot(env = process.env) {
  if (typeof env.PERSONAL_PIN_ACCOUNTS_ROOT === "string" && env.PERSONAL_PIN_ACCOUNTS_ROOT.trim()) {
    return env.PERSONAL_PIN_ACCOUNTS_ROOT.trim();
  }
  const homeDir = env.HOME || HOME;
  return join(homeDir, ".local", "share", "ai-harness", "accounts");
}

/* ------------------------------------------------------------------------ *
 * Local YAML configuration (lives OUTSIDE the repo; never stores secrets)
 * ------------------------------------------------------------------------ */

export const LOCAL_CONFIG_ENV_VAR = "PERSONAL_PIN_CONFIG";

/** Resolve the local YAML config path: explicit > PERSONAL_PIN_CONFIG > XDG default. */
export function resolveLocalConfigPath(env = process.env, explicitPath = "") {
  const raw = typeof explicitPath === "string" && explicitPath.trim() ? explicitPath : env[LOCAL_CONFIG_ENV_VAR] || "";
  if (raw && typeof raw === "string" && raw.trim()) {
    const trimmed = raw.trim();
    if (/[\x00-\x1f\x7f]/.test(trimmed)) {
      throw new Error("Invalid local config path: unsupported control characters.");
    }
    return resolve(expandHomePath(trimmed, env));
  }
  const homeDir = env.HOME || HOME;
  const base = typeof env.XDG_CONFIG_HOME === "string" && env.XDG_CONFIG_HOME.trim() ? env.XDG_CONFIG_HOME.trim() : join(homeDir, ".config");
  return join(base, "personal-pin", "config.yaml");
}

function stripYamlComment(line) {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (inSingle) {
      if (ch === "'") inSingle = false;
      continue;
    }
    if (inDouble) {
      if (ch === '"') inDouble = false;
      continue;
    }
    if (ch === "'") inSingle = true;
    else if (ch === '"') inDouble = true;
    else if (ch === "#" && (i === 0 || line[i - 1] === " " || line[i - 1] === "\t")) {
      return line.slice(0, i);
    }
  }
  return line;
}

function parseYamlScalar(raw) {
  const text = String(raw ?? "").trim();
  if (text === "") return "";
  if (text === "~" || /^null$/i.test(text)) return null;
  if (/^true$/i.test(text)) return true;
  if (/^false$/i.test(text)) return false;
  if (text.startsWith("[") && text.endsWith("]")) {
    const inner = text.slice(1, -1).trim();
    if (!inner) return [];
    const parts = [];
    let cur = "";
    let inSingle = false;
    let inDouble = false;
    for (const ch of inner) {
      if (inSingle) {
        cur += ch;
        if (ch === "'") inSingle = false;
        continue;
      }
      if (inDouble) {
        cur += ch;
        if (ch === '"') inDouble = false;
        continue;
      }
      if (ch === "'") {
        inSingle = true;
        cur += ch;
      } else if (ch === '"') {
        inDouble = true;
        cur += ch;
      } else if (ch === ",") {
        parts.push(cur);
        cur = "";
      } else {
        cur += ch;
      }
    }
    parts.push(cur);
    return parts.map((p) => parseYamlScalar(p));
  }
  if (text.startsWith("{") && text.endsWith("}")) {
    throw new Error("Flow mappings are not supported in the personal-pin YAML subset.");
  }
  if (text.length >= 2 && text.startsWith("'") && text.endsWith("'")) {
    return text.slice(1, -1).replace(/''/g, "'");
  }
  if (text.length >= 2 && text.startsWith('"') && text.endsWith('"')) {
    try {
      return JSON.parse(text);
    } catch {
      return text.slice(1, -1);
    }
  }
  if (/^-?\d+$/.test(text)) return Number(text);
  if (/^-?\d+\.\d+$/.test(text)) return Number(text);
  return text;
}

function splitYamlKey(content) {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < content.length; i += 1) {
    const ch = content[i];
    if (inSingle) {
      if (ch === "'") inSingle = false;
      continue;
    }
    if (inDouble) {
      if (ch === '"') inDouble = false;
      continue;
    }
    if (ch === "'") inSingle = true;
    else if (ch === '"') inDouble = true;
    else if (ch === ":") {
      const next = content[i + 1];
      if (next === undefined || next === " " || next === "\t") {
        const rawKey = content.slice(0, i).trim();
        const rest = content.slice(i + 1).trim();
        if (!rawKey) return null;
        let key = rawKey;
        if (rawKey.length >= 2 && rawKey.startsWith('"') && rawKey.endsWith('"')) {
          try {
            key = JSON.parse(rawKey);
          } catch {
            key = rawKey.slice(1, -1);
          }
        } else if (rawKey.length >= 2 && rawKey.startsWith("'") && rawKey.endsWith("'")) {
          key = rawKey.slice(1, -1).replace(/''/g, "'");
        }
        if (typeof key !== "string" || !key || /[\x00-\x1f\x7f]/.test(key)) return null;
        return { key, rest };
      }
    }
  }
  return null;
}

function isYamlSeqItem(content) {
  return content === "-" || content.startsWith("- ");
}

/** Parse the personal-pin YAML subset (indentation maps, block/flow sequences, scalars, comments). */
export function parseYaml(text) {
  if (typeof text !== "string") throw new Error("YAML input must be a string.");
  const lines = [];
  const rawLines = text.split(/\r?\n/);
  for (let idx = 0; idx < rawLines.length; idx += 1) {
    const raw = rawLines[idx];
    const withoutComment = stripYamlComment(raw);
    if (!withoutComment.trim()) continue;
    const indentMatch = /^[ \t]*/.exec(withoutComment);
    const indent = indentMatch ? indentMatch[0].length : 0;
    if (/\t/.exec(withoutComment.slice(0, indent))) {
      throw new Error(`YAML parse error on line ${idx + 1}: tabs are not supported for indentation.`);
    }
    const content = withoutComment.slice(indent).trimEnd();
    if (!content.trim()) continue;
    lines.push({ indent, content, lineNo: idx + 1 });
  }

  const parseBlock = (start, indent) => {
    const first = lines[start];
    if (!first) return { value: null, next: start };
    if (first.indent !== indent) {
      throw new Error(`YAML parse error on line ${first.lineNo}: unexpected indentation.`);
    }
    if (isYamlSeqItem(first.content)) return parseSeq(start, indent);
    return parseMap(start, indent);
  };

  const parseMap = (start, indent) => {
    const obj = {};
    let i = start;
    while (i < lines.length) {
      const line = lines[i];
      if (line.indent < indent) break;
      if (line.indent > indent) {
        throw new Error(`YAML parse error on line ${line.lineNo}: unexpected nested indentation.`);
      }
      if (isYamlSeqItem(line.content)) break;
      const pair = splitYamlKey(line.content);
      if (!pair) {
        throw new Error(`YAML parse error on line ${line.lineNo}: expected "key: value".`);
      }
      if (pair.rest !== "") {
        obj[pair.key] = parseYamlScalar(pair.rest);
        i += 1;
      } else if (i + 1 < lines.length && lines[i + 1].indent > indent) {
        const child = parseBlock(i + 1, lines[i + 1].indent);
        obj[pair.key] = child.value;
        i = child.next;
      } else {
        obj[pair.key] = null;
        i += 1;
      }
    }
    return { value: obj, next: i };
  };

  const parseSeq = (start, indent) => {
    const arr = [];
    let i = start;
    while (i < lines.length) {
      const line = lines[i];
      if (line.indent < indent) break;
      if (line.indent > indent) {
        throw new Error(`YAML parse error on line ${line.lineNo}: unexpected nested indentation.`);
      }
      if (!isYamlSeqItem(line.content)) break;
      const rest = line.content === "-" ? "" : line.content.slice(2).trim();
      if (rest === "") {
        if (i + 1 < lines.length && lines[i + 1].indent > indent) {
          const child = parseBlock(i + 1, lines[i + 1].indent);
          arr.push(child.value);
          i = child.next;
        } else {
          arr.push(null);
          i += 1;
        }
        continue;
      }
      const inlinePair = splitYamlKey(rest);
      if (inlinePair) {
        const nextLine = lines[i + 1];
        const virtualIndent =
          nextLine && nextLine.indent > indent && !isYamlSeqItem(nextLine.content) ? nextLine.indent : indent + 2;
        const virtualLines = [{ indent: virtualIndent, content: rest, lineNo: line.lineNo }];
        let j = i + 1;
        while (j < lines.length && lines[j].indent > indent) {
          virtualLines.push(lines[j]);
          j += 1;
        }
        const saved = lines.splice(i, j - i, ...virtualLines);
        void saved;
        const child = parseMap(i, virtualIndent);
        arr.push(child.value);
        i = child.next;
        continue;
      }
      arr.push(parseYamlScalar(rest));
      i += 1;
    }
    return { value: arr, next: i };
  };

  if (lines.length === 0) return {};
  const result = parseBlock(0, lines[0].indent);
  if (result.next !== lines.length) {
    throw new Error(`YAML parse error on line ${lines[result.next].lineNo}: unexpected content.`);
  }
  return result.value;
}

function yamlScalarToString(value) {
  if (value === null || value === undefined) return "";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") return String(value);
  const str = String(value);
  if (str === "") return "''";
  if (
    /^[\s]|[\s]$/.test(str) ||
    /[:#\[\]{},&*?|>%@`!]/.test(str) ||
    /^(true|false|null|~)$/i.test(str) ||
    /^[-+]?\d+(\.\d+)?$/.test(str) ||
    str.includes("\n") ||
    str.includes("'") ||
    str.includes('"')
  ) {
    return JSON.stringify(str);
  }
  return str;
}

function emitYaml(value, indent, out) {
  const pad = "  ".repeat(indent);
  if (Array.isArray(value)) {
    if (value.length === 0) {
      out.push(`${pad}[]`);
      return;
    }
    for (const item of value) {
      if (item && typeof item === "object" && !Array.isArray(item)) {
        const keys = Object.keys(item);
        if (keys.length === 0) {
          out.push(`${pad}- {}`);
          continue;
        }
        const [firstKey, ...restKeys] = keys;
        const firstVal = item[firstKey];
        if (firstVal && typeof firstVal === "object") {
          out.push(`${pad}- ${yamlScalarToString(firstKey)}:`);
          emitYaml(firstVal, indent + 1, out);
        } else {
          out.push(`${pad}- ${yamlScalarToString(firstKey)}: ${yamlScalarToString(firstVal)}`);
        }
        for (const key of restKeys) {
          const val = item[key];
          if (val && typeof val === "object") {
            out.push(`${"  ".repeat(indent + 1)}${yamlScalarToString(key)}:`);
            emitYaml(val, indent + 2, out);
          } else {
            out.push(`${"  ".repeat(indent + 1)}${yamlScalarToString(key)}: ${yamlScalarToString(val)}`);
          }
        }
        continue;
      }
      if (item && typeof item === "object") {
        out.push(`${pad}-`);
        emitYaml(item, indent + 1, out);
        continue;
      }
      out.push(`${pad}- ${yamlScalarToString(item)}`);
    }
    return;
  }
  if (value && typeof value === "object") {
    const keys = Object.keys(value);
    if (keys.length === 0) {
      out.push(`${pad}{}`);
      return;
    }
    for (const key of keys) {
      const val = value[key];
      if (val && typeof val === "object") {
        out.push(`${pad}${yamlScalarToString(key)}:`);
        emitYaml(val, indent + 1, out);
      } else {
        out.push(`${pad}${yamlScalarToString(key)}: ${yamlScalarToString(val)}`);
      }
    }
    return;
  }
  out.push(`${pad}${yamlScalarToString(value)}`);
}

/** Serialize a config object to the personal-pin YAML subset (stable key order as given). */
export function stringifyYaml(value) {
  const out = [];
  emitYaml(value && typeof value === "object" && !Array.isArray(value) ? value : {}, 0, out);
  return `${out.join("\n")}\n`;
}

/** Read + parse the local YAML config file; returns { exists, raw, error } (raw=null when absent/empty). */
export function readLocalConfigFile(configPath) {
  try {
    const st = lstatSync(configPath);
    if (st.isSymbolicLink() || !st.isFile()) {
      return { exists: false, raw: null, error: null };
    }
    const text = readFileSync(configPath, "utf8");
    if (!text.trim()) return { exists: true, raw: {}, error: null };
    const parsed = parseYaml(text);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return { exists: true, raw: null, error: "Top-level YAML value must be a mapping." };
    }
    return { exists: true, raw: parsed, error: null };
  } catch (err) {
    if (err?.code === "ENOENT") return { exists: false, raw: null, error: null };
    return { exists: false, raw: null, error: sanitizeText(err?.message || String(err), 300) };
  }
}

const HARNESS_MODEL_ID_RE = /^[^\x00-\x1f\x7f]{1,200}$/;

/** Validate + normalize a parsed local YAML config object (drops unknown/invalid fields, never keeps secrets). */
export function normalizeLocalConfig(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return { harnesses: {} };
  const out = { harnesses: {} };
  if (typeof raw.account === "string" && isValidAccountName(raw.account.trim())) {
    out.account = raw.account.trim();
  }
  if (typeof raw.email === "string" && raw.email.trim()) {
    out.email = sanitizeText(raw.email.trim(), 254);
  }
  if (typeof raw.quotaFailover === "boolean") out.quotaFailover = raw.quotaFailover;
  if (
    typeof raw.quotaFailoverCooldownMs === "number" &&
    Number.isFinite(raw.quotaFailoverCooldownMs) &&
    raw.quotaFailoverCooldownMs >= 1000 &&
    raw.quotaFailoverCooldownMs <= 86_400_000
  ) {
    out.quotaFailoverCooldownMs = Math.trunc(raw.quotaFailoverCooldownMs);
  }
  if (typeof raw.accountsRoot === "string" && raw.accountsRoot.trim() && !/[\x00-\x1f\x7f]/.test(raw.accountsRoot)) {
    out.accountsRoot = raw.accountsRoot.trim();
  }
  const harnesses = raw.harnesses;
  if (harnesses && typeof harnesses === "object" && !Array.isArray(harnesses)) {
    for (const [rawKey, val] of Object.entries(harnesses)) {
      const harness = normalizeHarnessId(rawKey);
      if (!harness || !val || typeof val !== "object" || Array.isArray(val)) continue;
      const hc = {};
      if (Array.isArray(val.accounts)) {
        const accounts = [];
        const seen = new Set();
        for (const name of val.accounts) {
          if (typeof name !== "string") continue;
          const trimmed = name.trim();
          if (!isValidAccountName(trimmed) || seen.has(trimmed)) continue;
          seen.add(trimmed);
          accounts.push(trimmed);
        }
        if (accounts.length > 0) hc.accounts = accounts;
      }
      if (typeof val.endpoint === "string" && val.endpoint.trim() && !/[\x00-\x1f\x7f]/.test(val.endpoint)) {
        hc.endpoint = val.endpoint.trim();
      }
      if (typeof val.protocol === "string") {
        const protocol = val.protocol.trim().toLowerCase();
        if (protocol === "openai" || protocol === "anthropic") hc.protocol = protocol;
      }
      if (typeof val.authHeader === "string") {
        try {
          hc.authHeader = normalizeInferenceAuthHeader(val.authHeader);
        } catch {
          /* keep default */
        }
      }
      if (Array.isArray(val.models)) {
        const models = [];
        const seenIds = new Set();
        for (const item of val.models) {
          let entry = null;
          if (typeof item === "string" && HARNESS_MODEL_ID_RE.test(item.trim()) && item.trim()) {
            entry = { id: item.trim() };
          } else if (item && typeof item === "object" && !Array.isArray(item) && typeof item.id === "string") {
            const id = item.id.trim();
            if (!HARNESS_MODEL_ID_RE.test(id) || !id) continue;
            entry = { id };
            for (const extraKey of ["alias", "label", "description"]) {
              if (typeof item[extraKey] === "string" && item[extraKey].trim()) {
                entry[extraKey] = sanitizeText(item[extraKey].trim(), extraKey === "description" ? 300 : 120);
              }
            }
          }
          if (!entry || seenIds.has(entry.id)) continue;
          seenIds.add(entry.id);
          models.push(entry);
        }
        if (models.length > 0) hc.models = models;
      }
      if (Object.keys(hc).length > 0) out.harnesses[harness] = hc;
    }
  }
  return out;
}

/** Load the normalized local config for the daemon; returns null when no file is configured/present. */
export function loadServerLocalConfig({ configPath = "", env = process.env } = {}) {
  const resolved = resolveLocalConfigPath(env, configPath);
  const loaded = readLocalConfigFile(resolved);
  if (loaded.error) {
    throw new Error(`Invalid local config YAML at ${sanitizeText(resolved, 160)}: ${loaded.error}`);
  }
  if (!loaded.exists || !loaded.raw) return null;
  return normalizeLocalConfig(loaded.raw);
}

/** Resolve a requested model to a harness route ({ harness, model }) via "<harness>/<model>" prefixes or YAML aliases. */
export function parseHarnessModelRef(modelRaw, harnessConfigs) {
  if (typeof modelRaw !== "string") return null;
  const model = modelRaw.trim();
  if (!model) return null;
  const m = /^([A-Za-z0-9_-]+)\/(.+)$/.exec(model);
  if (m) {
    const harness = normalizeHarnessId(m[1]);
    const rest = m[2].trim();
    if (!harness || !rest) return null;
    return { harness, model: rest, via: "prefix" };
  }
  if (harnessConfigs && typeof harnessConfigs === "object") {
    for (const [rawHarness, cfg] of Object.entries(harnessConfigs)) {
      const harness = normalizeHarnessId(rawHarness);
      if (!harness || !cfg || !Array.isArray(cfg.models)) continue;
      for (const entry of cfg.models) {
        if (entry && entry.alias && entry.alias === model) {
          return { harness, model: entry.id, via: "alias" };
        }
      }
    }
  }
  return null;
}

/** Build the unified multi-harness model catalog (non-claude ids are prefixed with "<harness>/"). */
export function buildUnifiedModelCatalog(harnessConfigs) {
  const out = [];
  const seen = new Set();
  for (const harness of HARNESS_IDS) {
    const cfg = harnessConfigs?.[harness];
    if (!cfg || !Array.isArray(cfg.models)) continue;
    for (const entry of cfg.models) {
      const id = harness === "claude" ? entry.id : `${harness}/${entry.id}`;
      if (seen.has(id)) continue;
      seen.add(id);
      out.push({
        id,
        label: entry.label || entry.id,
        description: entry.description || (harness === "claude" ? "" : `Routed to the ${harness} harness`),
        harness,
        alias: entry.alias || null,
      });
    }
  }
  return out;
}

/** Best-effort access-token extraction from a non-Claude harness credential file (never logs values). */
const HARNESS_TOKEN_CANDIDATES = {
  codex: [["tokens", "access_token"], ["OPENAI_API_KEY"], ["api_key"], ["access_token"], ["token"]],
  kimi: [["access_token"], ["accessToken"], ["api_key"], ["apiKey"], ["token"], ["key"]],
  agy: [["access_token"], ["accessToken"], ["token"], ["api_key"], ["apiKey"]],
};

export function readHarnessAccessToken(harnessRaw, credsPath) {
  const harness = normalizeHarnessId(harnessRaw);
  if (!harness || harness === "claude" || typeof credsPath !== "string" || !credsPath) return null;
  let parsed = null;
  try {
    const st = lstatSync(credsPath);
    if (st.isSymbolicLink() || !st.isFile() || st.size > 65_536) return null;
    parsed = JSON.parse(readFileSync(credsPath, "utf8"));
  } catch {
    return null;
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return null;
  for (const path of HARNESS_TOKEN_CANDIDATES[harness] || []) {
    let cur = parsed;
    for (const key of path) {
      cur = cur?.[key];
    }
    if (typeof cur === "string" && cur.trim() && !/[\x00-\x1f\x7f]/.test(cur)) {
      return cur.trim();
    }
  }
  return null;
}

/** Resolve the credential file path for a harness account under the ai-harness layout. */
export function harnessCredentialPath(harnessRaw, account, accountsRoot) {
  const harness = normalizeHarnessId(harnessRaw);
  if (!harness || !isValidAccountName(account) || !accountsRoot) return null;
  const dir = join(accountsRoot, HARNESS_META[harness].dir, account);
  for (const file of HARNESS_META[harness].credentialFiles) {
    const candidate = join(dir, file);
    if (isReadableFile(candidate)) return candidate;
  }
  return join(dir, HARNESS_META[harness].credentialFiles[0]);
}

export const HARNESS_PROTOCOL_DEFAULTS = Object.freeze({
  claude: "anthropic",
  codex: "openai",
  kimi: "anthropic",
  agy: "anthropic",
});

/* ----- Anthropic Messages <-> OpenAI Chat Completions translation -------- */

function extractTextFromContent(content) {
  if (typeof content === "string") return content;
  if (!Array.isArray(content)) return "";
  const parts = [];
  for (const block of content) {
    if (block && typeof block === "object" && block.type === "text" && typeof block.text === "string") {
      parts.push(block.text);
    }
  }
  return parts.join("\n");
}

function safeJsonStringify(value) {
  try {
    return JSON.stringify(value ?? {});
  } catch {
    return "{}";
  }
}

/** Translate an Anthropic Messages request body into an OpenAI Chat Completions request. */
export function translateAnthropicMessagesToOpenAi(body) {
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    return { ok: false, error: "request body must be a JSON object" };
  }
  const messages = [];
  const systemText = extractTextFromContent(body.system);
  if (systemText) messages.push({ role: "system", content: systemText });

  const sourceMessages = Array.isArray(body.messages) ? body.messages : [];
  for (const msg of sourceMessages) {
    if (!msg || typeof msg !== "object") continue;
    if (msg.role === "assistant") {
      const textParts = [];
      const toolCalls = [];
      const content = msg.content;
      if (typeof content === "string") {
        textParts.push(content);
      } else if (Array.isArray(content)) {
        for (const block of content) {
          if (!block || typeof block !== "object") continue;
          if (block.type === "text") textParts.push(String(block.text ?? ""));
          else if (block.type === "tool_use") {
            toolCalls.push({
              id: String(block.id ?? ""),
              type: "function",
              function: { name: String(block.name ?? ""), arguments: safeJsonStringify(block.input) },
            });
          }
        }
      }
      const outMsg = { role: "assistant", content: textParts.join("\n") };
      if (toolCalls.length > 0) outMsg.tool_calls = toolCalls;
      messages.push(outMsg);
      continue;
    }
    const content = msg.content;
    if (typeof content === "string") {
      messages.push({ role: "user", content });
      continue;
    }
    if (Array.isArray(content)) {
      const texts = [];
      for (const block of content) {
        if (!block || typeof block !== "object") continue;
        if (block.type === "text") {
          texts.push(String(block.text ?? ""));
        } else if (block.type === "tool_result") {
          messages.push({
            role: "tool",
            tool_call_id: String(block.tool_use_id ?? ""),
            content: extractTextFromContent(block.content),
          });
        }
        // Image/document blocks are dropped for OpenAI-compatible targets (see README limitations).
      }
      if (texts.length > 0) {
        messages.push({ role: "user", content: texts.join("\n") });
      }
      continue;
    }
    messages.push({ role: "user", content: "" });
  }

  const out = { model: String(body.model ?? ""), messages };
  if (Number.isFinite(body.max_tokens)) out.max_tokens = Math.trunc(body.max_tokens);
  if (Number.isFinite(body.temperature)) out.temperature = body.temperature;
  if (Number.isFinite(body.top_p)) out.top_p = body.top_p;
  if (Array.isArray(body.stop_sequences)) {
    const stop = body.stop_sequences.filter((s) => typeof s === "string" && s);
    if (stop.length > 0) out.stop = stop;
  }
  if (Array.isArray(body.tools)) {
    const tools = [];
    for (const tool of body.tools) {
      if (!tool || typeof tool !== "object" || typeof tool.name !== "string" || !tool.name) continue;
      tools.push({
        type: "function",
        function: {
          name: tool.name,
          description: typeof tool.description === "string" ? tool.description : "",
          parameters: tool.input_schema && typeof tool.input_schema === "object" && !Array.isArray(tool.input_schema)
            ? tool.input_schema
            : { type: "object", properties: {} },
        },
      });
    }
    if (tools.length > 0) out.tools = tools;
  }
  if (body.tool_choice && typeof body.tool_choice === "object" && !Array.isArray(body.tool_choice)) {
    const tc = body.tool_choice;
    if (tc.type === "auto") out.tool_choice = "auto";
    else if (tc.type === "any") out.tool_choice = "required";
    else if (tc.type === "none") out.tool_choice = "none";
    else if (tc.type === "tool" && typeof tc.name === "string" && tc.name) {
      out.tool_choice = { type: "function", function: { name: tc.name } };
    }
  } else if (typeof body.tool_choice === "string" && ["auto", "none", "required"].includes(body.tool_choice)) {
    out.tool_choice = body.tool_choice;
  }
  if (body.stream === true) out.stream = true;
  return { ok: true, value: out };
}

function mapOpenAiFinishReason(finishReason) {
  switch (finishReason) {
    case "stop":
      return "end_turn";
    case "tool_calls":
      return "tool_use";
    case "length":
      return "max_tokens";
    default:
      return "end_turn";
  }
}

/** Translate an OpenAI Chat Completions JSON response into an Anthropic Messages response. */
export function translateOpenAiChatCompletionToAnthropic(body, modelHint = "") {
  const choice = Array.isArray(body?.choices) && body.choices.length > 0 ? body.choices[0] : null;
  const message = choice?.message && typeof choice.message === "object" ? choice.message : {};
  const content = [];
  if (typeof message.content === "string" && message.content) {
    content.push({ type: "text", text: message.content });
  } else if (Array.isArray(message.content)) {
    for (const part of message.content) {
      if (part && typeof part === "object" && part.type === "text" && typeof part.text === "string" && part.text) {
        content.push({ type: "text", text: part.text });
      }
    }
  }
  for (const tc of Array.isArray(message.tool_calls) ? message.tool_calls : []) {
    if (!tc || typeof tc !== "object") continue;
    let input = {};
    if (typeof tc.function?.arguments === "string") {
      try {
        input = JSON.parse(tc.function.arguments);
      } catch {
        input = { _raw: tc.function.arguments };
      }
    } else if (tc.function?.arguments && typeof tc.function.arguments === "object") {
      input = tc.function.arguments;
    }
    content.push({
      type: "tool_use",
      id: typeof tc.id === "string" && tc.id ? tc.id : `call_${randomBytes(6).toString("hex")}`,
      name: String(tc.function?.name ?? ""),
      input,
    });
  }
  const usage = body?.usage && typeof body.usage === "object" ? body.usage : {};
  const id = typeof body?.id === "string" && body.id ? body.id : `chatcmpl_${randomBytes(8).toString("hex")}`;
  return {
    id,
    type: "message",
    role: "assistant",
    model: typeof body?.model === "string" && body.model ? body.model : String(modelHint || ""),
    content,
    stop_reason: mapOpenAiFinishReason(choice?.finish_reason),
    usage: {
      input_tokens: Number.isFinite(Number(usage.prompt_tokens)) ? Math.max(0, Math.trunc(Number(usage.prompt_tokens))) : 0,
      output_tokens: Number.isFinite(Number(usage.completion_tokens)) ? Math.max(0, Math.trunc(Number(usage.completion_tokens))) : 0,
    },
  };
}

export function serializeAnthropicSseEvent(event, data) {
  return `event: ${event}\ndata: ${JSON.stringify(data)}\n\n`;
}

/**
 * Transform an OpenAI Chat Completions SSE stream into Anthropic Messages SSE events.
 * Unknown/malformed chunks are dropped safely; the stream always terminates with
 * content_block_stop/message_delta/message_stop (or an error event) without crashing.
 */
export function createOpenAiToAnthropicSseTransform({ model = "", messageId = "" } = {}) {
  const msgId = messageId || `msg_${randomBytes(8).toString("hex")}`;
  let buffer = "";
  let started = false;
  let done = false;
  let textBlockOpen = false;
  let textBlockIndex = 0;
  let nextIndex = 0;
  let stopSent = false;
  let outputTokens = 0;
  const toolBlocks = new Map();

  const pushEvent = (stream, event, data) => {
    stream.push(serializeAnthropicSseEvent(event, data));
  };

  const ensureStarted = (controller) => {
    if (started) return;
    started = true;
    pushEvent(controller, "message_start", {
      type: "message_start",
      message: {
        id: msgId,
        type: "message",
        role: "assistant",
        model,
        content: [],
        stop_reason: null,
        stop_sequence: null,
        usage: { input_tokens: 0, output_tokens: 0 },
      },
    });
  };

  const openTextBlock = (controller) => {
    if (textBlockOpen) return;
    ensureStarted(controller);
    textBlockIndex = nextIndex;
    nextIndex += 1;
    textBlockOpen = true;
    pushEvent(controller, "content_block_start", {
      type: "content_block_start",
      index: textBlockIndex,
      content_block: { type: "text", text: "" },
    });
  };

  const closeTextBlock = (controller) => {
    if (!textBlockOpen) return;
    textBlockOpen = false;
    pushEvent(controller, "content_block_stop", { type: "content_block_stop", index: textBlockIndex });
  };

  const ensureToolBlock = (controller, idx, tcId, name) => {
    if (toolBlocks.has(idx)) return toolBlocks.get(idx);
    ensureStarted(controller);
    const block = { id: tcId || `call_${randomBytes(6).toString("hex")}`, name: String(name || ""), open: true, index: nextIndex };
    nextIndex += 1;
    toolBlocks.set(idx, block);
    pushEvent(controller, "content_block_start", {
      type: "content_block_start",
      index: block.index,
      content_block: { type: "tool_use", id: block.id, name: block.name, input: {} },
    });
    return block;
  };

  const closeToolBlocks = (controller) => {
    for (const block of toolBlocks.values()) {
      if (!block.open) continue;
      block.open = false;
      pushEvent(controller, "content_block_stop", { type: "content_block_stop", index: block.index });
    }
  };

  const sendStop = (controller, stopReason) => {
    if (stopSent) return;
    stopSent = true;
    pushEvent(controller, "message_delta", {
      type: "message_delta",
      delta: { stop_reason: stopReason, stop_sequence: null },
      usage: { output_tokens: outputTokens },
    });
  };

  const finish = (controller) => {
    if (done) return;
    done = true;
    ensureStarted(controller);
    closeTextBlock(controller);
    closeToolBlocks(controller);
    sendStop(controller, "end_turn");
    pushEvent(controller, "message_stop", { type: "message_stop" });
  };

  const fail = (controller, message) => {
    if (done) return;
    done = true;
    ensureStarted(controller);
    closeTextBlock(controller);
    closeToolBlocks(controller);
    pushEvent(controller, "error", {
      type: "error",
      error: { type: "api_error", message: sanitizeText(message, 300) },
    });
  };

  const processChunk = (controller, obj) => {
    if (!obj || typeof obj !== "object" || Array.isArray(obj)) return;
    if (obj.error && typeof obj.error === "object") {
      fail(controller, obj.error.message || "upstream stream error");
      return;
    }
    if (obj.usage && typeof obj.usage === "object") {
      const completionTokens = Number(obj.usage.completion_tokens);
      if (Number.isFinite(completionTokens) && completionTokens > 0) outputTokens = Math.trunc(completionTokens);
    }
    const choices = Array.isArray(obj.choices) ? obj.choices : [];
    for (const choice of choices) {
      if (!choice || typeof choice !== "object") continue;
      const delta = choice.delta && typeof choice.delta === "object" ? choice.delta : {};
      if (typeof delta.content === "string" && delta.content) {
        openTextBlock(controller);
        pushEvent(controller, "content_block_delta", {
          type: "content_block_delta",
          index: textBlockIndex,
          delta: { type: "text_delta", text: delta.content },
        });
      }
      if (Array.isArray(delta.tool_calls)) {
        for (const tc of delta.tool_calls) {
          if (!tc || typeof tc !== "object") continue;
          const idx = Number.isFinite(Number(tc.index)) ? Number(tc.index) : 0;
          const block = ensureToolBlock(controller, idx, tc.id, tc.function?.name);
          const args = tc.function?.arguments;
          if (typeof args === "string" && args) {
            pushEvent(controller, "content_block_delta", {
              type: "content_block_delta",
              index: block.index,
              delta: { type: "input_json_delta", partial_json: args },
            });
          }
        }
      }
      if (typeof choice.finish_reason === "string" && choice.finish_reason) {
        ensureStarted(controller);
        closeTextBlock(controller);
        closeToolBlocks(controller);
        sendStop(controller, mapOpenAiFinishReason(choice.finish_reason));
      }
    }
  };

  const processLine = (controller, rawLine) => {
    const line = rawLine.trim();
    if (!line.startsWith("data:")) return;
    const payload = line.slice(5).trim();
    if (!payload) return;
    if (payload === "[DONE]") {
      finish(controller);
      return;
    }
    let obj = null;
    try {
      obj = JSON.parse(payload);
    } catch {
      return;
    }
    processChunk(controller, obj);
  };

  return new Transform({
    transform(chunk, _enc, callback) {
      try {
        buffer += chunk.toString("utf8");
        const parts = buffer.split(/\r?\n/);
        buffer = parts.pop() ?? "";
        let completeEvent = false;
        for (const line of parts) {
          if (line.trim() === "") {
            completeEvent = true;
            continue;
          }
          processLine(this, line);
        }
        void completeEvent;
        callback();
      } catch (err) {
        fail(this, String(err?.message || err));
        callback();
      }
    },
    flush(callback) {
      try {
        if (buffer) {
          for (const line of buffer.split(/\r?\n/)) {
            if (line.trim()) processLine(this, line);
          }
          buffer = "";
        }
        if (!done) finish(this);
        callback();
      } catch (err) {
        fail(this, String(err?.message || err));
        callback();
      }
    },
  });
}

/** Map an OpenAI error type onto the closest Anthropic error type. */
export function mapOpenAiErrorType(typeRaw) {
  const type = String(typeRaw || "").toLowerCase();
  if (type.includes("rate") && type.includes("limit")) return "rate_limit";
  if (type.includes("insufficient") || type.includes("quota")) return "quota_exceeded";
  if (type.includes("invalid_request")) return "invalid_request_error";
  if (type.includes("auth")) return "authentication_error";
  if (type.includes("permission") || type.includes("forbidden")) return "permission_error";
  if (type.includes("not_found")) return "not_found_error";
  return "api_error";
}

function quotaKeyDigest(key) {
  return createHash("sha256").update(key).digest("hex");
}

/** Parse "harness:account=/absolute/creds/path" connection specs (comma-separated lists supported by callers). */
export function parseHarnessConnectionSpec(raw) {
  if (typeof raw !== "string") {
    throw new Error("Invalid harness connection: expected a string.");
  }
  if (/[\x00-\x1f\x7f]/.test(raw)) {
    throw new Error("Invalid harness connection: unsupported control characters.");
  }
  const trimmed = raw.trim();
  if (!trimmed) {
    throw new Error("Invalid harness connection: empty value.");
  }
  const eqIdx = trimmed.indexOf("=");
  if (eqIdx <= 0) {
    throw new Error(`Invalid harness connection "${sanitizeText(trimmed, 120)}": expected harness:account=/abs/path.`);
  }
  const left = trimmed.slice(0, eqIdx).trim();
  const credsPath = trimmed.slice(eqIdx + 1).trim();
  const colonIdx = left.indexOf(":");
  if (colonIdx <= 0 || colonIdx === left.length - 1) {
    throw new Error(`Invalid harness connection "${sanitizeText(left, 120)}": expected harness:account.`);
  }
  const harness = normalizeHarnessId(left.slice(0, colonIdx));
  if (!harness) {
    throw new Error(`Invalid harness connection "${sanitizeText(left, 120)}": unknown harness.`);
  }
  const account = left.slice(colonIdx + 1).trim();
  if (!isValidAccountName(account)) {
    throw new Error(`Invalid harness connection account "${sanitizeText(account, 64)}".`);
  }
  if (!credsPath || !isAbsolute(credsPath) || credsPath.includes("\0")) {
    throw new Error(`Invalid harness connection path for ${harness}:${account}: expected an absolute path.`);
  }
  return { harness, account, credsPath: resolve(credsPath) };
}

export function parseHarnessConnections(raw) {
  if (raw === undefined || raw === null) return [];
  const str = String(raw);
  if (/[\x00-\x1f\x7f]/.test(str)) {
    throw new Error("Invalid harness connections: unsupported control characters.");
  }
  const out = [];
  const seen = new Set();
  for (const part of str.split(",")) {
    const seg = part.trim();
    if (!seg) continue;
    const spec = parseHarnessConnectionSpec(seg);
    const key = `${spec.harness}\0${spec.account}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(spec);
  }
  return out;
}

/**
 * Discover logged-in accounts for a harness under <accountsRoot>/<harness>/<account>.
 * Symlinks, invalid account names, and accounts missing a readable credential file are skipped,
 * matching the protection level of discoverClaudeAccounts.
 */
export function discoverHarnessAccounts(harnessRaw, accountsRoot, opts = {}) {
  const harness = normalizeHarnessId(harnessRaw);
  if (!harness) return [];
  const root = accountsRoot || resolveAccountsRoot();
  const base = join(root, HARNESS_META[harness].dir);
  const credentialFiles = HARNESS_META[harness].credentialFiles;
  const accounts = [];
  let entries;
  try {
    const baseSt = lstatSync(base);
    if (baseSt.isSymbolicLink() || !baseSt.isDirectory()) return accounts;
    entries = readdirSync(base).sort();
  } catch {
    return accounts;
  }
  for (const name of entries) {
    if (!name || name === "default" || !isValidAccountName(name)) continue;
    const entryPath = join(base, name);
    let st;
    try {
      st = lstatSync(entryPath);
    } catch {
      continue;
    }
    if (st.isSymbolicLink() || !st.isDirectory()) continue;
    if (credentialFiles.some((file) => isReadableFile(join(entryPath, file)))) {
      accounts.push({ harness, account: name, source: "discovered" });
    }
  }
  return accounts;
}

/** Read ai-harness-compatible quota-usage state (<root>/quota-usage/sha256(harness@account).json). */
export function readHarnessQuotaUsage(accountsRoot, harnessRaw, account, now = Date.now()) {
  const harness = normalizeHarnessId(harnessRaw);
  if (!harness || !accountsRoot) return null;
  const key = `${HARNESS_META[harness].dir}@${account}`;
  try {
    const file = join(accountsRoot, "quota-usage", `${quotaKeyDigest(key)}.json`);
    const st = lstatSync(file);
    if (st.isSymbolicLink() || !st.isFile() || st.size > 4096) return null;
    const parsed = JSON.parse(readFileSync(file, "utf8"));
    if (!parsed || typeof parsed !== "object" || !Number.isFinite(parsed.observedAt)) return null;
    if (parsed.observedAt > now || now - parsed.observedAt > QUOTA_USAGE_MAX_AGE_MS) return null;
    if (!Array.isArray(parsed.windows)) return null;
    let maxUsed = -1;
    for (const row of parsed.windows) {
      if (!row || typeof row !== "object") continue;
      const used = Number(row.used);
      const resetsAt = Number(row.resetsAt);
      if (!Number.isFinite(used) || used < 0 || used > 100) continue;
      if (!Number.isFinite(resetsAt) || resetsAt <= now) continue;
      if (used > maxUsed) maxUsed = used;
    }
    if (maxUsed < 0) return null;
    return { observedAt: parsed.observedAt, remaining: 100 - maxUsed };
  } catch {
    return null;
  }
}

/** Parse a Retry-After header value (seconds or HTTP-date) into a cooldown duration in ms. */
export function parseRetryAfterMs(raw, now = Date.now()) {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  if (/^\d+$/.test(trimmed)) {
    const secs = Number(trimmed);
    if (!Number.isFinite(secs) || secs <= 0 || secs > 366 * 86400) return null;
    return secs * 1000;
  }
  const parsed = Date.parse(trimmed);
  if (Number.isFinite(parsed) && parsed > now) {
    return Math.min(parsed - now, 366 * 86400_000);
  }
  return null;
}

/** Detect whether an upstream inference response signals quota exhaustion. */
export function detectQuotaExhaustion(statusCode, headers, bodyBuffer) {
  const status = Math.trunc(Number(statusCode) || 0);
  let reason = null;
  let retryAfterMs = null;
  let bodyMessage = "";

  if (headers && typeof headers === "object") {
    for (const [k, v] of Object.entries(headers)) {
      const lower = k.toLowerCase();
      if (lower === "retry-after") {
        const val = Array.isArray(v) ? v[0] : v;
        const parsed = parseRetryAfterMs(typeof val === "string" ? val : "");
        if (parsed !== null) retryAfterMs = parsed;
      } else if (lower.includes("ratelimit") && lower.includes("used")) {
        const val = Number(Array.isArray(v) ? v[0] : v);
        if (Number.isFinite(val) && val >= 100 && !reason) reason = "ratelimit_headers";
      }
    }
  }

  let bodyQuotaType = null;
  if (bodyBuffer && bodyBuffer.length > 0 && bodyBuffer.length <= MAX_RETRY_BODY_BYTES) {
    try {
      const parsed = JSON.parse(bodyBuffer.toString("utf8"));
      const errObj = parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed.error : null;
      const type =
        typeof errObj?.type === "string"
          ? errObj.type
          : typeof errObj?.error?.type === "string"
            ? errObj.error.type
            : typeof parsed?.type === "string" && QUOTA_BODY_TYPES.has(parsed.type)
              ? parsed.type
              : null;
      if (type && QUOTA_BODY_TYPES.has(type)) {
        bodyQuotaType = type;
        bodyMessage = typeof errObj?.message === "string" ? errObj.message : "";
      }
    } catch {}
  }

  if (status === 429) reason = reason || "http_429";
  if (bodyQuotaType && !reason) reason = `error_${bodyQuotaType}`;
  if (reason && !retryAfterMs && bodyMessage) {
    const relative = /(?:retry[\s-]*after|try\s+again\s+in|resets?\s+in)\s*[:=]?\s*(\d+(?:\.\d+)?)\s*(hours?|hrs?|minutes?|mins?|seconds?|secs?|ms|milliseconds?|s|m|h)/i.exec(
      bodyMessage,
    );
    if (relative) {
      const value = Number(relative[1]);
      const unit = relative[2].toLowerCase();
      const mult =
        unit === "ms" || unit.startsWith("millisecond")
          ? 1
          : unit.startsWith("s")
            ? 1000
            : unit.startsWith("m")
              ? 60_000
              : 3_600_000;
      retryAfterMs = Math.min(value * mult, 366 * 86_400_000);
    }
  }
  if (!reason) return { hit: false };
  return { hit: true, reason, retryAfterMs };
}

const STATE_DIR = resolveStateDir();
const CERT_DIR = join(STATE_DIR, "certs");
const PID_FILE = join(STATE_DIR, "daemon.pid");
const TOKEN_FILE = join(STATE_DIR, "control.token");
const LOCK_FILE = join(STATE_DIR, "daemon.lock");
const LOG_FILE = join(STATE_DIR, "daemon.log");
const CONFIG_FILE = join(STATE_DIR, "config.json");

const UPSTREAM_CA_CERT = process.env.PERSONAL_PIN_UPSTREAM_CA_CERT || "";
const UPSTREAM_CA_KEY = process.env.PERSONAL_PIN_UPSTREAM_CA_KEY || "";

const OAUTH_CLIENT_ID = "9d1c250a-e61b-44d9-88ed-5944d1962f5e";
const KEYCHAIN_SERVICE = "Claude Code-credentials";
const REFRESH_MARGIN_MS = 300_000;
const MIN_VALID_AFTER_RELOAD_MS = 30_000;
const CONNECT_TIMEOUT_MS = 10_000;
const UPSTREAM_IDLE_TIMEOUT_MS = 660_000;
const MAX_UPSTREAM_SOCKETS = 256;
const MAX_AUTH_STORES = 64;
const MAX_RETRY_BODY_BYTES = 2 * 1024 * 1024;
const MAX_CUSTOM_INFERENCE_BODY_BYTES = 16 * 1024 * 1024;
const MAX_OAUTH_RESP_BYTES = 64 * 1024;
const MAX_CONTROL_BODY_BYTES = 64 * 1024;
const MAX_LOG_BYTES = 1024 * 1024;
const DEFAULT_ACCOUNTS_DIR = resolveAccountsDir();
const INTERCEPT_HOSTS = new Set(["api.anthropic.com", "mcp-proxy.anthropic.com"]);

export const ACCOUNT_NAME_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/i;
export const ENV_VAR_NAME_RE = /^[A-Z_][A-Z0-9_]{0,63}$/;
export const DEFAULT_INFERENCE_API_KEY_ENV = "PERSONAL_PIN_INFERENCE_API_KEY";
export const INFERENCE_AUTH_HEADERS = ["x-api-key", "bearer"];
const INFERENCE_MODEL_TIERS = new Set(["opus", "sonnet", "haiku", "default"]);
const HOST_CERT_RE = /^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$/i;

export const ARTIFACT_MODES = ["all-to-one", "all-to-all", "one-to-one", "read-only", "block", "off"];

export const ARTIFACT_MODE_META = {
  "all-to-one": {
    label: "all-to-one",
    summary: "reads fall back across accounts; writes/shares stay on the pinned account",
  },
  "all-to-all": {
    label: "all-to-all",
    summary: "reads fall back across accounts; writes/shares use each session's own account",
  },
  "one-to-one": {
    label: "one-to-one",
    summary: "reads and writes stay strictly on the pinned account (no fallback)",
  },
  "read-only": {
    label: "read-only",
    summary: "read artifacts only; block artifact writes, shares, and /v1/files uploads locally (HTTP 403)",
  },
  block: {
    label: "block",
    summary: "block all artifact reads, writes, shares, and /v1/files uploads locally (HTTP 403)",
  },
  off: {
    label: "off",
    summary: "artifact routes pass through to the active session account (/rc still pins if enabled)",
  },
};

const ARTIFACT_MODE_ALIASES = new Map([
  ["all-to-one", "all-to-one"],
  ["todas-pra-uma", "all-to-one"],
  ["todas-para-uma", "all-to-one"],
  ["read-all-write-one", "all-to-one"],
  ["all-to-all", "all-to-all"],
  ["todas-pra-todas", "all-to-all"],
  ["todas-para-todas", "all-to-all"],
  ["each", "all-to-all"],
  ["read-all-write-session", "all-to-all"],
  ["one-to-one", "one-to-one"],
  ["uma-pra-uma", "one-to-one"],
  ["uma-para-uma", "one-to-one"],
  ["strict", "one-to-one"],
  ["pinned-only", "one-to-one"],
  ["read-only", "read-only"],
  ["readonly", "read-only"],
  ["ro", "read-only"],
  ["so-ver", "read-only"],
  ["somente-leitura", "read-only"],
  ["no-upload", "read-only"],
  ["block", "block"],
  ["blocked", "block"],
  ["deny", "block"],
  ["none", "block"],
  ["bloqueado", "block"],
  ["bloquear", "block"],
  ["nenhum", "block"],
  ["off", "off"],
  ["desligado", "off"],
  ["native", "off"],
  ["nativo", "off"],
  ["por-conta", "off"],
]);

/** Strip ANSI escape sequences and control characters before logging or printing untrusted values. */
export function sanitizeText(value, maxLen = 500) {
  const str = String(value ?? "");
  const strippedAnsi = str
    .replace(/\x1b\[[0-9;?]*[A-Za-z]/g, "")
    .replace(/\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)/g, "");
  const clean = strippedAnsi.replace(/[\x00-\x1f\x7f-\x9f]+/g, " ").trim();
  return clean.length > maxLen ? clean.slice(0, maxLen) : clean;
}

function safeIsoDate(ts) {
  const n = Number(ts);
  if (!Number.isFinite(n) || n <= 0 || n > 8.64e15) return null;
  return new Date(n).toISOString();
}

/** Validate an account identifier against the safe allowlist (no slashes, traversal, or control bytes). */
export function isValidAccountName(account) {
  if (typeof account !== "string") return false;
  if (!account || account === "." || account === ".." || account.includes("..")) return false;
  if (account.includes("/") || account.includes("\\") || account.includes("\0")) return false;
  return ACCOUNT_NAME_RE.test(account);
}

/** Assert that an account identifier is valid, throwing on traversal or disallowed characters. */
export function assertValidAccountName(account, label = "account") {
  if (!isValidAccountName(account)) {
    throw new Error(`Invalid ${label}: must match ${ACCOUNT_NAME_RE.source} without '..'`);
  }
  return account;
}

function assertNotSymlink(filePath, label = "path") {
  let st;
  try {
    st = lstatSync(filePath);
  } catch (err) {
    if (err?.code === "ENOENT") return;
    throw err;
  }
  if (st.isSymbolicLink()) {
    throw new Error(`Refusing symlink for ${label}: ${sanitizeText(filePath, 160)}`);
  }
}

function writeFileAtomic(filePath, content, mode = 0o600) {
  assertNotSymlink(filePath, "target file");
  const dir = dirname(filePath);
  assertNotSymlink(dir, "target directory");
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const tmp = `${filePath}.${process.pid}.${randomBytes(8).toString("hex")}.tmp`;
  writeFileSync(tmp, content, { mode, flag: "wx" });
  try {
    chmodSync(tmp, mode);
    renameSync(tmp, filePath);
  } catch (err) {
    try {
      unlinkSync(tmp);
    } catch {}
    throw err;
  }
}

function resolveUpstreamProxyPort(raw, disabledFlag = false) {
  if (disabledFlag) return 0;
  if (raw === undefined || raw === null || raw === "") return 0;
  const trimmed = String(raw).trim();
  if (!trimmed) return 0;
  if (!/^\d+$/.test(trimmed)) {
    throw new Error(`Invalid upstream proxy port "${sanitizeText(trimmed, 64)}". Expected integer 0..65535.`);
  }
  const parsed = Number(trimmed);
  if (!Number.isInteger(parsed) || parsed < 0 || parsed > 65535) {
    throw new Error(`Invalid upstream proxy port "${sanitizeText(trimmed, 64)}". Expected integer 0..65535.`);
  }
  return parsed;
}

const DEFAULT_UPSTREAM_PROXY_PORT = (() => {
  try {
    const disabled = process.env.PERSONAL_PIN_UPSTREAM_PROXY === "0" || process.env.PERSONAL_PIN_LLMTRIM === "0";
    const raw =
      process.env.PERSONAL_PIN_UPSTREAM_PROXY_PORT ?? process.env.UPSTREAM_PROXY_PORT ?? process.env.LLMTRIM_PORT;
    return resolveUpstreamProxyPort(raw, disabled);
  } catch {
    return 0;
  }
})();

/** Normalize English or legacy artifact mode aliases into canonical mode IDs. */
export function normalizeArtifactMode(raw) {
  if (typeof raw !== "string") return null;
  const normalizedKey = raw.trim().toLowerCase().replace(/[\s_]+/g, "-");
  if (!normalizedKey) return null;
  return ARTIFACT_MODE_ALIASES.get(normalizedKey) || null;
}

function isReadFallbackMode(mode) {
  return mode === "all-to-one" || mode === "all-to-all" || mode === "read-only";
}

function isArtifactPinningEnabledForMode(mode) {
  return mode !== "off" && mode !== "block";
}

/** Derive the effective canonical artifactMode from config fields. */
export function resolveEffectiveArtifactMode(cfg) {
  if (cfg?.artifactMode !== undefined && cfg?.artifactMode !== null && cfg?.artifactMode !== "") {
    const norm = normalizeArtifactMode(String(cfg.artifactMode));
    if (!norm) {
      throw new Error(
        `Invalid artifact mode "${sanitizeText(cfg.artifactMode, 64)}". Valid modes: ${ARTIFACT_MODES.join(", ")}`,
      );
    }
    if (norm !== "read-only" && norm !== "block" && cfg?.artifactModeExplicit === false) {
      if (cfg?.pinArtifacts === false) return "off";
      if (cfg?.artifactReadFallback === false && norm === "all-to-one") return "one-to-one";
    }
    return norm;
  }
  if (cfg?.pinArtifacts === false) return "off";
  if (cfg?.artifactReadFallback === false) return "one-to-one";
  return "all-to-one";
}

/** Normalize and validate custom inference auth header ("x-api-key" or "bearer"). */
export function normalizeInferenceAuthHeader(raw) {
  if (raw === undefined || raw === null) return "x-api-key";
  const str = String(raw);
  if (/[\x00-\x1f\x7f]/.test(str)) {
    throw new Error("Invalid inference auth header: unsupported control characters.");
  }
  const trimmed = str.trim().toLowerCase();
  if (!trimmed) return "x-api-key";
  if (!INFERENCE_AUTH_HEADERS.includes(trimmed)) {
    throw new Error(
      `Invalid inference auth header "${sanitizeText(trimmed, 64)}". Expected "x-api-key" or "bearer".`,
    );
  }
  return trimmed;
}

/** Validate and normalize custom inference API key env var name (default: PERSONAL_PIN_INFERENCE_API_KEY). */
export function normalizeInferenceApiKeyEnv(raw, fallback = DEFAULT_INFERENCE_API_KEY_ENV) {
  if (raw === undefined || raw === null) return fallback;
  const str = String(raw);
  if (/[\x00-\x1f\x7f]/.test(str)) {
    throw new Error("Invalid inference API key env name: unsupported control characters.");
  }
  const trimmed = str.trim();
  if (!trimmed) return fallback;
  if (!ENV_VAR_NAME_RE.test(trimmed)) {
    throw new Error(
      `Invalid inference API key env "${sanitizeText(trimmed, 64)}". Must match ${ENV_VAR_NAME_RE.source}.`,
    );
  }
  return trimmed;
}

/** Validate and normalize custom inference API key file path. */
export function normalizeInferenceApiKeyFile(raw) {
  if (raw === undefined || raw === null) return "";
  const str = String(raw);
  if (/[\x00-\x1f\x7f]/.test(str)) {
    throw new Error("Invalid inference API key file path: unsupported control characters.");
  }
  const trimmed = str.trim();
  if (!trimmed) return "";
  if (trimmed.startsWith("-")) {
    throw new Error("Invalid inference API key file path: value must not start with '-'.");
  }
  return trimmed;
}

function expandHomePath(filePath, env = process.env) {
  const homeDir = env?.HOME || HOME;
  if (filePath === "~") return homeDir;
  if (filePath.startsWith("~/")) return join(homeDir, filePath.slice(2));
  return filePath;
}

/**
 * Parse and validate an opt-in Anthropic-compatible custom inference endpoint URL.
 * Returns null when empty/whitespace, or normalized { origin, host, port, pathname, protocol, isLoopback, hostname }.
 */
export function parseInferenceEndpoint(raw, { proxyPort, allowPrivate = false } = {}) {
  if (raw === undefined || raw === null) return null;
  if (typeof raw !== "string") {
    throw new Error("Invalid inference URL: expected a string.");
  }
  if (/[\x00-\x1f\x7f]/.test(raw)) {
    throw new Error("Invalid inference URL: unsupported control characters.");
  }
  const trimmed = raw.trim();
  if (!trimmed) return null;
  if (/\s/.test(trimmed)) {
    throw new Error("Invalid inference URL: whitespace is not allowed.");
  }

  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error(`Invalid inference URL "${sanitizeText(trimmed, 120)}".`);
  }

  const schemeEnd = trimmed.indexOf("://");
  const authorityPart = schemeEnd >= 0 ? trimmed.slice(schemeEnd + 3).split(/[/?#]/, 1)[0] : "";
  if (parsed.username !== "" || parsed.password !== "" || authorityPart.includes("@")) {
    throw new Error("Invalid inference URL: embedded username or password credentials are not allowed.");
  }
  if (parsed.search || parsed.hash) {
    throw new Error("Invalid inference URL: query strings and fragments are not allowed on the base URL.");
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new Error(
      `Invalid inference URL "${sanitizeText(trimmed, 120)}": only https:// or loopback http:// is supported.`,
    );
  }

  const bareHost = parsed.hostname.replace(/^\[|\]$/g, "").toLowerCase();
  if (!bareHost) {
    throw new Error("Invalid inference URL: missing hostname.");
  }

  const isLoopback =
    bareHost === "localhost" ||
    bareHost === "::1" ||
    (net.isIPv4(bareHost) && classifyIpv4(bareHost) === "loopback");

  if (parsed.protocol === "http:" && !isLoopback) {
    throw new Error(
      `Invalid inference URL "${sanitizeText(trimmed, 120)}": http:// is only allowed on loopback (127.0.0.1, localhost, [::1]); use https://.`,
    );
  }

  const port = parsed.port ? Number(parsed.port) : parsed.protocol === "https:" ? 443 : 80;
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`Invalid inference URL port in "${sanitizeText(trimmed, 120)}".`);
  }

  const boundProxyPort = Number(proxyPort);
  const ipClass = net.isIP(bareHost) ? classifyIpAddress(bareHost) : null;
  if ((isLoopback || ipClass === "loopback") && Number.isInteger(boundProxyPort) && boundProxyPort > 0 && port === boundProxyPort) {
    throw new Error(`Invalid inference URL: cannot point to the personal-pin proxy port (${boundProxyPort}).`);
  }

  if (ipClass !== null) {
    if (
      ipClass === "link_local" ||
      ipClass === "unspecified" ||
      ipClass === "multicast" ||
      ipClass === "reserved" ||
      ipClass === "invalid" ||
      (ipClass === "loopback" && !isLoopback)
    ) {
      throw new Error(`Invalid inference URL host "${sanitizeText(bareHost, 64)}": blocked IP range.`);
    }
    if ((ipClass === "private_rfc1918" || ipClass === "private_ula") && !allowPrivate) {
      throw new Error(
        `Invalid inference URL private host "${sanitizeText(bareHost, 64)}": set PERSONAL_PIN_ALLOW_PRIVATE_INFERENCE=1 to allow RFC1918/ULA endpoints.`,
      );
    }
  } else if (
    !isLoopback &&
    !allowPrivate &&
    (bareHost.endsWith(".localhost") || bareHost.endsWith(".local") || bareHost.endsWith(".internal"))
  ) {
    throw new Error(
      `Invalid inference URL private hostname "${sanitizeText(bareHost, 64)}": set PERSONAL_PIN_ALLOW_PRIVATE_INFERENCE=1 to allow local/internal endpoints.`,
    );
  }

  return {
    origin: parsed.origin,
    host: parsed.host,
    port,
    pathname: parsed.pathname || "/",
    protocol: parsed.protocol,
    isLoopback,
    hostname: bareHost,
  };
}

function normalizeInferenceUrlForCompare(raw, proxyPort, allowPrivate = false) {
  const ep = parseInferenceEndpoint(raw, { proxyPort, allowPrivate });
  if (!ep) return "";
  const cleanPath = ep.pathname.replace(/\/+$/, "");
  return `${ep.origin}${cleanPath}`;
}

/**
 * Join a custom inference base pathname with an incoming request path+query, avoiding double slashes
 * and deduplicating a shared /v1 prefix (e.g. https://host/v1 + /v1/messages -> /v1/messages).
 */
export function joinInferenceTargetPath(basePathname, reqPathWithQuery) {
  const rawIncoming = String(reqPathWithQuery || "/");
  const hashIdx = rawIncoming.indexOf("#");
  const withoutHash = hashIdx === -1 ? rawIncoming : rawIncoming.slice(0, hashIdx);
  const qIdx = withoutHash.indexOf("?");
  const rawReqPath = qIdx === -1 ? withoutHash : withoutHash.slice(0, qIdx);
  const query = qIdx === -1 ? "" : withoutHash.slice(qIdx);

  let base = String(basePathname || "/").trim() || "/";
  if (!base.startsWith("/")) base = `/${base}`;
  base = base.replace(/\/+/g, "/").replace(/\/+$/, "") || "/";

  let reqPath = rawReqPath.trim() || "/";
  if (!reqPath.startsWith("/")) reqPath = `/${reqPath}`;
  reqPath = reqPath.replace(/\/+/g, "/");

  if (base === "/v1" || base.endsWith("/v1")) {
    if (reqPath === "/v1") {
      reqPath = "";
    } else if (reqPath.startsWith("/v1/")) {
      reqPath = reqPath.slice(3);
    }
  }

  let joined;
  if (base === "/") {
    joined = reqPath || "/";
  } else if (reqPath === "" || reqPath === "/") {
    joined = reqPath === "/" && base !== "/v1" && !base.endsWith("/v1") ? `${base}/` : base;
    if (reqPath === "/" && base === "/") joined = "/";
  } else {
    joined = `${base}${reqPath}`;
  }
  return `${joined || "/"}${query}`;
}

const CLAUDE_MODEL_OR_ALIAS_RE = /^(claude[-_.]|(opus|sonnet|haiku|fable)(\[1m\])?$)/i;

/**
 * Resolve custom inference model override from a single model ID or comma-separated tier mapping
 * (opus=...,sonnet=...,haiku=...,default=...). Preserves non-Claude custom model IDs as-is.
 */
export function resolveInferenceModel(requestedModel, spec) {
  if (spec === undefined || spec === null) return requestedModel;
  const rawSpec = String(spec);
  if (/[\x00-\x1f\x7f]/.test(rawSpec)) {
    throw new Error("Invalid inference model specification: unsupported control characters.");
  }
  const trimmed = rawSpec.trim();
  if (!trimmed) return requestedModel;

  const tierMap = new Map();
  let isTierSpec = false;
  if (trimmed.includes("=")) {
    isTierSpec = true;
    for (const part of trimmed.split(",")) {
      const seg = part.trim();
      if (!seg) {
        throw new Error("Invalid inference model tier mapping: empty segment.");
      }
      const eqIdx = seg.indexOf("=");
      if (eqIdx <= 0) {
        throw new Error(`Invalid inference model mapping "${sanitizeText(seg, 64)}": expected tier=model.`);
      }
      const tier = seg.slice(0, eqIdx).trim().toLowerCase();
      const target = seg.slice(eqIdx + 1).trim();
      if (!INFERENCE_MODEL_TIERS.has(tier) || !target) {
        throw new Error(
          `Invalid inference model tier "${sanitizeText(tier, 32)}": expected opus, sonnet, haiku, or default with a non-empty model.`,
        );
      }
      tierMap.set(tier, target);
    }
  }

  const reqTrimmed = typeof requestedModel === "string" ? requestedModel.trim() : "";
  if (reqTrimmed !== "" && !CLAUDE_MODEL_OR_ALIAS_RE.test(reqTrimmed)) {
    return requestedModel;
  }
  if (!isTierSpec) return trimmed;

  const reqLower = reqTrimmed.toLowerCase();
  if (reqLower.includes("opus") && tierMap.has("opus")) return tierMap.get("opus");
  if (reqLower.includes("sonnet") && tierMap.has("sonnet")) return tierMap.get("sonnet");
  if (reqLower.includes("haiku") && tierMap.has("haiku")) return tierMap.get("haiku");
  if (tierMap.has("default")) return tierMap.get("default");
  return requestedModel;
}

/** Strip oauth-* tokens from an anthropic-beta header value, returning null if none remain. */
export function stripOauthBetaHeader(value) {
  if (value === undefined || value === null) return null;
  const combined = Array.isArray(value) ? value.join(",") : String(value);
  const kept = combined
    .split(",")
    .map((tok) => tok.trim())
    .filter((tok) => tok !== "" && !/^oauth-/i.test(tok));
  return kept.length > 0 ? kept.join(",") : null;
}

/**
 * Load custom inference API key from a 0600 file (taking precedence if configured) or env var.
 * Returns { key, source: "file" | "env" | "none" | "error", error?: string } without logging key material.
 */
export function loadInferenceApiKey(cfg = {}, env = process.env) {
  const rawFile = typeof cfg?.inferenceApiKeyFile === "string" ? cfg.inferenceApiKeyFile.trim() : "";
  if (rawFile) {
    if (/[\x00-\x1f\x7f]/.test(rawFile)) {
      return { key: "", source: "error", error: "Invalid inference API key file path." };
    }
    const resolvedFile = expandHomePath(rawFile, env);
    let st;
    try {
      st = lstatSync(resolvedFile);
    } catch (err) {
      return {
        key: "",
        source: "error",
        error: `Cannot access inference API key file: ${sanitizeText(err?.code || err?.message || "stat_failed", 120)}`,
      };
    }
    if (st.isSymbolicLink()) {
      return { key: "", source: "error", error: "Refusing symlink for inference API key file." };
    }
    if (!st.isFile()) {
      return { key: "", source: "error", error: "Inference API key path must be a regular file." };
    }
    if (process.platform !== "win32" && (st.mode & 0o077) !== 0) {
      return {
        key: "",
        source: "error",
        error: "Inference API key file permissions are too permissive (require 0600 or stricter).",
      };
    }
    let fd = -1;
    try {
      const noFollowFlag = fsConstants.O_NOFOLLOW ?? 0;
      fd = openSync(resolvedFile, fsConstants.O_RDONLY | noFollowFlag);
      const fst = fstatSync(fd);
      if (fst.isSymbolicLink() || !fst.isFile()) {
        return { key: "", source: "error", error: "Inference API key path must be a regular file." };
      }
      if (process.platform !== "win32" && (fst.mode & 0o077) !== 0) {
        return {
          key: "",
          source: "error",
          error: "Inference API key file permissions are too permissive (require 0600 or stricter).",
        };
      }
      const key = readFileSync(fd, "utf8").trim();
      if (!key) {
        return { key: "", source: "error", error: "Inference API key file is empty." };
      }
      if (/[\x00-\x1f\x7f]/.test(key)) {
        return { key: "", source: "error", error: "Inference API key file contains invalid control characters." };
      }
      return { key, source: "file" };
    } catch (err) {
      return {
        key: "",
        source: "error",
        error: `Failed to read inference API key file: ${sanitizeText(err?.code || err?.message || "read_failed", 120)}`,
      };
    } finally {
      if (fd >= 0) {
        try {
          closeSync(fd);
        } catch {}
      }
    }
  }

  let envName;
  try {
    envName = normalizeInferenceApiKeyEnv(cfg?.inferenceApiKeyEnv, DEFAULT_INFERENCE_API_KEY_ENV);
  } catch (err) {
    return { key: "", source: "error", error: sanitizeText(err?.message || "Invalid inferenceApiKeyEnv.", 160) };
  }

  const rawEnvVal = env && typeof env[envName] === "string" ? env[envName] : "";
  const trimmedKey = rawEnvVal.trim();
  if (!trimmedKey) {
    return { key: "", source: "none" };
  }
  if (/[\x00-\x1f\x7f]/.test(trimmedKey)) {
    return {
      key: "",
      source: "error",
      error: `Environment variable ${envName} contains invalid control characters.`,
    };
  }
  return { key: trimmedKey, source: "env" };
}

/** Load persisted config.json safely, validating account names, inference fields, and rejecting symlinks. */
export function loadPersistedConfig(configFile = CONFIG_FILE) {
  if (!configFile) return {};
  try {
    const st = lstatSync(configFile);
    if (st.isSymbolicLink() || !st.isFile()) return {};
    const parsed = JSON.parse(readFileSync(configFile, "utf8"));
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return {};
    const out = {};
    if (typeof parsed.artifactMode === "string") {
      const norm = normalizeArtifactMode(parsed.artifactMode);
      if (norm) out.artifactMode = norm;
    }
    if (typeof parsed.account === "string") {
      const trimmedAccount = parsed.account.trim();
      if (isValidAccountName(trimmedAccount)) {
        out.account = trimmedAccount;
      }
    }
    if (typeof parsed.email === "string") {
      out.email = sanitizeText(parsed.email.trim(), 254);
    }
    if (typeof parsed.inferenceUrl === "string") {
      try {
        const ep = parseInferenceEndpoint(parsed.inferenceUrl, { allowPrivate: true });
        out.inferenceUrl = ep ? `${ep.origin}${ep.pathname === "/" ? "" : ep.pathname.replace(/\/+$/, "")}` : "";
      } catch {}
    }
    if (typeof parsed.inferenceModel === "string") {
      try {
        const trimmedModel = parsed.inferenceModel.trim();
        if (trimmedModel) resolveInferenceModel("claude-sonnet-4-5", trimmedModel);
        out.inferenceModel = trimmedModel;
      } catch {}
    }
    if (typeof parsed.inferenceAuthHeader === "string") {
      try {
        out.inferenceAuthHeader = normalizeInferenceAuthHeader(parsed.inferenceAuthHeader);
      } catch {}
    }
    if (typeof parsed.inferenceApiKeyEnv === "string") {
      try {
        out.inferenceApiKeyEnv = normalizeInferenceApiKeyEnv(parsed.inferenceApiKeyEnv);
      } catch {}
    }
    if (typeof parsed.inferenceApiKeyFile === "string") {
      try {
        out.inferenceApiKeyFile = normalizeInferenceApiKeyFile(parsed.inferenceApiKeyFile);
      } catch {}
    }
    if (typeof parsed.quotaFailover === "boolean") {
      out.quotaFailover = parsed.quotaFailover;
    }
    if (typeof parsed.quotaFailoverCooldownMs === "number" && Number.isFinite(parsed.quotaFailoverCooldownMs)) {
      if (parsed.quotaFailoverCooldownMs >= 1000 && parsed.quotaFailoverCooldownMs <= 86_400_000) {
        out.quotaFailoverCooldownMs = Math.trunc(parsed.quotaFailoverCooldownMs);
      }
    }
    return out;
  } catch {
    return {};
  }
}

/** Atomically save non-secret configuration fields to config.json (never persists API key values). */
export function savePersistedConfig(cfg, configFile = CONFIG_FILE) {
  if (!configFile) return null;
  const mode = resolveEffectiveArtifactMode(cfg);
  const account = assertValidAccountName(String(cfg.account || "default").trim(), "account");
  const email = typeof cfg.email === "string" ? sanitizeText(cfg.email.trim(), 254) : "";
  const rawInferenceUrl = typeof cfg.inferenceUrl === "string" ? cfg.inferenceUrl.trim() : "";
  const inferenceUrl = rawInferenceUrl
    ? normalizeInferenceUrlForCompare(rawInferenceUrl, cfg.port, true)
    : "";
  const inferenceModel = typeof cfg.inferenceModel === "string" ? cfg.inferenceModel.trim() : "";
  if (inferenceModel) resolveInferenceModel("claude-sonnet-4-5", inferenceModel);
  const inferenceAuthHeader = normalizeInferenceAuthHeader(cfg.inferenceAuthHeader);
  const inferenceApiKeyEnv = normalizeInferenceApiKeyEnv(cfg.inferenceApiKeyEnv);
  const inferenceApiKeyFile = normalizeInferenceApiKeyFile(cfg.inferenceApiKeyFile);
  const quotaFailover = Boolean(cfg.quotaFailover);
  const rawCooldown = Number(cfg.quotaFailoverCooldownMs);
  const quotaFailoverCooldownMs =
    Number.isFinite(rawCooldown) && rawCooldown >= 1000 && rawCooldown <= 86_400_000
      ? Math.trunc(rawCooldown)
      : DEFAULT_QUOTA_FAILOVER_COOLDOWN_MS;

  const payload = {
    artifactMode: mode,
    account,
    email,
    inferenceUrl,
    inferenceModel,
    inferenceAuthHeader,
    inferenceApiKeyEnv,
    inferenceApiKeyFile,
    quotaFailover,
    quotaFailoverCooldownMs,
    updatedAt: new Date().toISOString(),
  };
  writeFileAtomic(configFile, JSON.stringify(payload, null, 2) + "\n", 0o600);
  return payload;
}

function parseStrictPort(rawValue, flagName = "--port") {
  const str = String(rawValue ?? "").trim();
  if (!/^\d+$/.test(str)) {
    throw new Error(`Invalid ${flagName} "${sanitizeText(str, 64)}". Expected integer 1..65535.`);
  }
  const n = Number(str);
  if (!Number.isInteger(n) || n < 1 || n > 65535) {
    throw new Error(`Invalid ${flagName} "${sanitizeText(str, 64)}". Expected integer 1..65535.`);
  }
  return n;
}

/** Parse CLI flags and environment defaults for personal-pin. */
export function parseArgs(argv, env = process.env) {
  const rawArgv = Array.isArray(argv) ? argv : [];
  let cmd = "";
  let flagStartIndex = 2;

  const firstArg = rawArgv[2] !== undefined ? String(rawArgv[2]) : "";
  if (firstArg === "--help" || firstArg === "-h") {
    cmd = "help";
    flagStartIndex = 3;
  } else if (firstArg && !firstArg.startsWith("-")) {
    cmd = firstArg;
    flagStartIndex = 3;
  }

  let modeArg = "";
  if ((cmd === "mode" || cmd === "modo") && rawArgv[3] && !String(rawArgv[3]).startsWith("-")) {
    modeArg = String(rawArgv[3]);
    flagStartIndex = 4;
  } else if (cmd && normalizeArtifactMode(cmd)) {
    modeArg = cmd;
    cmd = "set-mode";
  }

  const rawEnvAccount = typeof env.PERSONAL_PIN_ACCOUNT === "string" ? env.PERSONAL_PIN_ACCOUNT.trim() : "";
  const initialAccount = rawEnvAccount ? assertValidAccountName(rawEnvAccount, "PERSONAL_PIN_ACCOUNT") : "default";
  const initialPort =
    env.PERSONAL_PIN_PORT !== undefined && String(env.PERSONAL_PIN_PORT).trim() !== ""
      ? parseStrictPort(env.PERSONAL_PIN_PORT, "PERSONAL_PIN_PORT")
      : 43118;

  const disabledUpstream = env.PERSONAL_PIN_UPSTREAM_PROXY === "0" || env.PERSONAL_PIN_LLMTRIM === "0";
  const rawEnvUpstreamPort =
    env.PERSONAL_PIN_UPSTREAM_PROXY_PORT ?? env.UPSTREAM_PROXY_PORT ?? env.LLMTRIM_PORT;

  const args = {
    cmd,
    modeArg,
    json: false,
    account: initialAccount,
    accountExplicit: Boolean(rawEnvAccount),
    email: typeof env.PERSONAL_PIN_EMAIL === "string" ? sanitizeText(env.PERSONAL_PIN_EMAIL.trim(), 254) : "",
    emailExplicit: env.PERSONAL_PIN_EMAIL !== undefined,
    port: initialPort,
    pinArtifacts: true,
    artifactReadFallback: true,
    artifactMode: "all-to-one",
    artifactModeExplicit: false,
    pinRc: env.PERSONAL_PIN_RC !== "0",
    upstreamDirect: env.PERSONAL_PIN_UPSTREAM_DIRECT !== "0",
    upstreamProxyPort: resolveUpstreamProxyPort(rawEnvUpstreamPort, disabledUpstream),
    inferenceUrl: typeof env.PERSONAL_PIN_INFERENCE_URL === "string" ? env.PERSONAL_PIN_INFERENCE_URL.trim() : "",
    inferenceUrlExplicit: env.PERSONAL_PIN_INFERENCE_URL !== undefined,
    inferenceModel: typeof env.PERSONAL_PIN_INFERENCE_MODEL === "string" ? env.PERSONAL_PIN_INFERENCE_MODEL.trim() : "",
    inferenceModelExplicit: env.PERSONAL_PIN_INFERENCE_MODEL !== undefined,
    inferenceAuthHeader: normalizeInferenceAuthHeader(env.PERSONAL_PIN_INFERENCE_AUTH_HEADER),
    inferenceAuthHeaderExplicit: env.PERSONAL_PIN_INFERENCE_AUTH_HEADER !== undefined,
    inferenceApiKeyEnv: normalizeInferenceApiKeyEnv(env.PERSONAL_PIN_INFERENCE_API_KEY_ENV),
    inferenceApiKeyEnvExplicit: env.PERSONAL_PIN_INFERENCE_API_KEY_ENV !== undefined,
    inferenceApiKeyFile: normalizeInferenceApiKeyFile(env.PERSONAL_PIN_INFERENCE_API_KEY_FILE),
    inferenceApiKeyFileExplicit: env.PERSONAL_PIN_INFERENCE_API_KEY_FILE !== undefined,
    allowPrivateInference: env.PERSONAL_PIN_ALLOW_PRIVATE_INFERENCE === "1",
    quotaFailover: env.PERSONAL_PIN_QUOTA_FAILOVER === "1",
    quotaFailoverExplicit: env.PERSONAL_PIN_QUOTA_FAILOVER !== undefined,
    quotaFailoverCooldownMs: (() => {
      const raw = env.PERSONAL_PIN_QUOTA_FAILOVER_COOLDOWN_MS;
      if (raw === undefined || String(raw).trim() === "") return DEFAULT_QUOTA_FAILOVER_COOLDOWN_MS;
      const parsed = Number(String(raw).trim());
      if (!Number.isFinite(parsed) || parsed < 1000 || parsed > 86_400_000) {
        throw new Error(
          `Invalid PERSONAL_PIN_QUOTA_FAILOVER_COOLDOWN_MS "${sanitizeText(raw, 64)}". Expected integer 1000..86400000.`,
        );
      }
      return Math.trunc(parsed);
    })(),
    harnessAccounts: (() => {
      try {
        return parseHarnessConnections(env.PERSONAL_PIN_HARNESS_ACCOUNTS);
      } catch (err) {
        throw new Error(err?.message || "Invalid PERSONAL_PIN_HARNESS_ACCOUNTS.");
      }
    })(),
    harnessFilter: "",
    configPath: typeof env.PERSONAL_PIN_CONFIG === "string" ? env.PERSONAL_PIN_CONFIG.trim() : "",
    syncAccountsRoot: "",
    syncDryRun: false,
    modelsSync: false,
    modelsClear: false,
    modelsReplace: false,
    modelsList: "",
    modelsBehavesAs: "claude-sonnet-4-6",
    modelsFilter: "",
    modelsLimit: 25,
    modelsSettingsPath: "",
    setupMode: "",
    setupRc: "",
    setupYes: false,
  };

  let explicitPinArtifacts = env.PERSONAL_PIN_ARTIFACTS !== undefined ? env.PERSONAL_PIN_ARTIFACTS !== "0" : null;
  let explicitFallback =
    env.PERSONAL_PIN_ARTIFACT_READ_FALLBACK !== undefined ? env.PERSONAL_PIN_ARTIFACT_READ_FALLBACK !== "0" : null;
  let explicitModeRaw = env.PERSONAL_PIN_ARTIFACT_MODE !== undefined ? String(env.PERSONAL_PIN_ARTIFACT_MODE) : null;

  const requireFlagValue = (flag, idx) => {
    if (idx + 1 >= rawArgv.length) {
      throw new Error(`Missing value for ${flag}`);
    }
    return String(rawArgv[idx + 1]);
  };

  for (let i = flagStartIndex; i < rawArgv.length; i += 1) {
    const a = String(rawArgv[i]);
    if (a === "--help" || a === "-h") {
      args.cmd = "help";
    } else if (a === "--json") {
      args.json = true;
    } else if (a === "--account") {
      args.account = assertValidAccountName(requireFlagValue(a, i).trim(), "--account");
      i += 1;
      args.accountExplicit = true;
    } else if (a === "--email") {
      args.email = sanitizeText(requireFlagValue(a, i).trim(), 254);
      i += 1;
      args.emailExplicit = true;
    } else if (a === "--port") {
      args.port = parseStrictPort(requireFlagValue(a, i), "--port");
      i += 1;
    } else if (a === "--pin-artifacts") {
      explicitPinArtifacts = requireFlagValue(a, i) !== "0";
      i += 1;
    } else if (a === "--artifact-read-fallback") {
      explicitFallback = requireFlagValue(a, i) !== "0";
      i += 1;
    } else if (a === "--artifact-mode") {
      explicitModeRaw = requireFlagValue(a, i);
      i += 1;
    } else if (a === "--pin-rc") {
      args.pinRc = requireFlagValue(a, i) !== "0";
      i += 1;
    } else if (a === "--upstream-direct") {
      args.upstreamDirect = requireFlagValue(a, i) !== "0";
      i += 1;
    } else if (a === "--upstream-proxy-port" || a === "--llmtrim-port") {
      args.upstreamProxyPort = resolveUpstreamProxyPort(requireFlagValue(a, i), false);
      i += 1;
    } else if (a === "--inference-url") {
      args.inferenceUrl = requireFlagValue(a, i).trim();
      args.inferenceUrlExplicit = true;
      i += 1;
    } else if (a === "--inference-model") {
      args.inferenceModel = requireFlagValue(a, i).trim();
      args.inferenceModelExplicit = true;
      i += 1;
    } else if (a === "--inference-auth-header") {
      args.inferenceAuthHeader = normalizeInferenceAuthHeader(requireFlagValue(a, i));
      args.inferenceAuthHeaderExplicit = true;
      i += 1;
    } else if (a === "--inference-api-key-env") {
      args.inferenceApiKeyEnv = normalizeInferenceApiKeyEnv(requireFlagValue(a, i));
      args.inferenceApiKeyEnvExplicit = true;
      i += 1;
    } else if (a === "--inference-api-key-file") {
      args.inferenceApiKeyFile = normalizeInferenceApiKeyFile(requireFlagValue(a, i));
      args.inferenceApiKeyFileExplicit = true;
      i += 1;
    } else if (a === "--quota-failover") {
      const next = rawArgv[i + 1] !== undefined ? String(rawArgv[i + 1]) : "";
      if (next === "0" || next === "1") {
        args.quotaFailover = next === "1";
        i += 1;
      } else {
        args.quotaFailover = true;
      }
      args.quotaFailoverExplicit = true;
    } else if (a === "--no-quota-failover") {
      args.quotaFailover = false;
      args.quotaFailoverExplicit = true;
    } else if (a === "--quota-failover-cooldown-ms") {
      const rawCooldown = requireFlagValue(a, i).trim();
      i += 1;
      if (!/^\d+$/.test(rawCooldown)) {
        throw new Error(`Invalid --quota-failover-cooldown-ms "${sanitizeText(rawCooldown, 64)}". Expected integer 1000..86400000.`);
      }
      const parsedCooldown = Number(rawCooldown);
      if (!Number.isInteger(parsedCooldown) || parsedCooldown < 1000 || parsedCooldown > 86_400_000) {
        throw new Error(`Invalid --quota-failover-cooldown-ms "${sanitizeText(rawCooldown, 64)}". Expected integer 1000..86400000.`);
      }
      args.quotaFailoverCooldownMs = parsedCooldown;
    } else if (a === "--harness-accounts") {
      const extra = parseHarnessConnections(requireFlagValue(a, i));
      i += 1;
      const seen = new Set(args.harnessAccounts.map((c) => `${c.harness}\0${c.account}`));
      for (const spec of extra) {
        const key = `${spec.harness}\0${spec.account}`;
        if (seen.has(key)) continue;
        seen.add(key);
        args.harnessAccounts.push(spec);
      }
    } else if (a === "--harness") {
      const rawHarness = requireFlagValue(a, i).trim();
      i += 1;
      if (!normalizeHarnessId(rawHarness)) {
        throw new Error(`Invalid --harness "${sanitizeText(rawHarness, 64)}". Valid harnesses: ${HARNESS_IDS.join(", ")}.`);
      }
      args.harnessFilter = normalizeHarnessId(rawHarness);
    } else if (a === "--config") {
      const rawConfigPath = requireFlagValue(a, i).trim();
      i += 1;
      if (!rawConfigPath || /[\x00-\x1f\x7f]/.test(rawConfigPath) || rawConfigPath.startsWith("-")) {
        throw new Error("Invalid --config path: value must be a non-empty YAML file path.");
      }
      args.configPath = rawConfigPath;
    } else if (a === "--accounts-root") {
      const rawRoot = requireFlagValue(a, i).trim();
      i += 1;
      if (!rawRoot || /[\x00-\x1f\x7f]/.test(rawRoot) || rawRoot.startsWith("-")) {
        throw new Error("Invalid --accounts-root path: value must be a non-empty directory path.");
      }
      args.syncAccountsRoot = rawRoot;
    } else if (a === "--dry-run") {
      args.syncDryRun = true;
    } else if (a === "--sync") {
      args.modelsSync = true;
    } else if (a === "--clear") {
      args.modelsClear = true;
    } else if (a === "--replace") {
      args.modelsReplace = true;
    } else if (a === "--models") {
      args.modelsList = requireFlagValue(a, i).trim();
      i += 1;
    } else if (a === "--behaves-as") {
      const val = requireFlagValue(a, i).trim();
      if (!val || /[\x00-\x1f\x7f]/.test(val)) {
        throw new Error("Invalid --behaves-as model name.");
      }
      args.modelsBehavesAs = val;
      i += 1;
    } else if (a === "--filter") {
      args.modelsFilter = requireFlagValue(a, i).trim();
      i += 1;
    } else if (a === "--limit") {
      const rawLimit = requireFlagValue(a, i).trim();
      if (!/^\d+$/.test(rawLimit)) {
        throw new Error(`Invalid --limit "${sanitizeText(rawLimit, 32)}". Expected positive integer.`);
      }
      const parsedLimit = Number(rawLimit);
      if (!Number.isInteger(parsedLimit) || parsedLimit < 1) {
        throw new Error(`Invalid --limit "${sanitizeText(rawLimit, 32)}". Expected positive integer.`);
      }
      args.modelsLimit = Math.min(100, parsedLimit);
      i += 1;
    } else if (a === "--settings") {
      args.modelsSettingsPath = normalizeInferenceApiKeyFile(requireFlagValue(a, i));
      if (!args.modelsSettingsPath) {
        throw new Error("Invalid --settings path: value must be non-empty.");
      }
      i += 1;
    } else if (a === "--shell" || a === "--system" || a === "--print") {
      const mode = a.slice(2);
      if (args.setupMode && args.setupMode !== mode) {
        throw new Error("Flags --shell, --system, and --print are mutually exclusive.");
      }
      args.setupMode = mode;
    } else if (a === "--rc") {
      const rawRc = requireFlagValue(a, i);
      i += 1;
      const trimmedRc = rawRc.trim();
      if (!trimmedRc || /[\x00-\x1f\x7f]/.test(rawRc) || trimmedRc.startsWith("-")) {
        throw new Error("Invalid --rc path: value must be a non-empty file path inside $HOME.");
      }
      args.setupRc = trimmedRc;
    } else if (a === "--yes" || a === "-y") {
      args.setupYes = true;
    } else if (a.startsWith("-")) {
      throw new Error(`Unknown flag: ${sanitizeText(a, 64)}`);
    } else {
      throw new Error(`Unexpected positional argument: ${sanitizeText(a, 64)}`);
    }
  }

  if (explicitModeRaw !== null) {
    const normalized = normalizeArtifactMode(explicitModeRaw);
    if (!normalized) {
      throw new Error(
        `Invalid artifact mode "${sanitizeText(explicitModeRaw, 64)}". Valid modes: ${ARTIFACT_MODES.join(", ")}`,
      );
    }
    args.artifactMode = normalized;
    args.artifactModeExplicit = true;
  } else if (explicitPinArtifacts === false) {
    args.artifactMode = "off";
    args.artifactModeExplicit = true;
  } else if (explicitFallback === false) {
    args.artifactMode = "one-to-one";
    args.artifactModeExplicit = true;
  }

  args.pinArtifacts = isArtifactPinningEnabledForMode(args.artifactMode);
  args.artifactReadFallback = isReadFallbackMode(args.artifactMode);
  if (args.inferenceUrl) {
    parseInferenceEndpoint(args.inferenceUrl, {
      proxyPort: args.port,
      allowPrivate: args.allowPrivateInference,
    });
  }
  if (args.inferenceModel) {
    resolveInferenceModel("claude-sonnet-4-5", args.inferenceModel);
  }
  if ((args.setupMode || args.setupRc || args.setupYes) && args.cmd !== "setup" && args.cmd !== "help") {
    throw new Error('Flags --shell, --system, --print, --rc, and --yes are only valid with "setup".');
  }
  const hasModelsFlag =
    args.modelsSync ||
    args.modelsClear ||
    args.modelsReplace ||
    args.modelsList !== "" ||
    args.modelsBehavesAs !== "claude-sonnet-4-6" ||
    args.modelsFilter !== "" ||
    args.modelsLimit !== 25 ||
    args.modelsSettingsPath !== "";
  if (hasModelsFlag && args.cmd !== "models" && args.cmd !== "help") {
    throw new Error(
      'Flags --sync, --clear, --replace, --models, --behaves-as, --filter, --limit, and --settings are only valid with "models".',
    );
  }
  if (args.modelsSync && args.modelsClear) {
    throw new Error("Flags --sync and --clear are mutually exclusive.");
  }
  if (args.modelsReplace && !args.modelsSync) {
    throw new Error("Flag --replace requires --sync.");
  }
  if (args.harnessFilter && args.cmd !== "accounts" && args.cmd !== "failover" && args.cmd !== "help") {
    throw new Error('Flag --harness is only valid with "accounts" or "failover".');
  }
  if ((args.syncAccountsRoot || args.syncDryRun) && args.cmd !== "sync-ai-harness" && args.cmd !== "help") {
    throw new Error('Flags --accounts-root and --dry-run are only valid with "sync-ai-harness".');
  }
  return args;
}

function resolveAccountSubpath(account, filename, accountsBaseDir = DEFAULT_ACCOUNTS_DIR) {
  assertValidAccountName(account, "account");
  if (account === "default") {
    return join(HOME, ".claude", filename);
  }
  const base = resolve(accountsBaseDir || DEFAULT_ACCOUNTS_DIR);
  const targetDir = resolve(base, account);
  if (!targetDir.startsWith(`${base}${sep}`)) {
    throw new Error(`Account path escaped base directory: ${sanitizeText(account, 64)}`);
  }
  return join(targetDir, filename);
}

/** Return the credential file path for a Claude account. */
export function credsPathForAccount(account, accountsBaseDir = DEFAULT_ACCOUNTS_DIR) {
  return resolveAccountSubpath(account, ".credentials.json", accountsBaseDir);
}

/** Return the sibling .claude.json path for a Claude account. */
export function claudeJsonPathForAccount(account, accountsBaseDir = DEFAULT_ACCOUNTS_DIR) {
  assertValidAccountName(account, "account");
  if (account === "default") {
    return join(HOME, ".claude.json");
  }
  return resolveAccountSubpath(account, ".claude.json", accountsBaseDir);
}

function isReadableFile(filePath) {
  try {
    const lst = lstatSync(filePath);
    if (lst.isSymbolicLink() || !lst.isFile()) return false;
    accessSync(filePath, fsConstants.R_OK);
    return true;
  } catch {
    return false;
  }
}

/** Read default Claude OAuth credentials from macOS Keychain when .credentials.json is absent. */
export function readMacOsKeychainCreds(serviceName = KEYCHAIN_SERVICE, spawnFn = spawnSync) {
  try {
    const res = spawnFn("security", ["find-generic-password", "-s", serviceName, "-w"], {
      encoding: "utf8",
      timeout: 3000,
    });
    if (res.error || res.status !== 0 || !res.stdout) return null;
    const rawStr = res.stdout.trim();
    if (!rawStr) return null;
    let parsed = null;
    try {
      parsed = JSON.parse(rawStr);
    } catch {
      if (rawStr.length % 2 === 0 && /^[0-9a-f]+$/i.test(rawStr)) {
        const decoded = Buffer.from(rawStr, "hex").toString("utf8");
        parsed = JSON.parse(decoded);
        if (parsed && typeof parsed === "object") {
          return { rawStr: decoded, parsed };
        }
      }
      return null;
    }
    if (!parsed || typeof parsed !== "object") return null;
    return { rawStr, parsed };
  } catch {
    return null;
  }
}

/** Update macOS Keychain OAuth credentials via `security -i` stdin so tokens never appear in argv. */
export function writeMacOsKeychainCreds(payloadObj, serviceName = KEYCHAIN_SERVICE, spawnFn = spawnSync) {
  try {
    let accountAttr = process.env.USER || "claude";
    const meta = spawnFn("security", ["find-generic-password", "-s", serviceName], {
      encoding: "utf8",
      timeout: 3000,
    });
    if (meta.status === 0 && meta.stdout) {
      const match = meta.stdout.match(/"acct"<blob>="([^"]+)"/);
      if (match?.[1]) accountAttr = match[1];
    }
    if (
      typeof accountAttr !== "string" ||
      typeof serviceName !== "string" ||
      !accountAttr ||
      !serviceName ||
      /[\x00-\x1f\x7f"\\]/.test(accountAttr) ||
      /[\x00-\x1f\x7f"\\]/.test(serviceName)
    ) {
      return false;
    }
    // Encode as printable single-line ASCII JSON so `security find-generic-password -w` always prints raw JSON.
    const serialized = JSON.stringify(payloadObj).replace(
      /[\u007f-\uffff]/g,
      (ch) => `\\u${ch.charCodeAt(0).toString(16).padStart(4, "0")}`,
    );
    const hexSecret = Buffer.from(serialized, "utf8").toString("hex");
    const cmdLine = `add-generic-password -U -a "${accountAttr}" -s "${serviceName}" -X ${hexSecret}\n`;
    const upd = spawnFn("security", ["-i"], {
      encoding: "utf8",
      timeout: 3000,
      input: cmdLine,
    });
    return !upd.error && upd.status === 0;
  } catch {
    return false;
  }
}

/**
 * Discover logged-in Claude accounts ("default" plus real directories under accountsBaseDir).
 * Symlinks and invalid account names are intentionally skipped via lstatSync + ACCOUNT_NAME_RE.
 */
export function discoverClaudeAccounts(
  accountsBaseDir = DEFAULT_ACCOUNTS_DIR,
  excludeAccount = "",
  defaultCredsPath = credsPathForAccount("default"),
  opts = {},
) {
  const accounts = [];
  const platform = opts.platform || process.platform;
  const readKeychainFn = opts.readKeychainFn || readMacOsKeychainCreds;
  if (excludeAccount !== "default") {
    if (isReadableFile(defaultCredsPath)) {
      accounts.push("default");
    } else if (platform === "darwin" && readKeychainFn()) {
      accounts.push("default");
    }
  }
  const baseDir = accountsBaseDir || DEFAULT_ACCOUNTS_DIR;
  try {
    const baseSt = lstatSync(baseDir);
    if (baseSt.isSymbolicLink() || !baseSt.isDirectory()) return accounts;
    const entries = readdirSync(baseDir).sort();
    for (const name of entries) {
      if (!name || name === excludeAccount || name === "default") continue;
      if (!isValidAccountName(name)) continue;
      const entryPath = join(baseDir, name);
      let st;
      try {
        st = lstatSync(entryPath);
      } catch {
        continue;
      }
      if (st.isSymbolicLink() || !st.isDirectory()) continue;
      if (isReadableFile(join(entryPath, ".credentials.json"))) {
        accounts.push(name);
      }
    }
  } catch {}
  return accounts;
}

/** Append a single sanitized non-secret line to the bounded daemon log with size rotation. */
export function appendLog(msg, logFile = LOG_FILE) {
  try {
    assertNotSymlink(dirname(logFile), "log directory");
    assertNotSymlink(logFile, "log file");
    mkdirSync(dirname(logFile), { recursive: true, mode: 0o700 });
    try {
      const st = statSync(logFile);
      if (st.size >= MAX_LOG_BYTES) {
        try {
          renameSync(logFile, `${logFile}.1`);
        } catch {
          try {
            truncateSync(logFile, 0);
          } catch {}
        }
      }
    } catch {}
    const safeMsg = sanitizeText(msg, 1000);
    appendFileSync(logFile, `[${new Date().toISOString()}] ${safeMsg}\n`, { mode: 0o600 });
  } catch {}
}

export const LINUX_CA_ANCHOR_PATHS = [
  "/usr/local/share/ca-certificates/personal-pin.crt",
  "/etc/ca-certificates/trust-source/anchors/personal-pin.crt",
  "/etc/pki/ca-trust/source/anchors/personal-pin.crt",
];

function extractCertFingerprints(pemText) {
  const text = String(pemText || "");
  const blocks = text.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g);
  const items = blocks && blocks.length > 0 ? blocks : [text];
  const fingerprints = new Set();
  for (const item of items) {
    const trimmed = item.trim();
    if (!trimmed) continue;
    try {
      const x509 = new X509Certificate(trimmed);
      fingerprints.add(`x509:${x509.fingerprint256}`);
      continue;
    } catch {}
    const normalized = trimmed.replace(/\r\n/g, "\n").replace(/[ \t]+$/gm, "").trim();
    if (normalized) {
      fingerprints.add(`pem:${createHash("sha256").update(normalized).digest("hex")}`);
    }
  }
  return fingerprints;
}

/** Check whether NODE_EXTRA_CA_CERTS or SSL_CERT_FILE trusts the given CA PEM file. */
export function isCaTrustedInEnv(caCertPath, env = process.env) {
  if (!caCertPath || !existsSync(caCertPath)) return false;
  let targetPem = "";
  try {
    assertNotSymlink(caCertPath, "CA certificate");
    targetPem = readFileSync(caCertPath, "utf8").trim();
  } catch {
    return false;
  }
  if (!targetPem) return false;
  const targetFps = extractCertFingerprints(targetPem);
  for (const envVar of ["NODE_EXTRA_CA_CERTS", "SSL_CERT_FILE"]) {
    const candidate = env[envVar];
    if (!candidate) continue;
    try {
      if (realpathSync(candidate) === realpathSync(caCertPath)) return true;
      const contents = readFileSync(candidate, "utf8");
      if (contents.includes(targetPem)) return true;
      const candidateFps = extractCertFingerprints(contents);
      for (const fp of targetFps) {
        if (candidateFps.has(fp)) return true;
      }
    } catch {}
  }
  return false;
}

/** Check whether the OS trust store trusts the given CA certificate. */
export function isCaTrustedInOs(caCertPath, opts = {}) {
  if (!caCertPath || !existsSync(caCertPath)) return false;
  const platform = opts.platform || process.platform;
  const spawnFn = opts.spawnFn || spawnSync;
  const anchorPaths = Array.isArray(opts.anchorPaths) ? opts.anchorPaths : LINUX_CA_ANCHOR_PATHS;

  let caRaw = "";
  try {
    assertNotSymlink(caCertPath, "CA certificate");
    caRaw = readFileSync(caCertPath, "utf8");
  } catch {
    return false;
  }
  if (!caRaw.trim()) return false;

  if (platform === "darwin") {
    try {
      const res = spawnFn("security", ["verify-cert", "-c", caCertPath], {
        encoding: "utf8",
        timeout: 3000,
      });
      return !res.error && res.status === 0;
    } catch {
      return false;
    }
  }

  if (platform === "linux") {
    const targetFps = extractCertFingerprints(caRaw);
    if (targetFps.size === 0) return false;
    for (const anchorPath of anchorPaths) {
      if (!anchorPath) continue;
      try {
        const st = statSync(anchorPath);
        if (!st.isFile() || st.size <= 0 || st.size > 1024 * 1024) continue;
        const anchorFps = extractCertFingerprints(readFileSync(anchorPath, "utf8"));
        for (const fp of targetFps) {
          if (anchorFps.has(fp)) return true;
        }
      } catch {}
    }
    return false;
  }

  return false;
}

/** Merge the caller process's env CA trust state into a daemon health snapshot. */
export function mergeCallerCaTrust(health, env = process.env) {
  if (!health || typeof health !== "object" || health.ok === false) return health;
  const callerEnvTrusted = health.caCertPath ? isCaTrustedInEnv(health.caCertPath, env) : false;
  const caTrustedInEnv = Boolean(health.caTrustedInEnv || callerEnvTrusted);
  const caTrustedInOs = Boolean(health.caTrustedInOs);
  const caTrusted = Boolean(caTrustedInEnv || caTrustedInOs || health.caTrusted);
  return {
    ...health,
    caTrusted,
    caTrustedInEnv,
    caTrustedInOs,
  };
}

function runOpenssl(args, errPrefix) {
  const res = spawnSync("openssl", args, { encoding: "utf8" });
  if (res.error) {
    throw new Error(`${errPrefix}: failed to run openssl (${res.error.message})`);
  }
  if (res.status !== 0) {
    throw new Error(`${errPrefix}: ${sanitizeText(res.stderr || `exit ${res.status}`, 300)}`);
  }
}

/**
 * Resolve the CA cert/key pair: reuse an explicit custom CA when configured,
 * or generate a standalone local EC CA inside certDir with 0700/0600 permissions.
 */
export function ensureLocalCa(
  certDir = CERT_DIR,
  preferredCertPath = UPSTREAM_CA_CERT,
  preferredKeyPath = UPSTREAM_CA_KEY,
) {
  if (preferredCertPath && preferredKeyPath && existsSync(preferredCertPath) && existsSync(preferredKeyPath)) {
    assertNotSymlink(preferredCertPath, "custom CA cert");
    assertNotSymlink(preferredKeyPath, "custom CA key");
    return { caCertPath: preferredCertPath, caKeyPath: preferredKeyPath, source: "custom" };
  }
  assertNotSymlink(certDir, "certDir");
  mkdirSync(certDir, { recursive: true, mode: 0o700 });
  chmodSync(certDir, 0o700);

  const standaloneCert = join(certDir, "ca.pem");
  const standaloneKey = join(certDir, "ca.key");
  if (existsSync(standaloneCert) || existsSync(standaloneKey)) {
    assertNotSymlink(standaloneCert, "CA cert");
    assertNotSymlink(standaloneKey, "CA key");
    if (existsSync(standaloneCert) && existsSync(standaloneKey)) {
      chmodSync(standaloneKey, 0o600);
      chmodSync(standaloneCert, 0o644);
      return { caCertPath: standaloneCert, caKeyPath: standaloneKey, source: "standalone" };
    }
  }

  const suffix = `${process.pid}.${randomBytes(8).toString("hex")}`;
  const tmpKey = join(certDir, `ca.key.${suffix}.tmp`);
  const tmpCert = join(certDir, `ca.pem.${suffix}.tmp`);
  try {
    writeFileSync(tmpKey, "", { mode: 0o600, flag: "wx" });
    chmodSync(tmpKey, 0o600);
    runOpenssl(
      [
        "req",
        "-x509",
        "-new",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:prime256v1",
        "-nodes",
        "-keyout",
        tmpKey,
        "-out",
        tmpCert,
        "-days",
        "3650",
        "-subj",
        "/CN=personal-pin-local-ca",
      ],
      "openssl ca req failed",
    );
    chmodSync(tmpKey, 0o600);
    chmodSync(tmpCert, 0o644);
    renameSync(tmpKey, standaloneKey);
    renameSync(tmpCert, standaloneCert);
    chmodSync(standaloneKey, 0o600);
  } finally {
    for (const f of [tmpKey, tmpCert]) {
      try {
        if (existsSync(f)) unlinkSync(f);
      } catch {}
    }
  }
  return { caCertPath: standaloneCert, caKeyPath: standaloneKey, source: "standalone" };
}

/** Generate or load the leaf TLS cert/key for a strictly validated intercepted upstream host. */
export function ensureLeafCertForHost(
  host,
  certDir = CERT_DIR,
  caCertPath = UPSTREAM_CA_CERT,
  caKeyPath = UPSTREAM_CA_KEY,
) {
  if (typeof host !== "string" || !HOST_CERT_RE.test(host) || host.includes("..") || host.length > 253) {
    throw new Error(`Invalid TLS leaf certificate host: "${sanitizeText(host, 80)}"`);
  }
  assertNotSymlink(certDir, "certDir");
  mkdirSync(certDir, { recursive: true, mode: 0o700 });
  chmodSync(certDir, 0o700);

  assertNotSymlink(caCertPath, "CA cert");
  assertNotSymlink(caKeyPath, "CA key");

  const safe = host.toLowerCase();
  const leafKey = join(certDir, `${safe}.key`);
  const leafCert = join(certDir, `${safe}.pem`);
  const caHashPath = join(certDir, `${safe}.ca.sha256`);

  assertNotSymlink(leafKey, "leaf key");
  assertNotSymlink(leafCert, "leaf cert");
  assertNotSymlink(caHashPath, "CA hash file");

  const caHash = existsSync(caCertPath) ? createHash("sha256").update(readFileSync(caCertPath)).digest("hex") : "";
  if (existsSync(leafKey) && existsSync(leafCert)) {
    if (!existsSync(caHashPath) || readFileSync(caHashPath, "utf8").trim() === caHash) {
      chmodSync(leafKey, 0o600);
      return { key: readFileSync(leafKey), cert: readFileSync(leafCert) };
    }
  }

  const suffix = `${process.pid}.${randomBytes(8).toString("hex")}`;
  const tmpKey = join(certDir, `${safe}.${suffix}.key.tmp`);
  const tmpCert = join(certDir, `${safe}.${suffix}.pem.tmp`);
  const csrPath = join(certDir, `${safe}.${suffix}.csr`);
  const extPath = join(certDir, `${safe}.${suffix}.ext`);
  const srlPath = join(certDir, `${safe}.${suffix}.srl`);

  try {
    writeFileSync(tmpKey, "", { mode: 0o600, flag: "wx" });
    chmodSync(tmpKey, 0o600);
    writeFileSync(
      extPath,
      [
        "authorityKeyIdentifier=keyid,issuer",
        "basicConstraints=CA:FALSE",
        "keyUsage = digitalSignature, keyEncipherment",
        "extendedKeyUsage = serverAuth",
        `subjectAltName = DNS:${safe}`,
      ].join("\n") + "\n",
      { mode: 0o600, flag: "wx" },
    );
    runOpenssl(
      [
        "req",
        "-new",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:prime256v1",
        "-nodes",
        "-keyout",
        tmpKey,
        "-out",
        csrPath,
        "-subj",
        `/CN=${safe}`,
      ],
      "openssl req failed",
    );
    runOpenssl(
      [
        "x509",
        "-req",
        "-in",
        csrPath,
        "-CA",
        caCertPath,
        "-CAkey",
        caKeyPath,
        "-CAserial",
        srlPath,
        "-CAcreateserial",
        "-out",
        tmpCert,
        "-days",
        "3650",
        "-sha256",
        "-extfile",
        extPath,
      ],
      "openssl x509 failed",
    );
    chmodSync(tmpKey, 0o600);
    chmodSync(tmpCert, 0o644);
    renameSync(tmpKey, leafKey);
    renameSync(tmpCert, leafCert);
    chmodSync(leafKey, 0o600);
    if (caHash) {
      writeFileAtomic(caHashPath, `${caHash}\n`, 0o600);
    }
  } finally {
    for (const f of [tmpKey, tmpCert, csrPath, extPath, srlPath]) {
      try {
        if (existsSync(f)) unlinkSync(f);
      } catch {}
    }
  }
  return { key: readFileSync(leafKey), cert: readFileSync(leafCert) };
}

function refreshOAuthDirect(refreshToken) {
  return new Promise((resolve, reject) => {
    const payload = JSON.stringify({
      grant_type: "refresh_token",
      refresh_token: refreshToken,
      client_id: OAUTH_CLIENT_ID,
    });
    const req = https.request(
      {
        hostname: "platform.claude.com",
        port: 443,
        path: "/v1/oauth/token",
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json",
          "User-Agent": "claude-cli/2.1.337 (external, cli)",
          "Content-Length": Buffer.byteLength(payload),
        },
        timeout: 15_000,
      },
      (res) => {
        const chunks = [];
        let total = 0;
        let settled = false;
        const fail = (err) => {
          if (settled) return;
          settled = true;
          res.destroy();
          reject(err);
        };
        res.on("data", (c) => {
          total += c.length;
          if (total > MAX_OAUTH_RESP_BYTES) {
            fail(new Error("OAuth refresh response exceeded size limit"));
            return;
          }
          chunks.push(c);
        });
        res.on("error", fail);
        res.on("end", () => {
          if (settled) return;
          settled = true;
          try {
            if (res.statusCode < 200 || res.statusCode >= 300) {
              reject(new Error(`OAuth refresh HTTP ${res.statusCode}`));
              return;
            }
            const text = Buffer.concat(chunks).toString("utf8");
            resolve(JSON.parse(text));
          } catch (err) {
            reject(err);
          }
        });
      },
    );
    req.on("error", reject);
    req.on("timeout", () => req.destroy(new Error("OAuth refresh timeout")));
    req.end(payload);
  });
}

function statKeyFromStat(st) {
  return `${st.ino}:${st.mtimeMs}:${st.ctimeMs}:${st.size}`;
}

function safeStatKey(filePath) {
  try {
    const lst = lstatSync(filePath);
    if (lst.isSymbolicLink() || !lst.isFile()) return "missing";
    return statKeyFromStat(lst);
  } catch {
    return "missing";
  }
}

/**
 * Create a disk-aware, single-flight OAuth + org UUID store with 401 recovery
 * and optional macOS Keychain fallback for the default account.
 */
export function createAuthStore(opts = {}) {
  const refreshOAuthFn = opts.refreshOAuthFn || refreshOAuthDirect;
  const getStats = () => (typeof opts.stats === "function" ? opts.stats() : opts.stats || null);
  const logFn = opts.logFn || ((msg) => appendLog(msg));
  const refreshMarginMs = opts.refreshMarginMs ?? REFRESH_MARGIN_MS;
  const minValidAfterReloadMs = opts.minValidAfterReloadMs ?? MIN_VALID_AFTER_RELOAD_MS;
  const nowFn = opts.nowFn || Date.now;
  const platform = opts.platform || process.platform;
  const readKeychainFn = opts.readKeychainFn || readMacOsKeychainCreds;
  const writeKeychainFn = opts.writeKeychainFn || writeMacOsKeychainCreds;

  const cache = {
    account: "",
    statKey: "",
    mtimeMs: 0,
    size: 0,
    accessToken: "",
    organizationUuid: "",
    expiresAt: 0,
    refreshAttempt: null,
  };

  function resolveCredsPath(account) {
    if (typeof opts.credsPath === "function") return opts.credsPath(account);
    if (typeof opts.credsPath === "string" && opts.credsPath) return opts.credsPath;
    return credsPathForAccount(account);
  }

  function resolveClaudeJsonPath(account, credsPath) {
    if (typeof opts.claudeJsonPath === "function") return opts.claudeJsonPath(account);
    if (typeof opts.claudeJsonPath === "string" && opts.claudeJsonPath) return opts.claudeJsonPath;
    const sibling = join(dirname(credsPath), ".claude.json");
    if (existsSync(sibling)) return sibling;
    return claudeJsonPathForAccount(account);
  }

  function clearCache() {
    cache.account = "";
    cache.statKey = "";
    cache.mtimeMs = 0;
    cache.size = 0;
    cache.accessToken = "";
    cache.organizationUuid = "";
    cache.expiresAt = 0;
  }

  function adoptDisk(account, disk) {
    cache.account = account;
    cache.statKey = disk.statKey;
    cache.mtimeMs = disk.mtimeMs;
    cache.size = disk.size;
    cache.accessToken = disk.accessToken;
    cache.organizationUuid = disk.organizationUuid || "";
    cache.expiresAt = disk.expiresAt;
  }

  function toPublicAuth(diskOrCache) {
    return {
      accessToken: diskOrCache.accessToken,
      organizationUuid: diskOrCache.organizationUuid || "",
      expiresAt: diskOrCache.expiresAt,
    };
  }

  function readOrgFromClaudeJson(account, credsPath) {
    const cjPath = resolveClaudeJsonPath(account, credsPath);
    try {
      const lst = lstatSync(cjPath);
      if (lst.isSymbolicLink() || !lst.isFile()) return "";
      const cj = JSON.parse(readFileSync(cjPath, "utf8"));
      return typeof cj?.oauthAccount?.organizationUuid === "string" ? cj.oauthAccount.organizationUuid : "";
    } catch {
      return "";
    }
  }

  function parseOAuthRecord(account, cPath, raw, st, fromKeychain = false, keychainRawStr = "") {
    const wrapped = Boolean(raw && typeof raw === "object" && "claudeAiOauth" in raw);
    const oauth = wrapped ? raw.claudeAiOauth : raw;
    if (!oauth || typeof oauth !== "object") return null;

    let organizationUuid = "";
    if (typeof oauth.organizationUuid === "string" && oauth.organizationUuid) {
      organizationUuid = oauth.organizationUuid;
    } else if (typeof raw.organizationUuid === "string" && raw.organizationUuid) {
      organizationUuid = raw.organizationUuid;
    } else {
      organizationUuid = readOrgFromClaudeJson(account, cPath);
    }

    const cjPath = resolveClaudeJsonPath(account, cPath);
    const cjStat = safeStatKey(cjPath);
    const baseStatKey = fromKeychain
      ? `keychain:${createHash("sha256").update(keychainRawStr).digest("hex")}`
      : statKeyFromStat(st);

    const safeCredString = (v) => (typeof v === "string" && !/[\x00-\x1f\x7f]/.test(v) ? v : "");
    return {
      credsPath: cPath,
      statKey: `${baseStatKey}|${cjStat}`,
      mtimeMs: st ? st.mtimeMs : 0,
      size: st ? st.size : keychainRawStr.length,
      accessToken: safeCredString(oauth.accessToken),
      refreshToken: safeCredString(oauth.refreshToken),
      expiresAt: Number(oauth.expiresAt || 0),
      organizationUuid: safeCredString(organizationUuid),
      wrapped,
      raw,
      fromKeychain,
    };
  }

  function readDiskAuth(account) {
    const cPath = resolveCredsPath(account);
    try {
      const st = lstatSync(cPath);
      if (st.isSymbolicLink() || !st.isFile()) {
        return null;
      }
      const raw = JSON.parse(readFileSync(cPath, "utf8"));
      return parseOAuthRecord(account, cPath, raw, st, false);
    } catch (err) {
      if (err?.code === "ENOENT" && account === "default" && platform === "darwin") {
        const kc = readKeychainFn();
        if (kc) {
          return parseOAuthRecord(account, cPath, kc.parsed, null, true, kc.rawStr);
        }
      }
      return null;
    }
  }

  async function runSingleFlightRefresh(account, diskBefore) {
    if (cache.refreshAttempt && cache.refreshAttempt.token === diskBefore.accessToken) {
      return await cache.refreshAttempt.promise;
    }
    if (cache.refreshAttempt) {
      await cache.refreshAttempt.promise;
      const diskAfterOther = readDiskAuth(account);
      if (
        diskAfterOther &&
        diskAfterOther.accessToken &&
        diskAfterOther.accessToken !== diskBefore.accessToken &&
        nowFn() < diskAfterOther.expiresAt - minValidAfterReloadMs
      ) {
        adoptDisk(account, diskAfterOther);
        return { ok: true, auth: toPublicAuth(diskAfterOther) };
      }
    }

    const cPath = diskBefore.credsPath;
    const attemptPromise = (async () => {
      try {
        const refreshed = await refreshOAuthFn(diskBefore.refreshToken);
        if (!refreshed || typeof refreshed.access_token !== "string" || !refreshed.access_token) {
          throw new Error("OAuth refresh response missing access_token");
        }
        let expiresInSec = 28800;
        if (refreshed.expires_in !== undefined && refreshed.expires_in !== null && refreshed.expires_in !== "") {
          const parsedExp = Number(refreshed.expires_in);
          if (!Number.isFinite(parsedExp) || parsedExp <= 0 || parsedExp > 365 * 86400) {
            throw new Error("OAuth refresh response invalid expires_in");
          }
          expiresInSec = parsedExp;
        }
        const nextExp = nowFn() + expiresInSec * 1000;

        // Adopt concurrent rotation written on disk if it already extends at least as far.
        const diskNow = readDiskAuth(account);
        if (
          diskNow &&
          diskNow.statKey !== diskBefore.statKey &&
          diskNow.accessToken &&
          diskNow.expiresAt >= nextExp
        ) {
          adoptDisk(account, diskNow);
          const s = getStats();
          if (s) s.lastRefresh = { at: new Date().toISOString(), ok: true, error: null };
          logFn(`oauth_refresh adopted_newer_disk account=${account}`);
          return { ok: true, auth: toPublicAuth(diskNow) };
        }

        const oauth = diskBefore.wrapped ? { ...diskBefore.raw.claudeAiOauth } : { ...diskBefore.raw };
        oauth.accessToken = refreshed.access_token;
        if (refreshed.refresh_token) oauth.refreshToken = refreshed.refresh_token;
        oauth.expiresAt = nextExp;
        const nextRaw = diskBefore.wrapped ? { ...diskBefore.raw, claudeAiOauth: oauth } : oauth;

        if (diskBefore.fromKeychain) {
          writeKeychainFn(nextRaw);
        } else {
          writeFileAtomic(cPath, JSON.stringify(nextRaw), 0o600);
        }

        const written = readDiskAuth(account);
        if (written) {
          adoptDisk(account, written);
        } else {
          cache.account = account;
          cache.accessToken = oauth.accessToken;
          cache.organizationUuid = diskBefore.organizationUuid || "";
          cache.expiresAt = nextExp;
        }
        const s = getStats();
        if (s) s.lastRefresh = { at: new Date().toISOString(), ok: true, error: null };
        logFn(`oauth_refresh ok account=${account} expiresInSec=${expiresInSec}`);
        return {
          ok: true,
          auth: {
            accessToken: oauth.accessToken,
            organizationUuid: cache.organizationUuid || diskBefore.organizationUuid || "",
            expiresAt: nextExp,
          },
        };
      } catch (err) {
        const errMsg = sanitizeText(String(err?.message || err), 200);
        const s = getStats();
        if (s) s.lastRefresh = { at: new Date().toISOString(), ok: false, error: errMsg };
        logFn(`oauth_refresh failed account=${account} err=${errMsg}`);

        const freshDisk = readDiskAuth(account);
        const now = nowFn();
        if (
          freshDisk &&
          freshDisk.accessToken &&
          freshDisk.accessToken !== diskBefore.accessToken &&
          now < freshDisk.expiresAt - minValidAfterReloadMs
        ) {
          adoptDisk(account, freshDisk);
          logFn(`oauth_refresh adopted_concurrent_disk account=${account}`);
          return { ok: true, auth: toPublicAuth(freshDisk) };
        }
        clearCache();
        return { ok: false, freshDisk };
      }
    })();

    const attempt = {
      token: diskBefore.accessToken,
      promise: attemptPromise.finally(() => {
        if (cache.refreshAttempt === attempt) cache.refreshAttempt = null;
      }),
    };
    cache.refreshAttempt = attempt;
    return await attempt.promise;
  }

  async function getPinnedAuth(account) {
    const cPath = resolveCredsPath(account);
    const cjPath = resolveClaudeJsonPath(account, cPath);
    let statKey = "";
    try {
      const st = lstatSync(cPath);
      if (st.isSymbolicLink() || !st.isFile()) {
        clearCache();
        return null;
      }
      statKey = `${statKeyFromStat(st)}|${safeStatKey(cjPath)}`;
    } catch (err) {
      if (err?.code === "ENOENT" && account === "default" && platform === "darwin") {
        // Keychain fallback handled via readDiskAuth below.
        statKey = "";
      } else {
        clearCache();
        return null;
      }
    }

    const now = nowFn();
    if (
      statKey &&
      cache.account === account &&
      cache.statKey === statKey &&
      cache.accessToken &&
      now < cache.expiresAt - refreshMarginMs
    ) {
      return toPublicAuth(cache);
    }

    const disk = readDiskAuth(account);
    if (!disk) {
      clearCache();
      return null;
    }
    if (disk.accessToken && now < disk.expiresAt - refreshMarginMs) {
      adoptDisk(account, disk);
      return toPublicAuth(disk);
    }
    if (disk.refreshToken) {
      const res = await runSingleFlightRefresh(account, disk);
      if (res.ok) return res.auth;
      const freshDisk = res.freshDisk;
      if (freshDisk && freshDisk.accessToken && nowFn() < freshDisk.expiresAt) {
        adoptDisk(account, freshDisk);
        return toPublicAuth(freshDisk);
      }
      return null;
    }
    if (disk.accessToken && now < disk.expiresAt) {
      adoptDisk(account, disk);
      return toPublicAuth(disk);
    }
    clearCache();
    return null;
  }

  async function recoverFrom401(account, rejectedToken) {
    const disk = readDiskAuth(account);
    if (!disk) {
      clearCache();
      return null;
    }
    const now = nowFn();
    if (
      disk.accessToken &&
      disk.accessToken !== rejectedToken &&
      now < disk.expiresAt - minValidAfterReloadMs
    ) {
      adoptDisk(account, disk);
      const s = getStats();
      if (s?.auth401) s.auth401.diskReloads += 1;
      logFn(`auth_401 recovered_from_disk account=${account}`);
      return toPublicAuth(disk);
    }
    if (!disk.refreshToken) {
      clearCache();
      return null;
    }
    const res = await runSingleFlightRefresh(account, disk);
    if (res.ok && res.auth?.accessToken && res.auth.accessToken !== rejectedToken) {
      const s = getStats();
      if (s?.auth401) s.auth401.refreshes += 1;
      logFn(`auth_401 recovered_via_refresh account=${account}`);
      return res.auth;
    }
    return null;
  }

  function getCachedSnapshot() {
    return {
      accessToken: cache.accessToken,
      organizationUuid: cache.organizationUuid,
      expiresAt: cache.expiresAt,
      mtimeMs: cache.mtimeMs,
    };
  }

  return {
    getPinnedAuth,
    recoverFrom401,
    readDiskAuth,
    getCachedSnapshot,
    clearCache,
  };
}

/** Detect whether an Authorization header carries a 3-segment JWT (e.g., CCR worker_jwt). */
export function isJwtBearer(authHeader) {
  return /^Bearer\s+[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/i.test(String(authHeader || "").trim());
}

/** Decode percent-encodings and canonicalize an HTTP request path, returning null on invalid/traversal paths. */
export function canonicalizeRequestPath(rawPath) {
  if (rawPath !== undefined && typeof rawPath !== "string") return null;
  const noQuery = String(rawPath || "/").split(/[?#]/)[0];
  if (!noQuery) return "/";
  let decoded;
  try {
    decoded = decodeURIComponent(noQuery);
  } catch {
    return null;
  }
  if (decoded.includes("\0") || decoded.includes("\\")) return null;
  const withLeadingSlash = decoded.startsWith("/") ? decoded : `/${decoded}`;
  let depth = 0;
  for (const seg of withLeadingSlash.split("/")) {
    if (!seg || seg === ".") continue;
    if (seg === "..") {
      depth -= 1;
      if (depth < 0) return null;
    } else {
      depth += 1;
    }
  }
  let norm = posixPath.normalize(withLeadingSlash);
  if (norm.length > 1 && norm.endsWith("/") && !withLeadingSlash.endsWith("/")) {
    norm = norm.slice(0, -1);
  }
  return norm;
}

function hasPathTraversalSegments(rawPath) {
  const noQuery = String(rawPath || "/").split(/[?#]/)[0];
  let decoded;
  try {
    decoded = decodeURIComponent(noQuery);
  } catch {
    return true;
  }
  return decoded.split("/").includes("..");
}

/** Match CCR v2 session worker transport routes that authenticate with worker_jwt. */
export function isRcWorkerPath(rawPath) {
  const clean = canonicalizeRequestPath(rawPath);
  if (!clean) return false;
  return /^\/v1\/code\/sessions\/[^/]+\/worker(?:\/|$)/.test(clean);
}

/** Match Anthropic Files API endpoints (/v1/files and /v1/files/*) on canonicalized paths. */
export function isFilesApiPath(cleanPath) {
  const path = canonicalizeRequestPath(cleanPath);
  if (!path) return false;
  return path === "/v1/files" || path.startsWith("/v1/files/");
}

/** Classify an Anthropic request into inference, artifacts, artifacts_read, artifacts_blocked, rc, rc_worker, or pass. */
export function classifyRoute(host, method, rawPath, cfg) {
  const path = canonicalizeRequestPath(rawPath);
  if (!path) return "pass";
  const upperMethod = String(method || "GET").toUpperCase();
  const isReadMethod = upperMethod === "GET" || upperMethod === "HEAD";
  const mode = resolveEffectiveArtifactMode(cfg);
  const artifactsEnabled = mode !== "off";
  const readFallbackOn = isReadFallbackMode(mode);

  if (host === "mcp-proxy.anthropic.com") {
    if (!artifactsEnabled) return "pass";
    if (mode === "block") return "artifacts_blocked";
    if (mode === "read-only") {
      if (isReadMethod) return "artifacts_read";
      if (upperMethod === "POST") return "artifacts";
      return "artifacts_blocked";
    }
    return isReadMethod && readFallbackOn ? "artifacts_read" : "artifacts";
  }
  if (host !== "api.anthropic.com") return "pass";
  if (upperMethod === "POST" && (path === "/v1/messages" || path.startsWith("/v1/messages/"))) {
    return "inference";
  }
  const hasCustomInference = Boolean(typeof cfg?.inferenceUrl === "string" && cfg.inferenceUrl.trim());
  const hasUnifiedModels = Boolean(cfg?.unifiedModelsEnabled);
  if (
    (hasCustomInference || hasUnifiedModels) &&
    isReadMethod &&
    (path === "/v1/models" || path.startsWith("/v1/models/"))
  ) {
    return "inference";
  }
  if (isFilesApiPath(path)) {
    if (mode === "block") return "artifacts_blocked";
    if (mode === "read-only") return isReadMethod ? "pass" : "artifacts_blocked";
    return "pass";
  }
  const isMcpRpcPath = isArtifactsMcpRpcPath(host, path);
  const isArtifactReadPath =
    path === "/api/artifacts" ||
    path.startsWith("/api/artifacts/") ||
    path === "/api/frame" ||
    path.startsWith("/api/frame/") ||
    path === "/v1/pages" ||
    path.startsWith("/v1/pages/");
  const isArtifactControlPath =
    path === "/v1/code/mcp/ccr-artifacts" ||
    path.startsWith("/v1/code/mcp/ccr-artifacts/") ||
    path === "/v1/mcp_servers" ||
    path.startsWith("/v1/mcp_servers/");
  if (mode === "block" && (isMcpRpcPath || isArtifactReadPath || isArtifactControlPath)) {
    return "artifacts_blocked";
  }
  if (mode === "read-only") {
    if (isMcpRpcPath) {
      if (isReadMethod) return "artifacts_read";
      if (upperMethod === "POST") return "artifacts";
      return "artifacts_blocked";
    }
    if (isArtifactReadPath || isArtifactControlPath) {
      return isReadMethod ? "artifacts_read" : "artifacts_blocked";
    }
  }
  if (isArtifactReadPath) {
    if (!artifactsEnabled) return "pass";
    return isReadMethod && readFallbackOn ? "artifacts_read" : "artifacts";
  }
  if (isArtifactControlPath) {
    return artifactsEnabled ? "artifacts" : "pass";
  }
  if (cfg.pinRc) {
    if (isRcWorkerPath(path)) {
      return "rc_worker";
    }
    if (
      path === "/v1/environments/bridge" ||
      path.startsWith("/v1/environments/") ||
      path === "/v1/environment_providers" ||
      path.startsWith("/v1/environment_providers/") ||
      path.startsWith("/v1/code/") ||
      path === "/v1/sessions" ||
      path.startsWith("/v1/sessions/") ||
      path.startsWith("/v2/ccr-sessions") ||
      path.startsWith("/v2/session_ingress")
    ) {
      return "rc";
    }
  }
  return "pass";
}

/** Check whether host+path is a buffered JSON-RPC MCP endpoint for artifacts/pages. */
export function isArtifactsMcpRpcPath(host, cleanPath) {
  const norm = canonicalizeRequestPath(cleanPath);
  if (!norm) return false;
  if (host === "mcp-proxy.anthropic.com") return true;
  if (host !== "api.anthropic.com") return false;
  const trimmed = norm.length > 1 && norm.endsWith("/") ? norm.slice(0, -1) : norm;
  return (
    trimmed === "/api/artifacts/mcp" ||
    trimmed === "/v1/pages/mcp" ||
    trimmed === "/v1/code/mcp/ccr-artifacts"
  );
}

/** Detect read-only MCP JSON-RPC tools/call payloads eligible for artifact read fallback. */
export function isReadOnlyArtifactRpcBody(bodyBuffer) {
  if (!bodyBuffer || bodyBuffer.length === 0) return false;
  try {
    const msg = JSON.parse(bodyBuffer.toString("utf8"));
    if (!msg || typeof msg !== "object" || Array.isArray(msg)) return false;
    if (msg.method !== "tools/call") return false;
    const params = msg.params;
    if (!params || typeof params !== "object" || Array.isArray(params)) return false;
    const toolName = String(params.name || "").trim();
    const isReadToolName = /^(read|get|list|fetch|view)_?artifacts?$/i.test(toolName);
    const argsObj = params.arguments && typeof params.arguments === "object" && !Array.isArray(params.arguments)
      ? params.arguments
      : null;
    const hasAction = Boolean(
      argsObj &&
        Object.prototype.hasOwnProperty.call(argsObj, "action") &&
        argsObj.action !== undefined &&
        argsObj.action !== null &&
        String(argsObj.action).trim() !== "",
    );
    if (hasAction) {
      if (String(argsObj.action).trim().toLowerCase() !== "read") return false;
      return toolName === "artifacts" || isReadToolName;
    }
    return isReadToolName;
  } catch {
    return false;
  }
}

const READ_ONLY_SAFE_MCP_METHODS = new Set([
  "initialize",
  "notifications/initialized",
  "notifications/cancelled",
  "ping",
  "tools/list",
  "resources/list",
  "resources/templates/list",
  "resources/read",
  "prompts/list",
  "prompts/get",
]);

/** Allow only non-mutating MCP protocol methods or read-only artifact tools/call payloads. */
export function isAllowedInReadOnlyArtifactRpcBody(bodyBuffer) {
  if (!bodyBuffer || bodyBuffer.length === 0) return false;
  let msg;
  try {
    const text = Buffer.isBuffer(bodyBuffer) ? bodyBuffer.toString("utf8") : String(bodyBuffer);
    if (!text.trim()) return false;
    msg = JSON.parse(text);
  } catch {
    return false;
  }
  if (!msg || typeof msg !== "object" || Array.isArray(msg)) return false;
  if (typeof msg.method !== "string") return false;
  if (READ_ONLY_SAFE_MCP_METHODS.has(msg.method)) return true;
  if (msg.method === "tools/call") {
    return isReadOnlyArtifactRpcBody(bodyBuffer);
  }
  return false;
}

function getHeaderValue(headers, targetLowerName) {
  if (!headers || typeof headers !== "object") return "";
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === targetLowerName) {
      const val = Array.isArray(v) ? v[0] : v;
      return typeof val === "string" ? val : "";
    }
  }
  return "";
}

/** Extract the raw bearer token from incoming HTTP headers (case-insensitive). */
export function extractBearerToken(headers) {
  const raw = getHeaderValue(headers, "authorization").trim();
  if (!raw) return "";
  const m = raw.match(/^Bearer\s+(.+)$/i);
  return m ? m[1].trim() : "";
}

/**
 * Rewrite Authorization, strip cookies / x-organization-uuid, and strip cross-account
 * X-Trusted-Device-Token headers for pinned control-plane requests.
 */
export function rewritePinnedHeaders(incomingHeaders, pinnedAuth) {
  const outHeaders = { ...incomingHeaders };
  if (!pinnedAuth || !pinnedAuth.accessToken) return outHeaders;

  const incomingToken = extractBearerToken(incomingHeaders);
  const hasApiKey = Boolean(getHeaderValue(incomingHeaders, "x-api-key").trim());
  const crossAccount = hasApiKey || !incomingToken || incomingToken !== pinnedAuth.accessToken;
  let hadOrgHeader = false;

  for (const k of Object.keys(outHeaders)) {
    const lower = k.toLowerCase();
    if (lower === "authorization" || lower === "x-api-key" || lower === "cookie") {
      delete outHeaders[k];
    } else if (lower === "x-organization-uuid") {
      hadOrgHeader = true;
      delete outHeaders[k];
    } else if (lower === "x-trusted-device-token" && crossAccount) {
      // A device token attested under another session's account fails 403/binding checks with the pinned Bearer.
      delete outHeaders[k];
    }
  }

  outHeaders.authorization = `Bearer ${pinnedAuth.accessToken}`;
  if (hadOrgHeader && pinnedAuth.organizationUuid) {
    outHeaders["x-organization-uuid"] = pinnedAuth.organizationUuid;
  }
  return outHeaders;
}

const HOP_BY_HOP_HEADERS = new Set([
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailers",
  "transfer-encoding",
  "upgrade",
  "proxy-connection",
]);

function stripHopByHopHeaders(headers, preserveTransferEncoding = false) {
  const out = {};
  if (!headers || typeof headers !== "object") return out;
  const connTokens = new Set();
  const connVal = getHeaderValue(headers, "connection");
  if (connVal) {
    for (const part of connVal.split(",")) {
      const tok = part.trim().toLowerCase();
      if (tok) connTokens.add(tok);
    }
  }
  for (const [k, v] of Object.entries(headers)) {
    const lower = k.toLowerCase();
    if (preserveTransferEncoding && lower === "transfer-encoding") {
      out[k] = v;
      continue;
    }
    if (HOP_BY_HOP_HEADERS.has(lower) || connTokens.has(lower)) continue;
    out[k] = v;
  }
  return out;
}

const CUSTOM_INFERENCE_STRIPPED_HEADERS = new Set([
  "authorization",
  "x-api-key",
  "x-organization-uuid",
  "x-trusted-device-token",
  "x-anthropic-billing-header",
  "cookie",
  "host",
]);

/**
 * Build sanitized headers for custom inference endpoints: strip Anthropic OAuth/session headers
 * and oauth-* beta tokens, set target Host, and inject only the configured custom API key header.
 */
export function buildCustomInferenceHeaders(
  incomingHeaders,
  { endpoint, key = "", authHeader = "x-api-key", contentLength = null } = {},
) {
  const preserveTransferEncoding = contentLength === null;
  const out = stripHopByHopHeaders(incomingHeaders, preserveTransferEncoding);
  const betaValues = [];

  for (const k of Object.keys(out)) {
    const lower = k.toLowerCase();
    if (CUSTOM_INFERENCE_STRIPPED_HEADERS.has(lower)) {
      delete out[k];
      continue;
    }
    if (!preserveTransferEncoding && (lower === "content-length" || lower === "transfer-encoding")) {
      delete out[k];
      continue;
    }
    if (lower === "anthropic-beta") {
      const val = out[k];
      if (Array.isArray(val)) betaValues.push(...val);
      else if (typeof val === "string") betaValues.push(val);
      delete out[k];
    }
  }

  if (betaValues.length > 0) {
    const filteredBeta = stripOauthBetaHeader(betaValues);
    if (filteredBeta) {
      out["anthropic-beta"] = filteredBeta;
    }
  }

  if (endpoint?.host) {
    out.host = endpoint.host;
  }
  if (key) {
    if (authHeader === "bearer") {
      out.authorization = `Bearer ${key}`;
    } else {
      out["x-api-key"] = key;
    }
  }
  if (contentLength !== null) {
    out["content-length"] = String(contentLength);
  }
  return out;
}

function isJsonContentType(headers) {
  const ct = getHeaderValue(headers, "content-type").trim().toLowerCase();
  if (!ct) return false;
  return /^application\/(?:[a-z0-9.+-]+\+)?json(?:\s*;|$)/i.test(ct);
}

function sanitizeResponseHeaders(headers) {
  return stripHopByHopHeaders(headers, false);
}

function isSseRequest(rawPath, headers, method = "GET") {
  const path = canonicalizeRequestPath(rawPath) || "/";
  if (path.endsWith("/stream")) return true;
  const accept = getHeaderValue(headers, "accept").toLowerCase();
  if (!accept.includes("text/event-stream")) return false;
  if (String(method).toUpperCase() === "POST" && accept.includes("application/json")) {
    return false;
  }
  return true;
}

function readUpstreamBody(upstreamRes, maxBytes = MAX_RETRY_BODY_BYTES) {
  return new Promise((resolve, reject) => {
    const declaredLen = Number(upstreamRes.headers?.["content-length"] || 0);
    if (Number.isFinite(declaredLen) && declaredLen > maxBytes) {
      upstreamRes.destroy();
      reject(new Error("personal_pin_upstream_error_body_too_large"));
      return;
    }
    const chunks = [];
    let total = 0;
    let settled = false;
    const finishOk = () => {
      if (settled) return;
      settled = true;
      resolve(Buffer.concat(chunks));
    };
    const finishErr = (err) => {
      if (settled) return;
      settled = true;
      reject(err);
    };
    upstreamRes.on("data", (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        upstreamRes.destroy();
        finishErr(new Error("personal_pin_upstream_error_body_too_large"));
        return;
      }
      chunks.push(chunk);
    });
    upstreamRes.once("error", finishErr);
    upstreamRes.once("end", finishOk);
    upstreamRes.once("close", () => {
      if (!settled) {
        if (upstreamRes.complete) {
          finishOk();
        } else {
          finishErr(new Error("personal_pin_upstream_premature_close"));
        }
      }
    });
  });
}

function readBoundedBody(req, maxBytes, res = null) {
  return new Promise((resolve) => {
    if (req.readableEnded) {
      resolve({ ok: true, buffered: true, body: Buffer.alloc(0) });
      return;
    }
    const chunks = [];
    let total = 0;
    let settled = false;

    const cleanup = () => {
      req.removeListener("data", onData);
      req.removeListener("end", onEnd);
      req.removeListener("error", onError);
      req.removeListener("aborted", onAborted);
      req.removeListener("close", onClose);
      if (res) res.removeListener("close", onResClose);
    };

    const finish = (result) => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve(result);
    };

    const onData = (chunk) => {
      total += chunk.length;
      chunks.push(chunk);
      if (total > maxBytes) {
        req.pause();
        finish({ ok: true, buffered: false, prefixChunks: chunks });
      }
    };

    const onEnd = () => finish({ ok: true, buffered: true, body: Buffer.concat(chunks) });
    const onError = () => finish({ ok: false, buffered: false, prefixChunks: [] });
    const onAborted = () => finish({ ok: false, buffered: false, prefixChunks: [] });
    const onClose = () => {
      if (!req.complete && !req.readableEnded) {
        finish({ ok: false, buffered: false, prefixChunks: [] });
      }
    };
    const onResClose = () => {
      if (!res.writableEnded) {
        finish({ ok: false, buffered: false, prefixChunks: [] });
      }
    };

    req.on("data", onData);
    req.on("end", onEnd);
    req.on("error", onError);
    req.on("aborted", onAborted);
    req.on("close", onClose);
    if (res) res.on("close", onResClose);
  });
}

function prepareBufferedRequestHeaders(headers, method, bodyLen) {
  const out = stripHopByHopHeaders(headers, false);
  let hadContentLength = false;
  for (const k of Object.keys(out)) {
    const lower = k.toLowerCase();
    if (lower === "content-length") {
      hadContentLength = true;
      delete out[k];
    }
  }
  if (bodyLen > 0 || hadContentLength || method === "POST" || method === "PUT" || method === "PATCH") {
    out["content-length"] = String(bodyLen);
  }
  return out;
}

function sanitizeReplayHeaders(headers, bodyLen) {
  const out = sanitizeResponseHeaders(headers);
  for (const k of Object.keys(out)) {
    if (k.toLowerCase() === "content-length") {
      delete out[k];
    }
  }
  out["content-length"] = String(bodyLen);
  return out;
}

function serializeUpgradeHead(method, path, headers) {
  if (/[\r\n\0]/.test(String(method || "")) || /[\r\n\0]/.test(String(path || ""))) {
    throw new Error("Invalid control character in WebSocket upgrade request line.");
  }
  const lines = [`${method} ${path} HTTP/1.1`];
  for (const [key, val] of Object.entries(headers)) {
    if (val === undefined) continue;
    if (/[\r\n\0:]/.test(key)) {
      throw new Error("Invalid WebSocket upgrade header name.");
    }
    if (Array.isArray(val)) {
      for (const item of val) {
        const s = String(item);
        if (/[\r\n\0]/.test(s)) throw new Error("Invalid WebSocket upgrade header value.");
        lines.push(`${key}: ${s}`);
      }
    } else {
      const s = String(val);
      if (/[\r\n\0]/.test(s)) throw new Error("Invalid WebSocket upgrade header value.");
      lines.push(`${key}: ${s}`);
    }
  }
  return `${lines.join("\r\n")}\r\n\r\n`;
}

/** Parse host[:port] including bracketed IPv6 literals ([::1]:443), validating port 1..65535. */
export function parseHostPort(raw, defaultPort = 443) {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!trimmed || /[\s\x00-\x1f\x7f]/.test(trimmed)) return null;

  let host = "";
  let port = defaultPort;

  if (trimmed.startsWith("[")) {
    const closeIdx = trimmed.indexOf("]");
    if (closeIdx <= 1) return null;
    host = trimmed.slice(1, closeIdx).toLowerCase();
    const rest = trimmed.slice(closeIdx + 1);
    if (rest) {
      if (!rest.startsWith(":")) return null;
      const portStr = rest.slice(1);
      if (!/^\d+$/.test(portStr)) return null;
      port = Number(portStr);
    }
    if (!net.isIPv6(host)) return null;
  } else {
    const firstColon = trimmed.indexOf(":");
    const lastColon = trimmed.lastIndexOf(":");
    if (firstColon !== lastColon) {
      // Unbracketed IPv6 literal without port (only allowed if valid IPv6).
      if (!net.isIPv6(trimmed)) return null;
      host = trimmed.toLowerCase();
    } else if (firstColon !== -1) {
      host = trimmed.slice(0, firstColon).toLowerCase();
      const portStr = trimmed.slice(firstColon + 1);
      if (!/^\d+$/.test(portStr)) return null;
      port = Number(portStr);
    } else {
      host = trimmed.toLowerCase();
    }
  }

  if (!host || host.includes("/") || host.includes("\\")) return null;
  if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
  return { host, port };
}

function parseIpv4Int(ip) {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  let val = 0;
  for (const p of parts) {
    if (!/^\d+$/.test(p)) return null;
    const n = Number(p);
    if (n < 0 || n > 255) return null;
    val = ((val << 8) | n) >>> 0;
  }
  return val;
}

function classifyIpv4(ip) {
  const n = parseIpv4Int(ip);
  if (n === null) return "invalid";
  const b0 = (n >>> 24) & 0xff;
  const b1 = (n >>> 16) & 0xff;
  const b2 = (n >>> 8) & 0xff;
  if (b0 === 0) return "unspecified"; // 0.0.0.0/8
  if (b0 === 127) return "loopback"; // 127.0.0.0/8
  if (b0 === 169 && b1 === 254) return "link_local"; // 169.254.0.0/16 link-local & cloud IMDS
  if (b0 >= 224) return "multicast"; // multicast & reserved (224.0.0.0/4+)
  if (b0 === 10 || (b0 === 172 && b1 >= 16 && b1 <= 31) || (b0 === 192 && b1 === 168)) {
    return "private_rfc1918";
  }
  if (
    (b0 === 100 && b1 >= 64 && b1 <= 127) || // 100.64.0.0/10 CGNAT/Tailscale
    (b0 === 192 && b1 === 0 && b2 === 0) || // 192.0.0.0/24 IETF protocol assignments
    (b0 === 192 && b1 === 0 && b2 === 2) || // TEST-NET-1
    (b0 === 198 && b1 === 51 && b2 === 100) || // TEST-NET-2
    (b0 === 203 && b1 === 0 && b2 === 113) || // TEST-NET-3
    (b0 === 198 && (b1 === 18 || b1 === 19)) // 198.18.0.0/15 benchmarking
  ) {
    return "reserved";
  }
  return "public";
}

function isBlockedIpv4(ip) {
  return classifyIpv4(ip) !== "public";
}

function parseIpv6Hextets(ip) {
  let clean = ip.toLowerCase();
  const zoneIdx = clean.indexOf("%");
  if (zoneIdx !== -1) clean = clean.slice(0, zoneIdx);

  const dblIdx = clean.indexOf("::");
  let headParts = [];
  let tailParts = [];
  if (dblIdx !== -1) {
    if (clean.indexOf("::", dblIdx + 2) !== -1) return null;
    const headRaw = clean.slice(0, dblIdx);
    const tailRaw = clean.slice(dblIdx + 2);
    headParts = headRaw ? headRaw.split(":") : [];
    tailParts = tailRaw ? tailRaw.split(":") : [];
  } else {
    headParts = clean.split(":");
  }

  const expandParts = (parts) => {
    const out = [];
    for (let i = 0; i < parts.length; i += 1) {
      const part = parts[i];
      if (part.includes(".")) {
        if (i !== parts.length - 1) return null;
        const v4 = parseIpv4Int(part);
        if (v4 === null) return null;
        out.push((v4 >>> 16) & 0xffff, v4 & 0xffff);
      } else {
        if (!/^[0-9a-f]{1,4}$/.test(part)) return null;
        out.push(parseInt(part, 16));
      }
    }
    return out;
  };

  const h = expandParts(headParts);
  const t = expandParts(tailParts);
  if (!h || !t) return null;
  if (dblIdx !== -1) {
    const missing = 8 - (h.length + t.length);
    if (missing < 1) return null;
    return [...h, ...new Array(missing).fill(0), ...t];
  }
  return h.length === 8 ? h : null;
}

function classifyIpv6(ip) {
  const groups = parseIpv6Hextets(ip);
  if (!groups) return "invalid";
  const allZero = groups.every((g) => g === 0);
  if (allZero) return "unspecified"; // ::
  const isLoopback = groups.slice(0, 7).every((g) => g === 0) && groups[7] === 1;
  if (isLoopback) return "loopback"; // ::1
  // IPv4-mapped ::ffff:0:0/96 or IPv4-compatible ::/96
  const isV4Mapped = groups.slice(0, 5).every((g) => g === 0) && groups[5] === 0xffff;
  const isV4Compat = groups.slice(0, 6).every((g) => g === 0);
  if (isV4Mapped || isV4Compat) {
    const v4 = `${(groups[6] >>> 8) & 0xff}.${groups[6] & 0xff}.${(groups[7] >>> 8) & 0xff}.${groups[7] & 0xff}`;
    return classifyIpv4(v4);
  }
  // 6to4 2002::/16 embedding an IPv4 address
  if (groups[0] === 0x2002) {
    const v4 = `${(groups[1] >>> 8) & 0xff}.${groups[1] & 0xff}.${(groups[2] >>> 8) & 0xff}.${groups[2] & 0xff}`;
    const v4Class = classifyIpv4(v4);
    if (v4Class !== "public") return v4Class;
  }
  // NAT64 well-known prefix 64:ff9b::/96 embedding an IPv4 address
  if (groups[0] === 0x0064 && groups[1] === 0xff9b && groups.slice(2, 6).every((g) => g === 0)) {
    const v4 = `${(groups[6] >>> 8) & 0xff}.${groups[6] & 0xff}.${(groups[7] >>> 8) & 0xff}.${groups[7] & 0xff}`;
    return classifyIpv4(v4);
  }
  // NAT64 local-use prefix 64:ff9b:1::/48
  if (groups[0] === 0x0064 && groups[1] === 0xff9b && groups[2] === 0x0001) {
    return "private_ula";
  }
  // Teredo 2001:0000::/32, documentation 2001:db8::/32, and discard-only 0100::/64
  if (groups[0] === 0x2001 && (groups[1] === 0x0000 || groups[1] === 0x0db8)) return "reserved";
  if (groups[0] === 0x0100 && groups[1] === 0 && groups[2] === 0 && groups[3] === 0) return "reserved";
  if ((groups[0] & 0xfe00) === 0xfc00) return "private_ula"; // fc00::/7 ULA
  if ((groups[0] & 0xffc0) === 0xfe80) return "link_local"; // fe80::/10 link-local
  if ((groups[0] & 0xffc0) === 0xfec0) return "reserved"; // fec0::/10 deprecated site-local
  if ((groups[0] & 0xff00) === 0xff00) return "multicast"; // ff00::/8 multicast
  return "public";
}

function classifyIpAddress(ip) {
  const bare = String(ip || "").trim().toLowerCase().replace(/^\[|\]$/g, "");
  if (net.isIPv4(bare)) return classifyIpv4(bare);
  if (net.isIPv6(bare)) return classifyIpv6(bare);
  return "invalid";
}

function isBlockedIpv6(ip) {
  return classifyIpv6(ip) !== "public";
}

/** Check whether an IP literal or hostname belongs to loopback, link-local/IMDS, private, or ULA ranges. */
export function isBlockedConnectTarget(host) {
  const lower = String(host || "").trim().toLowerCase().replace(/^\[|\]$/g, "");
  if (!lower) return true;
  if (
    lower === "localhost" ||
    lower.endsWith(".localhost") ||
    lower.endsWith(".local") ||
    lower.endsWith(".internal")
  ) {
    return true;
  }
  if (net.isIPv4(lower)) return isBlockedIpv4(lower);
  if (net.isIPv6(lower)) return isBlockedIpv6(lower);
  return false;
}

async function resolveSafeExternalAddress(targetHost, abortSignal = null) {
  if (net.isIP(targetHost)) {
    if (isBlockedConnectTarget(targetHost)) {
      throw new Error("blocked_connect_target");
    }
    return { address: targetHost, family: net.isIPv6(targetHost) ? 6 : 4 };
  }
  const results = await dnsLookup(targetHost, { all: true });
  if (abortSignal?.aborted) throw new Error("aborted");
  if (!results || results.length === 0) throw new Error("dns_lookup_empty");
  for (const entry of results) {
    if (isBlockedConnectTarget(entry.address)) {
      throw new Error("blocked_connect_target");
    }
  }
  return results[0];
}

function isAllowedCustomInferenceIp(ip, { isLoopback = false, allowPrivate = false } = {}) {
  const ipClass = classifyIpAddress(ip);
  if (isLoopback) {
    return ipClass === "loopback";
  }
  if (ipClass === "public") return true;
  if (allowPrivate && (ipClass === "private_rfc1918" || ipClass === "private_ula")) return true;
  return false;
}

async function resolveSafeInferenceAddress(targetHost, opts = {}, abortSignal = null) {
  const { isLoopback = false, allowPrivate = false, dnsLookupFn = dnsLookup } = opts;
  const bare = String(targetHost || "").trim().toLowerCase().replace(/^\[|\]$/g, "");
  if (!bare) throw new Error("blocked_connect_target");

  if (net.isIP(bare)) {
    if (!isAllowedCustomInferenceIp(bare, { isLoopback, allowPrivate })) {
      throw new Error("blocked_connect_target");
    }
    return { address: bare, family: net.isIPv6(bare) ? 6 : 4 };
  }

  if (
    !isLoopback &&
    !allowPrivate &&
    (bare === "localhost" || bare.endsWith(".localhost") || bare.endsWith(".local") || bare.endsWith(".internal"))
  ) {
    throw new Error("blocked_connect_target");
  }

  const results = await dnsLookupFn(bare, { all: true });
  if (abortSignal?.aborted) throw new Error("aborted");
  if (!results || results.length === 0) throw new Error("dns_lookup_empty");
  for (const entry of results) {
    if (!isAllowedCustomInferenceIp(entry.address, { isLoopback, allowPrivate })) {
      throw new Error("blocked_connect_target");
    }
  }
  return results[0];
}

function connectDirectTcp(targetHost, targetPort, opts = {}) {
  const { abortSignal = null, verifyPublicIp = false, resolveAddressFn = null } = opts;
  return new Promise((resolveConn, rejectConn) => {
    if (abortSignal?.aborted) {
      rejectConn(new Error("aborted"));
      return;
    }

    let settled = false;
    let direct = null;
    const onAbort = () => {
      if (settled) return;
      settled = true;
      if (direct && !direct.destroyed) direct.destroy();
      rejectConn(new Error("aborted"));
    };
    if (abortSignal) abortSignal.addEventListener("abort", onAbort, { once: true });

    const cleanupAbort = () => {
      if (abortSignal) abortSignal.removeEventListener("abort", onAbort);
    };

    const startConnect = (connectHost, family = 0) => {
      if (settled || abortSignal?.aborted) {
        onAbort();
        return;
      }
      direct = net.connect({
        host: connectHost,
        port: targetPort,
        noDelay: true,
        ...(family ? { family } : {}),
      });
      direct.setTimeout(CONNECT_TIMEOUT_MS);
      direct.once("connect", () => {
        if (settled) {
          direct.destroy();
          return;
        }
        settled = true;
        cleanupAbort();
        direct.setNoDelay(true);
        direct.setTimeout(0);
        resolveConn({ socket: direct, via: "direct" });
      });
      direct.once("timeout", () => direct.destroy(new Error("direct_connect_timeout")));
      direct.once("error", (err) => {
        if (settled) return;
        settled = true;
        cleanupAbort();
        rejectConn(err);
      });
    };

    if (typeof resolveAddressFn === "function") {
      resolveAddressFn(targetHost, abortSignal).then(
        (resolved) => startConnect(resolved.address, resolved.family),
        (err) => {
          if (settled) return;
          settled = true;
          cleanupAbort();
          rejectConn(err);
        },
      );
    } else if (verifyPublicIp) {
      resolveSafeExternalAddress(targetHost, abortSignal).then(
        (resolved) => startConnect(resolved.address, resolved.family),
        (err) => {
          if (settled) return;
          settled = true;
          cleanupAbort();
          rejectConn(err);
        },
      );
    } else {
      startConnect(targetHost);
    }
  });
}

function connectUpstreamTunnel(
  targetHost,
  targetPort,
  upstreamProxyPort = DEFAULT_UPSTREAM_PROXY_PORT,
  opts = {},
) {
  const { allowDirectFallback = true, abortSignal = null, verifyPublicIp = false } = opts;
  if (!upstreamProxyPort) {
    return connectDirectTcp(targetHost, targetPort, { abortSignal, verifyPublicIp });
  }
  return new Promise((resolveConn, rejectConn) => {
    if (abortSignal?.aborted) {
      rejectConn(new Error("aborted"));
      return;
    }

    const proxySock = net.connect({ port: upstreamProxyPort, host: "127.0.0.1", noDelay: true });
    proxySock.setTimeout(CONNECT_TIMEOUT_MS);
    let settled = false;
    let handedOff = false;

    const cleanupAbort = () => {
      if (abortSignal) abortSignal.removeEventListener("abort", onAbort);
    };

    const onAbort = () => {
      if (settled) return;
      settled = true;
      proxySock.destroy();
      rejectConn(new Error("aborted"));
    };
    if (abortSignal) abortSignal.addEventListener("abort", onAbort, { once: true });

    const failOrFallback = (reason) => {
      if (settled) return;
      settled = true;
      cleanupAbort();
      proxySock.destroy();
      if (!allowDirectFallback || abortSignal?.aborted) {
        rejectConn(reason instanceof Error ? reason : new Error(String(reason || "upstream_proxy_connect_failed")));
        return;
      }
      connectDirectTcp(targetHost, targetPort, { abortSignal, verifyPublicIp }).then(resolveConn, rejectConn);
    };

    // Guard socket against uncaught 'error' after handoff until caller attaches its own listener.
    const guardError = (err) => {
      if (!handedOff) failOrFallback(err);
    };
    proxySock.on("error", guardError);
    proxySock.once("timeout", () => failOrFallback(new Error("upstream_proxy_timeout")));
    proxySock.once("close", () => failOrFallback(new Error("upstream_proxy_closed")));
    proxySock.once("connect", () => {
      proxySock.setNoDelay(true);
      const hostFmt = net.isIPv6(targetHost) ? `[${targetHost}]` : targetHost;
      proxySock.write(
        `CONNECT ${hostFmt}:${targetPort} HTTP/1.1\r\nHost: ${hostFmt}:${targetPort}\r\n\r\n`,
      );
      let buf = Buffer.alloc(0);
      const onData = (chunk) => {
        buf = Buffer.concat([buf, chunk]);
        const idx = buf.indexOf("\r\n\r\n");
        if (idx === -1) {
          if (buf.length > 16 * 1024) {
            proxySock.removeListener("data", onData);
            failOrFallback(new Error("upstream_proxy_header_too_large"));
          }
          return;
        }
        proxySock.removeListener("data", onData);
        const head = buf.subarray(0, idx).toString("latin1");
        const rest = buf.subarray(idx + 4);
        if (/^HTTP\/1\.[01]\s+200\b/i.test(head)) {
          settled = true;
          handedOff = true;
          cleanupAbort();
          proxySock.setTimeout(0);
          proxySock.removeAllListeners("timeout");
          proxySock.removeAllListeners("close");
          if (rest.length > 0) proxySock.unshift(rest);
          resolveConn({ socket: proxySock, via: `upstream-proxy:${upstreamProxyPort}` });
        } else {
          failOrFallback(new Error(`upstream_proxy_rejected_${head.split("\r\n")[0]}`));
        }
      };
      proxySock.on("data", onData);
    });
  });
}

function upgradeSocketToTls(socket, tlsOpts, abortSignal = null) {
  return new Promise((resolveTls, rejectTls) => {
    if (abortSignal?.aborted) {
      socket.destroy();
      rejectTls(new Error("aborted"));
      return;
    }

    let tlsSettled = false;
    const tlsSock = tls.connect({
      socket,
      ...tlsOpts,
      ALPNProtocols: ["http/1.1"],
    });
    tlsSock.setTimeout(CONNECT_TIMEOUT_MS);

    const fail = (err) => {
      if (tlsSettled) return;
      tlsSettled = true;
      if (abortSignal) abortSignal.removeEventListener("abort", onAbort);
      tlsSock.destroy();
      rejectTls(err);
    };
    const onAbort = () => fail(new Error("aborted"));
    if (abortSignal) abortSignal.addEventListener("abort", onAbort, { once: true });

    const onTimeout = () => fail(new Error("upstream_tls_timeout"));
    tlsSock.once("timeout", onTimeout);
    tlsSock.once("error", fail);
    tlsSock.once("secureConnect", () => {
      if (tlsSettled) return;
      if (abortSignal?.aborted) {
        fail(new Error("aborted"));
        return;
      }
      tlsSettled = true;
      if (abortSignal) abortSignal.removeEventListener("abort", onAbort);
      tlsSock.setNoDelay?.(true);
      tlsSock.setTimeout(0);
      tlsSock.removeListener("error", fail);
      tlsSock.removeListener("timeout", onTimeout);
      // Acknowledge peer FIN promptly on pooled sockets to avoid CLOSE-WAIT leakage.
      tlsSock.once("end", () => {
        if (!tlsSock.writableEnded && !tlsSock.destroyed) tlsSock.end();
      });
      resolveTls(tlsSock);
    });
  });
}

function connectUpstreamTlsSocket(connectSpec, servername, caList, abortSignal = null) {
  const { tcpHost, tcpPort, viaProxy, upstreamProxyPort, allowDirectFallback } = connectSpec;
  const opener = viaProxy
    ? connectUpstreamTunnel(tcpHost, tcpPort, upstreamProxyPort, { allowDirectFallback, abortSignal })
    : connectDirectTcp(tcpHost, tcpPort, { abortSignal });

  return opener.then(({ socket }) =>
    upgradeSocketToTls(socket, { servername, ca: caList }, abortSignal),
  );
}

function connectCustomInferenceSocket(endpoint, opts = {}, abortSignal = null) {
  const {
    allowPrivate = false,
    caList = [...tls.rootCertificates],
    dnsLookupFn = dnsLookup,
    upstreamHostMap = null,
  } = opts;
  const target = resolveUpstreamTarget(endpoint.hostname, endpoint.port, upstreamHostMap);
  const opener = target.mapped
    ? connectDirectTcp(target.host, target.port, { abortSignal })
    : connectDirectTcp(endpoint.hostname, endpoint.port, {
        abortSignal,
        resolveAddressFn: (host, sig) =>
          resolveSafeInferenceAddress(host, { isLoopback: endpoint.isLoopback, allowPrivate, dnsLookupFn }, sig),
      });

  return opener.then(({ socket }) => {
    if (endpoint.protocol !== "https:") {
      return socket;
    }
    const tlsTargetHost = target.mapped ? target.servername : endpoint.hostname;
    const tlsOpts = {
      ca: caList,
      rejectUnauthorized: true,
      host: tlsTargetHost,
      ...(net.isIP(tlsTargetHost) ? {} : { servername: tlsTargetHost }),
    };
    return upgradeSocketToTls(socket, tlsOpts, abortSignal);
  });
}

function resolveUpstreamTarget(host, port, upstreamHostMap) {
  if (!upstreamHostMap) return { host, port, servername: host, mapped: false };
  let mapped = null;
  if (typeof upstreamHostMap === "function") mapped = upstreamHostMap(host, port);
  else if (upstreamHostMap instanceof Map) mapped = upstreamHostMap.get(host);
  else if (typeof upstreamHostMap === "object") mapped = upstreamHostMap[host];
  if (!mapped) return { host, port, servername: host, mapped: false };
  return {
    host: mapped.host || host,
    port: Number(mapped.port || port),
    servername: mapped.servername || host,
    mapped: true,
  };
}

function isAllowedLocalControlHost(rawHostHeader, boundPort) {
  if (typeof rawHostHeader !== "string" || !rawHostHeader.trim()) return false;
  const parsed = parseHostPort(rawHostHeader, 80);
  if (!parsed) return false;
  if (parsed.port !== boundPort) return false;
  return parsed.host === "127.0.0.1" || parsed.host === "localhost" || parsed.host === "::1";
}

function isAllowedLocalControlOrigin(req, boundPort) {
  const secFetchSite = getHeaderValue(req.headers, "sec-fetch-site").trim().toLowerCase();
  if (secFetchSite && secFetchSite !== "same-origin" && secFetchSite !== "none") {
    return false;
  }
  const origin = getHeaderValue(req.headers, "origin").trim();
  if (!origin) return true;
  if (origin === "null") return false;
  try {
    const u = new URL(origin);
    if (u.protocol !== "http:") return false;
    const uPort = u.port ? Number(u.port) : 80;
    if (uPort !== boundPort) return false;
    return u.hostname === "127.0.0.1" || u.hostname === "localhost" || u.hostname === "[::1]";
  } catch {
    return false;
  }
}

function constantTimeStringEqual(a, b) {
  const da = createHash("sha256").update(String(a || "")).digest();
  const db = createHash("sha256").update(String(b || "")).digest();
  return timingSafeEqual(da, db);
}

function verifyControlAuth(req, controlToken) {
  const nonce = getHeaderValue(req.headers, "x-personal-pin-nonce").trim();
  const clientProof = getHeaderValue(req.headers, "x-personal-pin-client-proof").trim();
  const serverProof =
    nonce && /^[a-f0-9_-]{16,128}$/i.test(nonce)
      ? createHmac("sha256", controlToken).update(`server:${nonce}`).digest("hex")
      : "";

  const bearer = extractBearerToken(req.headers);
  if (bearer && constantTimeStringEqual(bearer, controlToken)) {
    return { ok: true, serverProof };
  }
  if (nonce && clientProof && /^[a-f0-9_-]{16,128}$/i.test(nonce)) {
    const expected = createHmac("sha256", controlToken).update(`client:${nonce}`).digest("hex");
    if (constantTimeStringEqual(clientProof, expected)) {
      return { ok: true, serverProof };
    }
  }
  return { ok: false, serverProof: "" };
}

/** Build and bind the local MITM CONNECT proxy server + authenticated health/config endpoints. */
export async function createPinServer(cfg, deps = {}) {
  const certDir = deps.certDir || CERT_DIR;
  const ca =
    deps.caCertPath && deps.caKeyPath && existsSync(deps.caCertPath) && existsSync(deps.caKeyPath)
      ? (() => {
          assertNotSymlink(deps.caCertPath, "CA cert");
          assertNotSymlink(deps.caKeyPath, "CA key");
          return { caCertPath: deps.caCertPath, caKeyPath: deps.caKeyPath, source: "custom" };
        })()
      : ensureLocalCa(
          certDir,
          deps.caCertPath !== undefined ? deps.caCertPath : UPSTREAM_CA_CERT,
          deps.caKeyPath !== undefined ? deps.caKeyPath : UPSTREAM_CA_KEY,
        );
  const caCertPath = ca.caCertPath;
  const caKeyPath = ca.caKeyPath;
  const logFile = deps.logFile || LOG_FILE;
  const logFn = deps.logFn || ((msg) => appendLog(msg, logFile));
  const controlToken = deps.controlToken || randomBytes(32).toString("hex");

  const disableUpstreamProxy = Boolean(deps.disableUpstreamProxy || deps.disableLlmtrim);
  const upstreamProxyPort = disableUpstreamProxy
    ? 0
    : deps.upstreamProxyPort !== undefined
      ? deps.upstreamProxyPort
      : deps.llmtrimPort !== undefined
        ? deps.llmtrimPort
        : cfg.upstreamProxyPort !== undefined
          ? cfg.upstreamProxyPort
          : cfg.llmtrimPort !== undefined
            ? cfg.llmtrimPort
            : DEFAULT_UPSTREAM_PROXY_PORT;
  const upstreamHostMap = deps.upstreamHostMap || null;
  const allowConnectHosts = new Set(
    Array.isArray(deps.allowConnectHosts) ? deps.allowConnectHosts.map((h) => String(h).toLowerCase()) : [],
  );

  const isIsolatedTestDeps = Boolean(
    deps.credsPath || deps.defaultCredsPath || deps.accountsBaseDir || deps.upstreamHostMap,
  );
  const configFile = deps.configFile !== undefined ? deps.configFile : isIsolatedTestDeps ? null : CONFIG_FILE;

  const liveCfg = {
    account: "default",
    email: "",
    pinRc: true,
    upstreamDirect: true,
    inferenceUrl: "",
    inferenceModel: "",
    inferenceAuthHeader: "x-api-key",
    inferenceApiKeyEnv: DEFAULT_INFERENCE_API_KEY_ENV,
    inferenceApiKeyFile: "",
    quotaFailover: false,
    quotaFailoverCooldownMs: DEFAULT_QUOTA_FAILOVER_COOLDOWN_MS,
    harnessAccounts: [],
    ...cfg,
  };
  assertValidAccountName(String(liveCfg.account || "default").trim(), "account");
  liveCfg.account = String(liveCfg.account || "default").trim();
  liveCfg.email = typeof liveCfg.email === "string" ? sanitizeText(liveCfg.email.trim(), 254) : "";

  if (configFile) {
    const saved = loadPersistedConfig(configFile);
    if (!liveCfg.artifactModeExplicit && saved.artifactMode) {
      liveCfg.artifactMode = saved.artifactMode;
    }
    if (!liveCfg.accountExplicit && saved.account) {
      liveCfg.account = saved.account;
    }
    if (!liveCfg.emailExplicit && saved.email !== undefined) {
      liveCfg.email = saved.email;
    }
    if (!liveCfg.inferenceUrlExplicit && saved.inferenceUrl !== undefined) {
      liveCfg.inferenceUrl = saved.inferenceUrl;
    }
    if (!liveCfg.inferenceModelExplicit && saved.inferenceModel !== undefined) {
      liveCfg.inferenceModel = saved.inferenceModel;
    }
    if (!liveCfg.inferenceAuthHeaderExplicit && saved.inferenceAuthHeader !== undefined) {
      liveCfg.inferenceAuthHeader = saved.inferenceAuthHeader;
    }
    if (!liveCfg.inferenceApiKeyEnvExplicit && saved.inferenceApiKeyEnv !== undefined) {
      liveCfg.inferenceApiKeyEnv = saved.inferenceApiKeyEnv;
    }
    if (!liveCfg.inferenceApiKeyFileExplicit && saved.inferenceApiKeyFile !== undefined) {
      liveCfg.inferenceApiKeyFile = saved.inferenceApiKeyFile;
    }
    if (!liveCfg.quotaFailoverExplicit && saved.quotaFailover !== undefined) {
      liveCfg.quotaFailover = saved.quotaFailover;
    }
    if (saved.quotaFailoverCooldownMs !== undefined && !liveCfg.quotaFailoverCooldownExplicit) {
      liveCfg.quotaFailoverCooldownMs = saved.quotaFailoverCooldownMs;
    }
  }
  const initialMode = resolveEffectiveArtifactMode(liveCfg);
  liveCfg.artifactMode = initialMode;
  liveCfg.pinArtifacts = isArtifactPinningEnabledForMode(initialMode);
  liveCfg.artifactReadFallback = isReadFallbackMode(initialMode);

  const envObj = deps.env || process.env;
  const allowPrivateInference = Boolean(
    liveCfg.allowPrivateInference || envObj.PERSONAL_PIN_ALLOW_PRIVATE_INFERENCE === "1",
  );
  liveCfg.allowPrivateInference = allowPrivateInference;

  // Local YAML config (outside the repo): supplies the pinned account, failover knobs,
  // accountsRoot, and per-harness endpoints/model catalogs for multi-harness routing.
  const localConfigRaw =
    deps.localConfig !== undefined
      ? deps.localConfig
      : (() => {
          const explicit = deps.configPath || cfg.configPath || envObj[LOCAL_CONFIG_ENV_VAR] || "";
          const resolved = resolveLocalConfigPath(envObj, explicit);
          const loaded = readLocalConfigFile(resolved);
          if (loaded.error) {
            throw new Error(`Invalid local config YAML at ${sanitizeText(resolved, 160)}: ${loaded.error}`);
          }
          return loaded.raw;
        })();
  const localConfig = localConfigRaw ? normalizeLocalConfig(localConfigRaw) : null;
  if (localConfig) {
    if (!liveCfg.accountExplicit && localConfig.account) {
      liveCfg.account = localConfig.account;
    }
    if (!liveCfg.emailExplicit && localConfig.email) {
      liveCfg.email = localConfig.email;
    }
    if (!liveCfg.quotaFailoverExplicit && typeof localConfig.quotaFailover === "boolean") {
      liveCfg.quotaFailover = localConfig.quotaFailover;
    }
    if (!liveCfg.quotaFailoverCooldownExplicit && localConfig.quotaFailoverCooldownMs) {
      liveCfg.quotaFailoverCooldownMs = localConfig.quotaFailoverCooldownMs;
    }
  }
  const harnessConfigs = localConfig && localConfig.harnesses ? localConfig.harnesses : {};
  const hasHarnessConfigs = Object.keys(harnessConfigs).length > 0;
  const unifiedCatalog = buildUnifiedModelCatalog(harnessConfigs);
  liveCfg.unifiedModelsEnabled = unifiedCatalog.length > 0;

  liveCfg.inferenceAuthHeader = normalizeInferenceAuthHeader(liveCfg.inferenceAuthHeader);
  liveCfg.inferenceApiKeyEnv = normalizeInferenceApiKeyEnv(liveCfg.inferenceApiKeyEnv);
  liveCfg.inferenceApiKeyFile = normalizeInferenceApiKeyFile(liveCfg.inferenceApiKeyFile);
  liveCfg.inferenceModel = typeof liveCfg.inferenceModel === "string" ? liveCfg.inferenceModel.trim() : "";
  if (liveCfg.inferenceModel) {
    resolveInferenceModel("claude-sonnet-4-5", liveCfg.inferenceModel);
  }
  const customInferenceEndpoint = parseInferenceEndpoint(liveCfg.inferenceUrl || "", {
    proxyPort: liveCfg.port,
    allowPrivate: allowPrivateInference,
  });
  liveCfg.inferenceUrl = customInferenceEndpoint
    ? `${customInferenceEndpoint.origin}${customInferenceEndpoint.pathname === "/" ? "" : customInferenceEndpoint.pathname.replace(/\/+$/, "")}`
    : "";
  liveCfg.quotaFailover = Boolean(liveCfg.quotaFailover);
  const rawLiveCooldown = Number(liveCfg.quotaFailoverCooldownMs);
  liveCfg.quotaFailoverCooldownMs =
    Number.isFinite(rawLiveCooldown) && rawLiveCooldown >= 1000 && rawLiveCooldown <= 86_400_000
      ? Math.trunc(rawLiveCooldown)
      : DEFAULT_QUOTA_FAILOVER_COOLDOWN_MS;
  const liveHarnessAccounts = Array.isArray(liveCfg.harnessAccounts)
    ? liveCfg.harnessAccounts.filter(
        (c) => c && normalizeHarnessId(c.harness) && isValidAccountName(String(c.account || "")),
      )
    : [];

  const accountsRoot =
    deps.accountsRoot ||
    envObj.PERSONAL_PIN_ACCOUNTS_ROOT ||
    (localConfig && localConfig.accountsRoot ? expandHomePath(localConfig.accountsRoot, envObj) : "") ||
    resolveAccountsRoot(envObj);
  const legacyClaudeAccountsDir = deps.accountsBaseDir || envObj.PERSONAL_PIN_ACCOUNTS_DIR || envObj.CLAUDE_ACCOUNTS_DIR || resolveAccountsDir(envObj);

  const apiLeaf = ensureLeafCertForHost("api.anthropic.com", certDir, caCertPath, caKeyPath);
  const mcpLeaf = ensureLeafCertForHost("mcp-proxy.anthropic.com", certDir, caCertPath, caKeyPath);
  const tlsContexts = new Map([
    ["api.anthropic.com", tls.createSecureContext(apiLeaf)],
    ["mcp-proxy.anthropic.com", tls.createSecureContext(mcpLeaf)],
  ]);

  // Never trust our own standalone MITM CA for upstream connections.
  const caList = [...tls.rootCertificates];
  if (deps.upstreamCaCert) caList.push(deps.upstreamCaCert);
  if (ca.source === "custom" && upstreamProxyPort > 0 && existsSync(caCertPath)) {
    caList.push(readFileSync(caCertPath, "utf8"));
  }
  const customInferenceCaList = [...tls.rootCertificates];
  if (deps.upstreamCaCert) customInferenceCaList.push(deps.upstreamCaCert);

  const stats = {
    startedAt: new Date().toISOString(),
    account: liveCfg.account,
    email: liveCfg.email,
    port: liveCfg.port,
    artifactMode: liveCfg.artifactMode,
    pinArtifacts: liveCfg.pinArtifacts,
    pinRc: liveCfg.pinRc,
    artifactReadFallbackEnabled: liveCfg.artifactReadFallback,
    upstreamDirect: liveCfg.upstreamDirect !== false,
    counts: {
      inference: 0,
      inference_custom: 0,
      inference_routed: 0,
      artifacts: 0,
      artifacts_read: 0,
      artifacts_blocked: 0,
      rc: 0,
      rc_worker: 0,
      pass: 0,
    },
    harnessRouting: {
      requests: 0,
      byHarness: { claude: 0, codex: 0, kimi: 0, agy: 0 },
    },
    artifactReadFallback: {
      attempts: 0,
      hits: 0,
      lastAccount: null,
      lastPath: null,
    },
    auth401: {
      detected: 0,
      diskReloads: 0,
      refreshes: 0,
      recoveries: 0,
      failures: 0,
      lastAt: null,
      lastPath: null,
    },
    lastRefresh: { at: null, ok: null, error: null },
    lastPinnedAt: null,
    lastPinnedPath: null,
    quotaFailover: {
      rotations: 0,
      lastRotationAt: null,
      lastHarness: null,
      lastFrom: null,
      lastTo: null,
      lastReason: null,
    },
  };

  // Independent per-harness failover state (active account, cooldowns, rotation metadata).
  const failoverState = new Map();
  function getHarnessState(harness) {
    const id = normalizeHarnessId(harness);
    if (!failoverState.has(id)) {
      failoverState.set(id, {
        harness: id,
        activeAccount: null,
        previousAccount: null,
        rotations: 0,
        lastRotationAt: null,
        cooldowns: new Map(),
      });
    }
    return failoverState.get(id);
  }

  function resolveCooldownMs() {
    const raw = Number(liveCfg.quotaFailoverCooldownMs);
    return Number.isFinite(raw) && raw >= 1000 && raw <= 86_400_000 ? raw : DEFAULT_QUOTA_FAILOVER_COOLDOWN_MS;
  }

  function noteAccountCooldown(harness, account, reason, retryAfterMs, at) {
    const st = getHarnessState(harness);
    const until = at + (Number.isFinite(retryAfterMs) && retryAfterMs > 0 ? retryAfterMs : resolveCooldownMs());
    st.cooldowns.set(account, { until, reason: sanitizeText(reason, 64) });
    logFn(
      `quota_failover cooldown harness=${st.harness} account=${sanitizeText(account, 64)} reason=${sanitizeText(reason, 64)} until=${new Date(until).toISOString()}`,
    );
    return until;
  }

  function isAccountCoolingDown(harness, account, at) {
    const st = getHarnessState(harness);
    const entry = st.cooldowns.get(account);
    if (!entry) return false;
    if (entry.until <= at) {
      st.cooldowns.delete(account);
      return false;
    }
    return true;
  }

  function readAccountQuotaRemaining(harness, account, at) {
    const discovered = readHarnessQuotaUsage(accountsRoot, harness, account, at);
    if (discovered) return discovered.remaining;
    return null;
  }

  /** Gather the sanitized connection pool for one harness (never includes tokens or key material). */
  function buildHarnessPool(harnessRaw, at, opts = {}) {
    const harness = normalizeHarnessId(harnessRaw);
    if (!harness) return null;
    const skipDiscovery = Boolean(opts.skipDiscovery);
    const st = getHarnessState(harness);
    const byKey = new Map();
    const addEntry = (account, source, credsPath) => {
      if (!isValidAccountName(account)) return;
      const key = account;
      if (byKey.has(key)) {
        const existing = byKey.get(key);
        if (existing.source === "discovered" && source !== "discovered") existing.source = source;
        return;
      }
      byKey.set(key, { harness, account, source, credsPath: credsPath || null });
    };

    if (harness === "claude") {
      addEntry(liveCfg.account, "pinned", resolvePathsForAccount(liveCfg.account).credsPath);
      if (!skipDiscovery) {
        for (const entry of discoverAccountsFn(legacyClaudeAccountsDir, liveCfg.account) || []) {
          const name = typeof entry === "string" ? entry : entry?.account;
          if (name && name !== liveCfg.account) addEntry(name, "discovered", entry?.credsPath);
        }
      }
    }
    if (!skipDiscovery) {
      for (const entry of discoverHarnessAccounts(harness, accountsRoot)) {
        addEntry(entry.account, entry.source);
      }
    }
    for (const conn of liveHarnessAccounts) {
      if (normalizeHarnessId(conn.harness) !== harness) continue;
      addEntry(String(conn.account), "registered", conn.credsPath);
    }
    const configAccounts = harnessConfigs[harness]?.accounts || [];
    for (const name of configAccounts) {
      addEntry(String(name), "config");
    }

    const accounts = [];
    for (const entry of byKey.values()) {
      let credsOk = true;
      if (entry.credsPath) {
        credsOk = isReadableFile(entry.credsPath);
      }
      const quotaRemaining = readAccountQuotaRemaining(harness, entry.account, at);
      const coolingDown = isAccountCoolingDown(harness, entry.account, at);
      const exhausted = quotaRemaining !== null && quotaRemaining <= 0;
      const cooldownEntry = st.cooldowns.get(entry.account) || null;
      accounts.push({
        harness,
        account: entry.account,
        source: entry.source,
        credsOk,
        quotaRemaining,
        status: coolingDown || exhausted ? "cooldown" : "active",
        cooldownUntil: cooldownEntry && cooldownEntry.until > at ? safeIsoDate(cooldownEntry.until) : null,
        cooldownReason: cooldownEntry && cooldownEntry.until > at ? cooldownEntry.reason : null,
      });
    }
    accounts.sort((a, b) => a.account.localeCompare(b.account));
    return {
      harness,
      resumeHint: HARNESS_META[harness].resumeHint,
      activeAccount: st.activeAccount,
      previousAccount: st.previousAccount,
      rotations: st.rotations,
      lastRotationAt: st.lastRotationAt,
      accounts,
    };
  }

  function buildFailoverSnapshot(opts = {}) {
    const at = nowFn();
    const skipDiscovery = !liveCfg.quotaFailover && !opts.full;
    const harnesses = {};
    for (const harness of HARNESS_IDS) {
      harnesses[harness] = buildHarnessPool(harness, at, { skipDiscovery });
    }
    return {
      enabled: Boolean(liveCfg.quotaFailover),
      cooldownMs: resolveCooldownMs(),
      accountsRoot,
      rotations: stats.quotaFailover.rotations,
      lastRotationAt: stats.quotaFailover.lastRotationAt,
      lastHarness: stats.quotaFailover.lastHarness,
      lastFrom: stats.quotaFailover.lastFrom,
      lastTo: stats.quotaFailover.lastTo,
      lastReason: stats.quotaFailover.lastReason,
      harnesses,
    };
  }

  function recordRotation(harness, fromAccount, toAccount, reason, at) {
    const st = getHarnessState(harness);
    st.previousAccount = fromAccount;
    st.activeAccount = toAccount;
    st.rotations += 1;
    st.lastRotationAt = new Date(at).toISOString();
    stats.quotaFailover.rotations += 1;
    stats.quotaFailover.lastRotationAt = st.lastRotationAt;
    stats.quotaFailover.lastHarness = harness;
    stats.quotaFailover.lastFrom = fromAccount;
    stats.quotaFailover.lastTo = toAccount;
    stats.quotaFailover.lastReason = sanitizeText(reason, 64);
    logFn(
      `quota_failover rotation harness=${harness} from=${sanitizeText(fromAccount || "session", 64)} to=${sanitizeText(toAccount, 64)} reason=${sanitizeText(reason, 64)}`,
    );
  }

  function syncDerivedCfg() {
    const mode = resolveEffectiveArtifactMode(liveCfg);
    liveCfg.artifactMode = mode;
    liveCfg.pinArtifacts = isArtifactPinningEnabledForMode(mode);
    liveCfg.artifactReadFallback = isReadFallbackMode(mode);
    stats.artifactMode = mode;
    stats.account = liveCfg.account;
    stats.email = liveCfg.email;
    stats.pinRc = Boolean(liveCfg.pinRc);
    stats.pinArtifacts = liveCfg.pinArtifacts;
    stats.artifactReadFallbackEnabled = liveCfg.artifactReadFallback;
    stats.upstreamDirect = liveCfg.upstreamDirect !== false;
    stats.quotaFailoverEnabled = Boolean(liveCfg.quotaFailover);
  }

  const discoverAccountsFn =
    typeof deps.discoverAccounts === "function"
      ? deps.discoverAccounts
      : (baseDir, excludeAcct) =>
          discoverClaudeAccounts(baseDir, excludeAcct, deps.defaultCredsPath, {
            platform: deps.platform,
            readKeychainFn: deps.readKeychainFn,
          });

  const authStores = new Map();
  const safeCanonicalPath = (p) => {
    try {
      return realpathSync(p);
    } catch {
      return resolve(p);
    }
  };

  function resolvePathsForAccount(acct, overrideCredsPath, overrideClaudeJsonPath) {
    assertValidAccountName(acct, "account");
    const isPrimary = acct === liveCfg.account;
    let cPath;
    if (overrideCredsPath) cPath = overrideCredsPath;
    else if (typeof deps.credsPath === "function") cPath = deps.credsPath(acct);
    else if (isPrimary && typeof deps.credsPath === "string" && deps.credsPath) cPath = deps.credsPath;
    else if (acct === "default" && deps.defaultCredsPath) cPath = deps.defaultCredsPath;
    else if (deps.accountsBaseDir && acct !== "default") {
      cPath = resolveAccountSubpath(acct, ".credentials.json", deps.accountsBaseDir);
    } else {
      cPath = credsPathForAccount(acct);
    }

    let cjPath;
    if (overrideClaudeJsonPath) cjPath = overrideClaudeJsonPath;
    else if (typeof deps.claudeJsonPath === "function") cjPath = deps.claudeJsonPath(acct);
    else if (isPrimary && typeof deps.claudeJsonPath === "string" && deps.claudeJsonPath) cjPath = deps.claudeJsonPath;
    else if (acct === "default" && deps.defaultClaudeJsonPath) cjPath = deps.defaultClaudeJsonPath;
    else if (deps.accountsBaseDir && acct !== "default") {
      cjPath = resolveAccountSubpath(acct, ".claude.json", deps.accountsBaseDir);
    } else {
      cjPath = claudeJsonPathForAccount(acct);
    }

    return { credsPath: cPath, claudeJsonPath: cjPath };
  }

  function getAuthStore(account, overrideCredsPath, overrideClaudeJsonPath) {
    const acct = account || liveCfg.account;
    const { credsPath: resolvedCreds, claudeJsonPath: resolvedClaudeJson } = resolvePathsForAccount(
      acct,
      overrideCredsPath,
      overrideClaudeJsonPath,
    );
    const storeKey = `${safeCanonicalPath(resolvedCreds)}\0${safeCanonicalPath(resolvedClaudeJson)}`;

    if (authStores.has(storeKey)) {
      const existing = authStores.get(storeKey);
      existing.accounts.add(acct);
      // Maintain LRU order in Map
      authStores.delete(storeKey);
      authStores.set(storeKey, existing);
      return existing.store;
    }

    if (authStores.size >= MAX_AUTH_STORES) {
      const primaryKey = `${safeCanonicalPath(resolvePathsForAccount(liveCfg.account).credsPath)}\0${safeCanonicalPath(resolvePathsForAccount(liveCfg.account).claudeJsonPath)}`;
      for (const oldestKey of authStores.keys()) {
        if (oldestKey !== primaryKey) {
          authStores.delete(oldestKey);
          break;
        }
      }
    }

    const accounts = new Set([acct]);
    const store = createAuthStore({
      credsPath: (requestedAcct) => resolvePathsForAccount(requestedAcct, overrideCredsPath, overrideClaudeJsonPath).credsPath,
      claudeJsonPath: (requestedAcct) =>
        resolvePathsForAccount(requestedAcct, overrideCredsPath, overrideClaudeJsonPath).claudeJsonPath,
      refreshOAuthFn: deps.refreshOAuthFn,
      stats: () => (accounts.has(liveCfg.account) ? stats : null),
      logFn,
      refreshMarginMs: deps.refreshMarginMs,
      minValidAfterReloadMs: deps.minValidAfterReloadMs,
      nowFn: deps.nowFn,
      platform: deps.platform,
      readKeychainFn: deps.readKeychainFn,
      writeKeychainFn: deps.writeKeychainFn,
    });
    authStores.set(storeKey, { store, accounts });
    return store;
  }

  // Ensure initial primary store exists immediately
  getAuthStore(liveCfg.account);

  function createManagedAgent(BaseAgent, createConnPromise) {
    const agent = new BaseAgent({
      keepAlive: true,
      maxSockets: MAX_UPSTREAM_SOCKETS,
      maxFreeSockets: 32,
      timeout: 60_000,
    });
    let agentDestroyed = false;
    const inFlightAborts = new Set();
    const origDestroy = agent.destroy.bind(agent);
    const origCreateSocket = agent.createSocket.bind(agent);

    agent.destroy = () => {
      agentDestroyed = true;
      for (const ac of inFlightAborts) ac.abort();
      inFlightAborts.clear();
      return origDestroy();
    };

    agent.createSocket = (req, options, cb) => {
      const ac = new AbortController();
      inFlightAborts.add(ac);
      const abortNow = () => ac.abort();
      if (agentDestroyed || req.destroyed) {
        ac.abort();
      } else {
        req.once("close", abortNow);
        req.once("error", abortNow);
      }
      const wrappedOptions = {
        ...options,
        _abortController: ac,
        _isAborted: () => agentDestroyed || req.destroyed || ac.signal.aborted,
      };
      return origCreateSocket(req, wrappedOptions, (err, sock) => {
        inFlightAborts.delete(ac);
        req.removeListener("close", abortNow);
        req.removeListener("error", abortNow);
        if (!err && (agentDestroyed || req.destroyed) && sock) {
          if (!sock.destroyed) sock.destroy();
          agent.removeSocket(sock, wrappedOptions);
          cb(new Error("aborted"));
          return;
        }
        cb(err, sock);
      });
    };

    agent.createConnection = (options, callback) => {
      const ac = options._abortController || new AbortController();
      const isAborted = options._isAborted || (() => agentDestroyed || ac.signal.aborted);
      if (isAborted()) {
        callback(new Error("aborted"));
        return undefined;
      }
      createConnPromise(options, ac, isAborted).then(
        (sock) => {
          if (isAborted()) {
            if (!sock.destroyed) sock.destroy();
            callback(new Error("aborted"));
            return;
          }
          callback(null, sock);
        },
        (err) => callback(err),
      );
      return undefined;
    };
    return agent;
  }

  function createUpstreamAgent(useDirect) {
    return createManagedAgent(https.Agent, (options, ac) => {
      const rawHost = options.servername || options.host || "api.anthropic.com";
      const rawPort = Number(options.port || 443);
      const target = resolveUpstreamTarget(rawHost, rawPort, upstreamHostMap);
      return connectUpstreamTlsSocket(
        {
          tcpHost: target.host,
          tcpPort: target.port,
          viaProxy: !useDirect && Boolean(upstreamProxyPort) && !upstreamHostMap,
          upstreamProxyPort,
          allowDirectFallback: liveCfg.upstreamDirect !== false,
        },
        target.servername,
        caList,
        ac.signal,
      );
    });
  }

  const directUpstreamAgent = createUpstreamAgent(true);
  const proxiedUpstreamAgent = createUpstreamAgent(false);
  const customInferenceDnsLookup = typeof deps.dnsLookupFn === "function" ? deps.dnsLookupFn : dnsLookup;
  const customInferenceAgent = customInferenceEndpoint
    ? createManagedAgent(
        customInferenceEndpoint.protocol === "https:" ? https.Agent : http.Agent,
        (_options, ac) =>
          connectCustomInferenceSocket(
            customInferenceEndpoint,
            {
              allowPrivate: allowPrivateInference,
              caList: customInferenceCaList,
              dnsLookupFn: customInferenceDnsLookup,
              upstreamHostMap,
            },
            ac.signal,
          ),
      )
    : null;

  function countPool(agent) {
    const countMap = (map) => Object.values(map).reduce((acc, list) => acc + list.length, 0);
    return {
      activeSockets: countMap(agent.sockets),
      freeSockets: countMap(agent.freeSockets),
      queuedRequests: countMap(agent.requests),
    };
  }

  function poolStats() {
    const d = countPool(directUpstreamAgent);
    const p = countPool(proxiedUpstreamAgent);
    return {
      activeSockets: d.activeSockets + p.activeSockets,
      freeSockets: d.freeSockets + p.freeSockets,
      queuedRequests: d.queuedRequests + p.queuedRequests,
      maxSockets: MAX_UPSTREAM_SOCKETS,
      direct: d,
      upstreamProxy: p,
    };
  }

  const activeSockets = new Set();
  const tunnelTargets = new WeakMap();
  function trackSocket(sock) {
    sock.setNoDelay?.(true);
    if (!activeSockets.has(sock)) {
      activeSockets.add(sock);
      sock.once("close", () => activeSockets.delete(sock));
    }
  }

  const nowFn = typeof deps.nowFn === "function" ? deps.nowFn : Date.now;
  const caTrustCacheTtlMs =
    typeof deps.caTrustCacheTtlMs === "number" && Number.isFinite(deps.caTrustCacheTtlMs) && deps.caTrustCacheTtlMs >= 0
      ? deps.caTrustCacheTtlMs
      : 15_000;
  let caTrustCache = null;

  function statKeyForPath(filePath) {
    if (!filePath) return "unset";
    try {
      const st = statSync(filePath);
      return `${st.mtimeMs}:${st.size}`;
    } catch {
      return "missing";
    }
  }

  function getCachedCaTrust() {
    const env = deps.env || process.env;
    const extraCa = typeof env.NODE_EXTRA_CA_CERTS === "string" ? env.NODE_EXTRA_CA_CERTS : "";
    const sslCertFile = typeof env.SSL_CERT_FILE === "string" ? env.SSL_CERT_FILE : "";
    const cacheKey = JSON.stringify([
      caCertPath,
      statKeyForPath(caCertPath),
      extraCa,
      statKeyForPath(extraCa),
      sslCertFile,
      statKeyForPath(sslCertFile),
    ]);
    const now = nowFn();
    if (
      caTrustCache &&
      caTrustCache.key === cacheKey &&
      now >= caTrustCache.cachedAt &&
      now - caTrustCache.cachedAt < caTrustCacheTtlMs
    ) {
      return caTrustCache.value;
    }

    const caTrustedInEnv = isCaTrustedInEnv(caCertPath, env);
    const caTrustedInOs =
      typeof deps.isCaTrustedInOsFn === "function"
        ? Boolean(deps.isCaTrustedInOsFn(caCertPath))
        : isCaTrustedInOs(caCertPath, {
            platform: deps.platform,
            spawnFn: deps.spawnFn,
            anchorPaths: deps.caAnchorPaths,
          });
    const value = {
      caTrustedInEnv,
      caTrustedInOs,
      caTrusted: caTrustedInEnv || caTrustedInOs,
    };
    caTrustCache = { key: cacheKey, cachedAt: now, value };
    return value;
  }

  function getCustomInferenceKeyInfo() {
    if (!customInferenceEndpoint) {
      return { key: "", source: "none" };
    }
    return loadInferenceApiKey(liveCfg, deps.env || process.env);
  }

  /* ----- Multi-harness inference routing (YAML-configured harnesses) ------- */

  const harnessAgents = new Map();
  function getHarnessAgent(endpoint) {
    const key = `${endpoint.protocol}//${endpoint.host}:${endpoint.port}`;
    if (harnessAgents.has(key)) return harnessAgents.get(key);
    const agent = createManagedAgent(endpoint.protocol === "https:" ? https.Agent : http.Agent, (_opts, ac) =>
      connectCustomInferenceSocket(
        endpoint,
        {
          allowPrivate: allowPrivateInference,
          caList: customInferenceCaList,
          dnsLookupFn: customInferenceDnsLookup,
          upstreamHostMap,
        },
        ac.signal,
      ),
    );
    harnessAgents.set(key, agent);
    return agent;
  }

  function resolveHarnessCredsPath(harness, account) {
    const registered = liveHarnessAccounts.find(
      (conn) => normalizeHarnessId(conn.harness) === harness && String(conn.account) === account,
    );
    if (registered?.credsPath) return registered.credsPath;
    return harnessCredentialPath(harness, account, accountsRoot);
  }

  function dispatchHarnessAttempt({ endpoint, method, targetPath, headers, body, wantsStream, protocol, routeModel, res, isClosed }) {
    return new Promise((resolve) => {
      if (isClosed() || res.headersSent) {
        resolve({ kind: "closed" });
        return;
      }
      let reqSettled = false;
      let upstreamResRef = null;
      const settle = (result) => {
        if (reqSettled) return;
        reqSettled = true;
        res.removeListener("error", onResError);
        res.removeListener("close", onResClose);
        resolve(result);
      };
      const onResError = () => {
        if (upstreamResRef && !upstreamResRef.destroyed) upstreamResRef.destroy();
        if (!upstreamReq.destroyed) upstreamReq.destroy();
        settle({ kind: "closed" });
      };
      const onResClose = () => {
        if (reqSettled) return;
        if (upstreamResRef && !upstreamResRef.destroyed) upstreamResRef.destroy();
        if (!upstreamReq.destroyed) upstreamReq.destroy();
        settle({ kind: "closed" });
      };
      res.on("error", onResError);
      res.on("close", onResClose);

      const agent = getHarnessAgent(endpoint);
      const transport = endpoint.protocol === "https:" ? https : http;
      const upstreamReq = transport.request(
        {
          hostname: endpoint.hostname,
          port: endpoint.port,
          path: targetPath,
          method,
          headers,
          agent,
          noDelay: true,
        },
        (upstreamRes) => {
          upstreamResRef = upstreamRes;
          if (isClosed() || res.headersSent) {
            upstreamRes.destroy();
            settle({ kind: "closed" });
            return;
          }
          const statusCode = upstreamRes.statusCode || 502;
          if (statusCode < 200 || statusCode >= 300) {
            readUpstreamBody(upstreamRes, MAX_RETRY_BODY_BYTES).then(
              (buf) => settle({ kind: "captured", statusCode, headers: upstreamRes.headers, body: buf }),
              () => settle({ kind: "read_error" }),
            );
            return;
          }
          if (protocol === "openai" && !wantsStream) {
            readUpstreamBody(upstreamRes, MAX_CUSTOM_INFERENCE_BODY_BYTES).then(
              (buf) => settle({ kind: "json", statusCode, headers: upstreamRes.headers, body: buf }),
              () => settle({ kind: "read_error" }),
            );
            return;
          }
          if (wantsStream) upstreamReq.setTimeout(0);
          if (protocol === "openai") {
            res.writeHead(200, { "Content-Type": "text/event-stream", "Cache-Control": "no-cache" });
            const transform = createOpenAiToAnthropicSseTransform({ model: routeModel });
            upstreamRes.pipe(transform).pipe(res);
          } else {
            res.writeHead(statusCode, sanitizeResponseHeaders(upstreamRes.headers));
            upstreamRes.pipe(res);
          }
          upstreamRes.once("end", () => settle({ kind: "piped", statusCode }));
          upstreamRes.once("error", () => {
            if (!res.destroyed) res.destroy();
            settle({ kind: "piped_error", statusCode });
          });
          upstreamRes.once("close", () => {
            if (reqSettled) return;
            if (upstreamRes.complete) {
              if (!res.writableEnded && !res.destroyed) res.end();
              settle({ kind: "piped", statusCode });
            } else {
              if (!res.destroyed) res.destroy();
              settle({ kind: "piped_error", statusCode });
            }
          });
        },
      );

      if (!wantsStream) {
        upstreamReq.setTimeout(UPSTREAM_IDLE_TIMEOUT_MS, () => {
          upstreamReq.destroy(new Error("personal_pin_harness_timeout"));
        });
      } else {
        upstreamReq.setTimeout(0);
      }
      upstreamReq.on("error", (err) => {
        if (reqSettled) return;
        settle({ kind: "request_error", err });
      });
      upstreamReq.once("close", () => {
        if (!reqSettled && !upstreamResRef) {
          settle({ kind: "request_error", err: new Error("personal_pin_harness_upstream_closed") });
        }
      });
      upstreamReq.end(body);
    });
  }

  /**
   * Route an Anthropic Messages request to a YAML-configured non-Claude harness:
   * translate the protocol when needed, rotate across the harness's connected
   * accounts on quota exhaustion (failover), and translate the response back.
   * Remote Control and Artifacts stay pinned to the configured Claude account.
   */
  async function handleMultiHarnessInference(route, parsedPayload, ctx) {
    const { req, res, method, path, cleanPath } = ctx;
    const harness = route.harness;
    const harnessCfg = harnessConfigs[harness] || {};
    const protocol = harnessCfg.protocol || HARNESS_PROTOCOL_DEFAULTS[harness] || "anthropic";
    const isClosed = () => res.destroyed || res.writableEnded;

    const sendErr = (statusCode, errorType, message) => {
      if (isClosed() || res.headersSent) return;
      res.writeHead(statusCode, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ type: "error", error: { type: errorType, message } }));
    };

    stats.counts.inference_routed = (stats.counts.inference_routed || 0) + 1;
    stats.harnessRouting.requests += 1;
    stats.harnessRouting.byHarness[harness] = (stats.harnessRouting.byHarness[harness] || 0) + 1;

    let endpoint = null;
    try {
      endpoint = parseInferenceEndpoint(harnessCfg.endpoint || "", {
        proxyPort: liveCfg.port,
        allowPrivate: allowPrivateInference,
      });
    } catch (err) {
      logFn(sanitizeText(`harness_inference invalid_endpoint harness=${harness} err=${err?.message || err}`, 300));
      sendErr(503, "configuration_error", `Invalid endpoint configured for harness "${harness}".`);
      return;
    }
    if (!endpoint) {
      sendErr(
        503,
        "configuration_error",
        `No endpoint configured for harness "${harness}" (set harnesses.${harness}.endpoint in the local YAML config).`,
      );
      return;
    }
    const isCountTokens =
      cleanPath === "/v1/messages/count_tokens" || cleanPath.startsWith("/v1/messages/count_tokens/");
    if (isCountTokens && protocol === "openai") {
      sendErr(
        400,
        "request_not_supported",
        `POST /v1/messages/count_tokens is not supported for OpenAI-compatible harness "${harness}".`,
      );
      return;
    }

    let targetPayload;
    if (protocol === "openai") {
      const translated = translateAnthropicMessagesToOpenAi({ ...parsedPayload, model: route.model });
      if (!translated.ok) {
        sendErr(400, "invalid_request_error", `Failed to translate request for harness "${harness}": ${translated.error}`);
        return;
      }
      targetPayload = translated.value;
    } else {
      targetPayload = { ...parsedPayload, model: route.model };
    }
    const wantsStream = targetPayload.stream === true || isSseRequest(path, req.headers, method);
    if (wantsStream && protocol === "openai") targetPayload.stream = true;
    const targetBody = Buffer.from(JSON.stringify(targetPayload), "utf8");
    const targetPath =
      protocol === "openai"
        ? joinInferenceTargetPath(endpoint.pathname, "/chat/completions")
        : joinInferenceTargetPath(endpoint.pathname, path);

    const at = nowFn();
    const pool = buildHarnessPool(harness, at);
    const st = getHarnessState(harness);
    const ordered = [];
    const seen = new Set();
    const pushCand = (name) => {
      if (!name || seen.has(name)) return;
      const entry = pool.accounts.find((a) => a.account === name);
      if (!entry || !entry.credsOk || entry.status !== "active") return;
      seen.add(name);
      ordered.push(entry);
    };
    pushCand(st.activeAccount);
    for (const entry of pool.accounts) pushCand(entry.account);
    if (ordered.length === 0) {
      sendErr(503, "configuration_error", `No active connected accounts with readable credentials for harness "${harness}".`);
      return;
    }
    // Automatic quota failover between the harness's accounts only applies when enabled;
    // otherwise a single candidate is attempted and quota errors are returned unchanged.
    const failoverEnabled = Boolean(liveCfg.quotaFailover);
    const candidates = failoverEnabled ? ordered : ordered.slice(0, 1);

    const replayHarnessError = (result) => {
      if (isClosed() || res.headersSent) return;
      let bodyBuffer = result.body;
      if (protocol === "openai") {
        let parsedBody = null;
        try {
          parsedBody = JSON.parse(result.body.toString("utf8"));
        } catch {
          parsedBody = null;
        }
        const message = parsedBody?.error?.message || parsedBody?.message || "upstream error";
        bodyBuffer = Buffer.from(
          JSON.stringify({
            error: { type: mapOpenAiErrorType(parsedBody?.error?.type), message: sanitizeText(message, 500) },
          }),
        );
      }
      res.writeHead(result.statusCode || 502, {
        "Content-Type": "application/json",
        "Content-Length": String(bodyBuffer.length),
      });
      res.end(bodyBuffer);
    };

    let lastQuotaResp = null;
    let firstNetError = null;
    for (const cand of candidates) {
      if (isClosed()) return;
      const credsPath = resolveHarnessCredsPath(harness, cand.account);
      const token = readHarnessAccessToken(harness, credsPath);
      if (!token) continue;
      const headers = buildCustomInferenceHeaders(req.headers, {
        endpoint,
        key: token,
        authHeader: harnessCfg.authHeader || "bearer",
        contentLength: targetBody.length,
      });
      const result = await dispatchHarnessAttempt({
        endpoint,
        method,
        targetPath,
        headers,
        body: targetBody,
        wantsStream,
        protocol,
        routeModel: route.model,
        res,
        isClosed,
      });
      if (result.kind === "closed") return;
      if (result.kind === "piped") {
        if (st.activeAccount !== cand.account) {
          recordRotation(harness, st.activeAccount, cand.account, "quota_failover", nowFn());
        }
        return;
      }
      if (result.kind === "json") {
        if (st.activeAccount !== cand.account) {
          recordRotation(harness, st.activeAccount, cand.account, "quota_failover", nowFn());
        }
        let parsedJson = null;
        try {
          parsedJson = JSON.parse(result.body.toString("utf8"));
        } catch {
          parsedJson = null;
        }
        const anthropicBody = translateOpenAiChatCompletionToAnthropic(parsedJson, route.model);
        if (isClosed() || res.headersSent) return;
        const bodyBuffer = Buffer.from(JSON.stringify(anthropicBody), "utf8");
        res.writeHead(200, { "Content-Type": "application/json", "Content-Length": String(bodyBuffer.length) });
        res.end(bodyBuffer);
        return;
      }
      if (result.kind === "captured") {
        const quotaHit = detectQuotaExhaustion(result.statusCode, result.headers, result.body);
        if (quotaHit.hit) {
          noteAccountCooldown(harness, cand.account, quotaHit.reason, quotaHit.retryAfterMs, nowFn());
          lastQuotaResp = result;
          continue;
        }
        replayHarnessError(result);
        return;
      }
      if (result.kind === "request_error") {
        if (!firstNetError) firstNetError = result.err;
        continue;
      }
      if (result.kind === "read_error") {
        if (!firstNetError) firstNetError = new Error("personal_pin_upstream_read_error");
        continue;
      }
      return;
    }
    if (lastQuotaResp) {
      replayHarnessError(lastQuotaResp);
      return;
    }
    if (firstNetError) {
      sendErr(502, "api_error", sanitizeText(String(firstNetError?.message || firstNetError), 200));
      return;
    }
    sendErr(503, "configuration_error", `No usable credentials for harness "${harness}".`);
  }

  function buildHealthSnapshot() {
    const activeStore = getAuthStore(liveCfg.account);
    const disk = activeStore.readDiskAuth(liveCfg.account);
    const cached = activeStore.getCachedSnapshot();
    const { caTrustedInEnv, caTrustedInOs, caTrusted } = getCachedCaTrust();
    const keyInfo = getCustomInferenceKeyInfo();
    return {
      ok: true,
      pid: process.pid,
      ...stats,
      port: actualPort(),
      pool: poolStats(),
      credsExists: Boolean(disk),
      tokenExpiresAt: safeIsoDate(disk?.expiresAt),
      cachedTokenExpiresAt: safeIsoDate(cached.expiresAt),
      organizationPinned: Boolean(disk?.organizationUuid || cached.organizationUuid),
      caCertPath,
      caSource: ca.source,
      caTrusted,
      caTrustedInEnv,
      caTrustedInOs,
      upstreamProxyPort,
      llmtrimPort: upstreamProxyPort,
      inferenceUrl: liveCfg.inferenceUrl,
      inferenceModel: liveCfg.inferenceModel,
      inferenceAuthHeader: liveCfg.inferenceAuthHeader,
      inferenceApiKeyEnv: liveCfg.inferenceApiKeyEnv,
      inferenceApiKeyFile: liveCfg.inferenceApiKeyFile,
      allowPrivateInference,
      inferenceCustom: {
        enabled: Boolean(customInferenceEndpoint),
        origin: customInferenceEndpoint ? customInferenceEndpoint.origin : "",
        host: customInferenceEndpoint ? customInferenceEndpoint.host : "",
        model: liveCfg.inferenceModel,
        authHeader: liveCfg.inferenceAuthHeader,
        keyConfigured: customInferenceEndpoint ? Boolean(keyInfo.key) : false,
        keySource: customInferenceEndpoint ? keyInfo.source : "none",
      },
      quotaFailover: buildFailoverSnapshot(),
      multiHarness: {
        configuredHarnesses: HARNESS_IDS.filter((id) => harnessConfigs[id]),
        catalogSize: unifiedCatalog.length,
        routedRequests: stats.harnessRouting.requests,
        byHarness: { ...stats.harnessRouting.byHarness },
      },
      logFile,
    };
  }

  async function writePrefixThenPipe(req, upstreamReq, prefixChunks, shouldAbort) {
    try {
      for (const chunk of prefixChunks) {
        if (shouldAbort()) return;
        const ok = upstreamReq.write(chunk);
        if (!ok) {
          await new Promise((resolveDrain) => {
            const done = () => {
              upstreamReq.removeListener("drain", done);
              upstreamReq.removeListener("close", done);
              upstreamReq.removeListener("error", done);
              resolveDrain();
            };
            upstreamReq.once("drain", done);
            upstreamReq.once("close", done);
            upstreamReq.once("error", done);
          });
        }
      }
      if (shouldAbort()) return;
      if (req.readableEnded) {
        if (!upstreamReq.writableEnded && !upstreamReq.destroyed) upstreamReq.end();
      } else {
        req.resume();
        req.pipe(upstreamReq);
      }
    } catch {}
  }

  const mitmHttpsServer = https.createServer(
    {
      allowHalfOpen: true,
      noDelay: true,
      key: apiLeaf.key,
      cert: apiLeaf.cert,
      SNICallback(servername, cb) {
        const sni = String(servername || "").toLowerCase();
        const ctx = tlsContexts.get(sni);
        if (!ctx) {
          cb(new Error("unrecognized_sni_host"));
          return;
        }
        cb(null, ctx);
      },
    },
    async (req, res) => {
      try {
        const parsedHost = parseHostPort(req.headers.host, 443);
        if (!parsedHost || !INTERCEPT_HOSTS.has(parsedHost.host) || parsedHost.port !== 443) {
          res.writeHead(parsedHost ? 421 : 400, { "Content-Type": "application/json", Connection: "close" });
          res.end(JSON.stringify({ error: "invalid_host_header" }));
          return;
        }
        const host = parsedHost.host;
        const tunnelHost = req.socket?._connectTargetHost || "";
        const sniHost = typeof req.socket?.servername === "string" ? req.socket.servername.toLowerCase() : "";
        if ((tunnelHost && host !== tunnelHost) || (sniHost && host !== sniHost)) {
          res.writeHead(421, { "Content-Type": "application/json", Connection: "close" });
          res.end(JSON.stringify({ error: "misdirected_host" }));
          return;
        }

        const method = (req.method || "GET").toUpperCase();
        const path = req.url || "/";
        const cleanPath = canonicalizeRequestPath(path);
        if (!cleanPath || hasPathTraversalSegments(path)) {
          res.writeHead(400, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "invalid_request_path" }));
          return;
        }

        const reqMode = liveCfg.artifactMode;
        const reqAccount = liveCfg.account;
        const activeAuthStore = getAuthStore(reqAccount);

        const rawKind = classifyRoute(host, method, path, liveCfg);
        const isJwt = isJwtBearer(getHeaderValue(req.headers, "authorization"));
        const canReclassifyToWorker =
          rawKind === "rc" ||
          (reqMode !== "read-only" && reqMode !== "block" && (rawKind === "artifacts" || rawKind === "artifacts_read"));
        const kind = canReclassifyToWorker && isJwt ? "rc_worker" : rawKind;

        const isPinnedKind = kind === "rc" || kind === "artifacts" || kind === "artifacts_read";
        const shouldPinPrimaryAuth =
          kind === "rc" ||
          ((kind === "artifacts" || kind === "artifacts_read") && reqMode !== "all-to-all" && reqMode !== "off");
        const sse = isSseRequest(path, req.headers, method);
        const useDirect =
          stats.upstreamDirect &&
          (kind === "rc" || kind === "rc_worker" || kind === "artifacts" || kind === "artifacts_read");
        const selectedAgent = useDirect ? directUpstreamAgent : proxiedUpstreamAgent;

        let finished = false;
        let clientAborted = false;
        let currentUpstreamReq = null;
        const isResponseClosed = () => clientAborted || res.destroyed || res.writableEnded;
        const abortUpstream = () => {
          if (!finished && currentUpstreamReq && !currentUpstreamReq.destroyed) {
            currentUpstreamReq.destroy();
          }
        };
        req.on("error", () => {
          clientAborted = true;
          abortUpstream();
        });
        req.on("aborted", () => {
          clientAborted = true;
          abortUpstream();
        });
        res.on("close", () => {
          if (!res.writableEnded) {
            clientAborted = true;
            abortUpstream();
          }
        });

        const sendBlocked403 = (message, closeConn = false) => {
          stats.counts.artifacts_blocked = (stats.counts.artifacts_blocked || 0) + 1;
          logFn(sanitizeText(`artifact_blocked mode=${reqMode} path=${method} ${host}${cleanPath}`, 400));
          finished = true;
          if (isResponseClosed() || res.headersSent) return;
          const headers = { "Content-Type": "application/json" };
          if (closeConn) headers.Connection = "close";
          res.writeHead(403, headers);
          res.end(
            JSON.stringify({
              error: "personal_pin_blocked_by_mode",
              mode: reqMode,
              message,
            }),
          );
        };

        if (kind === "artifacts_blocked") {
          sendBlocked403("Blocked locally by personal-pin mode.", true);
          return;
        }

        const contentLenRaw = getHeaderValue(req.headers, "content-length").trim();
        const contentLen = contentLenRaw ? Number(contentLenRaw) : 0;

        let bodyPlan = { ok: true, buffered: false, body: null, prefixChunks: [] };

        // Unified multi-harness model catalog: serve GET /v1/models locally when harness
        // model catalogs are configured (custom inference passthrough keeps precedence).
        if (
          kind === "inference" &&
          method === "GET" &&
          !customInferenceEndpoint &&
          unifiedCatalog.length > 0 &&
          (cleanPath === "/v1/models" || cleanPath.startsWith("/v1/models/"))
        ) {
          stats.counts.inference = (stats.counts.inference || 0) + 1;
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              data: unifiedCatalog.map((m) => ({ id: m.id, display_name: m.label, description: m.description })),
            }),
          );
          return;
        }

        // Multi-harness model routing: inspect the JSON body model and route inference to a
        // configured harness backend. RC/Artifacts are never touched by this branch.
        if (kind === "inference" && hasHarnessConfigs && (method === "POST" || method === "PUT") && isJsonContentType(req.headers)) {
          if (contentLenRaw === "" || (Number.isFinite(contentLen) && contentLen >= 0 && contentLen <= MAX_CUSTOM_INFERENCE_BODY_BYTES)) {
            const inspectPlan = await readBoundedBody(req, MAX_CUSTOM_INFERENCE_BODY_BYTES, res);
            if (!inspectPlan.ok || isResponseClosed()) return;
            if (inspectPlan.buffered) {
              let parsedPayload = null;
              try {
                parsedPayload = JSON.parse(inspectPlan.body.toString("utf8"));
              } catch {
                parsedPayload = null;
              }
              const parsedObj =
                parsedPayload && typeof parsedPayload === "object" && !Array.isArray(parsedPayload) ? parsedPayload : null;
              const route = parsedObj && typeof parsedObj.model === "string" ? parseHarnessModelRef(parsedObj.model, harnessConfigs) : null;
              if (route && route.harness !== "claude") {
                await handleMultiHarnessInference(route, parsedObj, { req, res, method, path, cleanPath });
                return;
              }
              if (parsedObj && route) {
                // claude/<model> prefix or alias: strip the prefix and continue with normal
                // Anthropic inference routing (session account or Claude quota failover).
                parsedObj.model = route.model;
                bodyPlan = { ok: true, buffered: true, body: Buffer.from(JSON.stringify(parsedObj), "utf8"), prefixChunks: [] };
              } else {
                bodyPlan = { ok: true, buffered: true, body: inspectPlan.body, prefixChunks: [] };
              }
            }
            // Oversized chunked body: fall through without inspection (legacy behavior).
          }
        }

        if (kind === "inference" && customInferenceEndpoint) {
          stats.counts.inference_custom = (stats.counts.inference_custom || 0) + 1;

          const sendCustomError = (statusCode, errorType, message, closeConn = false) => {
            finished = true;
            if (isResponseClosed() || res.headersSent) return;
            const hdrs = { "Content-Type": "application/json" };
            if (closeConn) hdrs.Connection = "close";
            res.writeHead(statusCode, hdrs);
            res.end(JSON.stringify({ type: "error", error: { type: errorType, message } }));
          };

          const keyInfo = getCustomInferenceKeyInfo();
          if (keyInfo.source === "error") {
            logFn(sanitizeText(`custom_inference_key_error host=${customInferenceEndpoint.host} err=${keyInfo.error || "key_error"}`, 300));
            sendCustomError(503, "configuration_error", keyInfo.error || "Custom inference API key could not be loaded.");
            return;
          }
          if (!keyInfo.key && !customInferenceEndpoint.isLoopback) {
            logFn(sanitizeText(`custom_inference_missing_key host=${customInferenceEndpoint.host}`, 300));
            sendCustomError(
              503,
              "configuration_error",
              `Custom inference API key is required for ${customInferenceEndpoint.host}.`,
            );
            return;
          }

          let bufferedBody = null;
          const shouldRewriteModel =
            method === "POST" && Boolean(liveCfg.inferenceModel) && isJsonContentType(req.headers);

          if (shouldRewriteModel) {
            if (
              contentLenRaw !== "" &&
              (!Number.isFinite(contentLen) || contentLen < 0 || contentLen > MAX_CUSTOM_INFERENCE_BODY_BYTES)
            ) {
              sendCustomError(413, "request_too_large", "Inference request body exceeds 16 MB limit.", true);
              return;
            }
            const customBodyPlan = await readBoundedBody(req, MAX_CUSTOM_INFERENCE_BODY_BYTES, res);
            if (!customBodyPlan.ok || isResponseClosed()) return;
            if (!customBodyPlan.buffered) {
              sendCustomError(413, "request_too_large", "Inference request body exceeds 16 MB limit.", true);
              return;
            }
            let parsedPayload;
            try {
              parsedPayload = JSON.parse(customBodyPlan.body.toString("utf8"));
            } catch {
              sendCustomError(400, "invalid_request_error", "Invalid JSON inference request body.");
              return;
            }
            if (!parsedPayload || typeof parsedPayload !== "object" || Array.isArray(parsedPayload)) {
              sendCustomError(400, "invalid_request_error", "Inference request body must be a JSON object.");
              return;
            }
            const rewrittenModel = resolveInferenceModel(parsedPayload.model, liveCfg.inferenceModel);
            if (typeof rewrittenModel === "string" && rewrittenModel) {
              parsedPayload.model = rewrittenModel;
            }
            bufferedBody = Buffer.from(JSON.stringify(parsedPayload), "utf8");
          }

          const targetPath = joinInferenceTargetPath(customInferenceEndpoint.pathname, path);
          const customHeaders = buildCustomInferenceHeaders(req.headers, {
            endpoint: customInferenceEndpoint,
            key: keyInfo.key,
            authHeader: liveCfg.inferenceAuthHeader,
            contentLength: bufferedBody ? bufferedBody.length : null,
          });
          const transport = customInferenceEndpoint.protocol === "https:" ? https : http;

          await new Promise((resolveCustom) => {
            if (isResponseClosed() || res.headersSent) {
              resolveCustom();
              return;
            }
            let reqSettled = false;
            let upstreamResRef = null;
            const settle = () => {
              if (reqSettled) return;
              reqSettled = true;
              res.removeListener("error", onResError);
              resolveCustom();
            };
            const onResError = () => {
              clientAborted = true;
              if (upstreamResRef && !upstreamResRef.destroyed) upstreamResRef.destroy();
              if (!upstreamReq.destroyed) upstreamReq.destroy();
              settle();
            };
            res.on("error", onResError);

            const upstreamReq = transport.request(
              {
                hostname: customInferenceEndpoint.hostname,
                port: customInferenceEndpoint.port,
                path: targetPath,
                method,
                headers: customHeaders,
                agent: customInferenceAgent,
                noDelay: true,
              },
              (upstreamRes) => {
                upstreamResRef = upstreamRes;
                if (isResponseClosed() || res.headersSent) {
                  upstreamRes.destroy();
                  settle();
                  return;
                }
                const statusCode = upstreamRes.statusCode || 502;
                const respCt = String(upstreamRes.headers["content-type"] || "").toLowerCase();
                if (respCt.includes("text/event-stream")) {
                  upstreamReq.setTimeout(0);
                }
                res.writeHead(statusCode, sanitizeResponseHeaders(upstreamRes.headers));
                upstreamRes.once("end", () => {
                  finished = true;
                  settle();
                });
                upstreamRes.once("error", () => {
                  finished = true;
                  if (!res.destroyed) res.destroy();
                  settle();
                });
                upstreamRes.once("close", () => {
                  if (reqSettled) return;
                  finished = true;
                  if (upstreamRes.complete) {
                    if (!res.writableEnded && !res.destroyed) res.end();
                  } else if (!res.destroyed) {
                    res.destroy();
                  }
                  settle();
                });
                upstreamRes.pipe(res);
              },
            );

            currentUpstreamReq = upstreamReq;
            if (!sse) {
              upstreamReq.setTimeout(UPSTREAM_IDLE_TIMEOUT_MS, () => {
                upstreamReq.destroy(new Error("personal_pin_custom_inference_timeout"));
              });
            } else {
              upstreamReq.setTimeout(0);
            }

            const cleanupReqPipe = () => {
              if (bufferedBody === null) {
                try {
                  req.unpipe(upstreamReq);
                } catch {}
                if (!req.destroyed) req.pause();
              }
            };

            upstreamReq.on("error", (err) => {
              cleanupReqPipe();
              if (currentUpstreamReq !== upstreamReq) {
                settle();
                return;
              }
              if (err?.message === "blocked_connect_target") {
                sendCustomError(
                  403,
                  "forbidden_error",
                  "Custom inference endpoint resolved to a blocked IP address.",
                  true,
                );
              } else {
                sendCustomError(502, "api_error", sanitizeText(String(err?.message || err), 200), true);
              }
              settle();
            });
            upstreamReq.once("close", () => {
              if (!reqSettled && !upstreamResRef) {
                cleanupReqPipe();
                if (currentUpstreamReq === upstreamReq) {
                  sendCustomError(502, "api_error", "Custom inference upstream connection closed.", true);
                }
                settle();
              }
            });

            if (bufferedBody !== null) {
              upstreamReq.end(bufferedBody);
            } else {
              writePrefixThenPipe(
                req,
                upstreamReq,
                [],
                () => reqSettled || isResponseClosed() || upstreamReq.destroyed,
              );
            }
          });
          return;
        }

        const readFallbackEnabled = isReadFallbackMode(reqMode);
        const isArtifactReadRoute = kind === "artifacts_read";
        const isArtifactRpcPostRoute =
          kind === "artifacts" && method === "POST" && isArtifactsMcpRpcPath(host, cleanPath);
        const couldUseReadFallback = readFallbackEnabled && (isArtifactReadRoute || isArtifactRpcPostRoute);

        let bodyPreBuffered = false;
        if (reqMode === "read-only" && isArtifactRpcPostRoute) {
          if (contentLenRaw !== "" && (!Number.isFinite(contentLen) || contentLen < 0 || contentLen > MAX_RETRY_BODY_BYTES)) {
            sendBlocked403("Write/upload blocked locally by personal-pin read-only mode.", true);
            return;
          }
          bodyPlan = await readBoundedBody(req, MAX_RETRY_BODY_BYTES, res);
          if (!bodyPlan.ok || isResponseClosed()) return;
          if (!bodyPlan.buffered || !isAllowedInReadOnlyArtifactRpcBody(bodyPlan.body)) {
            sendBlocked403("Write/upload blocked locally by personal-pin read-only mode.", !bodyPlan.buffered);
            return;
          }
          bodyPreBuffered = true;
        }

        stats.counts[kind] = (stats.counts[kind] || 0) + 1;

        let pinnedAuth = null;
        if (shouldPinPrimaryAuth) {
          pinnedAuth = await activeAuthStore.getPinnedAuth(reqAccount);
          if (isResponseClosed()) return;
          if (pinnedAuth?.accessToken) {
            stats.lastPinnedAt = new Date().toISOString();
            stats.lastPinnedPath = sanitizeText(`${method} ${host}${cleanPath}`, 300);
          }
        }

        const wantBufferForRetry =
          isPinnedKind &&
          (Boolean(pinnedAuth?.accessToken) || couldUseReadFallback) &&
          !sse &&
          !(Number.isFinite(contentLen) && contentLen > MAX_RETRY_BODY_BYTES);

        if (!bodyPreBuffered && !bodyPlan.buffered && wantBufferForRetry) {
          bodyPlan = await readBoundedBody(req, MAX_RETRY_BODY_BYTES, res);
          if (!bodyPlan.ok || isResponseClosed()) return;
        }

        const canRetry =
          bodyPlan.buffered &&
          isPinnedKind &&
          (Boolean(pinnedAuth?.accessToken) || couldUseReadFallback);
        const readFallbackEligible =
          canRetry &&
          readFallbackEnabled &&
          (isArtifactReadRoute || (isArtifactRpcPostRoute && isReadOnlyArtifactRpcBody(bodyPlan.body)));

        const sendMissingPinnedCreds503 = () => {
          finished = true;
          if (isResponseClosed() || res.headersSent) return;
          res.writeHead(503, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              error: "personal_pin_missing_pinned_credentials",
              account: reqAccount,
              message: `Pinned credentials for account "${reqAccount}" are missing or expired.`,
            }),
          );
        };

        const dispatchSingleRequest = (outHeaders, captureStatusFn, onBeforePipe = null) => {
          return new Promise((resolve) => {
            if (isResponseClosed() || res.headersSent) {
              resolve({ kind: "closed" });
              return;
            }

            let reqSettled = false;
            let upstreamResRef = null;
            const settle = (result) => {
              if (reqSettled) return;
              reqSettled = true;
              res.removeListener("error", onResError);
              resolve(result);
            };
            const onResError = () => {
              clientAborted = true;
              if (upstreamResRef && !upstreamResRef.destroyed) upstreamResRef.destroy();
              if (!upstreamReq.destroyed) upstreamReq.destroy();
              settle({ kind: "closed" });
            };
            res.on("error", onResError);

            const requestHeaders = bodyPlan.buffered
              ? prepareBufferedRequestHeaders(outHeaders, method, bodyPlan.body.length)
              : stripHopByHopHeaders(outHeaders, true);

            const upstreamReq = https.request(
              {
                hostname: host,
                port: 443,
                path,
                method,
                headers: requestHeaders,
                agent: selectedAgent,
              },
              (upstreamRes) => {
                upstreamResRef = upstreamRes;
                if (isResponseClosed() || res.headersSent) {
                  upstreamRes.destroy();
                  settle({ kind: "closed" });
                  return;
                }
                const statusCode = upstreamRes.statusCode || 502;
                if (captureStatusFn && captureStatusFn(statusCode)) {
                  readUpstreamBody(upstreamRes, MAX_RETRY_BODY_BYTES).then(
                    (body) => settle({ kind: "captured", statusCode, headers: upstreamRes.headers, body }),
                    (err) => settle({ kind: "upstream_read_error", err }),
                  );
                  return;
                }

                const respCt = String(upstreamRes.headers["content-type"] || "").toLowerCase();
                if (respCt.includes("text/event-stream")) {
                  upstreamReq.setTimeout(0);
                }
                if (onBeforePipe) {
                  onBeforePipe(statusCode);
                }
                if (isResponseClosed() || res.headersSent) {
                  upstreamRes.destroy();
                  settle({ kind: "closed" });
                  return;
                }

                res.writeHead(statusCode, sanitizeResponseHeaders(upstreamRes.headers));
                upstreamRes.once("end", () => {
                  finished = true;
                  settle({ kind: "piped", statusCode });
                });
                upstreamRes.once("error", () => {
                  finished = true;
                  if (!res.destroyed) res.destroy();
                  settle({ kind: "piped_error", statusCode });
                });
                upstreamRes.once("close", () => {
                  if (reqSettled) return;
                  finished = true;
                  if (upstreamRes.complete) {
                    if (!res.writableEnded && !res.destroyed) res.end();
                    settle({ kind: "piped", statusCode });
                  } else {
                    if (!res.destroyed) res.destroy();
                    settle({ kind: "piped_error", statusCode });
                  }
                });
                upstreamRes.pipe(res);
              },
            );

            currentUpstreamReq = upstreamReq;
            if (!sse) {
              upstreamReq.setTimeout(UPSTREAM_IDLE_TIMEOUT_MS, () => {
                upstreamReq.destroy(new Error("personal_pin_upstream_timeout"));
              });
            } else {
              upstreamReq.setTimeout(0);
            }

            const cleanupReqPipe = () => {
              if (!bodyPlan.buffered) {
                try {
                  req.unpipe(upstreamReq);
                } catch {}
                if (!req.destroyed) req.destroy();
              }
            };

            upstreamReq.on("error", (err) => {
              cleanupReqPipe();
              if (currentUpstreamReq !== upstreamReq) return;
              settle({ kind: "request_error", err });
            });
            upstreamReq.once("close", () => {
              if (!reqSettled && !upstreamResRef) {
                cleanupReqPipe();
                if (currentUpstreamReq === upstreamReq) {
                  settle({ kind: "request_error", err: new Error("personal_pin_upstream_closed") });
                } else {
                  settle({ kind: "closed" });
                }
              }
            });

            if (bodyPlan.buffered) {
              upstreamReq.end(bodyPlan.body);
            } else {
              writePrefixThenPipe(
                req,
                upstreamReq,
                bodyPlan.prefixChunks,
                () => reqSettled || isResponseClosed() || upstreamReq.destroyed,
              );
            }
          });
        };

        const replayCapturedError = (errResp) => {
          finished = true;
          if (isResponseClosed() || res.headersSent) return;
          res.writeHead(errResp.statusCode || 502, sanitizeReplayHeaders(errResp.headers, errResp.body.length));
          res.end(errResp.body);
        };

        const sendUpstreamError502 = (err) => {
          finished = true;
          if (isResponseClosed() || res.headersSent) return;
          res.writeHead(502, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              error: "personal_pin_upstream_error",
              message: sanitizeText(String(err?.message || err), 200),
            }),
          );
        };

        const sendUpstreamReadError = () => {
          finished = true;
          if (isResponseClosed() || res.headersSent) return;
          res.writeHead(502, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "personal_pin_upstream_read_error" }));
        };

        const runPinnedPrimaryAttempt = async (allowFallbackCapture, targetAuth = pinnedAuth, asFallbackHit = false) => {
          // Fail closed when pinned credentials are absent so session credentials never leak onto /rc or pinned writes.
          if (!targetAuth?.accessToken) {
            if (!asFallbackHit) sendMissingPinnedCreds503();
            return { done: !asFallbackHit };
          }

          const captureFn = (code) => {
            if (canRetry && targetAuth?.accessToken && code === 401) return true;
            if (allowFallbackCapture && (code === 403 || code === 404)) return true;
            return false;
          };
          const outHeaders = rewritePinnedHeaders(req.headers, targetAuth);

          let result = await dispatchSingleRequest(
            outHeaders,
            captureFn,
            asFallbackHit ? (code) => code < 400 && recordFallbackHit(reqAccount, code) : null,
          );
          if (isResponseClosed()) {
            finished = true;
            return { done: true };
          }
          if (result.kind === "request_error") {
            if (asFallbackHit) return { done: false, networkError: result };
            sendUpstreamError502(result.err);
            return { done: true };
          }
          if (result.kind === "upstream_read_error") {
            if (asFallbackHit) return { done: false, readError: result };
            sendUpstreamReadError();
            return { done: true };
          }
          if (result.kind === "captured" && result.statusCode === 401) {
            stats.auth401.detected += 1;
            stats.auth401.lastAt = new Date().toISOString();
            stats.auth401.lastPath = sanitizeText(`${method} ${host}${cleanPath}`, 300);

            const freshAuth = await activeAuthStore.recoverFrom401(reqAccount, targetAuth.accessToken);
            if (isResponseClosed()) {
              finished = true;
              return { done: true };
            }
            if (!freshAuth?.accessToken) {
              stats.auth401.failures += 1;
              logFn(`auth_401 recovery_failed path=${method} ${host}${cleanPath}`);
              if (asFallbackHit) {
                return { done: false, capturedError: result };
              }
              replayCapturedError(result);
              return { done: true };
            }

            const retryCaptureFn = allowFallbackCapture ? (code) => code === 403 || code === 404 : null;
            const recordRetryOutcome = (code) => {
              if (code < 400) {
                stats.auth401.recoveries += 1;
                logFn(`auth_401 retry_succeeded status=${code} path=${method} ${host}${cleanPath}`);
                if (asFallbackHit) recordFallbackHit(reqAccount, code);
              } else if (code === 401) {
                stats.auth401.failures += 1;
                logFn(`auth_401 retry_still_401 path=${method} ${host}${cleanPath}`);
              }
            };
            result = await dispatchSingleRequest(
              rewritePinnedHeaders(req.headers, freshAuth),
              retryCaptureFn,
              recordRetryOutcome,
            );
            if (isResponseClosed()) {
              finished = true;
              return { done: true };
            }
            if (result.kind === "request_error") {
              if (asFallbackHit) return { done: false, networkError: result, freshToken: freshAuth.accessToken };
              sendUpstreamError502(result.err);
              return { done: true };
            }
            if (result.kind === "upstream_read_error") {
              if (asFallbackHit) return { done: false, readError: result, freshToken: freshAuth.accessToken };
              sendUpstreamReadError();
              return { done: true };
            }
            if (result.kind === "piped") {
              return { done: true, freshToken: freshAuth.accessToken };
            }
            if (result.kind === "captured") {
              return { done: false, capturedError: result, freshToken: freshAuth.accessToken };
            }
          }
          if (result.kind === "captured") {
            return { done: false, capturedError: result };
          }
          return { done: true };
        };

        const seenTokens = new Set();
        let firstErrorResponse = null;
        let fallbackAttemptRecorded = false;

        const recordFallbackAttempt = () => {
          if (fallbackAttemptRecorded) return;
          fallbackAttemptRecorded = true;
          stats.artifactReadFallback.attempts += 1;
        };

        const recordFallbackHit = (accountName, statusCode) => {
          stats.artifactReadFallback.hits += 1;
          stats.artifactReadFallback.lastAccount = sanitizeText(accountName, 64);
          stats.artifactReadFallback.lastPath = sanitizeText(`${method} ${host}${cleanPath}`, 300);
          logFn(
            `artifact_read_fallback hit account=${accountName} status=${statusCode} path=${method} ${host}${cleanPath}`,
          );
        };

        if (kind === "inference" && !customInferenceEndpoint && liveCfg.quotaFailover) {
          const failoverHandled = await (async () => {
            if (isResponseClosed() || res.headersSent) return true;
            let foBody;
            if (bodyPlan.buffered) {
              foBody = bodyPlan; // already inspected/buffered by multi-harness routing above
            } else {
              if (contentLenRaw !== "" && (!Number.isFinite(contentLen) || contentLen < 0 || contentLen > MAX_RETRY_BODY_BYTES)) {
                return false; // body too large to replay safely: keep legacy pass-through
              }
              foBody = await readBoundedBody(req, MAX_RETRY_BODY_BYTES, res);
              if (isResponseClosed()) return true;
              if (!foBody.ok) return true;
              if (!foBody.buffered) return false; // oversized: legacy pass-through
            }

            const at = nowFn();
            const pool = buildHarnessPool("claude", at);
            const poolState = getHarnessState("claude");
            const incomingTok = extractBearerToken(req.headers);

            const eligibleNames = new Set(
              pool.accounts.filter((a) => a.status === "active" && a.credsOk).map((a) => a.account),
            );
            if (eligibleNames.size === 0) return false; // no pooled credentials: legacy pass-through

            // Resolve tokens for every pooled account (auth stores cache by stat key, so repeat
            // calls are cheap) so the session's own account can be identified even while cooling down.
            const authsByAccount = new Map();
            for (const entry of pool.accounts) {
              if (!entry.credsOk) continue;
              const store = getAuthStore(entry.account);
              const auth = await store.getPinnedAuth(entry.account);
              if (isResponseClosed()) return true;
              if (auth?.accessToken) authsByAccount.set(entry.account, auth);
            }
            if (authsByAccount.size === 0) return false;

            const sessionAccountName = incomingTok
              ? [...authsByAccount.entries()].find(([, a]) => a.accessToken === incomingTok)?.[0] ?? null
              : null;

            // Try order: eligible session account first (original headers preserve context), then the
            // tracked active account, then the remaining eligible accounts. Each account is tried at
            // most once per request, and cooling/exhausted accounts are never contacted.
            const ordered = [];
            const seen = new Set();
            const pushName = (name) => {
              if (!name || seen.has(name) || !eligibleNames.has(name) || !authsByAccount.has(name)) return;
              seen.add(name);
              ordered.push(name);
            };
            pushName(sessionAccountName);
            pushName(poolState.activeAccount);
            for (const name of eligibleNames) pushName(name);
            if (ordered.length === 0) return false;

            const tryOrder = ordered.map((name) => ({
              account: name,
              auth: authsByAccount.get(name),
              useOriginalHeaders: name === sessionAccountName,
            }));

            // The request body was fully buffered above so each candidate replay is byte-identical.
            bodyPlan = { ok: true, buffered: true, body: foBody.body, prefixChunks: [] };

            let rotationRecorded = false;
            let lastQuotaResp = null;
            let firstNetError = null;
            let proactiveReason = null;

            for (const cand of tryOrder) {
              if (isResponseClosed()) {
                finished = true;
                return true;
              }
              const isSessionCandidate = cand.useOriginalHeaders;
              const outHeaders = cand.useOriginalHeaders ? { ...req.headers } : rewritePinnedHeaders(req.headers, cand.auth);
              const captureFn = (code) => code === 429 || (code >= 400 && code < 500);
              const result = await dispatchSingleRequest(outHeaders, captureFn);
              if (result.kind === "closed") {
                finished = true;
                return true;
              }
              if (result.kind === "piped") {
                if (isSessionCandidate) {
                  poolState.activeAccount = sessionAccountName;
                } else if (poolState.activeAccount !== cand.account) {
                  const fromAccount = sessionAccountName ?? poolState.activeAccount;
                  if (!rotationRecorded) {
                    recordRotation("claude", fromAccount, cand.account, proactiveReason || "quota_failover", at);
                    rotationRecorded = true;
                  } else {
                    poolState.activeAccount = cand.account;
                  }
                }
                return true;
              }
              if (result.kind === "captured") {
                const quotaHit = detectQuotaExhaustion(result.statusCode, result.headers, result.body);
                if (quotaHit.hit) {
                  noteAccountCooldown("claude", cand.account, quotaHit.reason, quotaHit.retryAfterMs, nowFn());
                  lastQuotaResp = result;
                  if (isSessionCandidate) proactiveReason = quotaHit.reason;
                  continue;
                }
                replayCapturedError(result);
                return true;
              }              if (result.kind === "request_error") {
                if (!firstNetError) firstNetError = result.err;
                continue;
              }
              if (result.kind === "upstream_read_error") {
                if (!firstNetError) firstNetError = new Error("personal_pin_upstream_read_error");
                continue;
              }
              return true;
            }

            if (lastQuotaResp) {
              replayCapturedError(lastQuotaResp);
              return true;
            }
            if (firstNetError) {
              sendUpstreamError502(firstNetError);
              return true;
            }
            return false;
          })();
          if (failoverHandled) return;
        }

        if (!readFallbackEligible) {
          if (!shouldPinPrimaryAuth) {
            const passRes = await dispatchSingleRequest({ ...req.headers }, null);
            if (passRes.kind === "request_error") sendUpstreamError502(passRes.err);
            else if (passRes.kind === "upstream_read_error") sendUpstreamReadError();
            return;
          }
          if (!pinnedAuth?.accessToken) {
            sendMissingPinnedCreds503();
            return;
          }
          await runPinnedPrimaryAttempt(false, pinnedAuth, false);
          return;
        }

        const fallbackCaptureFn = (code) => code === 401 || code === 403 || code === 404;

        const tryFallbackCandidate = async (
          accountLabel,
          outHeaders,
          acctStore = null,
          usedToken = "",
          isPrimary = false,
        ) => {
          if (!isPrimary) recordFallbackAttempt();
          const recordBeforePipe = (code) => {
            if (!isPrimary && code < 400) {
              recordFallbackHit(accountLabel, code);
            }
          };
          let candRes = await dispatchSingleRequest(outHeaders, fallbackCaptureFn, recordBeforePipe);
          if (isResponseClosed()) {
            finished = true;
            return true;
          }
          if (candRes.kind === "captured" && candRes.statusCode === 401 && acctStore && usedToken) {
            const freshAcctAuth = await acctStore.recoverFrom401(accountLabel, usedToken);
            if (isResponseClosed()) {
              finished = true;
              return true;
            }
            if (freshAcctAuth?.accessToken && !seenTokens.has(freshAcctAuth.accessToken)) {
              seenTokens.add(freshAcctAuth.accessToken);
              candRes = await dispatchSingleRequest(
                rewritePinnedHeaders(req.headers, freshAcctAuth),
                fallbackCaptureFn,
                recordBeforePipe,
              );
              if (isResponseClosed()) {
                finished = true;
                return true;
              }
            }
          }
          if (candRes.kind === "piped") {
            return true;
          }
          if (candRes.kind === "captured") {
            if (!firstErrorResponse) firstErrorResponse = candRes;
            return false;
          }
          if (candRes.kind === "request_error" || candRes.kind === "upstream_read_error") {
            if (!firstErrorResponse) {
              if (candRes.kind === "request_error") sendUpstreamError502(candRes.err);
              else sendUpstreamReadError();
              return true;
            }
          }
          return false;
        };

        const incomingToken = extractBearerToken(req.headers);
        const sessionKey = incomingToken || getHeaderValue(req.headers, "x-api-key").trim();

        if (reqMode === "all-to-all") {
          // Candidate 1: active session's original headers unmodified
          if (sessionKey && !seenTokens.has(sessionKey)) {
            seenTokens.add(sessionKey);
            if (await tryFallbackCandidate("session", { ...req.headers }, null, "", true)) return;
          }
          // Candidate 2: configured pinned account (with 401 recovery)
          const cfgPinnedAuth = await activeAuthStore.getPinnedAuth(reqAccount);
          if (isResponseClosed()) {
            finished = true;
            return;
          }
          if (cfgPinnedAuth?.accessToken && !seenTokens.has(cfgPinnedAuth.accessToken)) {
            seenTokens.add(cfgPinnedAuth.accessToken);
            recordFallbackAttempt();
            const pinRes = await runPinnedPrimaryAttempt(true, cfgPinnedAuth, true);
            if (pinRes.freshToken) seenTokens.add(pinRes.freshToken);
            if (pinRes.done) return;
            if (!firstErrorResponse && pinRes.capturedError) firstErrorResponse = pinRes.capturedError;
          }
        } else {
          // all-to-one Candidate 1: configured pinned account (with 401 recovery)
          if (pinnedAuth?.accessToken) {
            seenTokens.add(pinnedAuth.accessToken);
            const primary = await runPinnedPrimaryAttempt(true, pinnedAuth, false);
            if (primary.freshToken) seenTokens.add(primary.freshToken);
            if (primary.done) return;
            firstErrorResponse = primary.capturedError || null;
          }
          // all-to-one Candidate 2: active session's original headers unmodified
          if (sessionKey && !seenTokens.has(sessionKey)) {
            seenTokens.add(sessionKey);
            if (await tryFallbackCandidate("session", { ...req.headers })) return;
          }
        }

        // Candidate 3+: remaining discovered logged-in Claude accounts
        const discovered = discoverAccountsFn(deps.accountsBaseDir, reqAccount) || [];
        for (const entry of discovered) {
          const acctName = typeof entry === "string" ? entry : entry?.account;
          if (!acctName || acctName === reqAccount || !isValidAccountName(acctName)) continue;
          const acctStore = getAuthStore(acctName, entry?.credsPath, entry?.claudeJsonPath);
          const acctAuth = await acctStore.getPinnedAuth(acctName);
          if (isResponseClosed()) {
            finished = true;
            return;
          }
          if (!acctAuth?.accessToken || seenTokens.has(acctAuth.accessToken)) continue;
          seenTokens.add(acctAuth.accessToken);
          if (
            await tryFallbackCandidate(
              acctName,
              rewritePinnedHeaders(req.headers, acctAuth),
              acctStore,
              acctAuth.accessToken,
            )
          ) {
            return;
          }
        }

        if (firstErrorResponse) {
          replayCapturedError(firstErrorResponse);
          return;
        }

        sendMissingPinnedCreds503();
      } catch (err) {
        logFn(`mitm_request_unhandled_error err=${String(err?.message || err)}`);
        if (!res.destroyed && !res.headersSent) {
          res.writeHead(502, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "personal_pin_internal_error" }));
        } else if (!res.destroyed) {
          res.destroy();
        }
      }
    },
  );
  mitmHttpsServer.keepAliveTimeout = 30_000;
  mitmHttpsServer.headersTimeout = 35_000;
  mitmHttpsServer.requestTimeout = 0;
  mitmHttpsServer.httpAllowHalfOpen = true;

  mitmHttpsServer.on("secureConnection", (tlsSock) => {
    trackSocket(tlsSock);
    tlsSock.setNoDelay?.(true);
    tlsSock._parent?.setNoDelay?.(true);
    tlsSock.on("error", () => {});
    const parent = tlsSock._parent;
    if (parent && tunnelTargets.has(parent)) {
      tlsSock._connectTargetHost = tunnelTargets.get(parent);
    }
    tlsSock.once("close", () => {
      if (parent && !parent.destroyed) parent.destroy();
    });
  });

  mitmHttpsServer.on("upgrade", async (req, clientTlsSock, head) => {
    trackSocket(clientTlsSock);
    clientTlsSock.on("error", () => {});

    const abortUpgrade = (statusLine, body = "") => {
      if (!clientTlsSock.destroyed) {
        try {
          clientTlsSock.end(
            `${statusLine}\r\nConnection: close\r\n${body ? `Content-Type: application/json\r\nContent-Length: ${Buffer.byteLength(body)}\r\n` : ""}\r\n${body}`,
          );
        } catch {}
        const timer = setTimeout(() => {
          if (!clientTlsSock.destroyed) clientTlsSock.destroy();
        }, 200);
        timer.unref();
      }
    };

    try {
      const parsedHost = parseHostPort(req.headers.host, 443);
      if (!parsedHost || !INTERCEPT_HOSTS.has(parsedHost.host) || parsedHost.port !== 443) {
        abortUpgrade(parsedHost ? "HTTP/1.1 421 Misdirected Request" : "HTTP/1.1 400 Bad Request");
        return;
      }
      const host = parsedHost.host;
      const tunnelHost = req.socket?._connectTargetHost || clientTlsSock._connectTargetHost || "";
      const sniHost =
        typeof clientTlsSock.servername === "string" ? clientTlsSock.servername.toLowerCase() : "";
      if ((tunnelHost && host !== tunnelHost) || (sniHost && host !== sniHost)) {
        abortUpgrade("HTTP/1.1 421 Misdirected Request");
        return;
      }

      const method = (req.method || "GET").toUpperCase();
      const path = req.url || "/";
      const cleanPath = canonicalizeRequestPath(path);
      if (!cleanPath || hasPathTraversalSegments(path)) {
        abortUpgrade("HTTP/1.1 400 Bad Request");
        return;
      }

      const reqMode = liveCfg.artifactMode;
      const reqAccount = liveCfg.account;
      const rawKind = classifyRoute(host, method, path, liveCfg);
      const isBlockedReadOnlyWs =
        reqMode === "read-only" &&
        (host === "mcp-proxy.anthropic.com" ||
          rawKind === "artifacts" ||
          rawKind === "artifacts_read" ||
          (host === "api.anthropic.com" && isFilesApiPath(cleanPath)));
      if (rawKind === "artifacts_blocked" || isBlockedReadOnlyWs) {
        stats.counts.artifacts_blocked = (stats.counts.artifacts_blocked || 0) + 1;
        logFn(sanitizeText(`artifact_ws_blocked mode=${reqMode} path=${method} ${host}${cleanPath}`, 400));
        abortUpgrade(
          "HTTP/1.1 403 Forbidden",
          JSON.stringify({
            error: "personal_pin_blocked_by_mode",
            mode: reqMode,
            message:
              reqMode === "read-only"
                ? "WebSocket upgrade blocked locally by personal-pin read-only mode."
                : "Blocked locally by personal-pin mode.",
          }),
        );
        return;
      }

      const isJwt = isJwtBearer(getHeaderValue(req.headers, "authorization"));
      const canReclassifyToWorker =
        rawKind === "rc" ||
        (reqMode !== "read-only" && reqMode !== "block" && (rawKind === "artifacts" || rawKind === "artifacts_read"));
      const kind = canReclassifyToWorker && isJwt ? "rc_worker" : rawKind;
      stats.counts[kind] = (stats.counts[kind] || 0) + 1;

      let outHeaders = { ...req.headers };
      const shouldPinUpgrade =
        kind === "rc" ||
        ((kind === "artifacts" || kind === "artifacts_read") && reqMode !== "all-to-all" && reqMode !== "off");
      if (shouldPinUpgrade) {
        const pinnedAuth = await getAuthStore(reqAccount).getPinnedAuth(reqAccount);
        if (clientTlsSock.destroyed) return;
        if (!pinnedAuth?.accessToken) {
          abortUpgrade(
            "HTTP/1.1 503 Service Unavailable",
            JSON.stringify({
              error: "personal_pin_missing_pinned_credentials",
              account: reqAccount,
            }),
          );
          return;
        }
        outHeaders = rewritePinnedHeaders(req.headers, pinnedAuth);
        stats.lastPinnedAt = new Date().toISOString();
        stats.lastPinnedPath = sanitizeText(`UPGRADE ${host}${cleanPath}`, 300);
      }

      const useDirect =
        stats.upstreamDirect &&
        (kind === "rc" || kind === "rc_worker" || kind === "artifacts" || kind === "artifacts_read");
      const target = resolveUpstreamTarget(host, 443, upstreamHostMap);

      let upstreamTlsSock;
      try {
        upstreamTlsSock = await connectUpstreamTlsSocket(
          {
            tcpHost: target.host,
            tcpPort: target.port,
            viaProxy: !useDirect && Boolean(upstreamProxyPort) && !upstreamHostMap,
            upstreamProxyPort,
            allowDirectFallback: liveCfg.upstreamDirect !== false,
          },
          target.servername,
          caList,
        );
      } catch {
        abortUpgrade("HTTP/1.1 502 Bad Gateway");
        return;
      }

      if (clientTlsSock.destroyed) {
        upstreamTlsSock.destroy();
        return;
      }

      trackSocket(upstreamTlsSock);
      clientTlsSock.setNoDelay(true);
      clientTlsSock.setTimeout(0);
      upstreamTlsSock.setNoDelay(true);
      upstreamTlsSock.setTimeout(0);

      const tearDown = () => {
        if (!upstreamTlsSock.destroyed) upstreamTlsSock.destroy();
        if (!clientTlsSock.destroyed) clientTlsSock.destroy();
      };
      clientTlsSock.on("close", tearDown);
      clientTlsSock.on("error", tearDown);
      upstreamTlsSock.on("close", tearDown);
      upstreamTlsSock.on("error", tearDown);

      upstreamTlsSock.write(serializeUpgradeHead(method, path, outHeaders));
      if (head && head.length > 0) upstreamTlsSock.write(head);
      upstreamTlsSock.pipe(clientTlsSock);
      clientTlsSock.pipe(upstreamTlsSock);
    } catch (err) {
      logFn(`mitm_upgrade_unhandled_error err=${String(err?.message || err)}`);
      abortUpgrade("HTTP/1.1 502 Bad Gateway");
    }
  });

  const proxyServer = http.createServer({ noDelay: true }, async (req, res) => {
    try {
      const cleanUrl = String(req.url || "/").split("?")[0];
      if (
        cleanUrl === "/__personal_pin_health" ||
        cleanUrl === "/__personal_pin_config" ||
        cleanUrl === "/__personal_pin_accounts" ||
        cleanUrl === "/__personal_pin_models"
      ) {
        const portNow = actualPort();
        if (!isAllowedLocalControlHost(req.headers.host, portNow)) {
          res.writeHead(403, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ ok: false, error: "forbidden_host" }));
          return;
        }
        if (!isAllowedLocalControlOrigin(req, portNow)) {
          res.writeHead(403, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ ok: false, error: "forbidden_origin" }));
          return;
        }
        const auth = verifyControlAuth(req, controlToken);
        if (!auth.ok) {
          res.writeHead(401, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ ok: false, error: "unauthorized" }));
          return;
        }

        const respHeaders = {
          "Content-Type": "application/json",
          ...(auth.serverProof ? { "x-personal-pin-server-proof": auth.serverProof } : {}),
        };

        if (req.method === "GET" && cleanUrl === "/__personal_pin_health") {
          res.writeHead(200, respHeaders);
          res.end(JSON.stringify(buildHealthSnapshot()));
          return;
        }

        if (req.method === "GET" && cleanUrl === "/__personal_pin_accounts") {
          res.writeHead(200, respHeaders);
          res.end(JSON.stringify({ ok: true, port: actualPort(), quotaFailover: buildFailoverSnapshot({ full: true }) }));
          return;
        }

        if (req.method === "GET" && cleanUrl === "/__personal_pin_models") {
          res.writeHead(200, respHeaders);
          res.end(
            JSON.stringify({
              ok: true,
              port: actualPort(),
              models: unifiedCatalog,
              harnesses: HARNESS_IDS.filter((id) => harnessConfigs[id]).map((id) => ({
                harness: id,
                protocol: harnessConfigs[id].protocol || HARNESS_PROTOCOL_DEFAULTS[id],
                endpointConfigured: Boolean(harnessConfigs[id].endpoint),
                models: (harnessConfigs[id].models || []).map((m) => m.id),
              })),
            }),
          );
          return;
        }

        if (req.method === "POST" && cleanUrl === "/__personal_pin_config") {
          const ct = getHeaderValue(req.headers, "content-type").trim().toLowerCase();
          if (!ct || !ct.startsWith("application/json")) {
            res.writeHead(403, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ ok: false, error: "invalid_content_type" }));
            return;
          }

          const bodyPlan = await readBoundedBody(req, MAX_CONTROL_BODY_BYTES, res);
          if (!bodyPlan.ok || !bodyPlan.buffered) {
            if (!res.destroyed && !res.headersSent) {
              res.writeHead(400, { "Content-Type": "application/json" });
              res.end(JSON.stringify({ ok: false, error: "invalid_request_body" }));
            }
            return;
          }
          let parsed;
          try {
            parsed = JSON.parse(bodyPlan.body.toString("utf8") || "{}");
          } catch {
            res.writeHead(400, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ ok: false, error: "invalid_json" }));
            return;
          }
          if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
            res.writeHead(400, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ ok: false, error: "invalid_payload" }));
            return;
          }

          const nextCfg = { ...liveCfg };
          let modeExplicit = liveCfg.artifactModeExplicit;
          let accountExplicit = liveCfg.accountExplicit;
          let emailExplicit = liveCfg.emailExplicit;

          if (parsed.artifactMode !== undefined) {
            const normalized = normalizeArtifactMode(String(parsed.artifactMode));
            if (!normalized) {
              res.writeHead(400, { "Content-Type": "application/json" });
              res.end(
                JSON.stringify({
                  ok: false,
                  error: "invalid_artifact_mode",
                  validModes: ARTIFACT_MODES,
                }),
              );
              return;
            }
            nextCfg.artifactMode = normalized;
            modeExplicit = true;
          }
          if (parsed.account !== undefined) {
            const candidateAcct = typeof parsed.account === "string" ? parsed.account.trim() : "";
            if (!isValidAccountName(candidateAcct)) {
              res.writeHead(400, { "Content-Type": "application/json" });
              res.end(JSON.stringify({ ok: false, error: "invalid_account" }));
              return;
            }
            nextCfg.account = candidateAcct;
            accountExplicit = true;
          }
          if (parsed.email !== undefined) {
            if (typeof parsed.email !== "string" || parsed.email.trim().length > 254) {
              res.writeHead(400, { "Content-Type": "application/json" });
              res.end(JSON.stringify({ ok: false, error: "invalid_email" }));
              return;
            }
            nextCfg.email = sanitizeText(parsed.email.trim(), 254);
            emailExplicit = true;
          }
          if (parsed.pinRc !== undefined) {
            if (typeof parsed.pinRc !== "boolean") {
              res.writeHead(400, { "Content-Type": "application/json" });
              res.end(JSON.stringify({ ok: false, error: "invalid_pin_rc" }));
              return;
            }
            nextCfg.pinRc = parsed.pinRc;
          }
          if (parsed.upstreamDirect !== undefined) {
            if (typeof parsed.upstreamDirect !== "boolean") {
              res.writeHead(400, { "Content-Type": "application/json" });
              res.end(JSON.stringify({ ok: false, error: "invalid_upstream_direct" }));
              return;
            }
            nextCfg.upstreamDirect = parsed.upstreamDirect;
          }
          if (parsed.quotaFailover !== undefined) {
            if (typeof parsed.quotaFailover !== "boolean") {
              res.writeHead(400, { "Content-Type": "application/json" });
              res.end(JSON.stringify({ ok: false, error: "invalid_quota_failover" }));
              return;
            }
            nextCfg.quotaFailover = parsed.quotaFailover;
          }
          if (parsed.quotaFailoverCooldownMs !== undefined) {
            const rawCd = Number(parsed.quotaFailoverCooldownMs);
            if (!Number.isFinite(rawCd) || rawCd < 1000 || rawCd > 86_400_000) {
              res.writeHead(400, { "Content-Type": "application/json" });
              res.end(JSON.stringify({ ok: false, error: "invalid_quota_failover_cooldown_ms" }));
              return;
            }
            nextCfg.quotaFailoverCooldownMs = Math.trunc(rawCd);
          }

          if (configFile) {
            savePersistedConfig(nextCfg, configFile);
          }

          liveCfg.artifactMode = nextCfg.artifactMode;
          liveCfg.account = nextCfg.account;
          liveCfg.email = nextCfg.email;
          liveCfg.pinRc = nextCfg.pinRc;
          liveCfg.upstreamDirect = nextCfg.upstreamDirect;
          liveCfg.quotaFailover = Boolean(nextCfg.quotaFailover);
          liveCfg.quotaFailoverCooldownMs = nextCfg.quotaFailoverCooldownMs;
          liveCfg.artifactModeExplicit = modeExplicit;
          liveCfg.accountExplicit = accountExplicit;
          liveCfg.emailExplicit = emailExplicit;

          syncDerivedCfg();
          getAuthStore(liveCfg.account);
          logFn(`config_updated artifactMode=${liveCfg.artifactMode} account=${liveCfg.account} quotaFailover=${liveCfg.quotaFailover}`);

          res.writeHead(200, respHeaders);
          res.end(JSON.stringify(buildHealthSnapshot()));
          return;
        }
      }
      res.writeHead(400, { "Content-Type": "text/plain" });
      res.end("personal-pin CONNECT proxy\n");
    } catch (err) {
      logFn(`control_request_error err=${String(err?.message || err)}`);
      if (!res.destroyed && !res.headersSent) {
        res.writeHead(500, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ ok: false, error: "internal_error" }));
      }
    }
  });
  proxyServer.keepAliveTimeout = 10_000;
  proxyServer.on("connection", trackSocket);

  proxyServer.on("connect", (req, clientSocket, head) => {
    trackSocket(clientSocket);
    clientSocket.setNoDelay?.(true);
    let clientClosed = false;
    clientSocket.once("close", () => {
      clientClosed = true;
    });
    clientSocket.on("error", () => {});

    const parsed = parseHostPort(req.url, 443);
    if (!parsed) {
      try {
        clientSocket.write("HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n");
      } catch {}
      clientSocket.destroy();
      return;
    }

    const targetHost = parsed.host;
    const targetPort = parsed.port;

    if (INTERCEPT_HOSTS.has(targetHost) && targetPort === 443) {
      tunnelTargets.set(clientSocket, targetHost);
      clientSocket.allowHalfOpen = true;
      clientSocket.setKeepAlive(true, 30_000);
      clientSocket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
      if (head && head.length > 0) clientSocket.unshift(head);
      mitmHttpsServer.emit("connection", clientSocket);
      return;
    }

    const target = resolveUpstreamTarget(targetHost, targetPort, upstreamHostMap);
    const explicitlyAllowed = target.mapped || allowConnectHosts.has(targetHost);
    if (!explicitlyAllowed && isBlockedConnectTarget(targetHost)) {
      try {
        clientSocket.write("HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n");
      } catch {}
      clientSocket.destroy();
      return;
    }

    const tunnelPromise =
      !upstreamProxyPort || upstreamHostMap
        ? connectDirectTcp(target.host, target.port, { verifyPublicIp: !explicitlyAllowed })
        : (explicitlyAllowed ? Promise.resolve() : resolveSafeExternalAddress(targetHost)).then(() =>
            connectUpstreamTunnel(target.host, target.port, upstreamProxyPort, {
              allowDirectFallback: liveCfg.upstreamDirect !== false,
              verifyPublicIp: !explicitlyAllowed,
            }),
          );

    tunnelPromise
      .then(({ socket: upstreamSocket }) => {
        if (clientClosed || clientSocket.destroyed) {
          upstreamSocket.destroy();
          return;
        }
        trackSocket(upstreamSocket);
        const destroyBoth = () => {
          if (!upstreamSocket.destroyed) upstreamSocket.destroy();
          if (!clientSocket.destroyed) clientSocket.destroy();
        };
        clientSocket.once("close", destroyBoth);
        clientSocket.on("error", destroyBoth);
        upstreamSocket.once("close", destroyBoth);
        upstreamSocket.on("error", destroyBoth);

        clientSocket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
        if (head && head.length > 0) upstreamSocket.write(head);
        upstreamSocket.pipe(clientSocket);
        clientSocket.pipe(upstreamSocket);
      })
      .catch((err) => {
        if (!clientSocket.destroyed) {
          const status =
            err?.message === "blocked_connect_target"
              ? "HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n"
              : "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n";
          try {
            clientSocket.write(status);
          } catch {}
          clientSocket.destroy();
        }
      });
  });

  function actualPort() {
    const addr = proxyServer.address();
    return addr && typeof addr === "object" ? addr.port : cfg.port;
  }

  await new Promise((resolveListen, rejectListen) => {
    proxyServer.once("error", rejectListen);
    proxyServer.listen(cfg.port, "127.0.0.1", () => {
      proxyServer.removeListener("error", rejectListen);
      resolveListen();
    });
  });

  const boundPort = actualPort();
  if (customInferenceEndpoint && customInferenceEndpoint.isLoopback && customInferenceEndpoint.port === boundPort) {
    await close();
    throw new Error(`Invalid inference URL: cannot point to the personal-pin proxy port (${boundPort}).`);
  }

  async function close() {
    for (const sock of activeSockets) {
      if (!sock.destroyed) sock.destroy();
    }
    directUpstreamAgent.destroy();
    proxiedUpstreamAgent.destroy();
    if (customInferenceAgent) customInferenceAgent.destroy();
    for (const agent of harnessAgents.values()) {
      agent.destroy();
    }
    harnessAgents.clear();
    mitmHttpsServer.closeAllConnections?.();
    proxyServer.closeAllConnections?.();
    await Promise.all([
      mitmHttpsServer.listening ? new Promise((resolveClose) => mitmHttpsServer.close(() => resolveClose())) : Promise.resolve(),
      proxyServer.listening ? new Promise((resolveClose) => proxyServer.close(() => resolveClose())) : Promise.resolve(),
    ]);
  }

  return {
    proxyServer,
    mitmHttpsServer,
    controlToken,
    get authStore() {
      return getAuthStore(liveCfg.account);
    },
    getAuthStore,
    liveCfg,
    stats,
    get port() {
      return actualPort();
    },
    close,
    healthSnapshot: buildHealthSnapshot,
  };
}

function mergeSavedConfig(cfg, configFile = CONFIG_FILE) {
  const saved = loadPersistedConfig(configFile);
  const merged = { ...cfg };
  if (!merged.artifactModeExplicit && saved.artifactMode) {
    merged.artifactMode = saved.artifactMode;
  }
  if (!merged.accountExplicit && saved.account) {
    merged.account = saved.account;
  }
  if (!merged.emailExplicit && saved.email !== undefined) {
    merged.email = saved.email;
  }
  if (!merged.inferenceUrlExplicit && saved.inferenceUrl !== undefined) {
    merged.inferenceUrl = saved.inferenceUrl;
  }
  if (!merged.inferenceModelExplicit && saved.inferenceModel !== undefined) {
    merged.inferenceModel = saved.inferenceModel;
  }
  if (!merged.inferenceAuthHeaderExplicit && saved.inferenceAuthHeader !== undefined) {
    merged.inferenceAuthHeader = saved.inferenceAuthHeader;
  }
  if (!merged.inferenceApiKeyEnvExplicit && saved.inferenceApiKeyEnv !== undefined) {
    merged.inferenceApiKeyEnv = saved.inferenceApiKeyEnv;
  }
  if (!merged.inferenceApiKeyFileExplicit && saved.inferenceApiKeyFile !== undefined) {
    merged.inferenceApiKeyFile = saved.inferenceApiKeyFile;
  }
  if (!merged.quotaFailoverExplicit && saved.quotaFailover !== undefined) {
    merged.quotaFailover = saved.quotaFailover;
  }
  if (saved.quotaFailoverCooldownMs !== undefined && !merged.quotaFailoverCooldownExplicit) {
    merged.quotaFailoverCooldownMs = saved.quotaFailoverCooldownMs;
  }
  merged.quotaFailover = Boolean(merged.quotaFailover);
  if (!Number.isFinite(Number(merged.quotaFailoverCooldownMs))) {
    merged.quotaFailoverCooldownMs = DEFAULT_QUOTA_FAILOVER_COOLDOWN_MS;
  }
  merged.artifactMode = resolveEffectiveArtifactMode(merged);
  merged.pinArtifacts = isArtifactPinningEnabledForMode(merged.artifactMode);
  merged.artifactReadFallback = isReadFallbackMode(merged.artifactMode);
  return merged;
}

function readControlTokenFile(tokenFile = TOKEN_FILE) {
  try {
    const st = lstatSync(tokenFile);
    if (st.isSymbolicLink() || !st.isFile()) return null;
    const parsed = JSON.parse(readFileSync(tokenFile, "utf8"));
    if (!parsed || typeof parsed.token !== "string" || !parsed.token) return null;
    return {
      token: parsed.token,
      pid: Number(parsed.pid),
      port: Number(parsed.port),
    };
  } catch {
    return null;
  }
}

function readPidFile(pidFile = PID_FILE) {
  try {
    const st = lstatSync(pidFile);
    if (st.isSymbolicLink() || !st.isFile()) return null;
    const raw = readFileSync(pidFile, "utf8").trim();
    if (!/^\d+$/.test(raw)) return null;
    const pid = Number(raw);
    return Number.isInteger(pid) && pid > 1 ? pid : null;
  } catch {
    return null;
  }
}

function isPidAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 1) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return err?.code === "EPERM";
  }
}

function isPinDaemonProcess(pid) {
  if (!Number.isInteger(pid) || pid <= 1) return false;
  const selfName = basename(fileURLToPath(import.meta.url));
  if (process.platform === "linux") {
    try {
      const cmdline = readFileSync(`/proc/${pid}/cmdline`, "utf8").split("\0");
      return cmdline.some((arg) => arg === selfName || arg.endsWith(`/${selfName}`) || arg.endsWith(`\\${selfName}`));
    } catch {
      return false;
    }
  }
  try {
    const res = spawnSync("ps", ["-p", String(pid), "-o", "command="], { encoding: "utf8", timeout: 2000 });
    if (res.error || res.status !== 0) return false;
    return String(res.stdout || "").includes(selfName);
  } catch {
    return false;
  }
}

async function acquireLockFile(lockFile = LOCK_FILE, timeoutMs = 8000) {
  assertNotSymlink(dirname(lockFile), "state dir");
  mkdirSync(dirname(lockFile), { recursive: true, mode: 0o700 });
  const deadline = Date.now() + timeoutMs;

  while (true) {
    try {
      assertNotSymlink(lockFile, "lock file");
      const fd = openSync(lockFile, fsConstants.O_CREAT | fsConstants.O_EXCL | fsConstants.O_WRONLY, 0o600);
      try {
        writeFileSync(fd, JSON.stringify({ pid: process.pid, createdAt: Date.now() }) + "\n");
      } finally {
        closeSync(fd);
      }
      return () => {
        try {
          const cur = JSON.parse(readFileSync(lockFile, "utf8"));
          if (cur?.pid === process.pid) unlinkSync(lockFile);
        } catch {}
      };
    } catch (err) {
      if (err?.code !== "EEXIST") throw err;
      let stale = false;
      try {
        const st = lstatSync(lockFile);
        if (st.isSymbolicLink()) {
          stale = true;
        } else {
          const info = JSON.parse(readFileSync(lockFile, "utf8"));
          const holderPid = Number(info?.pid);
          const age = Date.now() - Number(info?.createdAt || 0);
          if (!Number.isInteger(holderPid) || holderPid <= 1 || !isPidAlive(holderPid) || age > 15_000) {
            stale = true;
          }
        }
      } catch {
        stale = true;
      }
      if (stale) {
        try {
          unlinkSync(lockFile);
        } catch {}
        continue;
      }
      if (Date.now() >= deadline) {
        throw new Error(`Timed out waiting for daemon startup lock (${sanitizeText(lockFile, 120)})`);
      }
      await new Promise((r) => setTimeout(r, 50));
    }
  }
}

function cleanupDaemonFiles(pidFile = PID_FILE, tokenFile = TOKEN_FILE) {
  try {
    if (readPidFile(pidFile) === process.pid) unlinkSync(pidFile);
  } catch {}
  try {
    const t = readControlTokenFile(tokenFile);
    if (t && t.pid === process.pid) unlinkSync(tokenFile);
  } catch {}
}

function hasInferenceConfigChanged(cfg, configFile) {
  if (!configFile) return false;
  const saved = loadPersistedConfig(configFile);
  const normUrl = normalizeInferenceUrlForCompare(cfg.inferenceUrl || "", cfg.port, true);
  const savedUrl = normalizeInferenceUrlForCompare(saved.inferenceUrl || "", cfg.port, true);
  if (normUrl !== savedUrl) return true;
  if (String(cfg.inferenceModel || "").trim() !== String(saved.inferenceModel || "").trim()) return true;
  if (normalizeInferenceAuthHeader(cfg.inferenceAuthHeader) !== normalizeInferenceAuthHeader(saved.inferenceAuthHeader)) {
    return true;
  }
  if (normalizeInferenceApiKeyEnv(cfg.inferenceApiKeyEnv) !== normalizeInferenceApiKeyEnv(saved.inferenceApiKeyEnv)) {
    return true;
  }
  if (normalizeInferenceApiKeyFile(cfg.inferenceApiKeyFile) !== normalizeInferenceApiKeyFile(saved.inferenceApiKeyFile)) {
    return true;
  }
  return false;
}

function hasAnyExplicitInferenceFlag(cfg) {
  return Boolean(
    cfg?.inferenceUrlExplicit ||
      cfg?.inferenceModelExplicit ||
      cfg?.inferenceAuthHeaderExplicit ||
      cfg?.inferenceApiKeyEnvExplicit ||
      cfg?.inferenceApiKeyFileExplicit,
  );
}

async function runServer(cfg) {
  assertNotSymlink(STATE_DIR, "state dir");
  mkdirSync(STATE_DIR, { recursive: true, mode: 0o700 });
  chmodSync(STATE_DIR, 0o700);

  const controlToken = randomBytes(32).toString("hex");
  const server = await createPinServer(cfg, { controlToken });

  if (hasAnyExplicitInferenceFlag(cfg) && hasInferenceConfigChanged(server.liveCfg, CONFIG_FILE)) {
    savePersistedConfig(server.liveCfg, CONFIG_FILE);
  }

  writeFileAtomic(PID_FILE, `${process.pid}\n`, 0o600);
  writeFileAtomic(
    TOKEN_FILE,
    JSON.stringify({ token: controlToken, pid: process.pid, port: server.port, startedAt: new Date().toISOString() }) + "\n",
    0o600,
  );

  const customHostLabel = server.liveCfg.inferenceUrl
    ? sanitizeText(parseInferenceEndpoint(server.liveCfg.inferenceUrl, { allowPrivate: true })?.host || "on", 120)
    : "off";
  appendLog(
    `daemon_started pid=${process.pid} port=${server.port} account=${server.liveCfg.account} artifactMode=${server.liveCfg.artifactMode} upstreamDirect=${server.liveCfg.upstreamDirect !== false} customInference=${customHostLabel}`,
  );

  let shuttingDown = false;
  const shutdown = (sig) => {
    if (shuttingDown) return;
    shuttingDown = true;
    appendLog(`daemon_stopping signal=${sig} pid=${process.pid}`);
    cleanupDaemonFiles();
    server.close().finally(() => process.exit(0));
    setTimeout(() => process.exit(0), 1500).unref();
  };
  process.once("SIGTERM", () => shutdown("SIGTERM"));
  process.once("SIGINT", () => shutdown("SIGINT"));
  process.once("exit", () => cleanupDaemonFiles());
}

/** Probe daemon health on 127.0.0.1:<port> with cryptographic challenge-response ownership verification. */
export async function probeDaemonHealth(port, controlToken = "", timeoutMs = 400) {
  return new Promise((resolve) => {
    const nonce = randomBytes(16).toString("hex");
    const headers = {
      Host: `127.0.0.1:${port}`,
      Connection: "close",
    };
    if (controlToken) {
      headers["x-personal-pin-nonce"] = nonce;
      headers["x-personal-pin-client-proof"] = createHmac("sha256", controlToken)
        .update(`client:${nonce}`)
        .digest("hex");
    }

    const req = http.get(
      { hostname: "127.0.0.1", port, path: "/__personal_pin_health", headers, timeout: timeoutMs },
      (res) => {
        const chunks = [];
        let total = 0;
        res.on("data", (c) => {
          total += c.length;
          if (total <= 128 * 1024) chunks.push(c);
        });
        res.on("end", () => {
          if (!controlToken) {
            resolve({ status: "unverified", reason: "missing_control_token" });
            return;
          }
          const receivedProof = getHeaderValue(res.headers, "x-personal-pin-server-proof").trim();
          const expectedProof = createHmac("sha256", controlToken).update(`server:${nonce}`).digest("hex");
          if (res.statusCode !== 200 || !receivedProof || !constantTimeStringEqual(receivedProof, expectedProof)) {
            resolve({ status: "unverified", reason: `invalid_server_proof_http_${res.statusCode}` });
            return;
          }
          try {
            const parsed = JSON.parse(Buffer.concat(chunks).toString("utf8"));
            if (!parsed || parsed.ok !== true) {
              resolve({ status: "unverified", reason: "invalid_health_payload" });
              return;
            }
            resolve({ status: "ok", health: parsed });
          } catch {
            resolve({ status: "unverified", reason: "invalid_health_json" });
          }
        });
      },
    );
    req.on("error", (err) => {
      if (err?.code === "ECONNREFUSED" || err?.code === "ENOTFOUND" || err?.code === "EHOSTUNREACH") {
        resolve({ status: "offline" });
      } else {
        resolve({ status: "unverified", reason: sanitizeText(err?.code || err?.message || "probe_error", 64) });
      }
    });
    req.on("timeout", () => {
      req.destroy();
      resolve({ status: "unverified", reason: "probe_timeout" });
    });
  });
}

/** Query verified daemon health snapshot (returns null if offline or unverified). */
export async function queryHealth(port, controlToken = null, timeoutMs = 400, tokenFile = TOKEN_FILE) {
  const token = controlToken ?? readControlTokenFile(tokenFile)?.token ?? "";
  const probe = await probeDaemonHealth(port, token, timeoutMs);
  return probe.status === "ok" ? probe.health : null;
}

/** Query the authenticated multi-harness accounts snapshot from a running daemon (null when unavailable). */
export function queryAccountsSnapshot(port, controlToken = null, timeoutMs = 1500, tokenFile = TOKEN_FILE) {
  const token = controlToken ?? readControlTokenFile(tokenFile)?.token ?? "";
  if (!token) return Promise.resolve(null);
  return new Promise((resolve) => {
    const req = http.get(
      {
        hostname: "127.0.0.1",
        port,
        path: "/__personal_pin_accounts",
        headers: {
          Host: `127.0.0.1:${port}`,
          Authorization: `Bearer ${token}`,
          Connection: "close",
        },
        timeout: timeoutMs,
      },
      (res) => {
        const chunks = [];
        let total = 0;
        res.on("data", (c) => {
          total += c.length;
          if (total <= 128 * 1024) chunks.push(c);
        });
        res.on("end", () => {
          if (res.statusCode !== 200) {
            resolve(null);
            return;
          }
          try {
            const parsed = JSON.parse(Buffer.concat(chunks).toString("utf8"));
            resolve(parsed && parsed.ok === true ? parsed : null);
          } catch {
            resolve(null);
          }
        });
      },
    );
    req.on("error", () => resolve(null));
    req.on("timeout", () => {
      req.destroy();
      resolve(null);
    });
  });
}

/** Send an authenticated config update to a verified running daemon. */
export function postConfigUpdate(port, payload, controlToken = null, timeoutMs = 1500, tokenFile = TOKEN_FILE) {
  const token = controlToken ?? readControlTokenFile(tokenFile)?.token ?? "";
  if (!token) return Promise.resolve({ statusCode: 401, ok: false, error: "missing_control_token" });
  return new Promise((resolve) => {
    const body = JSON.stringify(payload);
    const req = http.request(
      {
        hostname: "127.0.0.1",
        port,
        path: "/__personal_pin_config",
        method: "POST",
        headers: {
          Host: `127.0.0.1:${port}`,
          Authorization: `Bearer ${token}`,
          "Content-Type": "application/json",
          "Content-Length": Buffer.byteLength(body),
          Connection: "close",
        },
        timeout: timeoutMs,
      },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          try {
            const data = JSON.parse(Buffer.concat(chunks).toString("utf8"));
            resolve({ statusCode: res.statusCode, ...data });
          } catch {
            resolve({ statusCode: res.statusCode, ok: false, error: "invalid_response" });
          }
        });
      },
    );
    req.on("error", () => resolve(null));
    req.on("timeout", () => {
      req.destroy();
      resolve(null);
    });
    req.end(body);
  });
}

async function waitForDaemonExit(pid, port, controlToken, timeoutMs = 3000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const alive = pid ? isPidAlive(pid) : false;
    const probe = await probeDaemonHealth(port, controlToken, 200);
    if (!alive && probe.status === "offline") return true;
    await new Promise((r) => setTimeout(r, 100));
  }
  return false;
}

/** Ensure the pin daemon is running and matches requested config, safely verifying ownership. */
export async function ensureRunning(cfg, forceRestart = false, opts = {}) {
  const stateDir = opts.stateDir || STATE_DIR;
  const pidFile = opts.pidFile || PID_FILE;
  const tokenFile = opts.tokenFile || TOKEN_FILE;
  const lockFile = opts.lockFile || LOCK_FILE;
  const configFile = opts.configFile || CONFIG_FILE;
  const isProcessFn = opts.isProcessFn || isPinDaemonProcess;
  const killFn = opts.killFn || ((pid, sig) => process.kill(pid, sig));

  if (!Number.isInteger(cfg.port) || cfg.port < 1 || cfg.port > 65535) {
    throw new Error(`Invalid daemon port "${cfg.port}". Expected integer 1..65535.`);
  }

  assertNotSymlink(stateDir, "state dir");
  mkdirSync(stateDir, { recursive: true, mode: 0o700 });
  chmodSync(stateDir, 0o700);

  const releaseLock = await acquireLockFile(lockFile);
  const callerEnv = opts.env || process.env;
  try {
    const effectiveCfg = mergeSavedConfig(cfg, configFile);
    // Local YAML config supplies non-explicit account/failover knobs to the spawned daemon.
    const localConfigEffective = (() => {
      try {
        return loadServerLocalConfig({ configPath: effectiveCfg.configPath || "", env: callerEnv });
      } catch {
        return null; // malformed YAML surfaces as a daemon start failure below
      }
    })();
    if (localConfigEffective) {
      if (!effectiveCfg.accountExplicit && localConfigEffective.account) {
        effectiveCfg.account = localConfigEffective.account;
      }
      if (!effectiveCfg.emailExplicit && localConfigEffective.email) {
        effectiveCfg.email = localConfigEffective.email;
      }
      if (!effectiveCfg.quotaFailoverExplicit && typeof localConfigEffective.quotaFailover === "boolean") {
        effectiveCfg.quotaFailover = localConfigEffective.quotaFailover;
      }
      if (!effectiveCfg.quotaFailoverCooldownExplicit && localConfigEffective.quotaFailoverCooldownMs) {
        effectiveCfg.quotaFailoverCooldownMs = localConfigEffective.quotaFailoverCooldownMs;
      }
    }
    const allowPrivateEffective = Boolean(
      effectiveCfg.allowPrivateInference || callerEnv.PERSONAL_PIN_ALLOW_PRIVATE_INFERENCE === "1",
    );
    effectiveCfg.allowPrivateInference = allowPrivateEffective;
    effectiveCfg.inferenceAuthHeader = normalizeInferenceAuthHeader(effectiveCfg.inferenceAuthHeader);
    effectiveCfg.inferenceApiKeyEnv = normalizeInferenceApiKeyEnv(effectiveCfg.inferenceApiKeyEnv);
    effectiveCfg.inferenceApiKeyFile = normalizeInferenceApiKeyFile(effectiveCfg.inferenceApiKeyFile);
    effectiveCfg.inferenceModel = typeof effectiveCfg.inferenceModel === "string" ? effectiveCfg.inferenceModel.trim() : "";
    if (effectiveCfg.inferenceModel) {
      resolveInferenceModel("claude-sonnet-4-5", effectiveCfg.inferenceModel);
    }
    const desiredInferenceUrl = normalizeInferenceUrlForCompare(
      effectiveCfg.inferenceUrl || "",
      effectiveCfg.port,
      allowPrivateEffective,
    );
    effectiveCfg.inferenceUrl = desiredInferenceUrl;

    const tokenInfo = readControlTokenFile(tokenFile);
    let probe = await probeDaemonHealth(effectiveCfg.port, tokenInfo?.token || "", 400);
    for (const retryMs of opts.probeRetryTimeoutsMs || [1500, 3000]) {
      if (probe.status !== "unverified" || probe.reason !== "probe_timeout") break;
      probe = await probeDaemonHealth(effectiveCfg.port, tokenInfo?.token || "", retryMs);
    }

    if (probe.status === "unverified") {
      throw new Error(
        `Port 127.0.0.1:${effectiveCfg.port} is occupied by an unverified listener (${probe.reason}); refusing to attach or terminate it.`,
      );
    }

    if (probe.status === "ok" && !forceRestart) {
      const current = probe.health;
      const desiredUpstreamPort = effectiveCfg.upstreamProxyPort ?? 0;
      const currentUpstreamPort = current.upstreamProxyPort ?? current.llmtrimPort ?? 0;
      const currentInferenceUrl = (() => {
        try {
          const rawCur =
            current.inferenceUrl !== undefined
              ? current.inferenceUrl
              : current.inferenceCustom?.enabled
                ? current.inferenceCustom?.origin || ""
                : "";
          return normalizeInferenceUrlForCompare(rawCur, effectiveCfg.port, true);
        } catch {
          return String(current.inferenceUrl || "");
        }
      })();
      const currentInferenceModel = String(current.inferenceModel ?? current.inferenceCustom?.model ?? "").trim();
      const currentInferenceAuthHeader = normalizeInferenceAuthHeader(
        current.inferenceAuthHeader ?? current.inferenceCustom?.authHeader ?? "x-api-key",
      );
      const currentInferenceKeyEnv = normalizeInferenceApiKeyEnv(
        current.inferenceApiKeyEnv ?? DEFAULT_INFERENCE_API_KEY_ENV,
      );
      const currentInferenceKeyFile = normalizeInferenceApiKeyFile(current.inferenceApiKeyFile ?? "");
      const currentAllowPrivate = Boolean(current.allowPrivateInference);

      const envKeyBecameAvailable =
        desiredInferenceUrl !== "" &&
        !effectiveCfg.inferenceApiKeyFile &&
        current.inferenceCustom?.keySource === "none" &&
        loadInferenceApiKey(effectiveCfg, callerEnv).source === "env";

      const inferenceChanged =
        desiredInferenceUrl !== currentInferenceUrl ||
        effectiveCfg.inferenceModel !== currentInferenceModel ||
        effectiveCfg.inferenceAuthHeader !== currentInferenceAuthHeader ||
        effectiveCfg.inferenceApiKeyEnv !== currentInferenceKeyEnv ||
        effectiveCfg.inferenceApiKeyFile !== currentInferenceKeyFile ||
        allowPrivateEffective !== currentAllowPrivate ||
        envKeyBecameAvailable;

      if (desiredUpstreamPort !== currentUpstreamPort || inferenceChanged) {
        // Transport proxy port and custom inference config require daemon restart to take effect.
        forceRestart = true;
      } else {
        const patch = {};
        if (effectiveCfg.artifactModeExplicit && current.artifactMode !== effectiveCfg.artifactMode) {
          patch.artifactMode = effectiveCfg.artifactMode;
        }
        if (effectiveCfg.accountExplicit && current.account !== effectiveCfg.account) {
          patch.account = effectiveCfg.account;
        }
        if (effectiveCfg.emailExplicit && current.email !== effectiveCfg.email) {
          patch.email = effectiveCfg.email;
        }
        if (Boolean(effectiveCfg.pinRc) !== Boolean(current.pinRc)) {
          patch.pinRc = Boolean(effectiveCfg.pinRc);
        }
        if ((effectiveCfg.upstreamDirect !== false) !== Boolean(current.upstreamDirect)) {
          patch.upstreamDirect = effectiveCfg.upstreamDirect !== false;
        }
        if (effectiveCfg.quotaFailoverExplicit && Boolean(effectiveCfg.quotaFailover) !== Boolean(current.quotaFailover?.enabled)) {
          patch.quotaFailover = Boolean(effectiveCfg.quotaFailover);
        }
        const currentCooldown = Number(current.quotaFailover?.cooldownMs);
        if (
          effectiveCfg.quotaFailoverCooldownExplicit &&
          Number.isFinite(currentCooldown) &&
          currentCooldown !== effectiveCfg.quotaFailoverCooldownMs
        ) {
          patch.quotaFailoverCooldownMs = effectiveCfg.quotaFailoverCooldownMs;
        }
        if (Object.keys(patch).length > 0) {
          const updated = await postConfigUpdate(effectiveCfg.port, patch, tokenInfo.token);
          if (!updated || !updated.ok) {
            throw new Error(
              `Failed to apply config update to running daemon: ${sanitizeText(updated?.error || "no_response", 120)}`,
            );
          }
          if (hasAnyExplicitInferenceFlag(effectiveCfg) && hasInferenceConfigChanged(effectiveCfg, configFile)) {
            savePersistedConfig(effectiveCfg, configFile);
          }
          return mergeCallerCaTrust(updated, callerEnv);
        }
        if (hasAnyExplicitInferenceFlag(effectiveCfg) && hasInferenceConfigChanged(effectiveCfg, configFile)) {
          savePersistedConfig(effectiveCfg, configFile);
        }
        return mergeCallerCaTrust(current, callerEnv);
      }
    }

    if (probe.status === "ok" && forceRestart) {
      const healthPid = Number(probe.health.pid);
      const filePid = readPidFile(pidFile);
      if (
        !Number.isInteger(healthPid) ||
        healthPid <= 1 ||
        filePid !== healthPid ||
        tokenInfo?.pid !== healthPid ||
        !isProcessFn(healthPid)
      ) {
        throw new Error(
          `Refusing to terminate PID ${String(probe.health.pid)} on 127.0.0.1:${effectiveCfg.port}: PID verification failed.`,
        );
      }
      try {
        killFn(healthPid, "SIGTERM");
      } catch (err) {
        throw new Error(`Failed to stop daemon PID ${healthPid}: ${err?.message || err}`);
      }
      const exited = await waitForDaemonExit(healthPid, effectiveCfg.port, tokenInfo.token, 3000);
      if (!exited) {
        throw new Error(`Timed out waiting for daemon PID ${healthPid} on 127.0.0.1:${effectiveCfg.port} to exit.`);
      }
    }

    const scriptPath = opts.scriptPath || fileURLToPath(import.meta.url);
    const childEnv = {
      ...process.env,
      ...(opts.env || {}),
      NODE_NO_WARNINGS: "1",
    };
    if (effectiveCfg.allowPrivateInference) {
      childEnv.PERSONAL_PIN_ALLOW_PRIVATE_INFERENCE = "1";
    }
    for (const k of [
      "HTTP_PROXY",
      "HTTPS_PROXY",
      "ALL_PROXY",
      "http_proxy",
      "https_proxy",
      "all_proxy",
      "NODE_USE_ENV_PROXY",
    ]) {
      delete childEnv[k];
    }
    const spawnArgs = [
      "--no-warnings",
      scriptPath,
      "serve",
      "--account",
      effectiveCfg.account,
      "--email",
      effectiveCfg.email,
      "--port",
      String(effectiveCfg.port),
      "--pin-artifacts",
      effectiveCfg.pinArtifacts ? "1" : "0",
      "--artifact-read-fallback",
      effectiveCfg.artifactReadFallback !== false ? "1" : "0",
      "--pin-rc",
      effectiveCfg.pinRc ? "1" : "0",
      "--upstream-direct",
      effectiveCfg.upstreamDirect !== false ? "1" : "0",
      "--upstream-proxy-port",
      String(effectiveCfg.upstreamProxyPort ?? 0),
    ];
    if (effectiveCfg.artifactModeExplicit || effectiveCfg.artifactMode !== "all-to-one") {
      spawnArgs.push("--artifact-mode", effectiveCfg.artifactMode);
    }
    if (effectiveCfg.inferenceUrlExplicit || effectiveCfg.inferenceUrl) {
      spawnArgs.push("--inference-url", effectiveCfg.inferenceUrl || "");
    }
    if (effectiveCfg.inferenceModelExplicit || effectiveCfg.inferenceModel) {
      spawnArgs.push("--inference-model", effectiveCfg.inferenceModel || "");
    }
    if (
      effectiveCfg.inferenceAuthHeaderExplicit ||
      (effectiveCfg.inferenceAuthHeader && effectiveCfg.inferenceAuthHeader !== "x-api-key")
    ) {
      spawnArgs.push("--inference-auth-header", effectiveCfg.inferenceAuthHeader || "x-api-key");
    }
    if (
      effectiveCfg.inferenceApiKeyEnvExplicit ||
      (effectiveCfg.inferenceApiKeyEnv && effectiveCfg.inferenceApiKeyEnv !== DEFAULT_INFERENCE_API_KEY_ENV)
    ) {
      spawnArgs.push("--inference-api-key-env", effectiveCfg.inferenceApiKeyEnv || DEFAULT_INFERENCE_API_KEY_ENV);
    }
    if (effectiveCfg.inferenceApiKeyFileExplicit || effectiveCfg.inferenceApiKeyFile) {
      spawnArgs.push("--inference-api-key-file", effectiveCfg.inferenceApiKeyFile || "");
    }
    if (effectiveCfg.quotaFailoverExplicit || effectiveCfg.quotaFailover) {
      spawnArgs.push("--quota-failover", effectiveCfg.quotaFailover ? "1" : "0");
    }
    if (effectiveCfg.quotaFailoverCooldownExplicit) {
      spawnArgs.push("--quota-failover-cooldown-ms", String(effectiveCfg.quotaFailoverCooldownMs));
    }
    for (const conn of effectiveCfg.harnessAccounts || []) {
      spawnArgs.push("--harness-accounts", `${conn.harness}:${conn.account}=${conn.credsPath}`);
    }
    if (effectiveCfg.configPath) {
      spawnArgs.push("--config", effectiveCfg.configPath);
    }

    const child = spawn(process.execPath, spawnArgs, {
      detached: true,
      stdio: "ignore",
      env: childEnv,
    });
    let childExited = false;
    child.once("exit", () => {
      childExited = true;
    });
    child.unref();

    for (let i = 0; i < 30; i += 1) {
      await new Promise((r) => setTimeout(r, 100));
      const newToken = readControlTokenFile(tokenFile);
      if (newToken && newToken.port === effectiveCfg.port) {
        const res = await probeDaemonHealth(effectiveCfg.port, newToken.token, 300);
        if (res.status === "ok") {
          if (hasAnyExplicitInferenceFlag(effectiveCfg) && hasInferenceConfigChanged(effectiveCfg, configFile)) {
            savePersistedConfig(effectiveCfg, configFile);
          }
          return mergeCallerCaTrust(res.health, callerEnv);
        }
      }
      if (childExited) break;
    }
    throw new Error(`personal-pin daemon failed to start on 127.0.0.1:${effectiveCfg.port}`);
  } finally {
    releaseLock();
  }
}

/** Format health JSON into a sanitized, human-readable English CLI status block. */
export function formatStatus(health, cfg) {
  if (!health || !health.ok) {
    return `[personal-pin] OFFLINE on 127.0.0.1:${cfg.port}`;
  }
  const effectiveUpstreamPort =
    health.upstreamProxyPort !== undefined
      ? health.upstreamProxyPort
      : health.llmtrimPort !== undefined
        ? health.llmtrimPort
        : 0;
  const upstreamLabel = !effectiveUpstreamPort
    ? "direct (no upstream proxy)"
    : health.upstreamDirect
      ? `direct (RC/artifacts) + upstream-proxy:${effectiveUpstreamPort} (inference)`
      : `upstream-proxy:${effectiveUpstreamPort}`;
  const readFallbackEnabled =
    typeof health.artifactReadFallbackEnabled === "boolean"
      ? health.artifactReadFallbackEnabled
      : typeof health.artifactReadFallback === "boolean"
        ? health.artifactReadFallback
        : cfg?.artifactReadFallback !== false;
  const rf =
    health.artifactReadFallback && typeof health.artifactReadFallback === "object"
      ? health.artifactReadFallback
      : null;
  const mode =
    normalizeArtifactMode(health.artifactMode) ||
    (health.pinArtifacts === false ? "off" : readFallbackEnabled ? "all-to-one" : "one-to-one");

  const safeAccount = sanitizeText(health.account || "default", 64);
  const safeEmail = sanitizeText(health.email || "", 254);
  const emailLabel = safeEmail ? ` (${safeEmail})` : "";
  const safeCaPath = health.caCertPath ? sanitizeText(health.caCertPath, 260) : "";

  const ic = health.inferenceCustom && typeof health.inferenceCustom === "object" ? health.inferenceCustom : null;
  const customEnabled = Boolean(ic?.enabled);
  const customCount = health.counts?.inference_custom ?? 0;
  const counterSuffix = customEnabled || customCount > 0 ? ` | inference_custom=${customCount}` : "";

  const lines = [
    `[personal-pin] ACTIVE (PID ${health.pid}) on http://127.0.0.1:${health.port} -> ${upstreamLabel}`,
    `  Pinned account (Artifacts + /rc): ${safeAccount}${emailLabel}`,
    `  Credentials: ${health.credsExists ? "OK" : "MISSING"} (disk: ${health.tokenExpiresAt || "n/a"} | cache: ${health.cachedTokenExpiresAt || "n/a"} | orgPin: ${health.organizationPinned ? "ON" : "OFF"})`,
    `  Artifact mode: ${mode} | Pin Artifacts/Docs: ${health.pinArtifacts ? "ON" : "OFF"} | Read Fallback: ${readFallbackEnabled ? "ON" : "OFF"} | Pin Remote Control (/rc): ${health.pinRc ? "ON" : "OFF"}`,
    `  Counters: inference=${health.counts?.inference ?? 0}${counterSuffix} | artifacts=${health.counts?.artifacts ?? 0} | artifacts_read=${health.counts?.artifacts_read ?? 0} | artifacts_blocked=${health.counts?.artifacts_blocked ?? 0} | rc=${health.counts?.rc ?? 0} | rc_worker=${health.counts?.rc_worker ?? 0} | pass=${health.counts?.pass ?? 0}`,
  ];
  if (customEnabled) {
    const icHost = sanitizeText(ic.host || ic.origin || "custom", 120);
    const icModel = ic.model ? ` | model=${sanitizeText(ic.model, 120)}` : "";
    const icAuth = sanitizeText(ic.authHeader || "x-api-key", 24);
    const icKey = ic.keyConfigured
      ? `OK (${sanitizeText(ic.keySource || "env", 16)})`
      : ic.keySource === "error"
        ? "ERROR (check key file/env)"
        : "MISSING";
    lines.push(
      `  Custom inference: ${icHost}${icModel} | auth=${icAuth} | key=${icKey} | requests=${customCount}`,
    );
  }
  if (rf) {
    const lastSuffix = rf.lastAccount
      ? ` | last=${sanitizeText(rf.lastAccount, 64)} (${sanitizeText(rf.lastPath, 200)})`
      : "";
    lines.push(`  Read Fallback: attempts=${rf.attempts ?? 0} | hits=${rf.hits ?? 0}${lastSuffix}`);
  }
  if (health.auth401) {
    lines.push(
      `  401 Recovery: detected=${health.auth401.detected ?? 0} | disk=${health.auth401.diskReloads ?? 0} | refresh=${health.auth401.refreshes ?? 0} | ok=${health.auth401.recoveries ?? 0} | failures=${health.auth401.failures ?? 0}`,
    );
  }
  const qf = health.quotaFailover && typeof health.quotaFailover === "object" ? health.quotaFailover : null;
  if (qf && qf.enabled) {
    const rot = qf.rotations ?? 0;
    const lastRot = qf.lastRotationAt ? ` | last=${sanitizeText(qf.lastFrom || "?", 32)}->${sanitizeText(qf.lastTo || "?", 32)} at ${sanitizeText(qf.lastRotationAt, 64)}` : "";
    lines.push(`  Quota Failover: ON (cooldown=${qf.cooldownMs ?? 0}ms) | rotations=${rot}${lastRot}`);
  }
  if (health.pool) {
    lines.push(
      `  Upstream pool: active=${health.pool.activeSockets} free=${health.pool.freeSockets} queued=${health.pool.queuedRequests} max=${health.pool.maxSockets}`,
    );
  }
  if (safeCaPath) {
    const caTrustedInEnv = Boolean(health.caTrustedInEnv);
    const caTrustedInOs = Boolean(health.caTrustedInOs);
    const caTrusted = Boolean(health.caTrusted) || caTrustedInEnv || caTrustedInOs;
    let trustNote = "";
    if (caTrusted) {
      if (caTrustedInEnv && caTrustedInOs) {
        trustNote = " (trusted in env + OS)";
      } else if (caTrustedInOs && !caTrustedInEnv) {
        trustNote = " (trusted in OS)";
      } else {
        trustNote = " (trusted in env)";
      }
    } else if (health.caSource === "standalone" || health.caTrusted === false) {
      trustNote = ` — NOT trusted; run "personal-pin setup" (or "personal-pin trust-ca") or export NODE_EXTRA_CA_CERTS="${safeCaPath}"`;
    }
    lines.push(`  CA (${sanitizeText(health.caSource || "standalone", 32)}): ${safeCaPath}${trustNote}`);
  }
  if (health.lastPinnedPath) {
    lines.push(`  Last pin: ${sanitizeText(health.lastPinnedPath, 200)} at ${sanitizeText(health.lastPinnedAt, 64)}`);
  }
  return lines.join("\n");
}

/** Format the multi-harness connection pool (sanitized: never includes tokens, keys, or secret material). */
export function formatAccountsOutput(health, harnessFilter = "") {
  const qf = health?.quotaFailover && typeof health.quotaFailover === "object" ? health.quotaFailover : null;
  if (!health || health.ok !== true || !qf) {
    return `[personal-pin] OFFLINE on 127.0.0.1:${health?.port ?? "?"}`;
  }
  const wanted = normalizeHarnessId(harnessFilter);
  if (harnessFilter && !wanted) {
    return `[personal-pin] Unknown harness "${sanitizeText(harnessFilter, 64)}". Valid harnesses: ${HARNESS_IDS.join(", ")} (antigravity is an alias of agy).`;
  }
  const lines = [`[personal-pin] Accounts (ai-harness root: ${sanitizeText(qf.accountsRoot || "", 200)})`];
  for (const harness of HARNESS_IDS) {
    if (wanted && harness !== wanted) continue;
    const pool = qf.harnesses?.[harness];
    if (!pool) continue;
    const accounts = Array.isArray(pool.accounts) ? pool.accounts : [];
    lines.push(`  ${harness}: ${accounts.length} connection(s)${pool.activeAccount ? ` | active=${sanitizeText(pool.activeAccount, 64)}` : ""}`);
    for (const entry of accounts) {
      const quota = entry.quotaRemaining === null ? "quota=n/a" : `quota=${entry.quotaRemaining}%`;
      const cooldown = entry.cooldownUntil ? ` | cooldown until ${sanitizeText(entry.cooldownUntil, 64)} (${sanitizeText(entry.cooldownReason || "quota", 40)})` : "";
      const creds = entry.credsOk === false ? " | creds=MISSING" : "";
      lines.push(
        `    - ${sanitizeText(entry.account, 64)} [${sanitizeText(entry.source, 16)}] status=${sanitizeText(entry.status, 16)} ${quota}${creds}${cooldown}`,
      );
    }
    if (accounts.length === 0) lines.push("    (none discovered)");
  }
  return lines.join("\n");
}

/** Format the quota failover state with per-harness rotation/resume metadata. */
export function formatFailoverOutput(health) {
  const qf = health?.quotaFailover && typeof health.quotaFailover === "object" ? health.quotaFailover : null;
  if (!health || health.ok !== true || !qf) {
    return `[personal-pin] OFFLINE on 127.0.0.1:${health?.port ?? "?"}`;
  }
  const lines = [
    `[personal-pin] Quota Failover: ${qf.enabled ? "ON" : "OFF"} (cooldown=${qf.cooldownMs ?? 0}ms, rotations=${qf.rotations ?? 0})`,
  ];
  if (qf.lastRotationAt) {
    lines.push(
      `  Last rotation: ${sanitizeText(qf.lastHarness || "?", 16)} ${sanitizeText(qf.lastFrom || "?", 64)} -> ${sanitizeText(qf.lastTo || "?", 64)} (${sanitizeText(qf.lastReason || "?", 64)}) at ${sanitizeText(qf.lastRotationAt, 64)}`,
    );
  }
  for (const harness of HARNESS_IDS) {
    const pool = qf.harnesses?.[harness];
    if (!pool) continue;
    const cooling = (pool.accounts || []).filter((a) => a.status === "cooldown").length;
    lines.push(
      `  ${harness}: active=${sanitizeText(pool.activeAccount || "-", 64)} previous=${sanitizeText(pool.previousAccount || "-", 64)} rotations=${pool.rotations ?? 0} cooldowns=${cooling} resume="${sanitizeText(pool.resumeHint || "", 80)}"`,
    );
  }
  return lines.join("\n");
}

function formatModeUsage(currentMode, email, account) {
  const safeAccount = sanitizeText(account || "default", 64);
  const safeEmail = sanitizeText(email || "", 254);
  const emailInfo = safeEmail ? ` (${safeEmail})` : "";
  return [
    `[personal-pin] Current artifact mode: ${currentMode} | Configured account: ${safeAccount}${emailInfo}`,
    "Available modes:",
    `  1. all-to-one: ${ARTIFACT_MODE_META["all-to-one"].summary} [default]`,
    `  2. all-to-all: ${ARTIFACT_MODE_META["all-to-all"].summary}`,
    `  3. one-to-one: ${ARTIFACT_MODE_META["one-to-one"].summary}`,
    `  4. read-only: ${ARTIFACT_MODE_META["read-only"].summary}`,
    `  5. block: ${ARTIFACT_MODE_META.block.summary}`,
    `  6. off: ${ARTIFACT_MODE_META.off.summary}`,
    "Usage: personal-pin [all-to-one | all-to-all | one-to-one | read-only | block | off | mode <mode> | status | setup | models | accounts | failover | ensure | restart | json | trust-ca | --help]",
  ].join("\n");
}

function formatHelp() {
  return [
    "personal-pin — Selective local HTTPS proxy that pins Claude Artifacts and Remote Control (/rc) to a chosen account while keeping /v1/messages inference on the active session account.",
    "",
    "Commands:",
    "  personal-pin                     Open interactive artifact mode selector (TTY) or print mode usage",
    "  personal-pin setup [options]     Check prerequisites and configure CA trust (--shell, --system, --print)",
    "  personal-pin mode <mode>         Switch artifact routing mode (all-to-one, all-to-all, one-to-one, read-only, block, off)",
    "  personal-pin <mode>              Shorthand to switch artifact routing mode",
    "  personal-pin ensure [--json]     Start the proxy daemon if offline, or sync config updates if running",
    "  personal-pin restart [--json]    Gracefully restart the verified local proxy daemon",
    "  personal-pin status [--json]     Show daemon status, counters, credentials, and CA trust state",
    "  personal-pin json                Ensure daemon is running and print health JSON",
    "  personal-pin accounts [--json]   List multi-harness account connections (never exposes secrets)",
    "  personal-pin failover [--json]   Show quota failover state, rotations, and resume hints",
    "  personal-pin sync-ai-harness [--accounts-root <dir>] [--config <path>] [--dry-run] [--json]",
    "                                   Discover logged-in harness accounts and update the local YAML config (never writes secrets)",
    "  personal-pin models [options]    List the unified multi-harness model catalog or sync/clear Claude /model picker options",
    "  personal-pin trust-ca [--json]   Ensure local CA exists and show Node/OS trust setup instructions",
    "  personal-pin serve               Run the proxy daemon in the foreground",
    "  personal-pin help | --help       Show this help message",
    "",
    "Options:",
    "  --shell                         Add NODE_EXTRA_CA_CERTS to ~/.zshrc or ~/.bashrc (setup)",
    "  --system                        Configure or print OS trust store commands (setup)",
    "  --print                         Print setup checks and copy-paste commands without modifying files (setup)",
    "  --rc <path>                     Explicit shell profile path inside $HOME (setup)",
    "  --yes | -y                      Skip confirmation prompts where supported (setup --system)",
    "  --account <name>                Pinned account name (default: 'default'; regex: ^[a-z0-9][a-z0-9._-]{0,63}$)",
    "  --email <email>                 Optional display email label for status output (default: '')",
    "  --port <1..65535>               Local proxy listen port (default: 43118)",
    "  --artifact-mode <mode>          all-to-one | all-to-all | one-to-one | read-only | block | off",
    "  --pin-artifacts <0|1>           Enable/disable artifact pinning (legacy alias for mode)",
    "  --artifact-read-fallback <0|1>  Enable/disable cross-account fallback on artifact reads",
    "  --pin-rc <0|1>                  Pin Remote Control (/rc) control-plane routes (default: 1)",
    "  --upstream-direct <0|1>         Send pinned RC/artifacts directly without upstream proxy (default: 1)",
    "  --upstream-proxy-port <0..65535> Optional local upstream HTTP CONNECT proxy port (default: 0, disabled)",
    "  --inference-url <url>           Optional custom Anthropic-compatible inference base URL (default: '')",
    "  --inference-model <spec>        Optional model override or tier map (opus=...,sonnet=...,haiku=...,default=...)",
    "  --inference-auth-header <hdr>   Auth header for custom inference: x-api-key (default) or bearer",
    "  --inference-api-key-env <name>  Env var name holding custom inference API key (default: PERSONAL_PIN_INFERENCE_API_KEY)",
    "  --inference-api-key-file <path> Optional 0600 file containing custom inference API key",
    "  --quota-failover [0|1]           Rotate inference across pooled accounts on quota/rate-limit (default: off)",
    "  --no-quota-failover              Disable quota failover explicitly",
    "  --quota-failover-cooldown-ms <n> Default per-account cooldown after quota exhaustion (default: 300000)",
    "  --harness-accounts <spec>        Register a connection (harness:account=/abs/creds/path); repeatable",
    "  --config <path>                  Local YAML config path (default: PERSONAL_PIN_CONFIG or ~/.config/personal-pin/config.yaml)",
    "  --accounts-root <dir>            ai-harness accounts root override (sync-ai-harness)",
    "  --dry-run                        Print the sync-ai-harness plan without writing files",
    "  --sync                          Sync discovered/specified custom models into Claude settings.json (models)",
    "  --clear                         Remove personal-pin custom model rows from Claude settings.json (models)",
    "  --replace                       Set modelPicker.replaceBuiltInOptions=true when syncing (models --sync)",
    "  --models <csv>                  Comma-separated model IDs instead of fetching /v1/models (models --sync)",
    "  --behaves-as <model>            Built-in capability baseline for synced models (default: claude-sonnet-4-6)",
    "  --filter <substr>               Filter discovered models by substring (models)",
    "  --limit <1..100>                Maximum models to list or sync (default: 25, max: 100)",
    "  --settings <path>               Target Claude settings.json path (default: ~/.claude/settings.json)",
    "  --json                          Output JSON for ensure/restart/status/models/trust-ca/setup",
    "",
    "Environment variables:",
    "  PERSONAL_PIN_STATE_DIR                Override state directory (default: $XDG_STATE_HOME/personal-pin or ~/.local/state/personal-pin)",
    "  PERSONAL_PIN_ACCOUNTS_DIR             Override multi-account credentials directory (fallback: CLAUDE_ACCOUNTS_DIR, ~/.claude/accounts)",
    "  PERSONAL_PIN_UPSTREAM_PROXY_PORT      Optional upstream HTTP CONNECT proxy port (fallback: UPSTREAM_PROXY_PORT; default: 0)",
    "  PERSONAL_PIN_INFERENCE_URL            Optional custom Anthropic-compatible inference base URL",
    "  PERSONAL_PIN_INFERENCE_MODEL          Optional custom inference model override or tier mapping",
    "  PERSONAL_PIN_INFERENCE_AUTH_HEADER    Custom inference auth header: x-api-key or bearer",
    "  PERSONAL_PIN_INFERENCE_API_KEY_ENV    Env var name holding custom inference API key (default: PERSONAL_PIN_INFERENCE_API_KEY)",
    "  PERSONAL_PIN_INFERENCE_API_KEY_FILE   Optional 0600 file path holding custom inference API key",
    "  PERSONAL_PIN_INFERENCE_API_KEY        Default env var holding custom inference API key (never persisted)",
    "  PERSONAL_PIN_ALLOW_PRIVATE_INFERENCE  Set to 1 to allow RFC1918/ULA HTTPS custom inference endpoints",
    "  PERSONAL_PIN_QUOTA_FAILOVER       Set to 1 to enable automatic inference quota failover (default: off)",
    "  PERSONAL_PIN_QUOTA_FAILOVER_COOLDOWN_MS  Default failover cooldown in ms (default: 300000)",
    "  PERSONAL_PIN_ACCOUNTS_ROOT        ai-harness accounts root (<root>/<harness>/<account>)",
    "  PERSONAL_PIN_HARNESS_ACCOUNTS     Comma-separated harness:account=/abs/creds/path connections",
    "  PERSONAL_PIN_CONFIG               Local YAML config path (default: ~/.config/personal-pin/config.yaml)",
    "  PERSONAL_PIN_UPSTREAM_CA_CERT         Optional custom CA certificate path",
    "  PERSONAL_PIN_UPSTREAM_CA_KEY          Optional custom CA private key path",
    "  NODE_EXTRA_CA_CERTS                   Set to the CA certificate path so Node.js/Claude Code trusts the standalone proxy CA",
  ].join("\n");
}

function formatTrustCaOutput(ca, trustState, cliCommand = resolveSetupCliCommand().cliCommand) {
  const safePath = sanitizeText(ca.caCertPath, 260);
  const inEnv =
    typeof trustState === "object" && trustState !== null
      ? Boolean(trustState.caTrustedInEnv)
      : Boolean(trustState);
  const inOs =
    typeof trustState === "object" && trustState !== null ? Boolean(trustState.caTrustedInOs) : false;
  return [
    `[personal-pin] CA certificate (${ca.source}): ${safePath}`,
    `  Trusted in env (NODE_EXTRA_CA_CERTS / SSL_CERT_FILE): ${inEnv ? "YES" : "NO"}`,
    `  Trusted in OS store: ${inOs ? "YES" : "NO"}`,
    "",
    "Recommended one-command setup:",
    `  ${cliCommand} setup --shell     (add NODE_EXTRA_CA_CERTS to ~/.zshrc or ~/.bashrc)`,
    `  ${cliCommand} setup --system    (configure or print OS trust store commands)`,
    "",
    "To trust the local proxy CA manually for Claude Code / Node.js:",
    `  export NODE_EXTRA_CA_CERTS="${safePath}"`,
    "",
    "Optional OS trust store installation:",
    `  macOS: security add-trusted-cert -d -r trustRoot -k ~/Library/Keychains/login.keychain-db "${safePath}"`,
    `  Debian/Ubuntu: sudo cp "${safePath}" /usr/local/share/ca-certificates/personal-pin.crt && sudo update-ca-certificates`,
    `  Arch/Fedora/RHEL: sudo trust anchor "${safePath}"`,
  ].join("\n");
}

function isSupportedNodeVersion(versionStr, minTuple = [22, 21, 0]) {
  const match = String(versionStr || "")
    .trim()
    .match(/^v?(\d+)\.(\d+)\.(\d+)/);
  if (!match) return false;
  const current = [Number(match[1]), Number(match[2]), Number(match[3])];
  for (let i = 0; i < 3; i += 1) {
    if (current[i] > minTuple[i]) return true;
    if (current[i] < minTuple[i]) return false;
  }
  return true;
}

function commandExistsInPath(binName, env = process.env, accessFn = accessSync) {
  const rawPath = String(env.PATH || "");
  if (!rawPath) return false;
  for (const dir of rawPath.split(":")) {
    if (!dir) continue;
    try {
      accessFn(join(dir, binName), fsConstants.X_OK);
      return true;
    } catch {}
  }
  return false;
}

/** Quote a path or argument safely for POSIX shells using single quotes. */
export function shellQuote(value) {
  const str = String(value ?? "");
  if (/[\x00-\x1f\x7f]/.test(str)) {
    throw new Error("Value contains unsupported control characters.");
  }
  return `'${str.replace(/'/g, "'\\''")}'`;
}

function isPluginCacheScriptPath(scriptPath) {
  const normalized = String(scriptPath || "").replace(/\\/g, "/");
  return /(?:^|\/)plugins\/cache(?:\/|$)/.test(normalized);
}

/** Resolve the copy-pasteable CLI invocation (`personal-pin` on PATH, or `node '<scriptPath>'`). */
export function resolveSetupCliCommand({
  scriptPath = fileURLToPath(import.meta.url),
  env = process.env,
  hasGlobalBin,
  commandExistsFn = (bin, e) => commandExistsInPath(bin, e),
} = {}) {
  const cleanScript = sanitizeText(scriptPath || fileURLToPath(import.meta.url), 4096);
  const invokedViaPluginCache = isPluginCacheScriptPath(cleanScript);
  const globalBinAvailable =
    hasGlobalBin !== undefined ? Boolean(hasGlobalBin) : Boolean(commandExistsFn("personal-pin", env));
  if (!invokedViaPluginCache && globalBinAvailable) {
    return {
      cliCommand: "personal-pin",
      hasGlobalBin: true,
      invokedViaPluginCache: false,
      scriptPath: cleanScript,
    };
  }
  return {
    cliCommand: `node ${shellQuote(cleanScript)}`,
    hasGlobalBin: globalBinAvailable,
    invokedViaPluginCache,
    scriptPath: cleanScript,
  };
}

function escapeShellDoubleQuoted(value) {
  const str = String(value ?? "");
  if (/[\x00-\x1f\x7f]/.test(str)) {
    throw new Error("Path contains unsupported control characters.");
  }
  return str.replace(/([\\"$`])/g, "\\$1");
}

function unescapeShellDoubleQuoted(value) {
  return String(value ?? "").replace(/\\([\\"$`])/g, "$1");
}

function assertSafeHomeFilePath(resolvedHome, resolvedTarget, label = "shell rc") {
  let homeSt = null;
  try {
    homeSt = lstatSync(resolvedHome);
  } catch (err) {
    if (err?.code !== "ENOENT") throw err;
  }
  if (homeSt) {
    if (homeSt.isSymbolicLink()) {
      throw new Error(`Refusing symlink for HOME directory: ${sanitizeText(resolvedHome, 160)}`);
    }
    if (!homeSt.isDirectory()) {
      throw new Error(`HOME path is not a directory: ${sanitizeText(resolvedHome, 160)}`);
    }
  }

  const rel = relative(resolvedHome, resolvedTarget);
  if (!rel || rel === "." || rel === ".." || rel.startsWith(`..${sep}`) || isAbsolute(rel)) {
    throw new Error(`Refusing ${label} path outside HOME: ${sanitizeText(resolvedTarget, 160)}`);
  }

  const parts = rel.split(sep).filter(Boolean);
  let cur = resolvedHome;
  for (let i = 0; i < parts.length; i += 1) {
    cur = join(cur, parts[i]);
    let st;
    try {
      st = lstatSync(cur);
    } catch (err) {
      if (err?.code === "ENOENT") continue;
      throw err;
    }
    const isLeaf = i === parts.length - 1;
    if (st.isSymbolicLink()) {
      throw new Error(
        `Refusing symlink for ${isLeaf ? `${label} file` : `${label} parent directory`}: ${sanitizeText(cur, 160)}`,
      );
    }
    if (isLeaf && !st.isFile()) {
      throw new Error(`Refusing non-regular file for ${label} path: ${sanitizeText(cur, 160)}`);
    }
    if (!isLeaf && !st.isDirectory()) {
      throw new Error(`Refusing non-directory parent for ${label} path: ${sanitizeText(cur, 160)}`);
    }
  }

  if (existsSync(resolvedHome) && existsSync(dirname(resolvedTarget))) {
    const realHome = realpathSync(resolvedHome);
    const realParent = realpathSync(dirname(resolvedTarget));
    const realRel = relative(realHome, realParent);
    if (realRel === ".." || realRel.startsWith(`..${sep}`) || isAbsolute(realRel)) {
      throw new Error(`Refusing ${label} path outside HOME: ${sanitizeText(resolvedTarget, 160)}`);
    }
  }
}

function assertSafeRcPath(resolvedHome, resolvedRc) {
  assertSafeHomeFilePath(resolvedHome, resolvedRc, "shell rc");
}

/** Resolve and validate a Claude settings.json path strictly inside $HOME with no symlink escapes. */
export function resolveSafeSettingsPath(rawSettingsPath, env = process.env, opts = {}) {
  const rawHome = typeof env.HOME === "string" && env.HOME.trim() ? env.HOME.trim() : HOME;
  if (!rawHome || /[\x00-\x1f\x7f]/.test(rawHome)) {
    throw new Error("Invalid HOME directory.");
  }
  const resolvedHome = resolve(rawHome);
  const cwd = opts.cwd || process.cwd();
  const trimmed = typeof rawSettingsPath === "string" ? rawSettingsPath.trim() : "";

  let resolvedSettings;
  if (trimmed) {
    if (/[\x00-\x1f\x7f]/.test(trimmed)) {
      throw new Error("Invalid --settings path: unsupported control characters.");
    }
    if (trimmed === "~") {
      throw new Error('Invalid --settings path: expected a .json file inside $HOME, got "~".');
    }
    const expanded = trimmed.startsWith("~/") ? join(resolvedHome, trimmed.slice(2)) : trimmed;
    resolvedSettings = isAbsolute(expanded) ? resolve(expanded) : resolve(cwd, expanded);
  } else {
    resolvedSettings = join(resolvedHome, ".claude", "settings.json");
  }

  if (!resolvedSettings.toLowerCase().endsWith(".json")) {
    throw new Error(`Refusing non-.json settings path: ${sanitizeText(resolvedSettings, 160)}`);
  }
  assertSafeHomeFilePath(resolvedHome, resolvedSettings, "settings");
  return resolvedSettings;
}

/** Resolve and validate a target shell profile path strictly inside $HOME. */
export function resolveShellRcPath(rawRc, env = process.env, platform = process.platform, opts = {}) {
  const rawHome = typeof env.HOME === "string" && env.HOME.trim() ? env.HOME.trim() : HOME;
  if (!rawHome || /[\x00-\x1f\x7f]/.test(rawHome)) {
    throw new Error("Invalid HOME directory.");
  }
  const resolvedHome = resolve(rawHome);
  const cwd = opts.cwd || process.cwd();
  const validateForWrite = opts.validateForWrite !== false;

  const trimmedRc = typeof rawRc === "string" ? rawRc.trim() : "";
  if (trimmedRc) {
    if (/[\x00-\x1f\x7f]/.test(trimmedRc)) {
      throw new Error("Invalid --rc path: unsupported control characters.");
    }
    if (trimmedRc === "~") {
      throw new Error('Invalid --rc path: expected a file inside $HOME, got "~".');
    }
    const expanded = trimmedRc.startsWith("~/") ? join(resolvedHome, trimmedRc.slice(2)) : trimmedRc;
    const resolvedRc = isAbsolute(expanded) ? resolve(expanded) : resolve(cwd, expanded);
    assertSafeRcPath(resolvedHome, resolvedRc);
    return resolvedRc;
  }

  const shell = String(env.SHELL || "").trim();
  const isZsh = shell.endsWith("/zsh") || basename(shell) === "zsh";
  const zshrc = join(resolvedHome, ".zshrc");
  const bashrc = join(resolvedHome, ".bashrc");
  const defaultRc = isZsh || (platform === "darwin" && existsSync(zshrc)) ? zshrc : bashrc;
  if (validateForWrite) {
    assertSafeRcPath(resolvedHome, defaultRc);
  }
  return defaultRc;
}

const EXPORT_CA_LINE_RE =
  /^\s*export\s+NODE_EXTRA_CA_CERTS=(?:"([^"\\]*(?:\\.[^"\\]*)*)"|'([^']*)'|([^\s#]+))\s*(?:#(.*))?$/;

/** Idempotently add or update the NODE_EXTRA_CA_CERTS export line inside a shell rc file. */
export function updateShellRcFile(rcPath, caCertPath) {
  const exportLine = `export NODE_EXTRA_CA_CERTS="${escapeShellDoubleQuoted(caCertPath)}" # personal-pin`;
  if (!existsSync(rcPath)) {
    writeFileAtomic(rcPath, `${exportLine}\n`, 0o644);
    return { changed: true, created: true, updated: false, rcPath, line: exportLine };
  }

  assertNotSymlink(rcPath, "shell rc file");
  const mode = statSync(rcPath).mode & 0o777;
  const raw = readFileSync(rcPath, "utf8");
  const lines = raw.split(/\r?\n/);
  if (raw.endsWith("\n") && lines.length > 0 && lines.at(-1) === "") {
    lines.pop();
  }

  let foundManaged = false;
  let foundExact = false;
  let changed = false;
  let updated = false;
  const nextLines = [];

  for (const line of lines) {
    const trimmed = line.trim();
    const match = trimmed.match(EXPORT_CA_LINE_RE);
    if (match) {
      const parsedVal =
        match[1] !== undefined
          ? unescapeShellDoubleQuoted(match[1])
          : match[2] !== undefined
            ? match[2]
            : match[3] || "";
      const comment = match[4] || "";
      const hasTag = /\bpersonal-pin\b/i.test(comment);
      if (hasTag) {
        if (!foundManaged) {
          foundManaged = true;
          if (trimmed === exportLine) {
            nextLines.push(line);
            foundExact = true;
          } else {
            nextLines.push(exportLine);
            changed = true;
            updated = true;
            foundExact = true;
          }
        } else {
          changed = true;
          updated = true;
        }
        continue;
      }
      if (parsedVal === caCertPath) {
        foundExact = true;
      } else {
        foundExact = false;
      }
    }
    nextLines.push(line);
  }

  if (!changed && foundExact) {
    return { changed: false, created: false, updated: false, rcPath, line: exportLine };
  }

  if (!foundManaged && !foundExact) {
    nextLines.push(exportLine);
    changed = true;
  }

  const serialized = nextLines.length > 0 ? `${nextLines.join("\n")}\n` : `${exportLine}\n`;
  writeFileAtomic(rcPath, serialized, mode || 0o644);
  return { changed, created: false, updated, rcPath, line: exportLine };
}

function buildSystemTrustPlan({
  platform,
  homeDir,
  caCertPath,
  env,
  existsFn = existsSync,
  commandExistsFn = (bin, e) => commandExistsInPath(bin, e),
  systemCertTarget = "/usr/local/share/ca-certificates/personal-pin.crt",
}) {
  const safeCa = escapeShellDoubleQuoted(caCertPath);
  if (platform === "darwin") {
    const keychainPath = join(homeDir, "Library", "Keychains", "login.keychain-db");
    return {
      osTool: "security",
      requiresRoot: false,
      keychainPath,
      commands: [`security add-trusted-cert -d -r trustRoot -k "${escapeShellDoubleQuoted(keychainPath)}" "${safeCa}"`],
    };
  }

  const hasUpdateCaCerts =
    commandExistsFn("update-ca-certificates", env) && existsFn(dirname(systemCertTarget));
  const hasTrust = commandExistsFn("trust", env);

  if (hasUpdateCaCerts && (!hasTrust || existsFn("/etc/debian_version"))) {
    return {
      osTool: "update-ca-certificates",
      requiresRoot: true,
      systemCertTarget,
      commands: [
        `sudo cp "${safeCa}" ${systemCertTarget}`,
        "sudo update-ca-certificates",
      ],
    };
  }

  if (hasTrust) {
    return {
      osTool: "trust",
      requiresRoot: true,
      commands: [`sudo trust anchor "${safeCa}"`],
    };
  }

  return {
    osTool: null,
    requiresRoot: true,
    commands: [
      `sudo cp "${safeCa}" ${systemCertTarget} && sudo update-ca-certificates`,
      `sudo trust anchor "${safeCa}"`,
    ],
  };
}

/** Format the human-readable `setup --print` output with copy-pasteable CA trust commands. */
export function formatSetupPrintOutput(state) {
  const safeCa = sanitizeText(state.caCertPath || "", 260);
  const safeRc = sanitizeText(state.shellRcPath || "", 260);
  const { cliCommand } = state.cliCommand
    ? { cliCommand: String(state.cliCommand) }
    : resolveSetupCliCommand({
        scriptPath: state.scriptPath,
        env: state.env,
        hasGlobalBin: state.hasGlobalBin,
        commandExistsFn: state.commandExistsFn,
      });
  const lines = [
    "[personal-pin] Setup Check",
    `  Platform: ${sanitizeText(state.platform, 32)} (supported)`,
    `  Node.js: v${sanitizeText(state.nodeVersion, 32)} (OK, >= 22.21.0 required)`,
    `  OpenSSL: ${sanitizeText(state.opensslVersion || "available", 64)} (OK)`,
    `  CA (${sanitizeText(state.caSource || "standalone", 32)}): ${safeCa}`,
    `  Trusted in env (NODE_EXTRA_CA_CERTS / SSL_CERT_FILE): ${state.caTrustedInEnv ? "YES" : "NO"}`,
    `  Trusted in OS store: ${state.caTrustedInOs ? "YES" : "NO"}`,
    `  Overall CA trust: ${state.caTrusted ? "TRUSTED" : "NOT TRUSTED"}`,
    ...(safeRc ? [`  Detected shell profile: ${safeRc}`] : []),
    "",
    "Recommended one-command setup:",
    `  ${cliCommand} setup --shell`,
    "",
    "Optional OS trust store setup:",
    `  ${cliCommand} setup --system`,
    "",
    "Manual commands:",
    `  Shell profile${safeRc ? ` (${safeRc})` : ""}:`,
    `    export NODE_EXTRA_CA_CERTS="${safeCa}" # personal-pin`,
    `  OS trust store (${sanitizeText(state.platform, 32)}):`,
    ...state.systemCommands.map((cmd) => `    ${cmd}`),
    "",
    "Note: Restart your terminal and Claude Code after updating CA trust so NODE_EXTRA_CA_CERTS takes effect.",
  ];
  return lines.join("\n");
}

function defaultSetupPrompt(question, stdin = process.stdin, stdout = process.stdout) {
  const rl = createInterface({ input: stdin, output: stdout, terminal: Boolean(stdin.isTTY && stdout.isTTY) });
  return new Promise((resolvePrompt) => {
    let settled = false;
    const finish = (val) => {
      if (settled) return;
      settled = true;
      rl.removeListener("SIGINT", onSigint);
      rl.removeListener("close", onClose);
      try {
        rl.close();
      } catch {}
      resolvePrompt(val);
    };
    const onSigint = () => {
      try {
        stdout.write("\n");
      } catch {}
      finish(null);
    };
    const onClose = () => finish(null);
    rl.once("SIGINT", onSigint);
    rl.once("close", onClose);
    rl.question(question, (answer) => finish(answer));
  });
}

function createSetupEmitters({ jsonMode, writeOut, writeErr }) {
  const emitSuccess = (result, text) => {
    writeOut(jsonMode ? `${JSON.stringify(result, null, 2)}\n` : text);
    return { exitCode: 0, result };
  };
  const emitFailure = (result) => {
    if (jsonMode) {
      writeOut(`${JSON.stringify(result, null, 2)}\n`);
    } else {
      writeErr(`[personal-pin] ${result.error}\n`);
      if (Array.isArray(result.nextSteps) && result.nextSteps.length > 0) {
        writeErr(`Next steps:\n${result.nextSteps.map((step) => `  ${step}`).join("\n")}\n`);
      }
    }
    return { exitCode: 1, result };
  };
  return { emitSuccess, emitFailure };
}

async function promptInteractiveSetupMode({
  platform,
  nodeVersion,
  opensslVersion,
  ca,
  caTrustedInEnv,
  caTrustedInOs,
  shellRcPath,
  writeOut,
  promptFn,
}) {
  writeOut(
    [
      "[personal-pin] CA Trust Setup",
      `  Platform: ${platform} | Node.js: v${nodeVersion} | OpenSSL: ${opensslVersion}`,
      `  CA (${ca.source}): ${ca.caCertPath}`,
      `  Trusted in env: ${caTrustedInEnv ? "YES" : "NO"} | Trusted in OS: ${caTrustedInOs ? "YES" : "NO"}`,
      "",
      "Choose setup method:",
      `  [1] Shell profile (--shell) -> ${shellRcPath}`,
      `  [2] OS trust store (--system) -> ${platform === "darwin" ? "macOS login Keychain" : "system CA store"}`,
      "  [3] Print commands only (--print)",
      "",
    ].join("\n"),
  );
  for (let attempt = 0; attempt < 3; attempt += 1) {
    const answer = await promptFn("Select [1/2/3] (or q to cancel): ");
    if (answer === null) return null;
    const trimmed = String(answer).trim().toLowerCase();
    if (!trimmed || trimmed === "q" || trimmed === "quit" || trimmed === "cancel") return null;
    if (trimmed === "1") return "shell";
    if (trimmed === "2") return "system";
    if (trimmed === "3") return "print";
    writeOut("Please enter 1, 2, 3, or q.\n");
  }
  return null;
}

function runSetupShellMode({ cfg, env, platform, cwd, ca, baseResult, emitSuccess, emitFailure }) {
  let rcPath;
  let update;
  try {
    rcPath = resolveShellRcPath(cfg.setupRc || "", env, platform, { cwd, validateForWrite: true });
    update = updateShellRcFile(rcPath, ca.caCertPath);
  } catch (err) {
    return emitFailure(
      baseResult({
        ok: false,
        action: "error",
        error: sanitizeText(err?.message || err, 300),
      }),
    );
  }
  const nextSteps = [
    `Run: source "${rcPath}" (or open a new terminal)`,
    "Restart Claude Code so NODE_EXTRA_CA_CERTS takes effect.",
  ];
  const verb = update.created
    ? "Created shell profile and added"
    : update.updated
      ? "Updated existing personal-pin entry in"
      : update.changed
        ? "Added NODE_EXTRA_CA_CERTS to"
        : "Shell profile already configures NODE_EXTRA_CA_CERTS in";
  const text = [
    `[personal-pin] ${verb}: ${rcPath}`,
    `  ${update.line}`,
    "",
    "Next steps:",
    `  1. Reload your shell: source "${rcPath}" (or open a new terminal)`,
    "  2. Restart Claude Code so the parent process picks up NODE_EXTRA_CA_CERTS.",
    "",
  ].join("\n");
  return emitSuccess(
    baseResult({
      shellRcPath: rcPath,
      action: update.changed ? "shell" : "shell-unchanged",
      nextSteps,
    }),
    text,
  );
}

async function runSetupSystemMode({
  cfg,
  platform,
  ca,
  caTrustedInEnv,
  caTrustedInOs,
  cliCommand = "personal-pin",
  systemPlan,
  isTTY,
  jsonMode,
  uid,
  spawnFn,
  checkOsTrust,
  promptFn,
  writeOut,
  baseResult,
  emitSuccess,
  emitFailure,
}) {
  if (caTrustedInOs) {
    const nextSteps = caTrustedInEnv
      ? []
      : [`If Node.js/Claude Code still reports TLS errors, also run: ${cliCommand} setup --shell`];
    return emitSuccess(
      baseResult({ action: "system-already-trusted", nextSteps }),
      `[personal-pin] Local CA is already trusted in the ${platform} OS trust store: ${ca.caCertPath}\n`,
    );
  }

  if (platform === "darwin") {
    let confirmed = Boolean(cfg.setupYes);
    if (!confirmed && isTTY && !jsonMode) {
      const answer = await promptFn(
        `Command: ${systemPlan.commands[0]}\nAdd CA certificate to macOS login Keychain now? [y/N]: `,
      );
      if (answer === null) {
        writeOut("Cancelled.\n");
        return { exitCode: 0, result: baseResult({ action: "cancelled", nextSteps: systemPlan.commands }) };
      }
      const trimmed = String(answer).trim().toLowerCase();
      confirmed = trimmed === "y" || trimmed === "yes";
    }

    if (!confirmed) {
      const text = [
        "[personal-pin] Run this command to add the local CA to your macOS login Keychain:",
        `  ${systemPlan.commands[0]}`,
        "",
        `Or pass --yes to execute automatically: ${cliCommand} setup --system --yes`,
        "Restart Claude Code afterwards.",
        "",
      ].join("\n");
      return emitSuccess(baseResult({ action: "system-instructions", nextSteps: systemPlan.commands }), text);
    }

    const execRes = spawnFn(
      "security",
      ["add-trusted-cert", "-d", "-r", "trustRoot", "-k", systemPlan.keychainPath, ca.caCertPath],
      { encoding: "utf8", timeout: 30000 },
    );
    if (execRes.error || execRes.status !== 0) {
      const detail = sanitizeText(execRes.stderr || execRes.error?.message || `exit ${execRes.status}`, 240);
      return emitFailure(
        baseResult({
          ok: false,
          action: "error",
          nextSteps: systemPlan.commands,
          error: `Failed to add CA to macOS login Keychain: ${detail}`,
        }),
      );
    }
    const nextOsTrust = checkOsTrust();
    const nextSteps = [
      "Restart Claude Code to use the updated Keychain trust.",
      ...(caTrustedInEnv ? [] : [`For Node.js CLI compatibility, you can also run: ${cliCommand} setup --shell`]),
    ];
    const text = [
      `[personal-pin] Added local CA to macOS login Keychain: ${systemPlan.keychainPath}`,
      `  OS trust verified: ${nextOsTrust ? "YES" : "PENDING"}`,
      "Restart Claude Code to pick up the updated trust settings.",
      "",
    ].join("\n");
    return emitSuccess(
      baseResult({
        action: "system",
        caTrustedInOs: nextOsTrust,
        caTrusted: caTrustedInEnv || nextOsTrust,
        nextSteps,
      }),
      text,
    );
  }

  if (uid === 0 && cfg.setupYes) {
    if (!systemPlan.osTool) {
      return emitFailure(
        baseResult({
          ok: false,
          action: "error",
          nextSteps: systemPlan.commands,
          error: 'Neither "update-ca-certificates" nor "trust" (p11-kit) was found on PATH.',
        }),
      );
    }
    let execRes;
    try {
      if (systemPlan.osTool === "update-ca-certificates") {
        assertNotSymlink(dirname(systemPlan.systemCertTarget), "system CA directory");
        writeFileAtomic(systemPlan.systemCertTarget, readFileSync(ca.caCertPath), 0o644);
        execRes = spawnFn("update-ca-certificates", [], { encoding: "utf8", timeout: 30000 });
      } else {
        execRes = spawnFn("trust", ["anchor", ca.caCertPath], { encoding: "utf8", timeout: 30000 });
      }
    } catch (err) {
      return emitFailure(
        baseResult({
          ok: false,
          action: "error",
          nextSteps: systemPlan.commands,
          error: `Failed to install system CA: ${sanitizeText(err?.message || err, 240)}`,
        }),
      );
    }
    if (execRes.error || execRes.status !== 0) {
      const detail = sanitizeText(execRes.stderr || execRes.error?.message || `exit ${execRes.status}`, 240);
      return emitFailure(
        baseResult({
          ok: false,
          action: "error",
          nextSteps: systemPlan.commands,
          error: `Failed to install system CA (${systemPlan.osTool}): ${detail}`,
        }),
      );
    }
    const nextOsTrust = checkOsTrust();
    const nextSteps = [
      "Restart Claude Code.",
      ...(caTrustedInEnv ? [] : [`For Node.js processes without --use-system-ca, also run: ${cliCommand} setup --shell`]),
    ];
    const text = [
      `[personal-pin] Installed local CA into Linux trust store via ${systemPlan.osTool}.`,
      `  OS trust verified: ${nextOsTrust ? "YES" : "NO"}`,
      `Note: Node.js also needs NODE_EXTRA_CA_CERTS unless --use-system-ca is set; run "${cliCommand} setup --shell" if needed.`,
      "",
    ].join("\n");
    return emitSuccess(
      baseResult({
        action: "system",
        caTrustedInOs: nextOsTrust,
        caTrusted: caTrustedInEnv || nextOsTrust,
        nextSteps,
      }),
      text,
    );
  }

  const text = [
    "[personal-pin] Run these commands with sudo to install the CA into your Linux trust store:",
    ...systemPlan.commands.map((cmd) => `  ${cmd}`),
    "",
    `Tip: For user-level Node.js / Claude Code trust without sudo, run "${cliCommand} setup --shell".`,
    "",
  ].join("\n");
  return emitSuccess(baseResult({ action: "system-instructions", nextSteps: systemPlan.commands }), text);
}

/** Run `personal-pin setup` checks and shell/OS CA trust configuration with DI support. */
export async function runSetup(cfg = {}, deps = {}) {
  const env = deps.env || process.env;
  const platform = deps.platform || process.platform;
  const nodeVersion = String(deps.nodeVersion || process.versions.node || "").replace(/^v/, "");
  const supported = platform === "linux" || platform === "darwin";
  const nodeSupported = isSupportedNodeVersion(nodeVersion, [22, 21, 0]);
  const spawnFn = deps.spawnFn || spawnSync;
  const writeOut = deps.writeOut || ((s) => process.stdout.write(s));
  const writeErr = deps.writeErr || ((s) => process.stderr.write(s));
  const existsFn = deps.existsFn || existsSync;
  const commandExistsFn = deps.commandExistsFn || ((bin, e) => commandExistsInPath(bin, e));
  const uid = deps.uid !== undefined ? deps.uid : typeof process.getuid === "function" ? process.getuid() : null;
  const isTTY = deps.isTTY !== undefined ? Boolean(deps.isTTY) : Boolean(process.stdin.isTTY && process.stdout.isTTY);
  const promptFn = deps.promptFn || ((q) => defaultSetupPrompt(q, process.stdin, process.stdout));
  const scriptPath = deps.scriptPath || fileURLToPath(import.meta.url);
  const cliResolution = resolveSetupCliCommand({
    scriptPath,
    env,
    hasGlobalBin: deps.hasGlobalBin,
    commandExistsFn,
  });
  const cliCommand = cliResolution.cliCommand;
  const cwd = deps.cwd || process.cwd();
  const jsonMode = Boolean(cfg.json);
  const { emitSuccess, emitFailure } = createSetupEmitters({ jsonMode, writeOut, writeErr });

  let opensslAvailable = false;
  let opensslVersion = "";
  try {
    const sslRes = spawnFn("openssl", ["version"], { encoding: "utf8", timeout: 3000 });
    opensslAvailable = !sslRes.error && sslRes.status === 0;
    opensslVersion = opensslAvailable ? sanitizeText(String(sslRes.stdout || "").trim(), 120) : "";
  } catch {
    opensslAvailable = false;
  }

  const baseErrorPayload = (overrides = {}) => ({
    ok: false,
    platform,
    supported,
    nodeVersion,
    nodeSupported,
    opensslAvailable,
    caCertPath: null,
    caSource: null,
    caTrusted: false,
    caTrustedInEnv: false,
    caTrustedInOs: false,
    shellRcPath: null,
    action: "error",
    nextSteps: [],
    ...overrides,
  });

  if (!supported) {
    return emitFailure(
      baseErrorPayload({
        supported: false,
        action: "unsupported",
        nextSteps: ["Run personal-pin on Linux, macOS, or inside WSL2 on Windows."],
        error: `Unsupported platform "${sanitizeText(platform, 32)}". personal-pin supports Linux and macOS (on Windows, run inside WSL2).`,
      }),
    );
  }

  let bestEffortRc = null;
  try {
    bestEffortRc = resolveShellRcPath(cfg.setupRc || "", env, platform, { cwd, validateForWrite: false });
  } catch (err) {
    return emitFailure(baseErrorPayload({ error: sanitizeText(err?.message || err, 300) }));
  }

  if (!nodeSupported || !opensslAvailable) {
    const problems = [];
    const nextSteps = [];
    if (!nodeSupported) {
      problems.push(`Node.js >= 22.21.0 is required (detected v${sanitizeText(nodeVersion || "unknown", 32)}).`);
      nextSteps.push("Install or activate Node.js >= 22.21.0 (required for NODE_USE_ENV_PROXY=1).");
    }
    if (!opensslAvailable) {
      problems.push('"openssl" is not available on PATH.');
      nextSteps.push('Install OpenSSL and ensure "openssl" is available on PATH.');
    }
    return emitFailure(baseErrorPayload({ shellRcPath: bestEffortRc, nextSteps, error: problems.join(" ") }));
  }

  const stateDir = deps.stateDir || resolveStateDir(env);
  const certDir = deps.certDir || join(stateDir, "certs");
  const upstreamCaCert =
    deps.upstreamCaCert !== undefined ? deps.upstreamCaCert : env.PERSONAL_PIN_UPSTREAM_CA_CERT || "";
  const upstreamCaKey =
    deps.upstreamCaKey !== undefined ? deps.upstreamCaKey : env.PERSONAL_PIN_UPSTREAM_CA_KEY || "";

  let ca;
  try {
    ca = ensureLocalCa(certDir, upstreamCaCert, upstreamCaKey);
  } catch (err) {
    return emitFailure(baseErrorPayload({ shellRcPath: bestEffortRc, error: sanitizeText(err?.message || err, 300) }));
  }

  const checkOsTrust = () =>
    typeof deps.isCaTrustedInOsFn === "function"
      ? Boolean(deps.isCaTrustedInOsFn(ca.caCertPath))
      : isCaTrustedInOs(ca.caCertPath, { platform, spawnFn, anchorPaths: deps.anchorPaths });

  const caTrustedInEnv = isCaTrustedInEnv(ca.caCertPath, env);
  const caTrustedInOs = checkOsTrust();
  const caTrusted = caTrustedInEnv || caTrustedInOs;
  const homeDir = resolve(typeof env.HOME === "string" && env.HOME.trim() ? env.HOME.trim() : HOME);
  const systemPlan = buildSystemTrustPlan({
    platform,
    homeDir,
    caCertPath: ca.caCertPath,
    env,
    existsFn,
    commandExistsFn,
    systemCertTarget: deps.systemCertTarget,
  });

  const baseResult = (overrides = {}) => ({
    ok: true,
    platform,
    supported: true,
    nodeVersion,
    nodeSupported: true,
    opensslAvailable: true,
    caCertPath: ca.caCertPath,
    caSource: ca.source,
    caTrusted,
    caTrustedInEnv,
    caTrustedInOs,
    shellRcPath: bestEffortRc,
    action: "print",
    nextSteps: [],
    ...overrides,
  });

  let targetMode = cfg.setupMode || "";
  if (!targetMode) {
    if (jsonMode || !isTTY) {
      targetMode = "print";
    } else {
      targetMode = await promptInteractiveSetupMode({
        platform,
        nodeVersion,
        opensslVersion,
        ca,
        caTrustedInEnv,
        caTrustedInOs,
        shellRcPath: bestEffortRc,
        writeOut,
        promptFn,
      });
      if (!targetMode) {
        writeOut("Cancelled.\n");
        return { exitCode: 0, result: baseResult({ action: "cancelled" }) };
      }
    }
  }

  if (targetMode === "print") {
    const nextSteps = [
      `${cliCommand} setup --shell`,
      `${cliCommand} setup --system`,
      `export NODE_EXTRA_CA_CERTS="${escapeShellDoubleQuoted(ca.caCertPath)}" # personal-pin`,
      ...systemPlan.commands,
    ];
    const text = `${formatSetupPrintOutput({
      platform,
      nodeVersion,
      opensslVersion,
      caCertPath: ca.caCertPath,
      caSource: ca.source,
      caTrusted,
      caTrustedInEnv,
      caTrustedInOs,
      shellRcPath: bestEffortRc,
      scriptPath: cliResolution.scriptPath,
      cliCommand,
      systemCommands: systemPlan.commands,
    })}\n`;
    return emitSuccess(baseResult({ action: "print", nextSteps }), text);
  }

  if (targetMode === "shell") {
    return runSetupShellMode({ cfg, env, platform, cwd, ca, baseResult, emitSuccess, emitFailure });
  }

  if (targetMode === "system") {
    return runSetupSystemMode({
      cfg,
      platform,
      ca,
      caTrustedInEnv,
      caTrustedInOs,
      cliCommand,
      systemPlan,
      isTTY,
      jsonMode,
      uid,
      spawnFn,
      checkOsTrust,
      promptFn,
      writeOut,
      baseResult,
      emitSuccess,
      emitFailure,
    });
  }

  return emitFailure(baseResult({ ok: false, action: "error", error: `Unknown setup mode: ${targetMode}` }));
}

const MAX_MODELS_RESP_BYTES = 4 * 1024 * 1024;
const PERSONAL_PIN_MODEL_MARKER = "[personal-pin]";

/** Parse an Anthropic/OpenAI-compatible /v1/models JSON payload into normalized model items. */
export function parseModelsListResponse(payload) {
  const rawList = Array.isArray(payload?.data)
    ? payload.data
    : Array.isArray(payload?.models)
      ? payload.models
      : null;
  if (!rawList) {
    throw new Error("Unexpected /v1/models response shape: expected a 'data' or 'models' array.");
  }
  const seen = new Set();
  const out = [];
  for (const item of rawList) {
    let id = "";
    let label = "";
    let description = "";
    if (typeof item === "string") {
      id = sanitizeText(item, 200);
      label = id;
    } else if (item && typeof item === "object" && !Array.isArray(item)) {
      const rawId = item.id ?? item.model ?? item.name;
      if (typeof rawId === "string") {
        id = sanitizeText(rawId, 200);
      }
      const rawLabel = item.display_name ?? item.label ?? item.name ?? id;
      label = typeof rawLabel === "string" && rawLabel.trim() ? sanitizeText(rawLabel, 200) : id;
      if (typeof item.description === "string") {
        description = sanitizeText(item.description, 300);
      }
    }
    if (!id || seen.has(id)) continue;
    seen.add(id);
    out.push({ id, label, description });
  }
  return out;
}

/** Extract unique non-empty model IDs from an inferenceModel string or tier mapping. */
export function extractFallbackModelsFromSpec(spec) {
  if (typeof spec !== "string") return [];
  const trimmed = spec.trim();
  if (!trimmed) return [];
  resolveInferenceModel("claude-sonnet-4-5", trimmed);
  if (!trimmed.includes("=")) {
    return [{ id: sanitizeText(trimmed, 200), label: sanitizeText(trimmed, 200), description: "" }];
  }
  const seen = new Set();
  const out = [];
  for (const part of trimmed.split(",")) {
    const seg = part.trim();
    const eqIdx = seg.indexOf("=");
    if (eqIdx <= 0) continue;
    const id = sanitizeText(seg.slice(eqIdx + 1).trim(), 200);
    if (!id || seen.has(id)) continue;
    seen.add(id);
    out.push({ id, label: id, description: "" });
  }
  return out;
}

/** Fetch GET <inferenceUrl>/v1/models directly with strict SSRF validation and zero OAuth headers. */
export async function fetchCustomModels(cfg, deps = {}) {
  const env = deps.env || process.env;
  const allowPrivate = Boolean(
    cfg?.allowPrivateInference || env.PERSONAL_PIN_ALLOW_PRIVATE_INFERENCE === "1",
  );
  const endpoint = parseInferenceEndpoint(cfg?.inferenceUrl || "", {
    proxyPort: cfg?.port,
    allowPrivate,
  });
  if (!endpoint) {
    throw new Error("No custom inference URL configured. Pass --inference-url <url> or configure inferenceUrl first.");
  }

  const keyInfo = loadInferenceApiKey(cfg, env);
  if (keyInfo.source === "error") {
    throw new Error(keyInfo.error || "Failed to load custom inference API key.");
  }
  if (!keyInfo.key && !endpoint.isLoopback) {
    const envLabel = cfg?.inferenceApiKeyEnv || DEFAULT_INFERENCE_API_KEY_ENV;
    throw new Error(
      `Custom inference API key is required for ${endpoint.host} (set ${envLabel} or --inference-api-key-file).`,
    );
  }

  const targetPath = joinInferenceTargetPath(endpoint.pathname, "/v1/models");
  const authHeader = normalizeInferenceAuthHeader(cfg?.inferenceAuthHeader);
  const reqHeaders = {
    host: endpoint.host,
    accept: "application/json",
    connection: "close",
  };
  if (keyInfo.key) {
    if (authHeader === "bearer") {
      reqHeaders.authorization = `Bearer ${keyInfo.key}`;
    } else {
      reqHeaders["x-api-key"] = keyInfo.key;
    }
  }

  const caList = [...tls.rootCertificates];
  if (deps.upstreamCaCert) caList.push(deps.upstreamCaCert);
  const dnsLookupFn = typeof deps.dnsLookupFn === "function" ? deps.dnsLookupFn : dnsLookup;
  const socket = await connectCustomInferenceSocket(endpoint, {
    allowPrivate,
    caList,
    dnsLookupFn,
    upstreamHostMap: deps.upstreamHostMap || null,
  });

  const transport = endpoint.protocol === "https:" ? https : http;
  return new Promise((resolveFetch, rejectFetch) => {
    let settled = false;
    const finishErr = (err) => {
      if (settled) return;
      settled = true;
      if (!socket.destroyed) socket.destroy();
      rejectFetch(err);
    };
    const finishOk = (val) => {
      if (settled) return;
      settled = true;
      resolveFetch(val);
    };

    const req = transport.request(
      {
        hostname: endpoint.hostname,
        port: endpoint.port,
        path: targetPath,
        method: "GET",
        headers: reqHeaders,
        createConnection: () => socket,
        agent: false,
        noDelay: true,
        timeout: CONNECT_TIMEOUT_MS,
      },
      (res) => {
        const statusCode = res.statusCode || 502;
        readUpstreamBody(res, MAX_MODELS_RESP_BYTES).then(
          (buf) => {
            if (!socket.destroyed) socket.destroy();
            if (statusCode === 404 || statusCode === 405 || statusCode === 501) {
              finishOk({ endpoint, statusCode, unsupported: true, models: [] });
              return;
            }
            if (statusCode < 200 || statusCode >= 300) {
              const snippet = sanitizeText(buf.toString("utf8"), 200);
              finishErr(new Error(`Custom /v1/models request failed (HTTP ${statusCode}): ${snippet || "upstream_error"}`));
              return;
            }
            let parsed;
            try {
              parsed = JSON.parse(buf.toString("utf8"));
            } catch {
              finishErr(new Error("Custom /v1/models returned invalid JSON."));
              return;
            }
            try {
              const models = parseModelsListResponse(parsed);
              finishOk({ endpoint, statusCode, unsupported: false, models });
            } catch (parseErr) {
              finishErr(parseErr);
            }
          },
          finishErr,
        );
      },
    );
    req.on("timeout", () => {
      req.destroy(new Error("Custom /v1/models request timed out."));
    });
    req.on("error", finishErr);
    req.end();
  });
}

function isPersonalPinModelOption(entry) {
  return Boolean(
    entry &&
      typeof entry === "object" &&
      typeof entry.description === "string" &&
      entry.description.includes(PERSONAL_PIN_MODEL_MARKER),
  );
}

function readAndValidateSettingsObject(settingsPath) {
  assertNotSymlink(dirname(settingsPath), "settings directory");
  assertNotSymlink(settingsPath, "settings file");
  if (!existsSync(settingsPath)) {
    return { exists: false, raw: "", obj: {} };
  }
  const st = lstatSync(settingsPath);
  if (st.isSymbolicLink() || !st.isFile()) {
    throw new Error(`Settings path must be a regular file: ${sanitizeText(settingsPath, 160)}`);
  }
  const raw = readFileSync(settingsPath, "utf8");
  let parsed;
  try {
    parsed = JSON.parse(raw || "{}");
  } catch (err) {
    throw new Error(`Invalid JSON in settings file (${sanitizeText(settingsPath, 160)}): ${err?.message || err}`);
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error(`Settings file must contain a JSON object (${sanitizeText(settingsPath, 160)}).`);
  }
  return { exists: true, raw, obj: parsed };
}

function createSettingsBackup0600(settingsPath, rawContent) {
  const stamp = new Date().toISOString().replace(/[:.]/g, "-");
  let backupPath = `${settingsPath}.bak-${stamp}`;
  if (existsSync(backupPath)) {
    backupPath = `${backupPath}-${process.pid}-${randomBytes(3).toString("hex")}`;
  }
  writeFileAtomic(backupPath, rawContent, 0o600);
  return backupPath;
}

/** Merge [personal-pin]-marked custom model entries into Claude settings.json with a 0600 backup. */
export function syncModelsToSettings({
  settingsPath,
  models,
  host = "custom",
  behavesAs = "claude-sonnet-4-6",
  replace = false,
}) {
  const state = readAndValidateSettingsObject(settingsPath);
  const backupPath = state.exists ? createSettingsBackup0600(settingsPath, state.raw) : null;

  const existingPicker =
    state.obj.modelPicker && typeof state.obj.modelPicker === "object" && !Array.isArray(state.obj.modelPicker)
      ? state.obj.modelPicker
      : {};
  const existingOptions = Array.isArray(existingPicker.options) ? existingPicker.options : [];
  const preservedOptions = existingOptions.filter((opt) => !isPersonalPinModelOption(opt));
  const preservedModelIds = new Set(
    preservedOptions
      .map((opt) => (opt && typeof opt === "object" && typeof opt.model === "string" ? opt.model : ""))
      .filter(Boolean),
  );

  const safeHost = sanitizeText(host || "custom", 120) || "custom";
  const generatedOptions = [];
  for (const m of models) {
    const id = sanitizeText(m?.id || "", 200);
    if (!id || preservedModelIds.has(id)) continue;
    preservedModelIds.add(id);
    const label = sanitizeText(m?.label || id, 200) || id;
    generatedOptions.push({
      model: id,
      label,
      description: `Custom via ${safeHost} ${PERSONAL_PIN_MODEL_MARKER}`,
      behavesAs,
    });
  }

  const nextReplaceBuiltIn = replace
    ? true
    : typeof existingPicker.replaceBuiltInOptions === "boolean"
      ? existingPicker.replaceBuiltInOptions
      : false;

  const nextSettings = {
    ...state.obj,
    modelPicker: {
      ...existingPicker,
      replaceBuiltInOptions: nextReplaceBuiltIn,
      options: [...preservedOptions, ...generatedOptions],
    },
  };
  writeFileAtomic(settingsPath, JSON.stringify(nextSettings, null, 2) + "\n", 0o600);
  return {
    ok: true,
    action: "sync",
    settingsPath,
    backupPath,
    syncedCount: generatedOptions.length,
    preservedCount: preservedOptions.length,
    replaceBuiltInOptions: nextReplaceBuiltIn,
    models: generatedOptions,
  };
}

/** Remove [personal-pin]-marked custom model entries from Claude settings.json with a 0600 backup. */
export function clearModelsFromSettings({ settingsPath }) {
  const state = readAndValidateSettingsObject(settingsPath);
  if (!state.exists) {
    return { ok: true, action: "clear", settingsPath, backupPath: null, clearedCount: 0, remainingCount: 0 };
  }
  const backupPath = createSettingsBackup0600(settingsPath, state.raw);
  const existingPicker =
    state.obj.modelPicker && typeof state.obj.modelPicker === "object" && !Array.isArray(state.obj.modelPicker)
      ? state.obj.modelPicker
      : null;
  const existingOptions = Array.isArray(existingPicker?.options) ? existingPicker.options : [];
  const remainingOptions = existingOptions.filter((opt) => !isPersonalPinModelOption(opt));
  const clearedCount = existingOptions.length - remainingOptions.length;

  const nextSettings = { ...state.obj };
  if (existingPicker) {
    if (remainingOptions.length === 0) {
      delete nextSettings.modelPicker;
    } else {
      nextSettings.modelPicker = {
        ...existingPicker,
        options: remainingOptions,
      };
    }
  }
  writeFileAtomic(settingsPath, JSON.stringify(nextSettings, null, 2) + "\n", 0o600);
  return {
    ok: true,
    action: "clear",
    settingsPath,
    backupPath,
    clearedCount,
    remainingCount: remainingOptions.length,
  };
}

/** Execute `personal-pin models` (list, --sync, or --clear) with config.json merging. */
export async function runModelsCommand(cfg, deps = {}) {
  const env = deps.env || process.env;
  const configFile = deps.configFile !== undefined ? deps.configFile : CONFIG_FILE;
  const writeOut = deps.writeOut || ((s) => process.stdout.write(s));
  const effectiveCfg = mergeSavedConfig(cfg, configFile);
  const settingsPath =
    effectiveCfg.modelsClear || effectiveCfg.modelsSync || effectiveCfg.modelsSettingsPath
      ? resolveSafeSettingsPath(effectiveCfg.modelsSettingsPath || "", env, { cwd: deps.cwd })
      : join(typeof env.HOME === "string" && env.HOME.trim() ? env.HOME.trim() : HOME, ".claude", "settings.json");

  if (effectiveCfg.modelsClear) {
    const res = clearModelsFromSettings({ settingsPath });
    if (effectiveCfg.json) {
      writeOut(`${JSON.stringify(res, null, 2)}\n`);
    } else {
      writeOut(
        `[personal-pin] Cleared ${res.clearedCount} custom model option(s) from ${res.settingsPath}${res.backupPath ? ` (backup: ${res.backupPath})` : ""}.\n`,
      );
    }
    return res;
  }

  let models = [];
  let source = "remote";
  let hostLabel = "custom";

  const allowPrivate = Boolean(
    effectiveCfg.allowPrivateInference || env.PERSONAL_PIN_ALLOW_PRIVATE_INFERENCE === "1",
  );
  const endpoint = parseInferenceEndpoint(effectiveCfg.inferenceUrl || "", {
    proxyPort: effectiveCfg.port,
    allowPrivate,
  });
  if (endpoint) {
    hostLabel = endpoint.host;
  }

  // Unified multi-harness catalog from the local YAML config takes precedence for listing.
  let localCatalog = [];
  try {
    const localConfig = loadServerLocalConfig({ configPath: effectiveCfg.configPath || "", env });
    if (localConfig && localConfig.harnesses) {
      localCatalog = buildUnifiedModelCatalog(localConfig.harnesses);
    }
  } catch (err) {
    throw new Error(err?.message || "Invalid local config YAML.");
  }

  if (effectiveCfg.modelsList) {
    source = "explicit";
    const seen = new Set();
    for (const part of effectiveCfg.modelsList.split(",")) {
      const id = sanitizeText(part.trim(), 200);
      if (!id || seen.has(id)) continue;
      seen.add(id);
      models.push({ id, label: id, description: "" });
    }
  } else if (localCatalog.length > 0) {
    source = "local-config";
    hostLabel = "multi-harness";
    models = localCatalog.map((m) => ({
      id: m.id,
      label: m.label,
      description: m.description ? `${m.description} [${m.harness}]` : `[${m.harness}]`,
    }));
  } else {
    const fetched = await fetchCustomModels(effectiveCfg, deps);
    if (fetched.unsupported) {
      const fallback = extractFallbackModelsFromSpec(effectiveCfg.inferenceModel || "");
      if (fallback.length === 0) {
        throw new Error(
          `Custom endpoint ${endpoint.host} returned HTTP ${fetched.statusCode} for /v1/models and no inferenceModel is configured. Pass --models <csv> or configure --inference-model.`,
        );
      }
      source = "inferenceModel_fallback";
      models = fallback;
    } else {
      models = fetched.models;
    }
  }

  const filterStr = String(effectiveCfg.modelsFilter || "").trim().toLowerCase();
  if (filterStr) {
    models = models.filter(
      (m) => m.id.toLowerCase().includes(filterStr) || m.label.toLowerCase().includes(filterStr),
    );
  }
  const limit = Math.min(100, Math.max(1, Number(effectiveCfg.modelsLimit) || 25));
  models = models.slice(0, limit);

  if (effectiveCfg.modelsSync) {
    if (models.length === 0) {
      throw new Error("No custom models matched to sync into settings.json.");
    }
    const syncRes = syncModelsToSettings({
      settingsPath,
      models,
      host: hostLabel,
      behavesAs: effectiveCfg.modelsBehavesAs || "claude-sonnet-4-6",
      replace: Boolean(effectiveCfg.modelsReplace),
    });
    const outPayload = { ...syncRes, source, host: hostLabel };
    if (effectiveCfg.json) {
      writeOut(`${JSON.stringify(outPayload, null, 2)}\n`);
    } else {
      writeOut(
        `[personal-pin] Synced ${syncRes.syncedCount} custom model(s) into ${syncRes.settingsPath} (preserved=${syncRes.preservedCount}, replaceBuiltInOptions=${syncRes.replaceBuiltInOptions}${syncRes.backupPath ? `, backup=${syncRes.backupPath}` : ""}).\n`,
      );
    }
    return outPayload;
  }

  const listPayload = { ok: true, action: "list", host: hostLabel, source, count: models.length, models };
  if (effectiveCfg.json) {
    writeOut(`${JSON.stringify(listPayload, null, 2)}\n`);
  } else {
    if (models.length === 0) {
      writeOut(`[personal-pin] No models returned by ${hostLabel}.\n`);
    } else {
      const lines = [`[personal-pin] Models from ${hostLabel} (${models.length}, source=${source}):`];
      for (const m of models) {
        const labelSuffix = m.label && m.label !== m.id ? ` (${m.label})` : "";
        lines.push(`  - ${m.id}${labelSuffix}`);
      }
      writeOut(`${lines.join("\n")}\n`);
    }
  }
  return listPayload;
}

/**
 * Discover logged-in ai-harness accounts and generate/update the local YAML config.
 * Preserves manual customizations (endpoints, protocols, aliases, failover knobs) and
 * NEVER writes tokens, cookies, or secrets (accounts are folder-name references only).
 */
export async function runSyncAiHarness(cfg = {}, deps = {}) {
  const env = deps.env || process.env;
  const writeOut = deps.writeOut || ((s) => process.stdout.write(s));
  const jsonMode = Boolean(cfg.json);
  const configPath = resolveLocalConfigPath(env, cfg.configPath || "");
  const accountsRoot = resolve(
    expandHomePath(cfg.syncAccountsRoot || env.PERSONAL_PIN_ACCOUNTS_ROOT || resolveAccountsRoot(env), env),
  );

  const discovered = {};
  for (const harness of HARNESS_IDS) {
    discovered[harness] = discoverHarnessAccounts(harness, accountsRoot).map((a) => a.account);
  }

  const existing = readLocalConfigFile(configPath);
  if (existing.error) {
    const errPayload = { ok: false, error: `Cannot read existing config: ${existing.error}`, configPath, accountsRoot };
    if (jsonMode) writeOut(`${JSON.stringify(errPayload, null, 2)}\n`);
    else writeOut(`[personal-pin] ${errPayload.error}\n`);
    return errPayload;
  }

  const merged =
    existing.raw && typeof existing.raw === "object" && !Array.isArray(existing.raw)
      ? JSON.parse(JSON.stringify(existing.raw))
      : {};
  if (!merged.harnesses || typeof merged.harnesses !== "object" || Array.isArray(merged.harnesses)) {
    merged.harnesses = {};
  }
  let accountsUpdated = 0;
  for (const harness of HARNESS_IDS) {
    const names = discovered[harness];
    if (names.length === 0) continue;
    const prev = merged.harnesses[harness];
    const prevAccounts = Array.isArray(prev?.accounts) ? prev.accounts.filter((a) => typeof a === "string") : [];
    if (prevAccounts.join("\0") !== names.join("\0")) accountsUpdated += 1;
    merged.harnesses[harness] = { ...(prev && typeof prev === "object" ? prev : {}), accounts: names };
  }
  if (!existing.exists && !merged.accountsRoot) {
    merged.accountsRoot = accountsRoot;
  }

  const changed = !existing.exists || stringifyYaml(existing.raw) !== stringifyYaml(merged);
  const result = {
    ok: true,
    action: cfg.syncDryRun ? "dry-run" : changed ? "write" : "unchanged",
    dryRun: Boolean(cfg.syncDryRun),
    configPath,
    accountsRoot,
    changed,
    accountsUpdated,
    discovered,
    secretFree: true,
  };

  if (cfg.syncDryRun) {
    result.config = merged;
  } else if (changed) {
    const dir = dirname(configPath);
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    chmodSync(dir, 0o700);
    writeFileAtomic(configPath, stringifyYaml(merged), 0o600);
  }

  if (jsonMode) {
    writeOut(`${JSON.stringify(result, null, 2)}\n`);
  } else {
    const lines = [
      `[personal-pin] sync-ai-harness: ${result.action === "dry-run" ? "dry-run (no files written)" : result.action === "write" ? `updated ${configPath}` : "already up to date"}`,
      `  accounts root: ${accountsRoot}`,
    ];
    for (const harness of HARNESS_IDS) {
      const names = discovered[harness];
      lines.push(`  ${harness}: ${names.length > 0 ? names.join(", ") : "(none discovered)"}`);
    }
    lines.push("  secrets: never written to YAML (account folder references only)");
    writeOut(`${lines.join("\n")}\n`);
  }
  return result;
}

async function applyModeChoice(mode, cfg, configFile = CONFIG_FILE, tokenFile = TOKEN_FILE) {
  const effectiveCfg = mergeSavedConfig(cfg, configFile);
  const nextCfg = {
    ...effectiveCfg,
    artifactMode: mode,
    account: cfg.accountExplicit ? cfg.account : effectiveCfg.account,
    email: cfg.emailExplicit ? cfg.email : effectiveCfg.email,
  };
  const payload = {
    artifactMode: mode,
    ...(cfg.accountExplicit ? { account: nextCfg.account } : {}),
    ...(cfg.emailExplicit ? { email: nextCfg.email } : {}),
  };

  const tokenInfo = readControlTokenFile(tokenFile);
  const probe = await probeDaemonHealth(nextCfg.port, tokenInfo?.token || "", 400);

  if (probe.status === "unverified") {
    process.stderr.write(
      `[personal-pin] Cannot update running listener on 127.0.0.1:${nextCfg.port}: unverified process (${probe.reason}).\n`,
    );
    process.exitCode = 1;
    return;
  }

  if (probe.status === "ok") {
    const updated = await postConfigUpdate(nextCfg.port, payload, tokenInfo.token);
    if (!updated || (updated.statusCode !== undefined && updated.statusCode >= 400) || !updated.ok) {
      process.stderr.write(
        `[personal-pin] Failed to update running daemon (HTTP ${updated?.statusCode ?? "error"}): ${sanitizeText(updated?.error || "unknown_error", 120)}\n`,
      );
      process.exitCode = 1;
      return;
    }
    if (configFile !== CONFIG_FILE) {
      savePersistedConfig(nextCfg, configFile);
    }
    process.stdout.write(
      `[personal-pin] Artifact mode updated live: ${mode}\n${formatStatus(mergeCallerCaTrust(updated), nextCfg)}\n`,
    );
    return;
  }

  savePersistedConfig(nextCfg, configFile);
  const emailLabel = nextCfg.email ? ` / ${sanitizeText(nextCfg.email, 254)}` : "";
  process.stdout.write(
    `[personal-pin] Artifact mode saved: ${mode} (account: ${sanitizeText(nextCfg.account, 64)}${emailLabel}). Will apply on next daemon start.\n`,
  );
}

async function interactiveModeSelector(cfg, configFile = CONFIG_FILE, tokenFile = TOKEN_FILE) {
  const effectiveCfg = mergeSavedConfig(cfg, configFile);
  const health = await queryHealth(effectiveCfg.port, null, 400, tokenFile);
  const currentMode =
    normalizeArtifactMode(health?.artifactMode) || effectiveCfg.artifactMode || "all-to-one";
  const currentEmail = sanitizeText(health?.email ?? effectiveCfg.email, 254);
  const currentAccount = sanitizeText(health?.account || effectiveCfg.account, 64);

  const choices = [
    {
      mode: "all-to-one",
      label: `1. all-to-one: ${ARTIFACT_MODE_META["all-to-one"].summary}${currentEmail ? ` (${currentEmail})` : ""} [default]`,
    },
    {
      mode: "all-to-all",
      label: `2. all-to-all: ${ARTIFACT_MODE_META["all-to-all"].summary}`,
    },
    {
      mode: "one-to-one",
      label: `3. one-to-one: ${ARTIFACT_MODE_META["one-to-one"].summary}`,
    },
    {
      mode: "read-only",
      label: `4. read-only: ${ARTIFACT_MODE_META["read-only"].summary}`,
    },
    {
      mode: "block",
      label: `5. block: ${ARTIFACT_MODE_META.block.summary}`,
    },
    {
      mode: "off",
      label: `6. off: ${ARTIFACT_MODE_META.off.summary}`,
    },
  ];

  let selected = Math.max(0, choices.findIndex((c) => c.mode === currentMode));
  let lastRenderedRows = 0;

  const buildLines = () => {
    const header = `[personal-pin] Artifact Mode (current: ${currentMode}, account: ${currentAccount})`;
    const items = choices.map((choice, i) => {
      const marker = i === selected ? ">" : " ";
      const activeTag = choice.mode === currentMode ? " *active*" : "";
      const prefix = i === selected ? "\x1b[36;1m" : "";
      const suffix = i === selected ? "\x1b[0m" : "";
      return {
        plain: ` ${marker} ${choice.label}${activeTag}`,
        styled: `${prefix} ${marker} ${choice.label}${activeTag}${suffix}`,
      };
    });
    const footer = `  [Arrows / j / k] move | [1-${choices.length} / Enter] apply | [q] cancel`;
    return [
      { plain: header, styled: header },
      ...items,
      { plain: footer, styled: footer },
    ];
  };

  const render = (redraw) => {
    const cols = Math.max(20, process.stdout.columns || 80);
    if (redraw && lastRenderedRows > 0) {
      process.stdout.write(`\x1b[${lastRenderedRows}A\x1b[J`);
    }
    const lines = buildLines();
    let rowCount = 0;
    for (const line of lines) {
      rowCount += Math.max(1, Math.ceil(line.plain.length / cols));
      process.stdout.write(`\x1b[2K${line.styled}\n`);
    }
    lastRenderedRows = rowCount;
  };

  process.stdout.write("\x1b[?25l");
  render(false);

  const chosen = await new Promise((resolve) => {
    const stdin = process.stdin;
    const prevRaw = stdin.isRaw;
    if (typeof stdin.setRawMode === "function") stdin.setRawMode(true);
    stdin.resume();

    const onResize = () => render(true);
    const onSigint = () => finish(null);

    const finish = (mode) => {
      stdin.removeListener("data", onData);
      process.stdout.removeListener("resize", onResize);
      process.removeListener("SIGINT", onSigint);
      if (typeof stdin.setRawMode === "function") stdin.setRawMode(Boolean(prevRaw));
      stdin.pause();
      process.stdout.write("\x1b[?25h");
      resolve(mode);
    };

    const onData = (buf) => {
      const s = buf.toString("utf8");
      if (s === "\x03" || s === "\x04" || s === "q" || s === "Q" || s === "\x1b") {
        finish(null);
        return;
      }
      if (s === "\r" || s === "\n") {
        finish(choices[selected].mode);
        return;
      }
      if (/^[1-9]$/.test(s)) {
        const idx = Number(s) - 1;
        if (idx >= 0 && idx < choices.length) {
          selected = idx;
          render(true);
          finish(choices[selected].mode);
          return;
        }
      }
      if (s === "\x1b[A" || s === "\x1bOA" || s === "k" || s === "K") {
        selected = (selected + choices.length - 1) % choices.length;
        render(true);
        return;
      }
      if (s === "\x1b[B" || s === "\x1bOB" || s === "j" || s === "J") {
        selected = (selected + 1) % choices.length;
        render(true);
      }
    };

    stdin.on("data", onData);
    process.stdout.on("resize", onResize);
    process.once("SIGINT", onSigint);
  });

  if (!chosen) {
    process.stdout.write("Cancelled.\n");
    return;
  }
  await applyModeChoice(chosen, cfg, configFile, tokenFile);
}

function isMainEntry() {
  try {
    if (!process.argv[1]) return false;
    return realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}

if (isMainEntry()) {
  let cfg;
  try {
    cfg = parseArgs(process.argv);
  } catch (err) {
    process.stderr.write(`[personal-pin] ${sanitizeText(err?.message || err, 300)}\n`);
    process.exit(1);
  }

  if (cfg.cmd === "help") {
    process.stdout.write(`${formatHelp()}\n`);
  } else if (cfg.cmd === "serve") {
    try {
      await runServer(cfg);
    } catch (err) {
      appendLog(`daemon_fatal err=${String(err?.stack || err).slice(0, 400)}`);
      process.stderr.write(`[personal-pin] ${sanitizeText(err?.message || err, 300)}\n`);
      process.exit(1);
    }
  } else if (cfg.cmd === "ensure") {
    try {
      const health = mergeCallerCaTrust(await ensureRunning(cfg, false));
      if (cfg.json) {
        process.stdout.write(`${JSON.stringify(health, null, 2)}\n`);
      } else {
        process.stdout.write(`${formatStatus(health, mergeSavedConfig(cfg))}\n`);
      }
    } catch (err) {
      process.stderr.write(`[personal-pin] ${sanitizeText(err?.message || err, 300)}\n`);
      process.exit(1);
    }
  } else if (cfg.cmd === "restart") {
    try {
      const health = mergeCallerCaTrust(await ensureRunning(cfg, true));
      if (cfg.json) {
        process.stdout.write(`${JSON.stringify(health, null, 2)}\n`);
      } else {
        process.stdout.write(`${formatStatus(health, mergeSavedConfig(cfg))}\n`);
      }
    } catch (err) {
      process.stderr.write(`[personal-pin] ${sanitizeText(err?.message || err, 300)}\n`);
      process.exit(1);
    }
  } else if (cfg.cmd === "status") {
    const effective = mergeSavedConfig(cfg);
    const tokenInfo = readControlTokenFile(TOKEN_FILE);
    const probe = await probeDaemonHealth(effective.port, tokenInfo?.token || "", 400);
    if (probe.status === "unverified") {
      if (cfg.json) {
        process.stdout.write(`${JSON.stringify({ ok: false, unverified: true, reason: probe.reason, port: effective.port }, null, 2)}\n`);
      } else {
        process.stderr.write(
          `[personal-pin] UNVERIFIED listener on 127.0.0.1:${effective.port} (${probe.reason}).\n`,
        );
      }
      process.exit(1);
    }
    const health = probe.status === "ok" ? mergeCallerCaTrust(probe.health) : null;
    if (cfg.json) {
      process.stdout.write(`${JSON.stringify(health || { ok: false, port: effective.port }, null, 2)}\n`);
    } else {
      process.stdout.write(`${formatStatus(health, effective)}\n`);
    }
  } else if (cfg.cmd === "json") {
    try {
      const health = mergeCallerCaTrust(await ensureRunning(cfg, false));
      process.stdout.write(`${JSON.stringify(health, null, 2)}\n`);
    } catch (err) {
      process.stderr.write(`[personal-pin] ${sanitizeText(err?.message || err, 300)}\n`);
      process.exit(1);
    }
  } else if (cfg.cmd === "accounts") {
    try {
      const health = mergeCallerCaTrust(await ensureRunning(cfg, false));
      const snapshot = (await queryAccountsSnapshot(cfg.port)) || {
        ok: true,
        port: health?.port,
        quotaFailover: health?.quotaFailover ?? null,
      };
      if (cfg.json) {
        const qf = snapshot.quotaFailover && typeof snapshot.quotaFailover === "object" ? snapshot.quotaFailover : null;
        const wanted = cfg.harnessFilter;
        const harnesses = {};
        for (const harness of HARNESS_IDS) {
          if (wanted && harness !== wanted) continue;
          harnesses[harness] = qf?.harnesses?.[harness] ?? null;
        }
        process.stdout.write(
          `${JSON.stringify({ ok: true, port: snapshot.port, enabled: Boolean(qf?.enabled), harnesses }, null, 2)}\n`,
        );
      } else {
        process.stdout.write(`${formatAccountsOutput({ ok: true, port: snapshot.port, quotaFailover: snapshot.quotaFailover }, cfg.harnessFilter)}\n`);
      }
    } catch (err) {
      process.stderr.write(`[personal-pin] ${sanitizeText(err?.message || err, 300)}\n`);
      process.exit(1);
    }
  } else if (cfg.cmd === "failover") {
    try {
      const health = mergeCallerCaTrust(await ensureRunning(cfg, false));
      const snapshot = (await queryAccountsSnapshot(cfg.port)) || {
        ok: true,
        port: health?.port,
        quotaFailover: health?.quotaFailover ?? null,
      };
      if (cfg.json) {
        process.stdout.write(`${JSON.stringify({ ok: true, port: snapshot.port, quotaFailover: snapshot.quotaFailover ?? null }, null, 2)}\n`);
      } else {
        process.stdout.write(`${formatFailoverOutput({ ok: true, port: snapshot.port, quotaFailover: snapshot.quotaFailover })}\n`);
      }
    } catch (err) {
      process.stderr.write(`[personal-pin] ${sanitizeText(err?.message || err, 300)}\n`);
      process.exit(1);
    }
  } else if (cfg.cmd === "trust-ca") {
    try {
      const ca = ensureLocalCa(CERT_DIR, UPSTREAM_CA_CERT, UPSTREAM_CA_KEY);
      const caTrustedInEnv = isCaTrustedInEnv(ca.caCertPath);
      const caTrustedInOs = isCaTrustedInOs(ca.caCertPath);
      const caTrusted = caTrustedInEnv || caTrustedInOs;
      if (cfg.json) {
        process.stdout.write(
          `${JSON.stringify(
            {
              ok: true,
              caCertPath: ca.caCertPath,
              caSource: ca.source,
              caTrusted,
              caTrustedInEnv,
              caTrustedInOs,
            },
            null,
            2,
          )}\n`,
        );
      } else {
        process.stdout.write(
          `${formatTrustCaOutput(ca, { caTrusted, caTrustedInEnv, caTrustedInOs })}\n`,
        );
      }
    } catch (err) {
      process.stderr.write(`[personal-pin] ${sanitizeText(err?.message || err, 300)}\n`);
      process.exit(1);
    }
  } else if (cfg.cmd === "models") {
    try {
      await runModelsCommand(cfg);
    } catch (err) {
      process.stderr.write(`[personal-pin] ${sanitizeText(err?.message || err, 300)}\n`);
      process.exit(1);
    }
  } else if (cfg.cmd === "sync-ai-harness") {
    try {
      const result = await runSyncAiHarness(cfg);
      if (!result.ok) process.exit(1);
    } catch (err) {
      process.stderr.write(`[personal-pin] ${sanitizeText(err?.message || err, 300)}\n`);
      process.exit(1);
    }
  } else if (cfg.cmd === "setup") {
    const setupRes = await runSetup(cfg);
    if (setupRes.exitCode !== 0) {
      process.exit(setupRes.exitCode);
    }
  } else if (cfg.cmd === "set-mode" || ((cfg.cmd === "mode" || cfg.cmd === "modo") && cfg.modeArg)) {
    const normalized = normalizeArtifactMode(cfg.modeArg);
    if (!normalized) {
      process.stderr.write(
        `[personal-pin] Invalid mode: "${sanitizeText(cfg.modeArg, 64)}". Valid modes: ${ARTIFACT_MODES.join(", ")}.\n`,
      );
      process.exit(1);
    }
    await applyModeChoice(normalized, cfg);
  } else if (cfg.cmd === "" || cfg.cmd === "mode" || cfg.cmd === "modo") {
    if (process.stdin.isTTY && process.stdout.isTTY) {
      await interactiveModeSelector(cfg);
    } else {
      const effective = mergeSavedConfig(cfg);
      const health = await queryHealth(effective.port);
      const currentMode = normalizeArtifactMode(health?.artifactMode) || effective.artifactMode;
      process.stdout.write(
        `${formatModeUsage(currentMode, health?.email ?? effective.email, health?.account || effective.account)}\n`,
      );
    }
  } else {
    const effective = mergeSavedConfig(cfg);
    process.stderr.write(
      `[personal-pin] Unknown command: ${sanitizeText(cfg.cmd, 64)}\n${formatModeUsage(effective.artifactMode, effective.email, effective.account)}\n`,
    );
    process.exit(1);
  }
}
