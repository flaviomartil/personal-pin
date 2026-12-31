import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  chmodSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  renameSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import { tmpdir } from "node:os";
import { dirname, join, relative, resolve } from "node:path";
import tls from "node:tls";
import { fileURLToPath } from "node:url";
import {
  appendLog,
  ARTIFACT_MODES,
  buildCustomInferenceHeaders,
  buildUnifiedModelCatalog,
  canonicalizeRequestPath,
  classifyRoute,
  claudeJsonPathForAccount,
  clearModelsFromSettings,
  createAuthStore,
  createOpenAiToAnthropicSseTransform,
  createPinServer,
  credsPathForAccount,
  DEFAULT_QUOTA_FAILOVER_COOLDOWN_MS,
  detectQuotaExhaustion,
  discoverClaudeAccounts,
  discoverHarnessAccounts,
  ensureLeafCertForHost,
  ensureLocalCa,
  ensureRunning,
  extractFallbackModelsFromSpec,
  fetchCustomModels,
  formatAccountsOutput,
  formatFailoverOutput,
  formatSetupPrintOutput,
  formatStatus,
  HARNESS_IDS,
  harnessCredentialPath,
  isAllowedInReadOnlyArtifactRpcBody,
  isArtifactsMcpRpcPath,
  isBlockedConnectTarget,
  isCaTrustedInEnv,
  isCaTrustedInOs,
  isFilesApiPath,
  isJwtBearer,
  isRcWorkerPath,
  isReadOnlyArtifactRpcBody,
  joinInferenceTargetPath,
  loadInferenceApiKey,
  loadPersistedConfig,
  loadServerLocalConfig,
  mapOpenAiErrorType,
  mergeCallerCaTrust,
  normalizeArtifactMode,
  normalizeHarnessId,
  normalizeLocalConfig,
  parseArgs,
  parseHarnessConnections,
  parseHarnessConnectionSpec,
  parseHarnessModelRef,
  parseHostPort,
  parseInferenceEndpoint,
  parseModelsListResponse,
  parseRetryAfterMs,
  parseYaml,
  postConfigUpdate,
  probeDaemonHealth,
  queryAccountsSnapshot,
  readHarnessAccessToken,
  readHarnessQuotaUsage,
  readLocalConfigFile,
  readMacOsKeychainCreds,
  resolveAccountsRoot,
  resolveEffectiveArtifactMode,
  resolveInferenceModel,
  resolveLocalConfigPath,
  resolveSafeSettingsPath,
  resolveSetupCliCommand,
  resolveShellRcPath,
  resolveStateDir,
  rewritePinnedHeaders,
  runModelsCommand,
  runSetup,
  runSyncAiHarness,
  sanitizeText,
  savePersistedConfig,
  serializeAnthropicSseEvent,
  shellQuote,
  stringifyYaml,
  stripOauthBetaHeader,
  syncModelsToSettings,
  translateAnthropicMessagesToOpenAi,
  translateOpenAiChatCompletionToAnthropic,
  updateShellRcFile,
  writeMacOsKeychainCreds,
} from "../bin/pin-daemon.mjs";
import { formatStatusBadge, parsePluginConfig, register as registerPluginHooks } from "../hooks/register.ts";

function runOpenssl(args) {
  const res = spawnSync("openssl", args, { encoding: "utf8" });
  if (res.status !== 0) {
    throw new Error(`openssl ${args.join(" ")} failed: ${res.stderr}`);
  }
}

function createTestPki(dir) {
  const caKey = join(dir, "ca.key");
  const caCert = join(dir, "ca.pem");
  runOpenssl([
    "req",
    "-x509",
    "-new",
    "-newkey",
    "ec",
    "-pkeyopt",
    "ec_paramgen_curve:prime256v1",
    "-nodes",
    "-keyout",
    caKey,
    "-out",
    caCert,
    "-days",
    "1",
    "-subj",
    "/CN=Test-Pin-CA",
  ]);

  const srvKey = join(dir, "upstream.key");
  const srvCsr = join(dir, "upstream.csr");
  const srvExt = join(dir, "upstream.ext");
  const srvCert = join(dir, "upstream.pem");
  writeFileSync(
    srvExt,
    [
      "basicConstraints=CA:FALSE",
      "keyUsage=digitalSignature,keyEncipherment",
      "extendedKeyUsage=serverAuth",
      "subjectAltName=DNS:api.anthropic.com,DNS:mcp-proxy.anthropic.com",
    ].join("\n") + "\n",
  );
  runOpenssl([
    "req",
    "-new",
    "-newkey",
    "ec",
    "-pkeyopt",
    "ec_paramgen_curve:prime256v1",
    "-nodes",
    "-keyout",
    srvKey,
    "-out",
    srvCsr,
    "-subj",
    "/CN=api.anthropic.com",
  ]);
  runOpenssl([
    "x509",
    "-req",
    "-in",
    srvCsr,
    "-CA",
    caCert,
    "-CAkey",
    caKey,
    "-CAcreateserial",
    "-out",
    srvCert,
    "-days",
    "1",
    "-sha256",
    "-extfile",
    srvExt,
  ]);

  return {
    caCertPath: caCert,
    caKeyPath: caKey,
    caPem: readFileSync(caCert, "utf8"),
    serverKey: readFileSync(srvKey),
    serverCert: readFileSync(srvCert),
  };
}

function writeCredsAtomic(credsPath, { accessToken, refreshToken = "ref-token-1", expiresAt, organizationUuid }) {
  const payload = {
    claudeAiOauth: {
      accessToken,
      refreshToken,
      expiresAt,
      ...(organizationUuid ? { organizationUuid } : {}),
    },
  };
  const tmp = `${credsPath}.tmp.${process.hrtime.bigint()}`;
  writeFileSync(tmp, JSON.stringify(payload), { mode: 0o600 });
  renameSync(tmp, credsPath);
}

function getFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.once("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      const port = addr && typeof addr === "object" ? addr.port : 0;
      srv.close((err) => (err ? reject(err) : resolve(port)));
    });
  });
}

function rawConnectHandshake(proxyPort, targetSpec) {
  return new Promise((resolve, reject) => {
    const sock = net.connect(proxyPort, "127.0.0.1");
    sock.once("error", reject);
    sock.once("connect", () => {
      sock.write(`CONNECT ${targetSpec} HTTP/1.1\r\nHost: ${targetSpec}\r\n\r\n`);
      let buf = Buffer.alloc(0);
      const onData = (chunk) => {
        buf = Buffer.concat([buf, chunk]);
        const idx = buf.indexOf("\r\n\r\n");
        if (idx === -1) return;
        sock.removeListener("data", onData);
        const head = buf.subarray(0, idx).toString("latin1");
        const rest = buf.subarray(idx + 4);
        resolve({ sock, head, rest });
      };
      sock.on("data", onData);
    });
  });
}

function openProxyTlsTunnel(proxyPort, host, caPem, servername = host) {
  return rawConnectHandshake(proxyPort, `${host}:443`).then(({ sock, head, rest }) => {
    if (!/^HTTP\/1\.[01]\s+200\b/i.test(head)) {
      sock.destroy();
      throw new Error(`CONNECT failed: ${head}`);
    }
    if (rest.length > 0) sock.unshift(rest);
    return new Promise((resolve, reject) => {
      const tlsSock = tls.connect({
        socket: sock,
        servername,
        ca: caPem,
        ALPNProtocols: ["http/1.1"],
      });
      tlsSock.once("error", reject);
      tlsSock.once("secureConnect", () => {
        tlsSock.removeListener("error", reject);
        resolve(tlsSock);
      });
    });
  });
}

async function proxyHttpsRequest(
  proxyPort,
  caPem,
  { host = "api.anthropic.com", method = "GET", path, headers = {}, body = null },
) {
  const tlsSock = await openProxyTlsTunnel(proxyPort, host, caPem);
  const agent = new https.Agent({ keepAlive: false });
  agent.createConnection = () => tlsSock;
  return new Promise((resolve, reject) => {
    const req = https.request(
      {
        hostname: host,
        port: 443,
        path,
        method,
        headers: { Host: host, ...headers },
        agent,
      },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          tlsSock.destroy();
          agent.destroy();
          resolve({
            statusCode: res.statusCode,
            headers: res.headers,
            bodyBuffer: Buffer.concat(chunks),
            body: Buffer.concat(chunks).toString("utf8"),
          });
        });
      },
    );
    req.on("error", (err) => {
      tlsSock.destroy();
      agent.destroy();
      reject(err);
    });
    if (body !== null) req.write(body);
    req.end();
  });
}

function localHttpJson(port, method, path, payload = null, extraHeaders = {}, token = "") {
  return new Promise((resolve, reject) => {
    const body = payload === null ? null : typeof payload === "string" ? payload : JSON.stringify(payload);
    const headers = {
      Host: `127.0.0.1:${port}`,
      Connection: "close",
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...(body !== null ? { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(body) } : {}),
      ...extraHeaders,
    };
    const req = http.request(
      {
        hostname: "127.0.0.1",
        port,
        path,
        method,
        agent: false,
        headers,
      },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          const raw = Buffer.concat(chunks).toString("utf8");
          let json = null;
          try {
            json = JSON.parse(raw);
          } catch {}
          resolve({
            statusCode: res.statusCode,
            headers: res.headers,
            raw,
            json,
          });
        });
      },
    );
    req.on("error", reject);
    if (body !== null) req.write(body);
    req.end();
  });
}

test("classifyRoute and JWT detection distinguish RC control-plane vs worker_jwt vs inference and resist path traversal", () => {
  const cfg = { pinArtifacts: true, pinRc: true };
  assert.equal(classifyRoute("api.anthropic.com", "POST", "/v1/messages", cfg), "inference");
  assert.equal(classifyRoute("api.anthropic.com", "POST", "/v1/code/sessions", cfg), "rc");
  assert.equal(classifyRoute("api.anthropic.com", "POST", "/v1/code/sessions/cse_123/bridge", cfg), "rc");
  assert.equal(classifyRoute("api.anthropic.com", "GET", "/v1/environment_providers?limit=1", cfg), "rc");
  assert.equal(classifyRoute("api.anthropic.com", "POST", "/v1/environments/bridge", cfg), "rc");
  assert.equal(classifyRoute("api.anthropic.com", "GET", "/v1/code/sessions/cse_123/worker/events/stream", cfg), "rc_worker");
  assert.equal(classifyRoute("api.anthropic.com", "POST", "/v1/code/sessions/cse_123/worker/heartbeat", cfg), "rc_worker");
  assert.equal(classifyRoute("api.anthropic.com", "POST", "/v1/code/sessions/cse_123/worker/events", cfg), "rc_worker");
  assert.equal(classifyRoute("api.anthropic.com", "PUT", "/v1/code/sessions/cse_123/worker", cfg), "rc_worker");
  assert.equal(classifyRoute("mcp-proxy.anthropic.com", "POST", "/mcp", cfg), "artifacts");
  assert.equal(classifyRoute("api.anthropic.com", "GET", "/v1/models", cfg), "pass");

  // Traversal and percent-encoded traversal must canonicalize cleanly
  assert.equal(classifyRoute("api.anthropic.com", "POST", "/v1/sessions/../messages", cfg), "inference");
  assert.equal(classifyRoute("api.anthropic.com", "POST", "/v1/sessions/%2e%2e/messages", cfg), "inference");
  assert.equal(classifyRoute("api.anthropic.com", "GET", "/api/frame/../v1/models", cfg), "pass");
  assert.equal(classifyRoute("api.anthropic.com", "GET", "/api/frame/%2e%2e/v1/models", cfg), "pass");
  assert.equal(classifyRoute("api.anthropic.com", "GET", "/api/%ZZ", cfg), "pass");
  assert.equal(canonicalizeRequestPath("/api/../../../etc/passwd"), null);
  assert.equal(canonicalizeRequestPath("/v1/sessions/%00/bridge"), null);

  assert.equal(isRcWorkerPath("/v1/code/sessions/cse_123/worker/events/stream"), true);
  assert.equal(isRcWorkerPath("/v1/code/sessions/cse_123/bridge"), false);
  assert.equal(isJwtBearer("Bearer aaa.bbb.ccc"), true);
  assert.equal(isJwtBearer("Bearer opaque-oauth-token-01"), false);
});

test("rewritePinnedHeaders swaps Bearer, strips Cookie/stale org UUID, and strips cross-account/api-key device token", () => {
  const rewritten = rewritePinnedHeaders(
    {
      Authorization: "Bearer other-acct-token",
      "X-Organization-Uuid": "org-other",
      "X-Trusted-Device-Token": "device-other",
      "X-Api-Key": "stale-key",
      Cookie: "session=secret-cookie",
    },
    { accessToken: "pinned-oauth-v1", organizationUuid: "org-pinned" },
  );
  assert.equal(rewritten.authorization, "Bearer pinned-oauth-v1");
  assert.equal(rewritten.Authorization, undefined);
  assert.equal(rewritten["x-organization-uuid"], "org-pinned");
  assert.equal(rewritten["X-Organization-Uuid"], undefined);
  assert.equal(rewritten["X-Trusted-Device-Token"], undefined);
  assert.equal(rewritten["X-Api-Key"], undefined);
  assert.equal(rewritten.Cookie, undefined);

  // Empty pinned organizationUuid must still strip incoming x-organization-uuid
  const emptyOrg = rewritePinnedHeaders(
    {
      authorization: "Bearer other-token",
      "x-organization-uuid": "org-foreign",
      "x-api-key": ["some", "key"].join("-"),
      "x-trusted-device-token": ["dev", "foreign"].join("-"),
    },
    { accessToken: "pinned-oauth-v1", organizationUuid: "" },
  );
  assert.equal(emptyOrg["x-organization-uuid"], undefined);
  assert.equal(emptyOrg["x-trusted-device-token"], undefined);
  assert.equal(emptyOrg["x-api-key"], undefined);

  // Missing bearer with x-trusted-device-token must strip device token
  const noAuth = rewritePinnedHeaders(
    { "x-trusted-device-token": ["dev", "unknown"].join("-") },
    { accessToken: "pinned-oauth-v1", organizationUuid: "org-pinned" },
  );
  assert.equal(noAuth["x-trusted-device-token"], undefined);

  const sameDevice = ["dev", "pinned"].join("-");
  const sameAcct = rewritePinnedHeaders(
    {
      authorization: "Bearer pinned-oauth-v1",
      "x-trusted-device-token": sameDevice,
    },
    { accessToken: "pinned-oauth-v1", organizationUuid: "org-pinned" },
  );
  assert.equal(sameAcct["x-trusted-device-token"], sameDevice);
  assert.equal(sameAcct["x-organization-uuid"], undefined);
});

test("end-to-end MITM proxy behaviors (reload, 401 recovery, JWT, headers, inference, WebSocket)", async (t) => {
  const tmpDir = mkdtempSync(join(tmpdir(), "personal-pin-test-"));
  t.after(() => rmSync(tmpDir, { recursive: true, force: true }));

  const pki = createTestPki(tmpDir);
  const credsPath = join(tmpDir, ".credentials.json");
  const claudeJsonPath = join(tmpDir, ".claude.json");
  const logFile = join(tmpDir, "daemon.log");
  const futureExp = Date.now() + 8 * 3600 * 1000;

  writeFileSync(
    claudeJsonPath,
    JSON.stringify({ oauthAccount: { organizationUuid: "org-pinned-from-claude-json" } }),
  );
  writeCredsAtomic(credsPath, {
    accessToken: "pinned-oauth-v1",
    refreshToken: "pinned-refresh-v1",
    expiresAt: futureExp,
    organizationUuid: "org-pinned-1111",
  });

  const capturedRequests = [];
  let mode = "accept_all";
  let rejectedOnce = false;
  let refreshCalls = 0;

  const upstreamServer = https.createServer(
    { key: pki.serverKey, cert: pki.serverCert },
    (req, res) => {
      const chunks = [];
      req.on("data", (c) => chunks.push(c));
      req.on("end", () => {
        const body = Buffer.concat(chunks).toString("utf8");
        const entry = {
          host: req.headers.host,
          method: req.method,
          url: req.url,
          authorization: req.headers.authorization,
          orgUuid: req.headers["x-organization-uuid"],
          trustedDevice: req.headers["x-trusted-device-token"],
          body,
        };
        capturedRequests.push(entry);

        if (mode === "401_then_disk_reload" && !rejectedOnce && entry.authorization === "Bearer pinned-oauth-v1") {
          rejectedOnce = true;
          writeCredsAtomic(credsPath, {
            accessToken: "pinned-oauth-v2",
            refreshToken: "pinned-refresh-v2",
            expiresAt: Date.now() + 8 * 3600 * 1000,
            organizationUuid: "org-pinned-1111",
          });
          res.writeHead(401, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: { type: "authentication_error", message: "revoked v1" } }));
          return;
        }

        if (mode === "401_then_refresh" && entry.authorization !== "Bearer pinned-oauth-v3") {
          res.writeHead(401, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: { type: "authentication_error", message: "expired/revoked" } }));
          return;
        }

        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ ok: true, authSeen: entry.authorization, orgSeen: entry.orgUuid }));
      });
    },
  );

  upstreamServer.on("upgrade", (req, socket) => {
    capturedRequests.push({
      upgrade: true,
      url: req.url,
      authorization: req.headers.authorization,
      orgUuid: req.headers["x-organization-uuid"],
    });
    socket.write(
      "HTTP/1.1 101 Switching Protocols\r\n" +
        "Upgrade: websocket\r\n" +
        "Connection: Upgrade\r\n\r\n",
    );
    socket.on("data", (chunk) => {
      if (!socket.destroyed) socket.write(chunk);
    });
  });

  await new Promise((resolve) => upstreamServer.listen(0, "127.0.0.1", resolve));
  const upstreamPort = upstreamServer.address().port;
  t.after(() => {
    upstreamServer.closeAllConnections?.();
    return new Promise((resolve) => upstreamServer.close(resolve));
  });

  const server = await createPinServer(
    {
      account: "personal",
      email: "pin@example.invalid",
      port: 0,
      pinArtifacts: true,
      pinRc: true,
      upstreamDirect: true,
    },
    {
      certDir: join(tmpDir, "certs"),
      caCertPath: pki.caCertPath,
      caKeyPath: pki.caKeyPath,
      upstreamCaCert: pki.caPem,
      credsPath,
      claudeJsonPath,
      logFile,
      disableUpstreamProxy: true,
      upstreamHostMap: {
        "api.anthropic.com": { host: "127.0.0.1", port: upstreamPort, servername: "api.anthropic.com" },
        "mcp-proxy.anthropic.com": { host: "127.0.0.1", port: upstreamPort, servername: "mcp-proxy.anthropic.com" },
      },
      refreshOAuthFn: async () => {
        refreshCalls += 1;
        return {
          access_token: ["pinned", "oauth", "v3"].join("-"),
          refresh_token: ["pinned", "refresh", "v3"].join("-"),
          expires_in: 28800,
        };
      },
    },
  );
  t.after(() => server.close());

  // 1. Cross-account header rewrite + device token strip + initial token v1
  let resp = await proxyHttpsRequest(server.port, pki.caPem, {
    method: "POST",
    path: "/v1/sessions",
    headers: {
      Authorization: "Bearer other-account-token",
      "X-Organization-Uuid": "org-other-9999",
      "X-Trusted-Device-Token": "device-other-9999",
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ title: "cross-acct" }),
  });
  assert.equal(resp.statusCode, 200);
  let lastReq = capturedRequests.at(-1);
  assert.equal(lastReq.authorization, "Bearer pinned-oauth-v1");
  assert.equal(lastReq.orgUuid, "org-pinned-1111");
  assert.equal(lastReq.trustedDevice, undefined);

  // 2. Same-account X-Trusted-Device-Token preservation
  resp = await proxyHttpsRequest(server.port, pki.caPem, {
    method: "POST",
    path: "/v1/code/sessions/cse_1/bridge",
    headers: {
      Authorization: "Bearer pinned-oauth-v1",
      "X-Trusted-Device-Token": "device-pinned-1111",
      "Content-Type": "application/json",
    },
    body: JSON.stringify({}),
  });
  assert.equal(resp.statusCode, 200);
  lastReq = capturedRequests.at(-1);
  assert.equal(lastReq.authorization, "Bearer pinned-oauth-v1");
  assert.equal(lastReq.trustedDevice, "device-pinned-1111");

  // 3. Worker JWT preservation on CCR v2 routes
  const workerJwt = "eyJhbGciOiJIUzI1NiJ9.eyJzZXNzaW9uIjoiY3NlXzEifQ.sigPart123";
  for (const [method, path] of [
    ["GET", "/v1/code/sessions/cse_1/worker/events/stream"],
    ["POST", "/v1/code/sessions/cse_1/worker/heartbeat"],
  ]) {
    resp = await proxyHttpsRequest(server.port, pki.caPem, {
      method,
      path,
      headers: { Authorization: `Bearer ${workerJwt}` },
    });
    assert.equal(resp.statusCode, 200);
    lastReq = capturedRequests.at(-1);
    assert.equal(lastReq.authorization, `Bearer ${workerJwt}`);
  }
  assert.equal(server.stats.counts.rc_worker, 2);

  // 4. Inference isolation: POST /v1/messages preserves active session account token
  resp = await proxyHttpsRequest(server.port, pki.caPem, {
    method: "POST",
    path: "/v1/messages",
    headers: { Authorization: "Bearer client-b-inference-token", "Content-Type": "application/json" },
    body: JSON.stringify({ model: "claude-opus-4-6" }),
  });
  assert.equal(resp.statusCode, 200);
  assert.equal(capturedRequests.at(-1).authorization, "Bearer client-b-inference-token");

  // 5. HTTP 401 -> reload rotated disk token & retry POST /bridge once with identical JSON body
  mode = "401_then_disk_reload";
  rejectedOnce = false;
  const countBeforeDiskRetry = capturedRequests.length;
  resp = await proxyHttpsRequest(server.port, pki.caPem, {
    method: "POST",
    path: "/v1/code/sessions/cse_1/bridge",
    headers: { Authorization: "Bearer other-account-token", "Content-Type": "application/json" },
    body: JSON.stringify({ expected_epoch: 1 }),
  });
  assert.equal(resp.statusCode, 200);
  const diskRetryReqs = capturedRequests.slice(countBeforeDiskRetry);
  assert.equal(diskRetryReqs.length, 2);
  assert.equal(diskRetryReqs[0].authorization, "Bearer pinned-oauth-v1");
  assert.equal(diskRetryReqs[1].authorization, "Bearer pinned-oauth-v2");
  assert.equal(diskRetryReqs[1].body, JSON.stringify({ expected_epoch: 1 }));
  assert.equal(server.stats.auth401.diskReloads, 1);
  assert.equal(server.stats.auth401.recoveries, 1);

  // 6. External disk rotation (mtime/size change) picked up proactively on next call
  mode = "accept_all";
  writeCredsAtomic(credsPath, {
    accessToken: "pinned-oauth-v2-external-rotation",
    refreshToken: "pinned-refresh-v2",
    expiresAt: Date.now() + 8 * 3600 * 1000,
    organizationUuid: "org-pinned-1111",
  });
  resp = await proxyHttpsRequest(server.port, pki.caPem, {
    method: "POST",
    path: "/v1/code/sessions",
    headers: { Authorization: "Bearer other-account-token", "Content-Type": "application/json" },
    body: JSON.stringify({ title: "disk-mtime" }),
  });
  assert.equal(resp.statusCode, 200);
  assert.equal(capturedRequests.at(-1).authorization, "Bearer pinned-oauth-v2-external-rotation");

  // 7. HTTP 401 -> OAuth refresh fallback, persist v3 to disk, retry POST /bridge transparently
  mode = "401_then_refresh";
  const countBeforeRefresh = capturedRequests.length;
  resp = await proxyHttpsRequest(server.port, pki.caPem, {
    method: "POST",
    path: "/v1/code/sessions/cse_1/bridge",
    headers: { Authorization: "Bearer other-account-token", "Content-Type": "application/json" },
    body: JSON.stringify({ expected_epoch: 2 }),
  });
  assert.equal(resp.statusCode, 200);
  assert.equal(refreshCalls, 1);
  const refreshReqs = capturedRequests.slice(countBeforeRefresh);
  assert.equal(refreshReqs.length, 2);
  assert.equal(refreshReqs[0].authorization, "Bearer pinned-oauth-v2-external-rotation");
  assert.equal(refreshReqs[1].authorization, "Bearer pinned-oauth-v3");
  assert.equal(refreshReqs[1].body, JSON.stringify({ expected_epoch: 2 }));
  const persisted = JSON.parse(readFileSync(credsPath, "utf8"));
  assert.equal(persisted.claudeAiOauth.accessToken, "pinned-oauth-v3");
  assert.equal(server.stats.auth401.refreshes, 1);
  assert.equal(server.stats.auth401.recoveries, 2);

  // 8. WebSocket upgrade passthrough with worker JWT intact
  const wsSock = await openProxyTlsTunnel(server.port, "api.anthropic.com", pki.caPem);
  await new Promise((resolve, reject) => {
    let buffer = "";
    let upgraded = false;
    wsSock.on("error", reject);
    wsSock.on("data", (chunk) => {
      buffer += chunk.toString("utf8");
      if (!upgraded && buffer.includes("\r\n\r\n")) {
        assert.match(buffer, /^HTTP\/1\.1 101 Switching Protocols/);
        upgraded = true;
        buffer = buffer.split("\r\n\r\n")[1] || "";
        wsSock.write("ws-frame-hello\n");
      } else if (upgraded && buffer.includes("ws-frame-hello\n")) {
        wsSock.destroy();
        resolve();
      }
    });
    wsSock.write(
      "GET /v2/session_ingress/mcp/ws/s1 HTTP/1.1\r\n" +
        "Host: api.anthropic.com\r\n" +
        `Authorization: Bearer ${workerJwt}\r\n` +
        "Upgrade: websocket\r\n" +
        "Connection: Upgrade\r\n" +
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" +
        "Sec-WebSocket-Version: 13\r\n\r\n",
    );
  });
  const wsReq = capturedRequests.find((r) => r.upgrade === true);
  assert.ok(wsReq);
  assert.equal(wsReq.authorization, `Bearer ${workerJwt}`);
});

test("parseArgs defaults account to 'default', email to '', validates inputs, and supports --email ''", () => {
  const parsed = parseArgs(["node", "pin-daemon.mjs", "status"], {});
  assert.equal(parsed.account, "default");
  assert.equal(parsed.email, "");
  assert.equal(parsed.artifactReadFallback, true);
  assert.equal(parsed.upstreamProxyPort, 0);
  assert.ok(credsPathForAccount("default").endsWith("/.claude/.credentials.json"));
  assert.ok(claudeJsonPathForAccount("default").endsWith("/.claude.json"));

  const emptyEmail = parseArgs(["node", "pin-daemon.mjs", "ensure", "--email", ""], {});
  assert.equal(emptyEmail.email, "");
  assert.equal(emptyEmail.emailExplicit, true);

  const envDisabled = parseArgs(["node", "pin-daemon.mjs", "ensure"], {
    PERSONAL_PIN_ARTIFACT_READ_FALLBACK: "0",
  });
  assert.equal(envDisabled.artifactReadFallback, false);

  const cliDisabled = parseArgs(
    ["node", "pin-daemon.mjs", "ensure", "--artifact-read-fallback", "0"],
    { PERSONAL_PIN_ARTIFACT_READ_FALLBACK: "1" },
  );
  assert.equal(cliDisabled.artifactReadFallback, false);

  const cliEnabled = parseArgs(
    ["node", "pin-daemon.mjs", "restart", "--artifact-read-fallback", "1"],
    { PERSONAL_PIN_ARTIFACT_READ_FALLBACK: "0" },
  );
  assert.equal(cliEnabled.artifactReadFallback, true);

  assert.throws(() => parseArgs(["node", "pin-daemon.mjs", "ensure", "--port", "0"], {}), /Invalid --port/);
  assert.throws(() => parseArgs(["node", "pin-daemon.mjs", "ensure", "--port", "70000"], {}), /Invalid --port/);
  assert.throws(() => parseArgs(["node", "pin-daemon.mjs", "ensure", "--port", "abc"], {}), /Invalid --port/);
  assert.throws(() => parseArgs(["node", "pin-daemon.mjs", "ensure", "--port"], {}), /Missing value for --port/);
  assert.throws(() => parseArgs(["node", "pin-daemon.mjs", "ensure", "--email"], {}), /Missing value for --email/);
  assert.throws(() => parseArgs(["node", "pin-daemon.mjs", "status", "--unknown"], {}), /Unknown flag/);
});

test("classifyRoute separates artifact reads from mutating writes/shares and respects artifactReadFallback", () => {
  const cfg = { pinArtifacts: true, pinRc: true, artifactReadFallback: true };
  assert.equal(classifyRoute("api.anthropic.com", "GET", "/api/frame/abc", cfg), "artifacts_read");
  assert.equal(classifyRoute("api.anthropic.com", "HEAD", "/api/frame/abc?v=1", cfg), "artifacts_read");
  assert.equal(classifyRoute("api.anthropic.com", "GET", "/api/artifacts", cfg), "artifacts_read");
  assert.equal(classifyRoute("api.anthropic.com", "GET", "/api/artifacts/art-1", cfg), "artifacts_read");
  assert.equal(classifyRoute("api.anthropic.com", "HEAD", "/api/artifacts/art-1", cfg), "artifacts_read");
  assert.equal(classifyRoute("api.anthropic.com", "GET", "/v1/pages/doc-1", cfg), "artifacts_read");
  assert.equal(classifyRoute("api.anthropic.com", "HEAD", "/v1/pages/doc-1", cfg), "artifacts_read");
  assert.equal(classifyRoute("mcp-proxy.anthropic.com", "GET", "/mcp", cfg), "artifacts_read");
  assert.equal(classifyRoute("mcp-proxy.anthropic.com", "HEAD", "/mcp", cfg), "artifacts_read");

  assert.equal(classifyRoute("api.anthropic.com", "POST", "/api/frame/deploy/direct", cfg), "artifacts");
  assert.equal(classifyRoute("api.anthropic.com", "POST", "/api/frame/perm/abc", cfg), "artifacts");
  assert.equal(classifyRoute("api.anthropic.com", "POST", "/api/frame/upload", cfg), "artifacts");
  assert.equal(classifyRoute("api.anthropic.com", "PATCH", "/api/frame/retitle/abc", cfg), "artifacts");
  assert.equal(classifyRoute("api.anthropic.com", "POST", "/api/frame/blob/123/agent-upload", cfg), "artifacts");
  assert.equal(classifyRoute("api.anthropic.com", "DELETE", "/api/frame/blob/123/agent-delete", cfg), "artifacts");
  assert.equal(classifyRoute("api.anthropic.com", "POST", "/api/artifacts/mcp", cfg), "artifacts");
  assert.equal(classifyRoute("api.anthropic.com", "PUT", "/api/artifacts/123", cfg), "artifacts");
  assert.equal(classifyRoute("api.anthropic.com", "PATCH", "/api/artifacts/123", cfg), "artifacts");
  assert.equal(classifyRoute("api.anthropic.com", "DELETE", "/api/artifacts/123", cfg), "artifacts");
  assert.equal(classifyRoute("api.anthropic.com", "POST", "/v1/pages/mcp", cfg), "artifacts");
  assert.equal(classifyRoute("api.anthropic.com", "PUT", "/v1/pages/doc-1", cfg), "artifacts");
  assert.equal(classifyRoute("api.anthropic.com", "DELETE", "/v1/pages/doc-1", cfg), "artifacts");
  assert.equal(classifyRoute("api.anthropic.com", "POST", "/v1/code/mcp/ccr-artifacts", cfg), "artifacts");
  assert.equal(classifyRoute("api.anthropic.com", "GET", "/v1/code/mcp/ccr-artifacts", cfg), "artifacts");
  assert.equal(classifyRoute("api.anthropic.com", "POST", "/v1/mcp_servers/srv-1", cfg), "artifacts");
  assert.equal(classifyRoute("api.anthropic.com", "GET", "/v1/mcp_servers", cfg), "artifacts");
  assert.equal(classifyRoute("mcp-proxy.anthropic.com", "POST", "/mcp", cfg), "artifacts");

  const disabledCfg = { pinArtifacts: true, pinRc: true, artifactReadFallback: false };
  assert.equal(classifyRoute("api.anthropic.com", "GET", "/api/frame/abc", disabledCfg), "artifacts");
  assert.equal(classifyRoute("mcp-proxy.anthropic.com", "GET", "/mcp", disabledCfg), "artifacts");
});

test("isArtifactsMcpRpcPath and isReadOnlyArtifactRpcBody detect read-only MCP tool calls only and enforce anchored names + action", () => {
  assert.equal(isArtifactsMcpRpcPath("api.anthropic.com", "/api/artifacts/mcp"), true);
  assert.equal(isArtifactsMcpRpcPath("api.anthropic.com", "/v1/pages/mcp"), true);
  assert.equal(isArtifactsMcpRpcPath("api.anthropic.com", "/v1/code/mcp/ccr-artifacts"), true);
  assert.equal(isArtifactsMcpRpcPath("mcp-proxy.anthropic.com", "/mcp"), true);
  assert.equal(isArtifactsMcpRpcPath("api.anthropic.com", "/api/frame/deploy/direct"), false);

  assert.equal(
    isReadOnlyArtifactRpcBody(
      Buffer.from(JSON.stringify({ jsonrpc: "2.0", method: "tools/call", params: { name: "artifacts", arguments: { action: "read" } } })),
    ),
    true,
  );
  assert.equal(
    isReadOnlyArtifactRpcBody(
      Buffer.from(JSON.stringify({ jsonrpc: "2.0", method: "tools/call", params: { name: "read_artifact", arguments: {} } })),
    ),
    true,
  );
  assert.equal(
    isReadOnlyArtifactRpcBody(
      Buffer.from(JSON.stringify({ jsonrpc: "2.0", method: "tools/call", params: { name: "getArtifact" } })),
    ),
    true,
  );
  assert.equal(
    isReadOnlyArtifactRpcBody(
      Buffer.from(JSON.stringify({ jsonrpc: "2.0", method: "tools/call", params: { name: "list_artifacts" } })),
    ),
    true,
  );
  assert.equal(
    isReadOnlyArtifactRpcBody(
      Buffer.from(JSON.stringify({ jsonrpc: "2.0", method: "tools/call", params: { name: "fetch_artifact" } })),
    ),
    true,
  );
  assert.equal(
    isReadOnlyArtifactRpcBody(
      Buffer.from(JSON.stringify({ jsonrpc: "2.0", method: "tools/call", params: { name: "view_artifact" } })),
    ),
    true,
  );

  // Security edge cases: mutating action or suffix bypass must return false
  assert.equal(
    isReadOnlyArtifactRpcBody(
      Buffer.from(JSON.stringify({ jsonrpc: "2.0", method: "tools/call", params: { name: "read_artifact", arguments: { action: "delete" } } })),
    ),
    false,
  );
  assert.equal(
    isReadOnlyArtifactRpcBody(
      Buffer.from(JSON.stringify({ jsonrpc: "2.0", method: "tools/call", params: { name: "read_artifact_delete" } })),
    ),
    false,
  );
  assert.equal(
    isReadOnlyArtifactRpcBody(
      Buffer.from(JSON.stringify({ jsonrpc: "2.0", method: "tools/call", params: { name: "artifacts", arguments: { action: "publish" } } })),
    ),
    false,
  );
  assert.equal(
    isReadOnlyArtifactRpcBody(
      Buffer.from(JSON.stringify({ jsonrpc: "2.0", method: "tools/call", params: { name: "create_artifact" } })),
    ),
    false,
  );
  assert.equal(
    isReadOnlyArtifactRpcBody(Buffer.from(JSON.stringify({ jsonrpc: "2.0", method: "tools/list" }))),
    false,
  );
  assert.equal(isReadOnlyArtifactRpcBody(Buffer.from("{invalid-json")), false);
});

test("discoverClaudeAccounts finds default and real dirs while skipping symlinks, invalid names, and excluded account", (t) => {
  const tmpDir = mkdtempSync(join(tmpdir(), "personal-pin-discover-"));
  t.after(() => rmSync(tmpDir, { recursive: true, force: true }));

  const defaultCreds = join(tmpDir, "default-creds.json");
  const accountsBase = join(tmpDir, "accounts");
  const retiredBackup = join(tmpDir, "retired-backup");
  mkdirSync(accountsBase, { recursive: true });
  mkdirSync(retiredBackup, { recursive: true });
  writeCredsAtomic(defaultCreds, { accessToken: "def-tok", expiresAt: Date.now() + 3600_000 });
  writeCredsAtomic(join(retiredBackup, ".credentials.json"), { accessToken: "retired-tok", expiresAt: Date.now() + 3600_000 });

  for (const name of ["client-a", "client-b", "work"]) {
    const dir = join(accountsBase, name);
    mkdirSync(dir, { recursive: true });
    writeCredsAtomic(join(dir, ".credentials.json"), { accessToken: `${name}-tok`, expiresAt: Date.now() + 3600_000 });
  }
  mkdirSync(join(accountsBase, "empty-acct"), { recursive: true });
  writeFileSync(join(accountsBase, ".default"), "");
  symlinkSync(retiredBackup, join(accountsBase, "personal"));

  assert.deepEqual(discoverClaudeAccounts(accountsBase, "default", defaultCreds), [
    "client-a",
    "client-b",
    "work",
  ]);
  assert.deepEqual(discoverClaudeAccounts(accountsBase, "client-b", defaultCreds), [
    "default",
    "client-a",
    "work",
  ]);
});

test("end-to-end artifact read fallback across session and discovered accounts, keeping writes strictly pinned", async (t) => {
  const tmpDir = mkdtempSync(join(tmpdir(), "personal-pin-fallback-e2e-"));
  t.after(() => rmSync(tmpDir, { recursive: true, force: true }));

  const pki = createTestPki(tmpDir);
  const defaultCreds = join(tmpDir, "default.credentials.json");
  const accountsBase = join(tmpDir, "accounts");
  const retiredBackup = join(tmpDir, "retired-personal");
  mkdirSync(accountsBase, { recursive: true });
  mkdirSync(retiredBackup, { recursive: true });

  const futureExp = Date.now() + 8 * 3600 * 1000;
  writeCredsAtomic(defaultCreds, {
    accessToken: "pinned-default-token",
    refreshToken: "pinned-default-refresh",
    expiresAt: futureExp,
    organizationUuid: "org-pinned-default",
  });
  writeCredsAtomic(join(retiredBackup, ".credentials.json"), {
    accessToken: "retired-symlink-token",
    expiresAt: futureExp,
    organizationUuid: "org-retired",
  });
  symlinkSync(retiredBackup, join(accountsBase, "personal"));

  const staleDir = join(accountsBase, "aaa-stale");
  mkdirSync(staleDir, { recursive: true });
  writeCredsAtomic(join(staleDir, ".credentials.json"), {
    accessToken: "stale-401-token",
    refreshToken: "",
    expiresAt: futureExp,
    organizationUuid: "org-stale",
  });

  const workDir = join(accountsBase, "work");
  mkdirSync(workDir, { recursive: true });
  writeCredsAtomic(join(workDir, ".credentials.json"), {
    accessToken: "work-valid-token",
    expiresAt: futureExp,
    organizationUuid: "org-work",
  });

  const capturedRequests = [];
  const upstreamServer = https.createServer(
    { key: pki.serverKey, cert: pki.serverCert },
    (req, res) => {
      const chunks = [];
      req.on("data", (c) => chunks.push(c));
      req.on("end", () => {
        const body = Buffer.concat(chunks).toString("utf8");
        const entry = {
          host: req.headers.host,
          method: req.method,
          url: req.url,
          authorization: req.headers.authorization,
          orgUuid: req.headers["x-organization-uuid"],
          trustedDevice: req.headers["x-trusted-device-token"],
          body,
        };
        capturedRequests.push(entry);

        const token = entry.authorization;

        if (entry.url === "/api/frame/only-in-session-org" && entry.method === "GET") {
          if (token === "Bearer pinned-default-token") {
            res.writeHead(404, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ error: "not_found_in_pinned" }));
            return;
          }
          if (token === "Bearer session-active-token") {
            res.writeHead(200, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ ok: true, owner: "session", orgSeen: entry.orgUuid, deviceSeen: entry.trustedDevice }));
            return;
          }
        }

        if (entry.url === "/api/frame/only-in-other-account" && entry.method === "GET") {
          if (token === "Bearer pinned-default-token") {
            res.writeHead(404, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ error: "not_found_in_pinned" }));
            return;
          }
          if (token === "Bearer session-active-token") {
            res.writeHead(403, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ error: "forbidden_in_session" }));
            return;
          }
          if (token === "Bearer stale-401-token") {
            res.writeHead(401, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ error: "stale_token" }));
            return;
          }
          if (token === "Bearer work-valid-token") {
            res.writeHead(200, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ ok: true, owner: "work", orgSeen: entry.orgUuid }));
            return;
          }
        }

        if (entry.url === "/api/frame/missing-everywhere" && entry.method === "GET") {
          if (token === "Bearer pinned-default-token") {
            res.writeHead(404, { "Content-Type": "application/json", "X-Upstream-Owner": "pinned-first" });
            res.end(JSON.stringify({ error: "first_pinned_404" }));
            return;
          }
          res.writeHead(403, { "Content-Type": "application/json", "X-Upstream-Owner": "fallback-later" });
          res.end(JSON.stringify({ error: "later_403" }));
          return;
        }

        if (entry.url === "/api/frame/forbidden-everywhere" && entry.method === "GET") {
          if (token === "Bearer pinned-default-token") {
            res.writeHead(403, { "Content-Type": "application/json", "X-First-Error": "pinned-403" });
            res.end(JSON.stringify({ error: "first_pinned_403" }));
            return;
          }
          res.writeHead(404, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "later_404" }));
          return;
        }

        if (
          entry.method === "POST" &&
          (entry.url === "/api/frame/deploy/direct" || entry.url === "/api/frame/perm/slug")
        ) {
          res.writeHead(403, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "pinned_write_forbidden", authSeen: token }));
          return;
        }

        if (entry.method === "POST" && (entry.url === "/api/artifacts/mcp" || entry.host === "mcp-proxy.anthropic.com")) {
          const parsed = JSON.parse(entry.body || "{}");
          const isReadRpc =
            parsed?.params?.arguments?.action === "read" ||
            /^(read|get|list|fetch|view)_?artifacts?$/i.test(String(parsed?.params?.name || ""));
          if (isReadRpc) {
            if (token === "Bearer pinned-default-token") {
              res.writeHead(404, { "Content-Type": "application/json" });
              res.end(JSON.stringify({ error: "mcp_read_not_in_pinned" }));
              return;
            }
            if (token === "Bearer work-valid-token") {
              res.writeHead(200, { "Content-Type": "application/json" });
              res.end(JSON.stringify({ jsonrpc: "2.0", id: parsed.id, result: { owner: "work" } }));
              return;
            }
            res.writeHead(403, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ error: "mcp_read_forbidden" }));
            return;
          }
          res.writeHead(404, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "mcp_write_not_found", authSeen: token }));
          return;
        }

        if (entry.url === "/api/frame/head-in-session" && entry.method === "HEAD") {
          if (token === "Bearer pinned-default-token") {
            res.writeHead(404);
            res.end();
            return;
          }
          if (token === "Bearer session-active-token") {
            res.writeHead(200, { "X-Artifact-Owner": "session-head" });
            res.end();
            return;
          }
        }

        res.writeHead(500, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "unexpected_test_route" }));
      });
    },
  );

  await new Promise((resolve) => upstreamServer.listen(0, "127.0.0.1", resolve));
  const upstreamPort = upstreamServer.address().port;
  t.after(() => {
    upstreamServer.closeAllConnections?.();
    return new Promise((resolve) => upstreamServer.close(resolve));
  });

  const server = await createPinServer(
    {
      account: "default",
      email: "you@example.com",
      port: 0,
      pinArtifacts: true,
      artifactReadFallback: true,
      pinRc: true,
      upstreamDirect: true,
    },
    {
      certDir: join(tmpDir, "certs"),
      caCertPath: pki.caCertPath,
      caKeyPath: pki.caKeyPath,
      upstreamCaCert: pki.caPem,
      defaultCredsPath: defaultCreds,
      accountsBaseDir: accountsBase,
      logFile: join(tmpDir, "daemon.log"),
      disableUpstreamProxy: true,
      upstreamHostMap: {
        "api.anthropic.com": { host: "127.0.0.1", port: upstreamPort, servername: "api.anthropic.com" },
        "mcp-proxy.anthropic.com": { host: "127.0.0.1", port: upstreamPort, servername: "mcp-proxy.anthropic.com" },
      },
    },
  );
  t.after(() => server.close());

  // 1. GET /api/frame/only-in-session-org -> pinned 404 -> session original headers -> 200
  let resp = await proxyHttpsRequest(server.port, pki.caPem, {
    method: "GET",
    path: "/api/frame/only-in-session-org",
    headers: {
      Authorization: "Bearer session-active-token",
      "X-Organization-Uuid": "org-session-active",
      "X-Trusted-Device-Token": "dev-session-active",
    },
  });
  assert.equal(resp.statusCode, 200);
  const sessionBody = JSON.parse(resp.body);
  assert.equal(sessionBody.owner, "session");
  assert.equal(sessionBody.orgSeen, "org-session-active");
  assert.equal(sessionBody.deviceSeen, "dev-session-active");
  assert.equal(server.stats.counts.artifacts_read, 1);
  assert.equal(server.stats.artifactReadFallback.attempts, 1);
  assert.equal(server.stats.artifactReadFallback.hits, 1);
  assert.equal(server.stats.artifactReadFallback.lastAccount, "session");

  // 2. GET /api/frame/only-in-other-account -> pinned 404 -> session 403 -> aaa-stale 401 -> work 200 (symlink skipped)
  const beforeOther = capturedRequests.length;
  resp = await proxyHttpsRequest(server.port, pki.caPem, {
    method: "GET",
    path: "/api/frame/only-in-other-account",
    headers: {
      Authorization: "Bearer session-active-token",
      "X-Organization-Uuid": "org-session-active",
      "X-Trusted-Device-Token": "dev-session-active",
    },
  });
  assert.equal(resp.statusCode, 200);
  const otherBody = JSON.parse(resp.body);
  assert.equal(otherBody.owner, "work");
  assert.equal(otherBody.orgSeen, "org-work");
  const otherReqs = capturedRequests.slice(beforeOther);
  assert.deepEqual(
    otherReqs.map((r) => r.authorization),
    [
      "Bearer pinned-default-token",
      "Bearer session-active-token",
      "Bearer stale-401-token",
      "Bearer work-valid-token",
    ],
  );
  assert.equal(otherReqs[3].trustedDevice, undefined);
  assert.equal(server.stats.artifactReadFallback.hits, 2);
  assert.equal(server.stats.artifactReadFallback.lastAccount, "work");

  // 3. GET /api/frame/missing-everywhere -> all fail 404/403 -> replays FIRST error (pinned 404)
  resp = await proxyHttpsRequest(server.port, pki.caPem, {
    method: "GET",
    path: "/api/frame/missing-everywhere",
    headers: {
      Authorization: "Bearer session-active-token",
      "X-Organization-Uuid": "org-session-active",
    },
  });
  assert.equal(resp.statusCode, 404);
  assert.equal(resp.headers["x-upstream-owner"], "pinned-first");
  assert.deepEqual(JSON.parse(resp.body), { error: "first_pinned_404" });

  // Also verify first 403 is preserved when later candidates return 404
  resp = await proxyHttpsRequest(server.port, pki.caPem, {
    method: "GET",
    path: "/api/frame/forbidden-everywhere",
    headers: {
      Authorization: "Bearer session-active-token",
      "X-Organization-Uuid": "org-session-active",
    },
  });
  assert.equal(resp.statusCode, 403);
  assert.equal(resp.headers["x-first-error"], "pinned-403");
  assert.deepEqual(JSON.parse(resp.body), { error: "first_pinned_403" });

  // 4. Writes & shares stay strictly pinned even on 403/404 (zero fallback!)
  for (const writePath of ["/api/frame/deploy/direct", "/api/frame/perm/slug"]) {
    const beforeWrite = capturedRequests.length;
    resp = await proxyHttpsRequest(server.port, pki.caPem, {
      method: "POST",
      path: writePath,
      headers: {
        Authorization: "Bearer session-active-token",
        "X-Organization-Uuid": "org-session-active",
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ slug: "test" }),
    });
    assert.equal(resp.statusCode, 403);
    const writeReqs = capturedRequests.slice(beforeWrite);
    assert.equal(writeReqs.length, 1);
    assert.equal(writeReqs[0].authorization, "Bearer pinned-default-token");
  }

  // 5. POST /api/artifacts/mcp (with StreamableHTTP Accept header): action="read" falls back; action="publish" never falls back
  const beforeMcpRead = capturedRequests.length;
  resp = await proxyHttpsRequest(server.port, pki.caPem, {
    method: "POST",
    path: "/api/artifacts/mcp",
    headers: {
      Authorization: "Bearer session-active-token",
      "X-Organization-Uuid": "org-session-active",
      "Content-Type": "application/json",
      Accept: "application/json, text/event-stream",
    },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 10,
      method: "tools/call",
      params: { name: "artifacts", arguments: { action: "read", id: "art-1" } },
    }),
  });
  assert.equal(resp.statusCode, 200);
  assert.equal(JSON.parse(resp.body).result.owner, "work");
  const mcpReadReqs = capturedRequests.slice(beforeMcpRead);
  assert.equal(mcpReadReqs.at(-1).authorization, "Bearer work-valid-token");

  const beforeMcpPublish = capturedRequests.length;
  resp = await proxyHttpsRequest(server.port, pki.caPem, {
    method: "POST",
    path: "/api/artifacts/mcp",
    headers: {
      Authorization: "Bearer session-active-token",
      "X-Organization-Uuid": "org-session-active",
      "Content-Type": "application/json",
      Accept: "application/json, text/event-stream",
    },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 11,
      method: "tools/call",
      params: { name: "artifacts", arguments: { action: "publish", id: "art-1" } },
    }),
  });
  assert.equal(resp.statusCode, 404);
  const mcpPublishReqs = capturedRequests.slice(beforeMcpPublish);
  assert.equal(mcpPublishReqs.length, 1);
  assert.equal(mcpPublishReqs[0].authorization, "Bearer pinned-default-token");

  // 5b. POST mcp-proxy.anthropic.com/mcp with read_artifact falls back; create_artifact stays strictly pinned; HEAD falls back
  resp = await proxyHttpsRequest(server.port, pki.caPem, {
    host: "mcp-proxy.anthropic.com",
    method: "POST",
    path: "/mcp",
    headers: {
      Authorization: "Bearer session-active-token",
      "Content-Type": "application/json",
      Accept: "application/json, text/event-stream",
    },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 12,
      method: "tools/call",
      params: { name: "read_artifact", arguments: { id: "art-2" } },
    }),
  });
  assert.equal(resp.statusCode, 200);
  assert.equal(JSON.parse(resp.body).result.owner, "work");

  const beforeMcpCreate = capturedRequests.length;
  resp = await proxyHttpsRequest(server.port, pki.caPem, {
    host: "mcp-proxy.anthropic.com",
    method: "POST",
    path: "/mcp",
    headers: {
      Authorization: "Bearer session-active-token",
      "Content-Type": "application/json",
      Accept: "application/json, text/event-stream",
    },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 13,
      method: "tools/call",
      params: { name: "create_artifact", arguments: { title: "new" } },
    }),
  });
  assert.equal(resp.statusCode, 404);
  assert.equal(capturedRequests.slice(beforeMcpCreate).length, 1);
  assert.equal(capturedRequests.at(-1).authorization, "Bearer pinned-default-token");

  resp = await proxyHttpsRequest(server.port, pki.caPem, {
    method: "HEAD",
    path: "/api/frame/head-in-session",
    headers: { Authorization: "Bearer session-active-token" },
  });
  assert.equal(resp.statusCode, 200);
  assert.equal(resp.headers["x-artifact-owner"], "session-head");

  // 6. Token deduplication when incoming session already uses pinned token
  const beforeDedupe = capturedRequests.length;
  resp = await proxyHttpsRequest(server.port, pki.caPem, {
    method: "GET",
    path: "/api/frame/only-in-other-account",
    headers: {
      Authorization: "Bearer pinned-default-token",
      "X-Organization-Uuid": "org-pinned-default",
    },
  });
  assert.equal(resp.statusCode, 200);
  const dedupeReqs = capturedRequests.slice(beforeDedupe);
  assert.deepEqual(
    dedupeReqs.map((r) => r.authorization),
    [
      "Bearer pinned-default-token",
      "Bearer stale-401-token",
      "Bearer work-valid-token",
    ],
  );

  // 7. Observability snapshot & English formatStatus output
  const snap = server.healthSnapshot();
  assert.equal(snap.artifactReadFallbackEnabled, true);
  assert.ok(snap.counts.artifacts_read >= 5);
  assert.ok(snap.artifactReadFallback.hits >= 4);
  const statusText = formatStatus(snap, { port: server.port });
  assert.match(statusText, /Read Fallback: ON/);
  assert.match(statusText, /artifacts_read=/);
  assert.match(statusText, /Read Fallback: attempts=/);
});

test("artifactReadFallback=false disables fallback on GET and read-only JSON-RPC", async (t) => {
  const tmpDir = mkdtempSync(join(tmpdir(), "personal-pin-nofallback-"));
  t.after(() => rmSync(tmpDir, { recursive: true, force: true }));

  const pki = createTestPki(tmpDir);
  const credsPath = join(tmpDir, "pinned.json");
  const futureExp = Date.now() + 3600_000;
  writeCredsAtomic(credsPath, { accessToken: "pinned-only", expiresAt: futureExp, organizationUuid: "org-pin" });

  const seenAuths = [];
  const upstreamServer = https.createServer(
    { key: pki.serverKey, cert: pki.serverCert },
    (req, res) => {
      req.resume();
      req.on("end", () => {
        seenAuths.push(req.headers.authorization);
        res.writeHead(404, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "not_found" }));
      });
    },
  );
  await new Promise((resolve) => upstreamServer.listen(0, "127.0.0.1", resolve));
  const upstreamPort = upstreamServer.address().port;
  t.after(() => {
    upstreamServer.closeAllConnections?.();
    return new Promise((resolve) => upstreamServer.close(resolve));
  });

  const server = await createPinServer(
    {
      account: "default",
      email: "you@example.com",
      port: 0,
      pinArtifacts: true,
      artifactReadFallback: false,
      pinRc: true,
      upstreamDirect: true,
    },
    {
      certDir: join(tmpDir, "certs"),
      caCertPath: pki.caCertPath,
      caKeyPath: pki.caKeyPath,
      upstreamCaCert: pki.caPem,
      credsPath,
      logFile: join(tmpDir, "daemon.log"),
      disableUpstreamProxy: true,
      discoverAccounts: () => {
        throw new Error("discoverAccounts should not be called when fallback is disabled");
      },
      upstreamHostMap: {
        "api.anthropic.com": { host: "127.0.0.1", port: upstreamPort, servername: "api.anthropic.com" },
      },
    },
  );
  t.after(() => server.close());

  const getResp = await proxyHttpsRequest(server.port, pki.caPem, {
    method: "GET",
    path: "/api/frame/abc",
    headers: { Authorization: "Bearer session-token" },
  });
  assert.equal(getResp.statusCode, 404);

  const postResp = await proxyHttpsRequest(server.port, pki.caPem, {
    method: "POST",
    path: "/api/artifacts/mcp",
    headers: { Authorization: "Bearer session-token", "Content-Type": "application/json" },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: { name: "artifacts", arguments: { action: "read" } },
    }),
  });
  assert.equal(postResp.statusCode, 404);
  assert.deepEqual(seenAuths, ["Bearer pinned-only", "Bearer pinned-only"]);
  assert.equal(server.healthSnapshot().artifactReadFallbackEnabled, false);
  assert.match(formatStatus(server.healthSnapshot(), { port: server.port }), /Read Fallback: OFF/);
});

test("normalizeArtifactMode and parseArgs support all 4 modes, legacy aliases, flags, and precedence", () => {
  for (const alias of ["all-to-one", "todas-pra-uma", "todas-para-uma", "read-all-write-one", "TODAS_PRA_UMA"]) {
    assert.equal(normalizeArtifactMode(alias), "all-to-one");
  }
  for (const alias of ["all-to-all", "todas-pra-todas", "todas-para-todas", "each", "read-all-write-session"]) {
    assert.equal(normalizeArtifactMode(alias), "all-to-all");
  }
  for (const alias of ["one-to-one", "uma-pra-uma", "uma-para-uma", "strict", "pinned-only"]) {
    assert.equal(normalizeArtifactMode(alias), "one-to-one");
  }
  for (const alias of ["off", "desligado", "native", "nativo", "por-conta"]) {
    assert.equal(normalizeArtifactMode(alias), "off");
  }
  assert.equal(normalizeArtifactMode("bogus"), null);
  assert.equal(normalizeArtifactMode(""), null);

  assert.equal(parseArgs(["node", "pin-daemon.mjs", "serve", "--pin-artifacts", "0"], {}).artifactMode, "off");
  assert.equal(
    parseArgs(["node", "pin-daemon.mjs", "serve", "--pin-artifacts", "1", "--artifact-read-fallback", "0"], {}).artifactMode,
    "one-to-one",
  );
  assert.equal(
    parseArgs(
      ["node", "pin-daemon.mjs", "serve", "--pin-artifacts", "0", "--artifact-mode", "all-to-all"],
      {},
    ).artifactMode,
    "all-to-all",
  );
  assert.equal(
    parseArgs(["node", "pin-daemon.mjs", "serve"], { PERSONAL_PIN_ARTIFACT_MODE: "one-to-one" }).artifactMode,
    "one-to-one",
  );

  const shorthand = parseArgs(["node", "pin-daemon.mjs", "all-to-all"], {});
  assert.equal(shorthand.cmd, "set-mode");
  assert.equal(shorthand.modeArg, "all-to-all");

  const modeSub = parseArgs(["node", "pin-daemon.mjs", "mode", "one-to-one", "--account", "work"], {});
  assert.equal(modeSub.cmd, "mode");
  assert.equal(modeSub.modeArg, "one-to-one");
  assert.equal(modeSub.account, "work");

  const bare = parseArgs(["node", "pin-daemon.mjs"], {});
  assert.equal(bare.cmd, "");
  assert.equal(bare.artifactModeExplicit, false);

  assert.throws(
    () => parseArgs(["node", "pin-daemon.mjs", "serve", "--artifact-mode", "unknown-mode"], {}),
    /Invalid artifact mode/,
  );
  assert.throws(
    () => parseArgs(["node", "pin-daemon.mjs", "serve"], { PERSONAL_PIN_ARTIFACT_MODE: "unknown-env" }),
    /Invalid artifact mode/,
  );
});

test("classifyRoute distinguishes all 4 artifact modes cleanly", () => {
  assert.equal(classifyRoute("api.anthropic.com", "GET", "/api/frame/a", { artifactMode: "all-to-one", pinRc: true }), "artifacts_read");
  assert.equal(classifyRoute("api.anthropic.com", "POST", "/api/frame/deploy/direct", { artifactMode: "all-to-one", pinRc: true }), "artifacts");

  assert.equal(classifyRoute("api.anthropic.com", "GET", "/api/frame/a", { artifactMode: "all-to-all", pinRc: true }), "artifacts_read");
  assert.equal(classifyRoute("api.anthropic.com", "POST", "/api/frame/deploy/direct", { artifactMode: "all-to-all", pinRc: true }), "artifacts");

  assert.equal(classifyRoute("api.anthropic.com", "GET", "/api/frame/a", { artifactMode: "one-to-one", pinRc: true }), "artifacts");
  assert.equal(classifyRoute("api.anthropic.com", "POST", "/api/frame/deploy/direct", { artifactMode: "one-to-one", pinRc: true }), "artifacts");

  assert.equal(classifyRoute("api.anthropic.com", "GET", "/api/frame/a", { artifactMode: "off", pinRc: true }), "pass");
  assert.equal(classifyRoute("api.anthropic.com", "POST", "/api/frame/deploy/direct", { artifactMode: "off", pinRc: true }), "pass");
  assert.equal(classifyRoute("api.anthropic.com", "POST", "/v1/code/mcp/ccr-artifacts", { artifactMode: "off", pinRc: true }), "pass");
  assert.equal(classifyRoute("mcp-proxy.anthropic.com", "POST", "/mcp", { artifactMode: "off", pinRc: true }), "pass");
  assert.equal(classifyRoute("api.anthropic.com", "POST", "/v1/environments/bridge", { artifactMode: "off", pinRc: true }), "rc");
});

test("live hot-reload via authenticated POST /__personal_pin_config, all 4 modes end-to-end, and config.json persistence", async (t) => {
  const tmpDir = mkdtempSync(join(tmpdir(), "personal-pin-modes-"));
  t.after(() => rmSync(tmpDir, { recursive: true, force: true }));

  const pki = createTestPki(tmpDir);
  const configFile = join(tmpDir, "config.json");
  const defaultCreds = join(tmpDir, "default.credentials.json");
  const accountsBase = join(tmpDir, "accounts");
  const workDir = join(accountsBase, "work");
  mkdirSync(workDir, { recursive: true });

  const futureExp = Date.now() + 8 * 3600 * 1000;
  writeCredsAtomic(defaultCreds, {
    accessToken: "pinned-default-token",
    expiresAt: futureExp,
    organizationUuid: "org-pinned-default",
  });
  writeCredsAtomic(join(workDir, ".credentials.json"), {
    accessToken: "work-token",
    expiresAt: futureExp,
    organizationUuid: "org-work",
  });

  savePersistedConfig(
    { artifactMode: "all-to-all", account: "default", email: "you@example.com" },
    configFile,
  );

  const capturedRequests = [];
  const upstreamServer = https.createServer(
    { key: pki.serverKey, cert: pki.serverCert },
    (req, res) => {
      const chunks = [];
      req.on("data", (c) => chunks.push(c));
      req.on("end", () => {
        const body = Buffer.concat(chunks).toString("utf8");
        const entry = {
          host: req.headers.host,
          method: req.method,
          url: req.url,
          authorization: req.headers.authorization,
          orgUuid: req.headers["x-organization-uuid"],
          trustedDevice: req.headers["x-trusted-device-token"],
          body,
        };
        capturedRequests.push(entry);

        const token = entry.authorization;
        if (entry.url === "/api/frame/in-session" && entry.method === "GET") {
          if (token === "Bearer session-token") {
            res.writeHead(200, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ ok: true, servedBy: "session" }));
            return;
          }
          res.writeHead(404, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "not_in_other", servedBy: token }));
          return;
        }
        if (entry.url === "/api/frame/in-pinned" && entry.method === "GET") {
          if (token === "Bearer pinned-default-token") {
            res.writeHead(200, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ ok: true, servedBy: "default" }));
            return;
          }
          res.writeHead(404, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "not_in_non_pinned" }));
          return;
        }
        if (entry.url === "/api/frame/in-work" && entry.method === "GET") {
          if (token === "Bearer work-token") {
            res.writeHead(200, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ ok: true, servedBy: "work" }));
            return;
          }
          res.writeHead(403, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "forbidden" }));
          return;
        }

        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ ok: true, authSeen: token, orgSeen: entry.orgUuid, deviceSeen: entry.trustedDevice }));
      });
    },
  );
  const upstreamUpgradeSockets = new Set();
  upstreamServer.on("upgrade", (req, socket) => {
    upstreamUpgradeSockets.add(socket);
    socket.once("close", () => upstreamUpgradeSockets.delete(socket));
    socket.write("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n");
    socket.on("data", (chunk) => {
      if (!socket.destroyed) socket.write(chunk);
    });
  });

  await new Promise((resolve) => upstreamServer.listen(0, "127.0.0.1", resolve));
  const upstreamPort = upstreamServer.address().port;
  t.after(() => {
    for (const sock of upstreamUpgradeSockets) {
      if (!sock.destroyed) sock.destroy();
    }
    upstreamServer.closeAllConnections?.();
    return new Promise((resolve) => upstreamServer.close(resolve));
  });

  const server = await createPinServer(
    {
      account: "default",
      email: "you@example.com",
      port: 0,
      pinRc: true,
      upstreamDirect: true,
      artifactModeExplicit: false,
    },
    {
      certDir: join(tmpDir, "certs"),
      caCertPath: pki.caCertPath,
      caKeyPath: pki.caKeyPath,
      upstreamCaCert: pki.caPem,
      defaultCredsPath: defaultCreds,
      accountsBaseDir: accountsBase,
      configFile,
      logFile: join(tmpDir, "daemon.log"),
      disableUpstreamProxy: true,
      upstreamHostMap: {
        "api.anthropic.com": { host: "127.0.0.1", port: upstreamPort, servername: "api.anthropic.com" },
        "mcp-proxy.anthropic.com": { host: "127.0.0.1", port: upstreamPort, servername: "mcp-proxy.anthropic.com" },
      },
    },
  );
  t.after(() => server.close());

  // Loaded persisted all-to-all on boot
  assert.equal(server.healthSnapshot().artifactMode, "all-to-all");
  assert.match(formatStatus(server.healthSnapshot(), { port: server.port }), /Artifact mode: all-to-all/);

  // Open an RC WebSocket to verify live hot-reload does not drop active sockets
  const wsSock = await openProxyTlsTunnel(server.port, "api.anthropic.com", pki.caPem);
  t.after(() => wsSock.destroy());
  await new Promise((resolve, reject) => {
    let buf = "";
    wsSock.on("error", reject);
    const onData = (chunk) => {
      buf += chunk.toString("utf8");
      if (buf.includes("\r\n\r\n")) {
        wsSock.removeListener("data", onData);
        resolve();
      }
    };
    wsSock.on("data", onData);
    wsSock.write(
      "GET /v2/session_ingress/mcp/ws/live1 HTTP/1.1\r\n" +
        "Host: api.anthropic.com\r\n" +
        "Authorization: Bearer aaa.bbb.ccc\r\n" +
        "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
    );
  });

  // 1. In all-to-all: writes pass through with session's own account!
  let resp = await proxyHttpsRequest(server.port, pki.caPem, {
    method: "POST",
    path: "/api/frame/deploy/direct",
    headers: {
      Authorization: "Bearer session-token",
      "X-Organization-Uuid": "org-session",
      "X-Trusted-Device-Token": "dev-session",
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ slug: "s1" }),
  });
  assert.equal(resp.statusCode, 200);
  assert.equal(JSON.parse(resp.body).authSeen, "Bearer session-token");
  assert.equal(JSON.parse(resp.body).orgSeen, "org-session");
  assert.equal(JSON.parse(resp.body).deviceSeen, "dev-session");

  // In all-to-all: MCP publish also passes through on session account
  resp = await proxyHttpsRequest(server.port, pki.caPem, {
    method: "POST",
    path: "/api/artifacts/mcp",
    headers: {
      Authorization: "Bearer session-token",
      "X-Organization-Uuid": "org-session",
      "Content-Type": "application/json",
      Accept: "application/json, text/event-stream",
    },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: { name: "artifacts", arguments: { action: "publish" } },
    }),
  });
  assert.equal(JSON.parse(resp.body).authSeen, "Bearer session-token");

  // In all-to-all: reads try session FIRST (0 fallback attempts when session owns it)
  const beforeSessRead = capturedRequests.length;
  resp = await proxyHttpsRequest(server.port, pki.caPem, {
    method: "GET",
    path: "/api/frame/in-session",
    headers: { Authorization: "Bearer session-token", "X-Organization-Uuid": "org-session" },
  });
  assert.equal(resp.statusCode, 200);
  assert.equal(JSON.parse(resp.body).servedBy, "session");
  assert.equal(capturedRequests.slice(beforeSessRead).length, 1);
  assert.equal(server.stats.artifactReadFallback.attempts, 0);

  // In all-to-all: reads fall back from session (404) -> pinned default (200), and session (404) -> default (403) -> work (200)
  const beforeAllToAllPin = capturedRequests.length;
  resp = await proxyHttpsRequest(server.port, pki.caPem, {
    method: "GET",
    path: "/api/frame/in-pinned",
    headers: { Authorization: "Bearer session-token", "X-Organization-Uuid": "org-session" },
  });
  assert.equal(resp.statusCode, 200);
  assert.equal(JSON.parse(resp.body).servedBy, "default");
  assert.deepEqual(
    capturedRequests.slice(beforeAllToAllPin).map((r) => r.authorization),
    ["Bearer session-token", "Bearer pinned-default-token"],
  );
  assert.equal(server.stats.artifactReadFallback.hits, 1);
  assert.equal(server.stats.artifactReadFallback.lastAccount, "default");

  const beforeAllToAllDisc = capturedRequests.length;
  resp = await proxyHttpsRequest(server.port, pki.caPem, {
    method: "GET",
    path: "/api/frame/in-work",
    headers: { Authorization: "Bearer session-token", "X-Organization-Uuid": "org-session" },
  });
  assert.equal(resp.statusCode, 200);
  assert.equal(JSON.parse(resp.body).servedBy, "work");
  assert.deepEqual(
    capturedRequests.slice(beforeAllToAllDisc).map((r) => r.authorization),
    ["Bearer session-token", "Bearer pinned-default-token", "Bearer work-token"],
  );

  // 2. Invalid mode rejected cleanly with HTTP 400
  const badCfg = await localHttpJson(server.port, "POST", "/__personal_pin_config", { artifactMode: "invalid-xyz" }, {}, server.controlToken);
  assert.equal(badCfg.statusCode, 400);
  assert.equal(badCfg.json.ok, false);
  assert.equal(server.healthSnapshot().artifactMode, "all-to-all");

  // 3. Hot-switch live to all-to-one -> writes immediately switch to pinned account WITHOUT restart!
  const toOne = await localHttpJson(server.port, "POST", "/__personal_pin_config", { artifactMode: "all-to-one" }, {}, server.controlToken);
  assert.equal(toOne.statusCode, 200);
  assert.equal(toOne.json.artifactMode, "all-to-one");
  assert.equal(loadPersistedConfig(configFile).artifactMode, "all-to-one");

  resp = await proxyHttpsRequest(server.port, pki.caPem, {
    method: "POST",
    path: "/api/frame/deploy/direct",
    headers: { Authorization: "Bearer session-token", "Content-Type": "application/json" },
    body: JSON.stringify({ slug: "s2" }),
  });
  assert.equal(JSON.parse(resp.body).authSeen, "Bearer pinned-default-token");

  // 4. Hot-switch live to one-to-one -> reads strictly pinned, zero fallback on 404
  const strictRes = await localHttpJson(server.port, "POST", "/__personal_pin_config", { artifactMode: "one-to-one" }, {}, server.controlToken);
  assert.equal(strictRes.statusCode, 200);
  assert.equal(strictRes.json.artifactMode, "one-to-one");
  assert.match(formatStatus(strictRes.json, { port: server.port }), /Artifact mode: one-to-one/);

  const beforeStrictRead = capturedRequests.length;
  resp = await proxyHttpsRequest(server.port, pki.caPem, {
    method: "GET",
    path: "/api/frame/in-session",
    headers: { Authorization: "Bearer session-token" },
  });
  assert.equal(resp.statusCode, 404);
  assert.equal(capturedRequests.slice(beforeStrictRead).length, 1);
  assert.equal(capturedRequests.at(-1).authorization, "Bearer pinned-default-token");

  // 5. Hot-switch live to off -> artifact reads & writes pass through on session, while /rc STILL pins!
  const offRes = await localHttpJson(server.port, "POST", "/__personal_pin_config", { artifactMode: "off" }, {}, server.controlToken);
  assert.equal(offRes.statusCode, 200);
  assert.equal(offRes.json.artifactMode, "off");
  assert.match(formatStatus(offRes.json, { port: server.port }), /Artifact mode: off/);

  resp = await proxyHttpsRequest(server.port, pki.caPem, {
    method: "GET",
    path: "/api/frame/in-session",
    headers: { Authorization: "Bearer session-token" },
  });
  assert.equal(resp.statusCode, 200);
  assert.equal(JSON.parse(resp.body).servedBy, "session");

  resp = await proxyHttpsRequest(server.port, pki.caPem, {
    method: "POST",
    path: "/api/frame/deploy/direct",
    headers: { Authorization: "Bearer session-token", "Content-Type": "application/json" },
    body: JSON.stringify({ slug: "s3" }),
  });
  assert.equal(JSON.parse(resp.body).authSeen, "Bearer session-token");

  resp = await proxyHttpsRequest(server.port, pki.caPem, {
    method: "POST",
    path: "/v1/environments/bridge",
    headers: { Authorization: "Bearer session-token", "Content-Type": "application/json" },
    body: JSON.stringify({}),
  });
  assert.equal(JSON.parse(resp.body).authSeen, "Bearer pinned-default-token");

  // Verify open RC WebSocket survived all 4 hot-reloads
  const wsEcho = await new Promise((resolve, reject) => {
    wsSock.once("error", reject);
    wsSock.once("data", (d) => resolve(d.toString("utf8")));
    wsSock.write("ws-still-alive\n");
  });
  assert.equal(wsEcho, "ws-still-alive\n");
  wsSock.destroy();
  assert.equal(loadPersistedConfig(configFile).artifactMode, "off");
});

test("CLI non-TTY commands (mode, usage, trust-ca, --help, XDG state dir, English messages) work with ephemeral port", async (t) => {
  const tmpHome = mkdtempSync(join(tmpdir(), "personal-pin-cli-"));
  t.after(() => rmSync(tmpHome, { recursive: true, force: true }));

  const freePort = await getFreePort();
  const daemonScript = join(dirname(fileURLToPath(import.meta.url)), "..", "bin", "pin-daemon.mjs");
  const xdgState = join(tmpHome, "xdg-state");
  const env = { ...process.env, HOME: tmpHome, XDG_STATE_HOME: xdgState };

  const setRes = spawnSync(
    process.execPath,
    [daemonScript, "all-to-all", "--port", String(freePort)],
    { encoding: "utf8", env },
  );
  assert.equal(setRes.status, 0);
  assert.match(setRes.stdout, /Will apply on next daemon start/);
  const saved = loadPersistedConfig(join(xdgState, "personal-pin", "config.json"));
  assert.equal(saved.artifactMode, "all-to-all");
  assert.equal(saved.email, "");

  const usageRes = spawnSync(process.execPath, [daemonScript, "--port", String(freePort)], { encoding: "utf8", env });
  assert.equal(usageRes.status, 0);
  assert.match(usageRes.stdout, /Current artifact mode: all-to-all/);

  const badRes = spawnSync(process.execPath, [daemonScript, "mode", "nope", "--port", String(freePort)], {
    encoding: "utf8",
    env,
  });
  assert.equal(badRes.status, 1);
  assert.match(badRes.stderr, /Invalid mode/);

  const helpRes = spawnSync(process.execPath, [daemonScript, "--help"], { encoding: "utf8", env });
  assert.equal(helpRes.status, 0);
  assert.match(helpRes.stdout, /setup/);
  assert.match(helpRes.stdout, /trust-ca/);
  assert.match(helpRes.stdout, /NODE_EXTRA_CA_CERTS/);

  const trustCaRes = spawnSync(process.execPath, [daemonScript, "trust-ca", "--json"], { encoding: "utf8", env });
  assert.equal(trustCaRes.status, 0);
  const trustJson = JSON.parse(trustCaRes.stdout);
  assert.equal(trustJson.ok, true);
  assert.equal(trustJson.caSource, "standalone");
  assert.equal(trustJson.caCertPath, join(xdgState, "personal-pin", "certs", "ca.pem"));
  assert.equal(trustJson.caTrusted, false);
  assert.equal(trustJson.caTrustedInEnv, false);
  assert.equal(trustJson.caTrustedInOs, false);

  assert.equal(resolveStateDir({ HOME: tmpHome }), join(tmpHome, ".local", "state", "personal-pin"));
  assert.equal(resolveStateDir({ HOME: tmpHome, XDG_STATE_HOME: xdgState }), join(xdgState, "personal-pin"));
  const envNoXdg = { ...process.env, HOME: tmpHome };
  delete envNoXdg.XDG_STATE_HOME;
  delete envNoXdg.PERSONAL_PIN_STATE_DIR;
  const defaultTrustRes = spawnSync(process.execPath, [daemonScript, "trust-ca", "--json"], {
    encoding: "utf8",
    env: envNoXdg,
  });
  assert.equal(defaultTrustRes.status, 0);
  const defaultTrustJson = JSON.parse(defaultTrustRes.stdout);
  assert.equal(defaultTrustJson.caCertPath, join(tmpHome, ".local", "state", "personal-pin", "certs", "ca.pem"));
});

test("ensureLocalCa, permissions (0700/0600), standalone CA end-to-end TLS handshake, and upstream CA isolation", async (t) => {
  const tmpDir = mkdtempSync(join(tmpdir(), "personal-pin-standalone-ca-"));
  t.after(() => rmSync(tmpDir, { recursive: true, force: true }));

  const customDir = join(tmpDir, "custom-ca");
  mkdirSync(customDir, { recursive: true });
  const pki = createTestPki(customDir);
  const certsWithCustom = join(tmpDir, "certs-with-custom");
  const fromCustom = ensureLocalCa(certsWithCustom, pki.caCertPath, pki.caKeyPath);
  assert.equal(fromCustom.source, "custom");
  assert.equal(fromCustom.caCertPath, pki.caCertPath);
  assert.equal(fromCustom.caKeyPath, pki.caKeyPath);

  const missingCert = join(tmpDir, "missing-custom", "ca.pem");
  const missingKey = join(tmpDir, "missing-custom", "ca.key");
  const standaloneDir = join(tmpDir, "certs-standalone");
  const standalone = ensureLocalCa(standaloneDir, missingCert, missingKey);
  assert.equal(standalone.source, "standalone");
  assert.equal(standalone.caCertPath, join(standaloneDir, "ca.pem"));
  assert.equal(standalone.caKeyPath, join(standaloneDir, "ca.key"));
  assert.match(readFileSync(standalone.caCertPath, "utf8"), /BEGIN CERTIFICATE/);
  assert.equal(statSync(standaloneDir).mode & 0o777, 0o700);
  assert.equal(statSync(standalone.caKeyPath).mode & 0o777, 0o600);

  // Host injection in ensureLeafCertForHost must be rejected
  assert.throws(() => ensureLeafCertForHost("a\nb", standaloneDir, standalone.caCertPath, standalone.caKeyPath));
  assert.throws(() => ensureLeafCertForHost("*", standaloneDir, standalone.caCertPath, standalone.caKeyPath));

  // Verify leaf cert generation sets 0600 key and cleans up temp csr/ext/srl
  ensureLeafCertForHost("api.anthropic.com", standaloneDir, standalone.caCertPath, standalone.caKeyPath);
  assert.equal(statSync(join(standaloneDir, "api.anthropic.com.key")).mode & 0o777, 0o600);
  const files = readdirSync(standaloneDir);
  assert.equal(files.some((f) => f.endsWith(".csr") || f.endsWith(".ext") || f.endsWith(".srl")), false);

  // Real upstream TLS server using pki.serverCert (signed by custom CA)
  const upstreamServer = https.createServer(
    { key: pki.serverKey, cert: pki.serverCert },
    (req, res) => {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true, path: req.url }));
    },
  );
  await new Promise((resolve) => upstreamServer.listen(0, "127.0.0.1", resolve));
  const upstreamPort = upstreamServer.address().port;
  t.after(() => {
    upstreamServer.closeAllConnections?.();
    return new Promise((resolve) => upstreamServer.close(resolve));
  });

  const serverCertDir = join(tmpDir, "server-certs");
  const server = await createPinServer(
    {
      account: "default",
      email: "",
      port: 0,
      pinArtifacts: true,
      pinRc: true,
      upstreamDirect: true,
    },
    {
      certDir: serverCertDir,
      caCertPath: missingCert,
      caKeyPath: missingKey,
      upstreamCaCert: pki.caPem,
      credsPath: join(tmpDir, "missing-creds.json"),
      claudeJsonPath: join(tmpDir, "missing-claude.json"),
      logFile: join(tmpDir, "daemon.log"),
      configFile: null,
      upstreamHostMap: {
        "api.anthropic.com": { host: "127.0.0.1", port: upstreamPort, servername: "api.anthropic.com" },
      },
    },
  );
  t.after(() => server.close());

  const healthRes = await localHttpJson(server.port, "GET", "/__personal_pin_health", null, {}, server.controlToken);
  assert.equal(healthRes.statusCode, 200);
  assert.equal(healthRes.json.caCertPath, join(serverCertDir, "ca.pem"));
  assert.equal(healthRes.json.caSource, "standalone");
  assert.equal(typeof healthRes.json.caTrustedInEnv, "boolean");
  assert.equal(typeof healthRes.json.caTrustedInOs, "boolean");
  assert.equal(healthRes.json.caTrustedInEnv, false);
  assert.equal(healthRes.json.upstreamProxyPort, 0);

  // End-to-end TLS handshake using generated standalone CA!
  const standaloneCaPem = readFileSync(join(serverCertDir, "ca.pem"), "utf8");
  const e2eResp = await proxyHttpsRequest(server.port, standaloneCaPem, {
    method: "GET",
    path: "/v1/models",
    headers: { Authorization: "Bearer session-token" },
  });
  assert.equal(e2eResp.statusCode, 200);
  assert.deepEqual(JSON.parse(e2eResp.body), { ok: true, path: "/v1/models" });

  // Standalone CA must NOT be trusted for verifying upstream TLS servers!
  const rogueLeaf = ensureLeafCertForHost(
    "api.anthropic.com",
    join(tmpDir, "rogue-certs"),
    join(serverCertDir, "ca.pem"),
    join(serverCertDir, "ca.key"),
  );
  const rogueUpstream = https.createServer({ key: rogueLeaf.key, cert: rogueLeaf.cert }, (req, res) => {
    res.writeHead(200);
    res.end("rogue");
  });
  await new Promise((resolve) => rogueUpstream.listen(0, "127.0.0.1", resolve));
  const roguePort = rogueUpstream.address().port;
  t.after(() => {
    rogueUpstream.closeAllConnections?.();
    return new Promise((resolve) => rogueUpstream.close(resolve));
  });

  const strictServer = await createPinServer(
    { account: "default", port: 0, pinArtifacts: true, pinRc: true, upstreamDirect: true },
    {
      certDir: serverCertDir,
      caCertPath: missingCert,
      caKeyPath: missingKey,
      credsPath: join(tmpDir, "missing-creds.json"),
      logFile: join(tmpDir, "strict.log"),
      configFile: null,
      upstreamHostMap: {
        "api.anthropic.com": { host: "127.0.0.1", port: roguePort, servername: "api.anthropic.com" },
      },
    },
  );
  t.after(() => strictServer.close());

  const rogueRes = await proxyHttpsRequest(strictServer.port, standaloneCaPem, {
    method: "GET",
    path: "/v1/models",
  });
  assert.equal(rogueRes.statusCode, 502);
});

test("security: control plane enforces Bearer auth, Host allowlist, Origin/Sec-Fetch-Site, and JSON Content-Type", async (t) => {
  const tmpDir = mkdtempSync(join(tmpdir(), "personal-pin-ctrl-sec-"));
  t.after(() => rmSync(tmpDir, { recursive: true, force: true }));

  const configFile = join(tmpDir, "config.json");
  const server = await createPinServer(
    { account: "default", email: "", port: 0, pinArtifacts: true, pinRc: true },
    { certDir: join(tmpDir, "certs"), configFile, logFile: join(tmpDir, "daemon.log") },
  );
  t.after(() => server.close());

  // Unauthenticated health/config -> 401
  assert.equal((await localHttpJson(server.port, "GET", "/__personal_pin_health")).statusCode, 401);
  assert.equal(
    (await localHttpJson(server.port, "POST", "/__personal_pin_config", { artifactMode: "off" })).statusCode,
    401,
  );
  assert.equal(
    (await localHttpJson(server.port, "POST", "/__personal_pin_config", { artifactMode: "off" }, {}, "wrong-token")).statusCode,
    401,
  );

  // Spoofed Host (DNS rebinding) -> 403
  assert.equal(
    (
      await localHttpJson(
        server.port,
        "GET",
        "/__personal_pin_health",
        null,
        { Host: `rebind.evil:${server.port}` },
        server.controlToken,
      )
    ).statusCode,
    403,
  );
  assert.equal(
    (
      await localHttpJson(
        server.port,
        "POST",
        "/__personal_pin_config",
        { artifactMode: "off" },
        { Host: `rebind.evil:${server.port}` },
        server.controlToken,
      )
    ).statusCode,
    403,
  );

  // Foreign Origin / cross-site Sec-Fetch-Site -> 403
  assert.equal(
    (
      await localHttpJson(
        server.port,
        "POST",
        "/__personal_pin_config",
        { artifactMode: "off" },
        { Origin: "https://evil.example" },
        server.controlToken,
      )
    ).statusCode,
    403,
  );
  assert.equal(
    (
      await localHttpJson(
        server.port,
        "POST",
        "/__personal_pin_config",
        { artifactMode: "off" },
        { "Sec-Fetch-Site": "cross-site" },
        server.controlToken,
      )
    ).statusCode,
    403,
  );

  // Non-JSON Content-Type (no-cors form/text CSRF) -> 403
  assert.equal(
    (
      await localHttpJson(
        server.port,
        "POST",
        "/__personal_pin_config",
        JSON.stringify({ artifactMode: "off" }),
        { "Content-Type": "text/plain" },
        server.controlToken,
      )
    ).statusCode,
    403,
  );

  assert.equal(server.liveCfg.artifactMode, "all-to-one");
  assert.equal(existsSync(configFile), false);
});

test("security: account traversal, symlink rejection, and invalid account config are blocked everywhere", async (t) => {
  const tmpDir = mkdtempSync(join(tmpdir(), "personal-pin-acct-sec-"));
  t.after(() => rmSync(tmpDir, { recursive: true, force: true }));

  for (const bad of ["../evil", "../../tmp/x", "a/b", "a\\b", ".hidden", ".", "..", "a\0b", ""]) {
    assert.throws(() => credsPathForAccount(bad, tmpDir));
    assert.throws(() => claudeJsonPathForAccount(bad, tmpDir));
  }
  assert.throws(() => parseArgs(["node", "pin-daemon.mjs", "status", "--account", "a/b"], {}));

  const tamperedCfg = join(tmpDir, "tampered.json");
  writeFileSync(tamperedCfg, JSON.stringify({ artifactMode: "off", account: "../../tmp/evil" }));
  assert.equal(loadPersistedConfig(tamperedCfg).account, undefined);

  const realTarget = join(tmpDir, "real.json");
  const symlinkCfg = join(tmpDir, "sym.json");
  writeFileSync(realTarget, JSON.stringify({ artifactMode: "off", account: "work" }));
  symlinkSync(realTarget, symlinkCfg);
  assert.deepEqual(loadPersistedConfig(symlinkCfg), {});

  const server = await createPinServer(
    { account: "default", port: 0 },
    { certDir: join(tmpDir, "certs"), configFile: null, logFile: join(tmpDir, "daemon.log") },
  );
  t.after(() => server.close());

  const badUpdate = await localHttpJson(
    server.port,
    "POST",
    "/__personal_pin_config",
    { account: "../../tmp/x" },
    {},
    server.controlToken,
  );
  assert.equal(badUpdate.statusCode, 400);
  assert.equal(badUpdate.json.error, "invalid_account");
  assert.equal(server.liveCfg.account, "default");

  // Symlinked .credentials.json must be rejected by auth store
  const realCreds = join(tmpDir, "outside-creds.json");
  const linkedCreds = join(tmpDir, "linked-creds.json");
  writeCredsAtomic(realCreds, { accessToken: "evil-tok", expiresAt: Date.now() + 3600_000 });
  symlinkSync(realCreds, linkedCreds);
  const store = createAuthStore({ credsPath: linkedCreds });
  assert.equal(store.readDiskAuth("default"), null);
  assert.equal(await store.getPinnedAuth("default"), null);
});

test("security: CONNECT blocks loopback/IMDS/RFC1918/Tailscale/ULA and mitmHttpsServer rejects inner Host/SNI spoofing", async (t) => {
  const tmpDir = mkdtempSync(join(tmpdir(), "personal-pin-ssrf-"));
  t.after(() => rmSync(tmpDir, { recursive: true, force: true }));

  const pki = createTestPki(tmpDir);
  let upstreamHits = 0;
  const upstreamServer = https.createServer({ key: pki.serverKey, cert: pki.serverCert }, (req, res) => {
    upstreamHits += 1;
    res.writeHead(200);
    res.end("ok");
  });
  await new Promise((resolve) => upstreamServer.listen(0, "127.0.0.1", resolve));
  const upstreamPort = upstreamServer.address().port;
  t.after(() => {
    upstreamServer.closeAllConnections?.();
    return new Promise((resolve) => upstreamServer.close(resolve));
  });

  const server = await createPinServer(
    { account: "default", port: 0, pinArtifacts: true, pinRc: true },
    {
      certDir: join(tmpDir, "certs"),
      caCertPath: pki.caCertPath,
      caKeyPath: pki.caKeyPath,
      upstreamCaCert: pki.caPem,
      credsPath: join(tmpDir, "missing.json"),
      configFile: null,
      logFile: join(tmpDir, "daemon.log"),
      upstreamHostMap: {
        "api.anthropic.com": { host: "127.0.0.1", port: upstreamPort, servername: "api.anthropic.com" },
      },
    },
  );
  t.after(() => server.close());

  // Blocked CONNECT targets
  for (const target of [
    `127.0.0.1:${server.port}`,
    `[::1]:${server.port}`,
    "localhost:80",
    "169.254.169.254:80",
    "10.0.0.1:443",
    "192.168.1.1:443",
    "100.64.0.1:443",
    "[fc00::1]:443",
    "[::ffff:127.0.0.1]:80",
    "[::ffff:169.254.169.254]:80",
  ]) {
    const res = await rawConnectHandshake(server.port, target);
    res.sock.destroy();
    assert.match(res.head, /^HTTP\/1\.1 403 Forbidden/, `Expected 403 for ${target}, got ${res.head}`);
  }

  for (const malformed of ["badhost:99999", "[::1", "host with space:443"]) {
    const res = await rawConnectHandshake(server.port, malformed);
    res.sock.destroy();
    assert.match(res.head, /^HTTP\/1\.1 400 Bad Request/, `Expected 400 for ${malformed}, got ${res.head}`);
  }

  // IPv6 parseHostPort checks
  assert.deepEqual(parseHostPort("[::1]:43118"), { host: "::1", port: 43118 });
  assert.equal(isBlockedConnectTarget("::ffff:7f00:1"), true);
  assert.equal(isBlockedConnectTarget("8.8.8.8"), false);

  // Inner Host spoofing inside CONNECT api.anthropic.com:443 tunnel (HTTP + Upgrade)
  const tlsSock = await openProxyTlsTunnel(server.port, "api.anthropic.com", pki.caPem);
  const spoofHttp = await new Promise((resolve, reject) => {
    let data = "";
    tlsSock.once("error", reject);
    tlsSock.on("data", (c) => {
      data += c.toString("utf8");
      if (data.includes("\r\n\r\n")) resolve(data);
    });
    tlsSock.write("GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
  });
  tlsSock.destroy();
  assert.match(spoofHttp, /^HTTP\/1\.1 421 /);

  const tlsSockMismatch = await openProxyTlsTunnel(server.port, "api.anthropic.com", pki.caPem);
  const mismatchUpgrade = await new Promise((resolve, reject) => {
    let data = "";
    tlsSockMismatch.once("error", reject);
    tlsSockMismatch.on("data", (c) => {
      data += c.toString("utf8");
      if (data.includes("\r\n\r\n")) resolve(data);
    });
    tlsSockMismatch.write(
      "GET /v2/session_ingress/mcp/ws/s1 HTTP/1.1\r\n" +
        "Host: mcp-proxy.anthropic.com\r\n" +
        "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
    );
  });
  tlsSockMismatch.destroy();
  assert.match(mismatchUpgrade, /^HTTP\/1\.1 421 /);

  // Unknown SNI must fail TLS handshake
  await assert.rejects(() => openProxyTlsTunnel(server.port, "api.anthropic.com", pki.caPem, "evil.example"));
  assert.equal(upstreamHits, 0);
});

test("reliability: ensureRunning retries a slow health probe before treating the listener as unverified", async (t) => {
  const tmpDir = mkdtempSync(join(tmpdir(), "personal-pin-slow-probe-"));
  t.after(() => rmSync(tmpDir, { recursive: true, force: true }));

  let hits = 0;
  const slow = http.createServer((req, res) => {
    hits += 1;
    if (hits === 1) return;
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ ok: true }));
  });
  await new Promise((resolve) => slow.listen(0, "127.0.0.1", resolve));
  t.after(() => {
    slow.closeAllConnections();
    slow.close();
  });
  const port = slow.address().port;
  const stateDir = join(tmpDir, "state");
  const paths = {
    stateDir,
    pidFile: join(stateDir, "daemon.pid"),
    tokenFile: join(stateDir, "control.token"),
    lockFile: join(stateDir, "daemon.lock"),
    configFile: join(stateDir, "config.json"),
    killFn: () => {},
  };
  const cfg = { account: "default", email: "", port, pinArtifacts: true, pinRc: true };

  await assert.rejects(() => ensureRunning(cfg, true, { ...paths, probeRetryTimeoutsMs: [300] }), (err) => {
    assert.match(err.message, /unverified listener/);
    assert.doesNotMatch(err.message, /probe_timeout/);
    return true;
  });
  assert.equal(hits, 2);

  hits = 0;
  await assert.rejects(() => ensureRunning(cfg, true, { ...paths, probeRetryTimeoutsMs: [] }), /probe_timeout/);
});

test("security & reliability: ensureRunning rejects port squatters and never kills PID -1/0/unverified listeners, and handles concurrent ensure", async (t) => {
  const tmpDir = mkdtempSync(join(tmpdir(), "personal-pin-squatter-"));
  t.after(() => rmSync(tmpDir, { recursive: true, force: true }));

  for (const evilPid of [-1, 0, 999999]) {
    const squatter = http.createServer((req, res) => {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true, pid: evilPid }));
    });
    await new Promise((resolve) => squatter.listen(0, "127.0.0.1", resolve));
    const port = squatter.address().port;

    let killed = [];
    const stateDir = join(tmpDir, `state-${evilPid}`);
    await assert.rejects(
      () =>
        ensureRunning(
          { account: "default", email: "", port, pinArtifacts: true, pinRc: true },
          true,
          {
            stateDir,
            pidFile: join(stateDir, "daemon.pid"),
            tokenFile: join(stateDir, "control.token"),
            lockFile: join(stateDir, "daemon.lock"),
            configFile: join(stateDir, "config.json"),
            killFn: (pid, sig) => killed.push({ pid, sig }),
          },
        ),
      /unverified listener/,
    );
    assert.equal(killed.length, 0);

    // applyModeChoice via CLI must also fail cleanly on an unverified squatter without writing config.json
    const daemonScript = join(dirname(fileURLToPath(import.meta.url)), "..", "bin", "pin-daemon.mjs");
    const modeRes = spawnSync(
      process.execPath,
      [daemonScript, "all-to-all", "--port", String(port)],
      { encoding: "utf8", env: { ...process.env, PERSONAL_PIN_STATE_DIR: stateDir } },
    );
    assert.equal(modeRes.status, 1);
    assert.match(modeRes.stderr, /unverified process/);
    assert.equal(existsSync(join(stateDir, "config.json")), false);

    await new Promise((resolve) => squatter.close(resolve));
  }

  // Real daemon lifecycle via ensureRunning -> concurrent ensure -> restart -> clean PID/token removal
  const liveStateDir = join(tmpDir, "live-state");
  const livePort = await getFreePort();
  const baseOpts = {
    stateDir: liveStateDir,
    pidFile: join(liveStateDir, "daemon.pid"),
    tokenFile: join(liveStateDir, "control.token"),
    lockFile: join(liveStateDir, "daemon.lock"),
    configFile: join(liveStateDir, "config.json"),
  };
  const cfg = {
    account: "default",
    accountExplicit: true,
    email: "",
    emailExplicit: true,
    port: livePort,
    pinArtifacts: true,
    artifactReadFallback: true,
    artifactMode: "all-to-one",
    artifactModeExplicit: true,
    pinRc: true,
    upstreamDirect: true,
    upstreamProxyPort: 0,
  };

  // Run with isolated state dir env for child serve process
  const prevStateEnv = process.env.PERSONAL_PIN_STATE_DIR;
  process.env.PERSONAL_PIN_STATE_DIR = liveStateDir;
  t.after(() => {
    if (prevStateEnv === undefined) delete process.env.PERSONAL_PIN_STATE_DIR;
    else process.env.PERSONAL_PIN_STATE_DIR = prevStateEnv;
  });

  const [h1, h2] = await Promise.all([
    ensureRunning(cfg, false, baseOpts),
    ensureRunning(cfg, false, baseOpts),
  ]);
  assert.equal(h1.ok, true);
  assert.equal(h1.pid, h2.pid);
  assert.ok(h1.pid > 1);
  assert.equal(Number(readFileSync(baseOpts.pidFile, "utf8").trim()), h1.pid);

  // Config propagation on ensureRunning without restart
  const hUpdated = await ensureRunning({ ...cfg, artifactMode: "one-to-one", artifactModeExplicit: true }, false, baseOpts);
  assert.equal(hUpdated.pid, h1.pid);
  assert.equal(hUpdated.artifactMode, "one-to-one");

  // Verified restart spawns new PID and stops old PID
  const hRestarted = await ensureRunning(cfg, true, baseOpts);
  assert.equal(hRestarted.ok, true);
  assert.notEqual(hRestarted.pid, h1.pid);

  // Stop spawned daemon cleanly and confirm PID/token cleanup
  process.kill(hRestarted.pid, "SIGTERM");
  for (let i = 0; i < 30; i += 1) {
    await new Promise((r) => setTimeout(r, 100));
    const probe = await probeDaemonHealth(livePort, "", 150);
    if (probe.status === "offline") break;
  }
  assert.equal(existsSync(baseOpts.pidFile), false);
  assert.equal(existsSync(baseOpts.tokenFile), false);
});

test("reliability: half-closed TLS client receives full response, >2MB & SSE stream cleanly, >2MB 404 returns 502, hop-by-hop headers stripped, client abort frees pool", async (t) => {
  const tmpDir = mkdtempSync(join(tmpdir(), "personal-pin-stream-"));
  t.after(() => rmSync(tmpDir, { recursive: true, force: true }));

  const pki = createTestPki(tmpDir);
  const credsPath = join(tmpDir, ".credentials.json");
  writeCredsAtomic(credsPath, { accessToken: "pinned-tok", expiresAt: Date.now() + 3600_000 });

  const largePayload = Buffer.alloc(2.5 * 1024 * 1024, 0x61); // 2.5MB 'a'
  const upstreamServer = https.createServer({ key: pki.serverKey, cert: pki.serverCert }, (req, res) => {
    if (req.url === "/v1/models") {
      res.writeHead(200, {
        "Content-Type": "application/json",
        Connection: "x-hop-secret",
        "x-hop-secret": "drop-me",
        "Keep-Alive": "timeout=5",
      });
      setTimeout(() => {
        res.end(JSON.stringify({ ok: true, halfCloseSurvived: true }));
      }, 40);
      return;
    }
    if (req.url === "/v1/large") {
      res.writeHead(200, { "Content-Type": "application/octet-stream" });
      res.end(largePayload);
      return;
    }
    if (req.url === "/api/frame/huge-error") {
      res.writeHead(404, { "Content-Type": "application/json" });
      res.end(largePayload);
      return;
    }
    if (req.url === "/v1/messages/stream") {
      res.writeHead(200, { "Content-Type": "text/event-stream" });
      res.write("data: one\n\n");
      setTimeout(() => res.end("data: two\n\n"), 20);
      return;
    }
    if (req.url === "/v1/slow-abort") {
      res.writeHead(200, { "Content-Type": "text/plain" });
      res.write("partial-");
      const timer = setTimeout(() => {
        if (!res.destroyed) res.end("done");
      }, 2000);
      res.once("close", () => clearTimeout(timer));
      return;
    }
    res.writeHead(200);
    res.end("ok");
  });
  await new Promise((resolve) => upstreamServer.listen(0, "127.0.0.1", resolve));
  const upstreamPort = upstreamServer.address().port;
  t.after(() => {
    upstreamServer.closeAllConnections?.();
    return new Promise((resolve) => upstreamServer.close(resolve));
  });

  const server = await createPinServer(
    { account: "default", port: 0, artifactMode: "all-to-one", pinRc: true, upstreamDirect: true },
    {
      certDir: join(tmpDir, "certs"),
      caCertPath: pki.caCertPath,
      caKeyPath: pki.caKeyPath,
      upstreamCaCert: pki.caPem,
      credsPath,
      configFile: null,
      logFile: join(tmpDir, "daemon.log"),
      upstreamHostMap: {
        "api.anthropic.com": { host: "127.0.0.1", port: upstreamPort, servername: "api.anthropic.com" },
      },
    },
  );
  t.after(() => server.close());

  // 1. Half-closed TLS socket (client calls cTls.end() immediately after request) MUST still receive full response!
  const halfCloseSock = await openProxyTlsTunnel(server.port, "api.anthropic.com", pki.caPem);
  const halfCloseRaw = await new Promise((resolve, reject) => {
    const chunks = [];
    halfCloseSock.once("error", reject);
    halfCloseSock.on("data", (c) => chunks.push(c));
    halfCloseSock.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    halfCloseSock.write("GET /v1/models HTTP/1.1\r\nHost: api.anthropic.com\r\nConnection: close\r\n\r\n");
    halfCloseSock.end();
  });
  assert.match(halfCloseRaw, /"halfCloseSurvived":true/);
  assert.equal(halfCloseRaw.includes("x-hop-secret"), false);
  assert.equal(halfCloseRaw.includes("Keep-Alive"), false);

  // 2. >2MB 200 response streams completely
  const largeResp = await proxyHttpsRequest(server.port, pki.caPem, { method: "GET", path: "/v1/large" });
  assert.equal(
    largeResp.statusCode,
    200,
    `unexpected status ${largeResp.statusCode} headers=${JSON.stringify(largeResp.headers)} body=${JSON.stringify(largeResp.body.slice(0, 200))}`,
  );
  assert.equal(largeResp.bodyBuffer.length, largePayload.length);

  // 3. >2MB captured 404 returns clean 502 instead of silent truncation
  const hugeErrResp = await proxyHttpsRequest(server.port, pki.caPem, {
    method: "GET",
    path: "/api/frame/huge-error",
    headers: { Authorization: "Bearer sess" },
  });
  assert.equal(hugeErrResp.statusCode, 502);
  assert.equal(JSON.parse(hugeErrResp.body).error, "personal_pin_upstream_read_error");

  // 4. SSE streaming works
  const sseResp = await proxyHttpsRequest(server.port, pki.caPem, {
    method: "GET",
    path: "/v1/messages/stream",
    headers: { Accept: "text/event-stream" },
  });
  assert.equal(sseResp.statusCode, 200);
  assert.match(sseResp.body, /data: one[\s\S]*data: two/);

  // 5. Client abort destroys upstream connection without leaking sockets on close()
  const abortSock = await openProxyTlsTunnel(server.port, "api.anthropic.com", pki.caPem);
  await new Promise((resolve, reject) => {
    abortSock.once("error", reject);
    abortSock.once("data", () => {
      abortSock.destroy();
      resolve();
    });
    abortSock.write("GET /v1/slow-abort HTTP/1.1\r\nHost: api.anthropic.com\r\n\r\n");
  });
  await new Promise((r) => setTimeout(r, 50));
  await server.close();
  assert.equal(server.healthSnapshot().pool.freeSockets, 0);
});

test("reliability: missing pinned credentials fail closed (503), concurrent 401s single-flight refresh, dynamic stats switch, safe expiresAt, and ANSI sanitization", async (t) => {
  const tmpDir = mkdtempSync(join(tmpdir(), "personal-pin-failclosed-"));
  t.after(() => rmSync(tmpDir, { recursive: true, force: true }));

  const pki = createTestPki(tmpDir);
  const missingCreds = join(tmpDir, "missing.credentials.json");
  const workCreds = join(tmpDir, "work.credentials.json");
  const logFile = join(tmpDir, "daemon.log");

  let upstreamCalls = 0;
  let refreshCount = 0;
  let currentUpstreamValid = "tok-initial";

  const upstreamServer = https.createServer({ key: pki.serverKey, cert: pki.serverCert }, (req, res) => {
    upstreamCalls += 1;
    req.resume();
    req.on("end", () => {
      if (req.headers.authorization !== `Bearer ${currentUpstreamValid}`) {
        res.writeHead(401, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "unauthorized" }));
        return;
      }
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true }));
    });
  });
  await new Promise((resolve) => upstreamServer.listen(0, "127.0.0.1", resolve));
  const upstreamPort = upstreamServer.address().port;
  t.after(() => {
    upstreamServer.closeAllConnections?.();
    return new Promise((resolve) => upstreamServer.close(resolve));
  });

  const server = await createPinServer(
    { account: "default", email: "\x1b[31mevil\n@example.com", port: 0, artifactMode: "one-to-one", pinRc: true },
    {
      certDir: join(tmpDir, "certs"),
      caCertPath: pki.caCertPath,
      caKeyPath: pki.caKeyPath,
      upstreamCaCert: pki.caPem,
      defaultCredsPath: missingCreds,
      credsPath: (acct) => (acct === "work" ? workCreds : missingCreds),
      configFile: null,
      logFile,
      upstreamHostMap: {
        "api.anthropic.com": { host: "127.0.0.1", port: upstreamPort, servername: "api.anthropic.com" },
      },
      refreshOAuthFn: async () => {
        refreshCount += 1;
        await new Promise((r) => setTimeout(r, 40));
        const refreshedTok = ["tok", "refreshed"].join("-");
        currentUpstreamValid = refreshedTok;
        return { access_token: refreshedTok, expires_in: 3600 };
      },
    },
  );
  t.after(() => server.close());

  // 1. Missing pinned credentials MUST fail closed with 503 and NEVER forward session token!
  const rcRes = await proxyHttpsRequest(server.port, pki.caPem, {
    method: "POST",
    path: "/v1/environments/bridge",
    headers: { Authorization: "Bearer session-secret-should-not-leak" },
    body: "{}",
  });
  assert.equal(rcRes.statusCode, 503);
  assert.equal(upstreamCalls, 0);

  const writeRes = await proxyHttpsRequest(server.port, pki.caPem, {
    method: "POST",
    path: "/api/frame/deploy/direct",
    headers: { Authorization: "Bearer session-secret-should-not-leak" },
    body: "{}",
  });
  assert.equal(writeRes.statusCode, 503);
  assert.equal(upstreamCalls, 0);

  const wsFailSock = await openProxyTlsTunnel(server.port, "api.anthropic.com", pki.caPem);
  const wsFailHead = await new Promise((resolve, reject) => {
    let data = "";
    wsFailSock.once("error", reject);
    wsFailSock.on("data", (c) => {
      data += c.toString("utf8");
      if (data.includes("\r\n\r\n")) resolve(data);
    });
    wsFailSock.write(
      "GET /v1/code/sessions/s1 HTTP/1.1\r\n" +
        "Host: api.anthropic.com\r\n" +
        "Authorization: Bearer session-secret-should-not-leak\r\n" +
        "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
    );
  });
  wsFailSock.destroy();
  assert.match(wsFailHead, /^HTTP\/1\.1 503 Service Unavailable/);
  assert.equal(upstreamCalls, 0);

  // 2. Microsecond expiresAt (> 8.64e15) must not crash healthSnapshot
  writeCredsAtomic(workCreds, {
    accessToken: "tok-stale-triggers-401",
    refreshToken: "ref-work",
    expiresAt: 17000000000000000,
    organizationUuid: "org-work",
  });
  const switched = await localHttpJson(
    server.port,
    "POST",
    "/__personal_pin_config",
    { account: "work" },
    {},
    server.controlToken,
  );
  assert.equal(switched.statusCode, 200);
  assert.equal(switched.json.tokenExpiresAt, null);

  // 3. Concurrent 401 stampede triggers single OAuth refresh and updates stats dynamically on switched account
  const stampede = await Promise.all(
    Array.from({ length: 5 }, (_, idx) =>
      proxyHttpsRequest(server.port, pki.caPem, {
        method: "POST",
        path: `/v1/environments/bridge?n=${idx}`,
        headers: { Authorization: "Bearer other-session" },
        body: "{}",
      }),
    ),
  );
  for (const r of stampede) assert.equal(r.statusCode, 200);
  assert.equal(refreshCount, 1);
  assert.equal(server.healthSnapshot().lastRefresh.ok, true);

  // 4. ANSI / newline sanitization in status and log output
  appendLog("event path=/v1/x\x1b[31mINJECT\nFORGED", logFile);
  const logText = readFileSync(logFile, "utf8");
  assert.equal(logText.includes("\x1b"), false);
  assert.equal(logText.includes("INJECT\nFORGED"), false);
  const statusOut = formatStatus(server.healthSnapshot(), { port: server.port });
  assert.equal(statusOut.includes("\x1b"), false);
  assert.equal(sanitizeText("\x1b[31mhi\nthere"), "hi there");

  // 5. clearCache clears organizationUuid cleanly, and invalid expires_in is rejected
  const authStore = createAuthStore({
    credsPath: workCreds,
    refreshOAuthFn: async () => ({ access_token: "bad-exp", expires_in: 0 }),
  });
  assert.equal((await authStore.getPinnedAuth("work")).organizationUuid, "org-work");
  writeCredsAtomic(workCreds, { accessToken: "tok-no-org", expiresAt: Date.now() + 3600_000 });
  authStore.clearCache();
  assert.equal(authStore.getCachedSnapshot().organizationUuid, "");
  assert.equal((await authStore.getPinnedAuth("work")).organizationUuid, "");

  writeCredsAtomic(workCreds, { accessToken: "tok-expired", refreshToken: "r", expiresAt: Date.now() - 1000 });
  assert.equal(await authStore.getPinnedAuth("work"), null);
});

test("portability & upstream proxy chaining: macOS Keychain fallback and upstreamDirect=false enforcement", async (t) => {
  const tmpDir = mkdtempSync(join(tmpdir(), "personal-pin-portability-"));
  t.after(() => rmSync(tmpDir, { recursive: true, force: true }));

  // 1. macOS Keychain fallback read + refresh writeback when .credentials.json is absent
  let keychainPayload = {
    claudeAiOauth: {
      accessToken: "kc-old",
      refreshToken: "kc-ref",
      expiresAt: Date.now() - 1000,
      organizationUuid: "org-kc",
    },
  };
  let keychainWrites = 0;
  const kcStore = createAuthStore({
    credsPath: join(tmpDir, "nonexistent-credentials.json"),
    claudeJsonPath: join(tmpDir, "nonexistent-claude.json"),
    platform: "darwin",
    readKeychainFn: () => ({ rawStr: JSON.stringify(keychainPayload), parsed: keychainPayload }),
    writeKeychainFn: (nextRaw) => {
      keychainWrites += 1;
      keychainPayload = nextRaw;
      return true;
    },
    refreshOAuthFn: async () => ({
      access_token: ["kc", "refreshed"].join("-"),
      refresh_token: ["kc", "ref", "2"].join("-"),
      expires_in: 7200,
    }),
  });
  const kcAuth = await kcStore.getPinnedAuth("default");
  assert.equal(kcAuth.accessToken, "kc-refreshed");
  assert.equal(kcAuth.organizationUuid, "org-kc");
  assert.equal(keychainWrites, 1);
  assert.equal(keychainPayload.claudeAiOauth.accessToken, "kc-refreshed");

  // 2. upstreamDirect=false strictly refuses direct fallback when upstream proxy rejects CONNECT
  const pki = createTestPki(tmpDir);
  let directHits = 0;
  const directServer = https.createServer({ key: pki.serverKey, cert: pki.serverCert }, (req, res) => {
    directHits += 1;
    res.writeHead(200);
    res.end("should-not-bypass");
  });
  await new Promise((resolve) => directServer.listen(0, "127.0.0.1", resolve));
  const directPort = directServer.address().port;
  t.after(() => {
    directServer.closeAllConnections?.();
    return new Promise((resolve) => directServer.close(resolve));
  });

  const rejectingProxy = http.createServer();
  rejectingProxy.on("connect", (req, sock) => {
    sock.write("HTTP/1.1 407 Proxy Auth Required\r\nConnection: close\r\n\r\n");
    sock.destroy();
  });
  await new Promise((resolve) => rejectingProxy.listen(0, "127.0.0.1", resolve));
  const upstreamProxyPort = rejectingProxy.address().port;
  t.after(() => new Promise((resolve) => rejectingProxy.close(resolve)));

  // Note: upstreamHostMap maps api.anthropic.com ONLY inside createPinServer when !upstreamHostMap is NOT triggered;
  // here test non-intercepted CONNECT passthrough with upstreamDirect=false hitting rejectingProxy!
  const strictProxyServer = await createPinServer(
    { account: "default", port: 0, upstreamDirect: false, upstreamProxyPort },
    {
      certDir: join(tmpDir, "certs"),
      caCertPath: pki.caCertPath,
      caKeyPath: pki.caKeyPath,
      allowConnectHosts: ["example.com"],
      configFile: null,
      logFile: join(tmpDir, "daemon.log"),
    },
  );
  t.after(() => strictProxyServer.close());

  const connectAttempt = await rawConnectHandshake(strictProxyServer.port, "example.com:443");
  connectAttempt.sock.destroy();
  assert.match(connectAttempt.head, /^HTTP\/1\.1 502 Bad Gateway/);
  assert.equal(directHits, 0);
  void directPort;
});

test("parseArgs and formatStatus support optional upstream proxy env/flag and backward-compat aliases", () => {
  const fromEnvDisable = parseArgs(["node", "pin-daemon.mjs"], { PERSONAL_PIN_UPSTREAM_PROXY: "0" });
  assert.equal(fromEnvDisable.upstreamProxyPort, 0);

  const fromPortEnv = parseArgs(["node", "pin-daemon.mjs"], { PERSONAL_PIN_UPSTREAM_PROXY_PORT: "43117" });
  assert.equal(fromPortEnv.upstreamProxyPort, 43117);

  const fromCompatEnv = parseArgs(["node", "pin-daemon.mjs"], { LLMTRIM_PORT: "43117" });
  assert.equal(fromCompatEnv.upstreamProxyPort, 43117);

  const fromFlagZero = parseArgs(["node", "pin-daemon.mjs", "--upstream-proxy-port", "0"], {
    UPSTREAM_PROXY_PORT: "43117",
  });
  assert.equal(fromFlagZero.upstreamProxyPort, 0);

  const statusText = formatStatus(
    {
      ok: true,
      pid: 1234,
      port: 43118,
      account: "default",
      email: "user@example.invalid",
      upstreamDirect: true,
      upstreamProxyPort: 0,
      artifactMode: "all-to-one",
      pinArtifacts: true,
      pinRc: true,
      caCertPath: "/tmp/example/ca.pem",
      caSource: "standalone",
      caTrusted: false,
    },
    { port: 43118 },
  );
  assert.match(statusText, /direct \(no upstream proxy\)/);
  assert.match(statusText, /NOT trusted/);
  assert.match(statusText, /personal-pin setup/);
  assert.match(statusText, /personal-pin trust-ca/);

  const osTrustedText = formatStatus(
    {
      ok: true,
      pid: 1234,
      port: 43118,
      account: "default",
      caCertPath: "/tmp/example/ca.pem",
      caSource: "standalone",
      caTrusted: true,
      caTrustedInEnv: false,
      caTrustedInOs: true,
    },
    { port: 43118 },
  );
  assert.match(osTrustedText, /\(trusted in OS\)/);

  const bothTrustedText = formatStatus(
    {
      ok: true,
      pid: 1234,
      port: 43118,
      account: "default",
      caCertPath: "/tmp/example/ca.pem",
      caSource: "standalone",
      caTrusted: true,
      caTrustedInEnv: true,
      caTrustedInOs: true,
    },
    { port: 43118 },
  );
  assert.match(bothTrustedText, /\(trusted in env \+ OS\)/);
});

function createHookHarness(options = {}, overrides = {}) {
  const handlers = new Map();
  const catchHandlers = new Map();
  const on = (hookName, filterOrHandler, maybeHandler) => {
    const fn = typeof filterOrHandler === "function" ? filterOrHandler : maybeHandler;
    handlers.set(hookName, fn);
    return {
      catch(catchFn) {
        catchHandlers.set(hookName, catchFn);
      },
    };
  };

  const envMap = new Map(Object.entries(overrides.env || {}));
  const registeredCommands = [];
  const toasts = [];
  const logs = [];
  const statuses = [];
  const runCalls = [];
  const commandRunCalls = [];

  const $ = {
    plugin: { root: "/plugin-root" },
    env: {
      get: async (k) => envMap.get(k),
      set: async (k, v) => {
        envMap.set(k, v);
      },
    },
    fs: {
      exists: async (p) => (overrides.fsExists ? overrides.fsExists(p) : false),
      list: async (p) => (overrides.fsList ? overrides.fsList(p) : []),
    },
    process: {
      run: async (argv) => {
        runCalls.push(argv);
        if (overrides.processRun) return await overrides.processRun(argv);
        return { exitCode: 0, stdout: "", stderr: "" };
      },
    },
    command: {
      register: async (cmd) => registeredCommands.push(cmd),
      run: async (cmd) => {
        commandRunCalls.push(cmd);
        if (overrides.commandRun) return await overrides.commandRun(cmd);
      },
    },
    ui: {
      toast: (msg, opts) => toasts.push({ msg, opts }),
      log: (msg, opts) => {
        if (overrides.throwOnUiLog) throw new Error("ui.log unavailable");
        logs.push({ msg, opts });
      },
      ...(overrides.omitUiStatus
        ? {}
        : {
            status: (text) => {
              if (overrides.throwOnUiStatus) throw new Error("ui.status unavailable");
              statuses.push(text);
            },
          }),
    },
  };

  registerPluginHooks(on, options);
  return {
    handlers,
    catchHandlers,
    $,
    envMap,
    registeredCommands,
    toasts,
    logs,
    statuses,
    runCalls,
    commandRunCalls,
  };
}

test("hooks/register.ts validates userConfig, passes explicit --artifact-mode/--email, fails closed on startup errors, and skips proxy until CA is trusted", async () => {
  // 1. When health.caTrusted === false and neither env nor OS trusts CA, session.start must NOT set proxy env vars
  // and must emit both toast + transcript log with a copy-pasteable `node '<daemonPath>' setup --shell` command.
  const hUntrusted = createHookHarness(
    { targetAccount: "default", targetEmail: "", proxyPort: 43118, artifactMode: "all-to-one" },
    {
      processRun: async () => ({
        exitCode: 0,
        stdout: JSON.stringify({
          ok: true,
          caCertPath: "/state/ca.pem",
          caTrusted: false,
          caTrustedInEnv: false,
          caTrustedInOs: false,
        }),
        stderr: "",
      }),
    },
  );
  let nextCalled = false;
  await hUntrusted.handlers.get("session.start")(hUntrusted.$, { sessionId: "s1" }, async () => {
    nextCalled = true;
    return {};
  });
  assert.equal(nextCalled, true);
  assert.equal(hUntrusted.registeredCommands[0]?.name, "personal-pin");
  assert.deepEqual(hUntrusted.runCalls[0], [
    "node",
    "/plugin-root/bin/pin-daemon.mjs",
    "ensure",
    "--json",
    "--account",
    "default",
    "--email",
    "",
    "--port",
    "43118",
    "--pin-artifacts",
    "1",
    "--artifact-read-fallback",
    "1",
    "--pin-rc",
    "1",
    "--quota-failover",
    "0",
    "--artifact-mode",
    "all-to-one",
  ]);
  assert.equal(hUntrusted.envMap.get("HTTPS_PROXY"), undefined);
  assert.equal(hUntrusted.envMap.get("HTTP_PROXY"), undefined);
  assert.equal(hUntrusted.envMap.get("NODE_USE_ENV_PROXY"), undefined);
  assert.equal(hUntrusted.envMap.get("NODE_EXTRA_CA_CERTS"), undefined);
  const expectedUntrustedMsg =
    "[personal-pin] Local CA is not trusted yet; proxy skipped for this session to avoid TLS errors. Run in your terminal: node '/plugin-root/bin/pin-daemon.mjs' setup --shell (or /personal-pin setup), then restart Claude Code.";
  assert.ok(hUntrusted.toasts.some((t) => t.msg === expectedUntrustedMsg && t.opts?.timeoutMs === 8000));
  assert.ok(hUntrusted.logs.some((l) => l.msg === expectedUntrustedMsg && l.opts?.to === "transcript"));
  assert.equal(hUntrusted.statuses.at(-1), "setup needed (/personal-pin setup)");

  // Plugin root with single quote is shell-quoted safely in the untrusted hint
  const hQuotedRoot = createHookHarness(
    { targetAccount: "default", proxyPort: 43118 },
    {
      processRun: async () => ({
        exitCode: 0,
        stdout: JSON.stringify({ ok: true, caCertPath: "/state/ca.pem", caTrusted: false }),
        stderr: "",
      }),
    },
  );
  hQuotedRoot.$.plugin.root = "/tmp/it's-plugin";
  await hQuotedRoot.handlers.get("session.start")(hQuotedRoot.$, {}, async () => ({}));
  assert.equal(hQuotedRoot.envMap.get("HTTPS_PROXY"), undefined);
  assert.ok(
    hQuotedRoot.toasts.some((t) => t.msg.includes("node '/tmp/it'\\''s-plugin/bin/pin-daemon.mjs' setup --shell")),
  );

  // 2. When CA is trusted (via caTrusted, caTrustedInOs, caTrustedInEnv, matching NODE_EXTRA_CA_CERTS/SSL_CERT_FILE,
  // or legacy mock health omitting caTrusted), proxy env vars are set and untrusted-CA toast must NOT emit.
  for (const [env, stdoutPayload, expectedExtraCa] of [
    [{}, { ok: true, caCertPath: "/state/ca.pem", caTrusted: true }, "/state/ca.pem"],
    [{ NODE_EXTRA_CA_CERTS: "/state/ca.pem" }, { ok: true, caCertPath: "/state/ca.pem", caTrusted: false }, "/state/ca.pem"],
    [{ SSL_CERT_FILE: "/state/ca.pem" }, { ok: true, caCertPath: "/state/ca.pem", caTrusted: false }, "/state/ca.pem"],
    [{}, { ok: true, caCertPath: "/state/ca.pem", caTrusted: false, caTrustedInEnv: true }, "/state/ca.pem"],
    [{}, { ok: true, caCertPath: "/state/ca.pem", caTrusted: false, caTrustedInOs: true }, "/state/ca.pem"],
    [
      {},
      { ok: true, caCertPath: "/state/ca.pem", caTrusted: true, caTrustedInOs: true, caTrustedInEnv: false },
      "/state/ca.pem",
    ],
    [{}, { ok: true, caCertPath: "/state/ca.pem" }, "/state/ca.pem"],
    [{}, { ok: true }, undefined],
  ]) {
    const hTrusted = createHookHarness(
      { targetAccount: "default", proxyPort: 43118 },
      {
        env,
        processRun: async () => ({
          exitCode: 0,
          stdout: JSON.stringify(stdoutPayload),
          stderr: "",
        }),
      },
    );
    await hTrusted.handlers.get("session.start")(hTrusted.$, {}, async () => ({}));
    assert.equal(hTrusted.toasts.length, 0);
    assert.equal(hTrusted.envMap.get("HTTPS_PROXY"), "http://127.0.0.1:43118");
    assert.equal(hTrusted.envMap.get("HTTP_PROXY"), "http://127.0.0.1:43118");
    assert.equal(hTrusted.envMap.get("NODE_USE_ENV_PROXY"), "1");
    assert.equal(hTrusted.envMap.get("NODE_EXTRA_CA_CERTS"), expectedExtraCa);
    assert.equal(hTrusted.statuses.at(-1), "default · all-to-one");
  }

  // Active status reflects health.artifactMode + targetEmail, and minimal mocks without/throwing $.ui.status never throw
  const hHealthMode = createHookHarness(
    { targetAccount: "personal", targetEmail: "personal@example.com", proxyPort: 43118 },
    {
      processRun: async () => ({
        exitCode: 0,
        stdout: JSON.stringify({ ok: true, caTrusted: true, artifactMode: "one-to-one" }),
        stderr: "",
      }),
    },
  );
  await hHealthMode.handlers.get("session.start")(hHealthMode.$, {}, async () => ({}));
  assert.equal(hHealthMode.statuses.at(-1), "personal@example.com · one-to-one");

  for (const statusOverride of [{ omitUiStatus: true }, { throwOnUiStatus: true }]) {
    const hSafeStatus = createHookHarness(
      { targetAccount: "default", proxyPort: 43118 },
      {
        ...statusOverride,
        processRun: async () => ({
          exitCode: 0,
          stdout: JSON.stringify({ ok: true, caTrusted: true, artifactMode: "all-to-all" }),
          stderr: "",
        }),
      },
    );
    await hSafeStatus.handlers.get("session.start")(hSafeStatus.$, {}, async () => ({}));
    assert.equal(hSafeStatus.envMap.get("HTTPS_PROXY"), "http://127.0.0.1:43118");
  }

  // 3. Fail closed: non-zero exit, ok:false, or thrown startup error must NOT set proxy vars and sets inactive status
  for (const processRun of [
    async () => ({ exitCode: 1, stdout: "", stderr: "port squatter" }),
    async () => ({ exitCode: 0, stdout: JSON.stringify({ ok: false }), stderr: "" }),
    async () => {
      throw new Error("daemon start crashed");
    },
  ]) {
    const hFail = createHookHarness({ targetAccount: "default", proxyPort: 43118 }, { processRun });
    await hFail.handlers.get("session.start")(hFail.$, {}, async () => ({}));
    assert.equal(hFail.envMap.get("HTTPS_PROXY"), undefined);
    assert.equal(hFail.envMap.get("HTTP_PROXY"), undefined);
    assert.equal(hFail.envMap.get("NODE_USE_ENV_PROXY"), undefined);
    assert.equal(hFail.toasts.length, 1);
    assert.equal(hFail.statuses.at(-1), "inactive (/personal-pin status)");
  }

  // 4. Invalid userConfig (targetAccount, proxyPort bounds, targetEmail control chars) blocks start & commands
  for (const badOpts of [
    { targetAccount: "../evil" },
    { proxyPort: 0 },
    { proxyPort: 65536 },
    { targetEmail: "bad\nemail@example.com" },
    { targetEmail: "second\x1b@example.com" },
    { artifactMode: "bogus" },
  ]) {
    const hBad = createHookHarness(badOpts);
    await hBad.handlers.get("session.start")(hBad.$, {}, async () => ({}));
    assert.equal(hBad.runCalls.length, 0);
    assert.equal(hBad.envMap.get("HTTPS_PROXY"), undefined);
    assert.equal(hBad.statuses.at(-1), "inactive (/personal-pin status)");
    const cmdOut = await hBad.handlers.get("command.run")(hBad.$, { args: "status" });
    assert.match(cmdOut.text, /Invalid plugin configuration/);
  }
});

test("hooks/register.ts blocks /personal-pin flag injection/unknown commands, handles node ENOENT fallback safely (consecutive control chars), and handles prompt.submit rc + .catch", async () => {
  // 1. /personal-pin security: reject '-' flags, extra args, unknown subcommands, invalid mode
  const hCmd = createHookHarness({ targetAccount: "work", targetEmail: "work@example.com", proxyPort: 44118 });
  for (const args of [
    "todas-pra-uma --account evil",
    "-h",
    "--port 1",
    "help extra",
    "rc extra",
    "mode one-to-one extra",
    "all-to-one extra",
    "status extra",
    "bogus",
    "mode unknown",
  ]) {
    const res = await hCmd.handlers.get("command.run")(hCmd.$, { args });
    assert.equal(hCmd.runCalls.length, 0, `Expected no daemon run for args=${JSON.stringify(args)}`);
    assert.ok(res.text.length > 0);
    assert.match(res.text, /^\[personal-pin\]/);
  }

  // Valid mode alias canonicalizes and passes --port; live $.ui.status badge updates when proxyActive is true
  await hCmd.handlers.get("command.run")(hCmd.$, { args: "mode todas_pra_todas" });
  assert.deepEqual(hCmd.runCalls.at(-1), [
    "node",
    "/plugin-root/bin/pin-daemon.mjs",
    "mode",
    "all-to-all",
    "--port",
    "44118",
  ]);
  assert.equal(hCmd.statuses.length, 0);

  let liveModeFail = false;
  const hLiveModes = createHookHarness(
    { targetAccount: "work", targetEmail: "work@example.com", proxyPort: 44118 },
    {
      processRun: async (argv) => {
        if (liveModeFail) return { exitCode: 1, stdout: "", stderr: "daemon unreachable" };
        if (argv.includes("ensure")) {
          return {
            exitCode: 0,
            stdout: JSON.stringify({ ok: true, caTrusted: true, artifactMode: "all-to-one" }),
            stderr: "",
          };
        }
        return { exitCode: 0, stdout: "ok", stderr: "" };
      },
    },
  );
  await hLiveModes.handlers.get("session.start")(hLiveModes.$, {}, async () => ({}));
  assert.equal(hLiveModes.statuses.at(-1), "work@example.com · all-to-one");

  await hLiveModes.handlers.get("command.run")(hLiveModes.$, { args: "all-to-all" });
  assert.equal(hLiveModes.statuses.at(-1), "work@example.com · all-to-all");

  await hLiveModes.handlers.get("command.run")(hLiveModes.$, { args: "mode strict" });
  assert.equal(hLiveModes.statuses.at(-1), "work@example.com · one-to-one");

  await hLiveModes.handlers.get("command.run")(hLiveModes.$, { args: "off" });
  assert.equal(hLiveModes.statuses.at(-1), "work@example.com · off (rc pinned)");

  const statusCountBeforeNoOp = hLiveModes.statuses.length;
  await hLiveModes.handlers.get("command.run")(hLiveModes.$, { args: "mode" });
  assert.equal(hLiveModes.statuses.length, statusCountBeforeNoOp);

  liveModeFail = true;
  await hLiveModes.handlers.get("command.run")(hLiveModes.$, { args: "all-to-one" });
  assert.equal(hLiveModes.statuses.length, statusCountBeforeNoOp);

  // When pinRemoteControl is false, off mode displays concise "off"
  const hNoRcOff = createHookHarness(
    { targetAccount: "work", targetEmail: "work@example.com", pinRemoteControl: false },
    {
      processRun: async () => ({
        exitCode: 0,
        stdout: JSON.stringify({ ok: true, caTrusted: true, artifactMode: "all-to-one" }),
        stderr: "",
      }),
    },
  );
  await hNoRcOff.handlers.get("session.start")(hNoRcOff.$, {}, async () => ({}));
  await hNoRcOff.handlers.get("command.run")(hNoRcOff.$, { args: "off" });
  assert.equal(hNoRcOff.statuses.at(-1), "off");

  // When proxyActive is false (untrusted CA), mode switching does NOT overwrite "setup needed"
  let caTrustedAfterSetup = false;
  const hSetupPreserve = createHookHarness(
    { targetAccount: "work", targetEmail: "work@example.com", proxyPort: 44118 },
    {
      processRun: async (argv) => {
        if (argv.includes("ensure") || argv.includes("restart")) {
          return {
            exitCode: 0,
            stdout: JSON.stringify({
              ok: true,
              caCertPath: "/state/ca.pem",
              caTrusted: caTrustedAfterSetup,
            }),
            stderr: "",
          };
        }
        return { exitCode: 0, stdout: "[personal-pin] Artifact mode saved: all-to-all", stderr: "" };
      },
    },
  );
  await hSetupPreserve.handlers.get("session.start")(hSetupPreserve.$, {}, async () => ({}));
  assert.equal(hSetupPreserve.statuses.at(-1), "setup needed (/personal-pin setup)");
  const statusesAfterUntrusted = hSetupPreserve.statuses.length;
  await hSetupPreserve.handlers.get("command.run")(hSetupPreserve.$, { args: "all-to-all" });
  assert.equal(hSetupPreserve.statuses.length, statusesAfterUntrusted);
  assert.equal(hSetupPreserve.statuses.at(-1), "setup needed (/personal-pin setup)");

  // Once CA is trusted, /personal-pin restart activates the proxy and keeps the updated activeMode
  caTrustedAfterSetup = true;
  await hSetupPreserve.handlers.get("command.run")(hSetupPreserve.$, { args: "restart" });
  assert.equal(hSetupPreserve.statuses.at(-1), "work@example.com · all-to-all");

  // /personal-pin restart checks trust via `restart --json` before mutating session proxy env vars
  const hRestartTrusted = createHookHarness(
    { targetAccount: "work", targetEmail: "work@example.com", proxyPort: 44118 },
    {
      processRun: async () => ({
        exitCode: 0,
        stdout: JSON.stringify({ ok: true, caCertPath: "/state/ca.pem", caTrusted: true, artifactMode: "one-to-one" }),
        stderr: "",
      }),
    },
  );
  const restartTrustedOut = await hRestartTrusted.handlers.get("command.run")(hRestartTrusted.$, { args: "restart" });
  assert.ok(hRestartTrusted.runCalls.at(-1).includes("restart"));
  assert.ok(hRestartTrusted.runCalls.at(-1).includes("--json"));
  assert.equal(hRestartTrusted.envMap.get("HTTPS_PROXY"), "http://127.0.0.1:44118");
  assert.equal(hRestartTrusted.envMap.get("HTTP_PROXY"), "http://127.0.0.1:44118");
  assert.equal(hRestartTrusted.envMap.get("NODE_USE_ENV_PROXY"), "1");
  assert.equal(hRestartTrusted.envMap.get("NODE_EXTRA_CA_CERTS"), "/state/ca.pem");
  assert.equal(
    restartTrustedOut.text,
    "[personal-pin] Daemon restarted and active on http://127.0.0.1:44118 (work (work@example.com)).",
  );
  assert.equal(hRestartTrusted.statuses.at(-1), "work@example.com · one-to-one");

  const hRestartUntrusted = createHookHarness(
    { targetAccount: "work", targetEmail: "work@example.com", proxyPort: 44118 },
    {
      processRun: async () => ({
        exitCode: 0,
        stdout: JSON.stringify({
          ok: true,
          caCertPath: "/state/ca.pem",
          caTrusted: false,
          caTrustedInEnv: false,
          caTrustedInOs: false,
        }),
        stderr: "",
      }),
    },
  );
  const restartUntrustedOut = await hRestartUntrusted.handlers.get("command.run")(hRestartUntrusted.$, {
    args: "restart",
  });
  assert.equal(hRestartUntrusted.envMap.get("HTTPS_PROXY"), undefined);
  assert.equal(hRestartUntrusted.envMap.get("HTTP_PROXY"), undefined);
  assert.equal(hRestartUntrusted.envMap.get("NODE_USE_ENV_PROXY"), undefined);
  assert.equal(hRestartUntrusted.envMap.get("NODE_EXTRA_CA_CERTS"), undefined);
  assert.equal(
    restartUntrustedOut.text,
    "[personal-pin] Daemon restarted on http://127.0.0.1:44118, but local CA is not trusted yet; proxy skipped for this session to avoid TLS errors. Run in your terminal: node '/plugin-root/bin/pin-daemon.mjs' setup --shell (or /personal-pin setup), then restart Claude Code.",
  );
  assert.equal(hRestartUntrusted.statuses.at(-1), "setup needed (/personal-pin setup)");

  for (const failProcessRun of [
    async () => ({ exitCode: 0, stdout: JSON.stringify({ ok: false }), stderr: "" }),
    async () => ({ exitCode: 1, stdout: "", stderr: "restart failed" }),
    async () => {
      throw new Error("restart crashed");
    },
  ]) {
    const hRestartFail = createHookHarness(
      { targetAccount: "work", proxyPort: 44118 },
      { processRun: failProcessRun },
    );
    const restartFailOut = await hRestartFail.handlers.get("command.run")(hRestartFail.$, { args: "restart" });
    assert.equal(hRestartFail.envMap.get("HTTPS_PROXY"), undefined);
    assert.match(restartFailOut.text, /Local proxy health check failed|Failed to run|restart failed/);
    assert.equal(hRestartFail.statuses.at(-1), "inactive (/personal-pin status)");
  }

  // Failing restart flips proxyActive back to false so subsequent mode changes do not overwrite inactive status
  let failRestartNow = false;
  const hRestartDrop = createHookHarness(
    { targetAccount: "work", targetEmail: "work@example.com", proxyPort: 44118 },
    {
      processRun: async (argv) => {
        if (argv.includes("restart") && failRestartNow) {
          return { exitCode: 1, stdout: "", stderr: "port squatter" };
        }
        return {
          exitCode: 0,
          stdout: JSON.stringify({ ok: true, caTrusted: true, artifactMode: "all-to-one" }),
          stderr: "",
        };
      },
    },
  );
  await hRestartDrop.handlers.get("session.start")(hRestartDrop.$, {}, async () => ({}));
  assert.equal(hRestartDrop.statuses.at(-1), "work@example.com · all-to-one");
  failRestartNow = true;
  await hRestartDrop.handlers.get("command.run")(hRestartDrop.$, { args: "restart" });
  assert.equal(hRestartDrop.statuses.at(-1), "inactive (/personal-pin status)");
  const countAtInactive = hRestartDrop.statuses.length;
  await hRestartDrop.handlers.get("command.run")(hRestartDrop.$, { args: "all-to-all" });
  assert.equal(hRestartDrop.statuses.length, countAtInactive);
  assert.equal(hRestartDrop.statuses.at(-1), "inactive (/personal-pin status)");

  // /personal-pin setup invokes `pin-daemon.mjs setup --print` (non-mutating) and rejects extra args
  const hSetupCmd = createHookHarness(
    { targetAccount: "work", proxyPort: 44118 },
    {
      processRun: async () => ({
        exitCode: 0,
        stdout: "[personal-pin] Setup Check\n  personal-pin setup --shell\n",
        stderr: "",
      }),
    },
  );
  await hSetupCmd.handlers.get("session.start")(hSetupCmd.$, {}, async () => ({}));
  assert.match(hSetupCmd.registeredCommands[0]?.argumentHint || "", /\bsetup\b/);
  const setupCmdOut = await hSetupCmd.handlers.get("command.run")(hSetupCmd.$, { args: "setup" });
  assert.deepEqual(hSetupCmd.runCalls.at(-1), [
    "node",
    "/plugin-root/bin/pin-daemon.mjs",
    "setup",
    "--print",
  ]);
  assert.match(setupCmdOut.text, /personal-pin setup --shell/);

  const setupExtraRunsBefore = hSetupCmd.runCalls.length;
  const setupExtraOut = await hSetupCmd.handlers.get("command.run")(hSetupCmd.$, { args: "setup --shell" });
  assert.equal(hSetupCmd.runCalls.length, setupExtraRunsBefore);
  assert.match(setupExtraOut.text, /not allowed/);
  const setupPosExtraOut = await hSetupCmd.handlers.get("command.run")(hSetupCmd.$, { args: "setup extra" });
  assert.equal(hSetupCmd.runCalls.length, setupExtraRunsBefore);
  assert.match(setupPosExtraOut.text, /Unexpected extra arguments after "setup"/);
  const helpCmdOut = await hSetupCmd.handlers.get("command.run")(hSetupCmd.$, { args: "help" });
  assert.match(helpCmdOut.text, /\bsetup\b/);

  // 2. node ENOENT fallback skips consecutive control-char PERSONAL_PIN_NODE & NVM_BIN (regression for /g lastIndex bug)
  const hFallback = createHookHarness(
    { targetAccount: "default", proxyPort: 43118 },
    {
      env: {
        PERSONAL_PIN_NODE: "\n/bad/pin-node",
        NVM_BIN: "\r/bad/nvm-bin",
        HOME: "/mock-home/testuser",
      },
      fsList: async (dir) =>
        dir === "/mock-home/testuser/.nvm/versions/node"
          ? [
              { name: "v20.10.0", kind: "dir" },
              { name: "v22.22.2", kind: "dir" },
            ]
          : [],
      fsExists: async (p) => p === "/mock-home/testuser/.nvm/versions/node/v22.22.2/bin/node",
      processRun: async (argv) => {
        if (argv[0] === "node") throw new Error("spawn node ENOENT");
        return { exitCode: 0, stdout: JSON.stringify({ ok: true, caTrusted: true }), stderr: "" };
      },
    },
  );
  await hFallback.handlers.get("session.start")(hFallback.$, {}, async () => ({}));
  assert.equal(hFallback.runCalls[0][0], "node");
  assert.equal(hFallback.runCalls[1][0], "/mock-home/testuser/.nvm/versions/node/v22.22.2/bin/node");
  assert.equal(hFallback.envMap.get("HTTPS_PROXY"), "http://127.0.0.1:43118");

  // 3. prompt.submit 'rc' drop + remote-control rejection safety + .catch recovery
  const hPrompt = createHookHarness(
    { targetAccount: "work", targetEmail: "work@example.com" },
    { commandRun: async () => Promise.reject(new Error("rc failed")) },
  );
  const rcPrompt = await hPrompt.handlers.get("prompt.submit")(
    hPrompt.$,
    { text: "  RC  " },
    async () => ({ forward: true }),
  );
  assert.match(rcPrompt.drop, /Remote Control \(\/rc\) triggered/);
  await new Promise((r) => setTimeout(r, 10));
  assert.ok(hPrompt.toasts.some((t) => t.msg.includes("Failed to start Remote Control")));

  let passedThrough = false;
  await hPrompt.handlers.get("prompt.submit")(hPrompt.$, { text: "hello" }, async () => {
    passedThrough = true;
    return {};
  });
  assert.equal(passedThrough, true);

  // .catch handler logs error and continues via next(event) without throwing even if ui.log fails
  const hCatch = createHookHarness({}, { throwOnUiLog: true });
  let catchNextCalled = false;
  await hCatch.catchHandlers.get("prompt.submit")(
    hCatch.$,
    { text: "x" },
    Object.assign(
      async () => {
        catchNextCalled = true;
        return {};
      },
      { error: { kind: "timeout", message: "hook\ntimed out" } },
    ),
  );
  assert.equal(catchNextCalled, true);
});

test("parseArgs validates setup flags (--shell, --system, --print, --rc, --yes/-y, --json) and rejects invalid combinations", () => {
  const shellCfg = parseArgs(["node", "pin-daemon.mjs", "setup", "--shell", "--rc", "~/.zshrc", "--yes", "--json"]);
  assert.equal(shellCfg.cmd, "setup");
  assert.equal(shellCfg.setupMode, "shell");
  assert.equal(shellCfg.setupRc, "~/.zshrc");
  assert.equal(shellCfg.setupYes, true);
  assert.equal(shellCfg.json, true);

  const sysCfg = parseArgs(["node", "pin-daemon.mjs", "setup", "--system", "-y"]);
  assert.equal(sysCfg.cmd, "setup");
  assert.equal(sysCfg.setupMode, "system");
  assert.equal(sysCfg.setupYes, true);

  const printCfg = parseArgs(["node", "pin-daemon.mjs", "setup", "--print"]);
  assert.equal(printCfg.cmd, "setup");
  assert.equal(printCfg.setupMode, "print");

  assert.throws(() => parseArgs(["node", "pin-daemon.mjs", "setup", "--shell", "--system"]), /mutually exclusive/);
  assert.throws(() => parseArgs(["node", "pin-daemon.mjs", "setup", "--shell", "--print"]), /mutually exclusive/);
  assert.throws(() => parseArgs(["node", "pin-daemon.mjs", "setup", "--system", "--print"]), /mutually exclusive/);
  assert.throws(() => parseArgs(["node", "pin-daemon.mjs", "setup", "--rc"]), /Missing value for --rc/);
  assert.throws(() => parseArgs(["node", "pin-daemon.mjs", "setup", "--rc", ""]), /Invalid --rc path/);
  assert.throws(() => parseArgs(["node", "pin-daemon.mjs", "setup", "--rc", "   "]), /Invalid --rc path/);
  assert.throws(() => parseArgs(["node", "pin-daemon.mjs", "setup", "--rc", "--yes"]), /Invalid --rc path/);
  assert.throws(() => parseArgs(["node", "pin-daemon.mjs", "status", "--shell"]), /only valid with "setup"/);
  assert.throws(() => parseArgs(["node", "pin-daemon.mjs", "setup", "extra"]), /Unexpected positional argument/);
});

test("setup CLI --print, --json, and --shell --rc (idempotency, symlink rejection, outside-$HOME rejection)", (t) => {
  const tmpRoot = mkdtempSync(join(tmpdir(), "personal-pin-setup-cli-"));
  t.after(() => rmSync(tmpRoot, { recursive: true, force: true }));

  const tmpHome = join(tmpRoot, "home");
  const outsideDir = join(tmpRoot, "outside");
  const xdgState = join(tmpRoot, "xdg-state");
  mkdirSync(tmpHome, { recursive: true });
  mkdirSync(outsideDir, { recursive: true });

  const daemonScript = join(dirname(fileURLToPath(import.meta.url)), "..", "bin", "pin-daemon.mjs");
  const pathWithoutPersonalPin = (process.env.PATH || "/usr/bin:/bin")
    .split(":")
    .filter((dir) => dir && !existsSync(join(dir, "personal-pin")))
    .join(":");
  const baseEnv = {
    ...process.env,
    HOME: tmpHome,
    XDG_STATE_HOME: xdgState,
    SHELL: "/bin/bash",
    PATH: pathWithoutPersonalPin,
  };
  delete baseEnv.PERSONAL_PIN_STATE_DIR;
  delete baseEnv.PERSONAL_PIN_UPSTREAM_CA_CERT;
  delete baseEnv.PERSONAL_PIN_UPSTREAM_CA_KEY;
  delete baseEnv.NODE_EXTRA_CA_CERTS;
  delete baseEnv.SSL_CERT_FILE;

  const expectedCaPath = join(xdgState, "personal-pin", "certs", "ca.pem");
  const expectedExport = `export NODE_EXTRA_CA_CERTS="${expectedCaPath}" # personal-pin`;
  const expectedShellCmd = `node ${shellQuote(daemonScript)} setup --shell`;
  const expectedSystemCmd = `node ${shellQuote(daemonScript)} setup --system`;

  // 1. Non-TTY default `setup` behaves like `--print` (non-mutating) and uses `node '<scriptPath>'` when personal-pin is not on PATH
  const defaultNonTtyRes = spawnSync(process.execPath, [daemonScript, "setup"], { encoding: "utf8", env: baseEnv });
  assert.equal(defaultNonTtyRes.status, 0);
  assert.match(defaultNonTtyRes.stdout, /Setup Check/);
  assert.ok(defaultNonTtyRes.stdout.includes(`  ${expectedShellCmd}\n`));
  assert.ok(defaultNonTtyRes.stdout.includes(`  ${expectedSystemCmd}\n`));
  assert.equal(defaultNonTtyRes.stdout.includes("  personal-pin setup --shell"), false);
  assert.equal(existsSync(join(tmpHome, ".bashrc")), false);

  // 2. Explicit `setup --print` outputs exact CA path and copy-pasteable commands (both without and with `personal-pin` on PATH)
  const printRes = spawnSync(process.execPath, [daemonScript, "setup", "--print"], { encoding: "utf8", env: baseEnv });
  assert.equal(printRes.status, 0);
  assert.ok(printRes.stdout.includes(expectedCaPath));
  assert.ok(printRes.stdout.includes(expectedExport));
  assert.ok(printRes.stdout.includes(expectedShellCmd));
  assert.ok(printRes.stdout.includes(expectedSystemCmd));

  const mockBinDir = join(tmpRoot, "bin");
  mkdirSync(mockBinDir, { recursive: true });
  const mockBinPath = join(mockBinDir, "personal-pin");
  writeFileSync(mockBinPath, "#!/bin/sh\nexit 0\n", "utf8");
  chmodSync(mockBinPath, 0o755);
  const printWithBinRes = spawnSync(process.execPath, [daemonScript, "setup", "--print"], {
    encoding: "utf8",
    env: { ...baseEnv, PATH: `${mockBinDir}:${pathWithoutPersonalPin}` },
  });
  assert.equal(printWithBinRes.status, 0);
  assert.ok(printWithBinRes.stdout.includes("  personal-pin setup --shell\n"));
  assert.ok(printWithBinRes.stdout.includes("  personal-pin setup --system\n"));

  // 3. `setup --json` reports full structured metadata before and after NODE_EXTRA_CA_CERTS is set
  const jsonUntrustedRes = spawnSync(process.execPath, [daemonScript, "setup", "--json"], {
    encoding: "utf8",
    env: baseEnv,
  });
  assert.equal(jsonUntrustedRes.status, 0);
  const jsonUntrusted = JSON.parse(jsonUntrustedRes.stdout);
  assert.equal(jsonUntrusted.ok, true);
  assert.equal(jsonUntrusted.supported, true);
  assert.equal(jsonUntrusted.platform, process.platform);
  assert.equal(jsonUntrusted.nodeSupported, true);
  assert.equal(jsonUntrusted.opensslAvailable, true);
  assert.equal(jsonUntrusted.caCertPath, expectedCaPath);
  assert.equal(jsonUntrusted.caSource, "standalone");
  assert.equal(jsonUntrusted.caTrusted, false);
  assert.equal(jsonUntrusted.caTrustedInEnv, false);
  assert.equal(jsonUntrusted.caTrustedInOs, false);
  assert.equal(jsonUntrusted.action, "print");
  assert.ok(Array.isArray(jsonUntrusted.nextSteps) && jsonUntrusted.nextSteps.length >= 3);

  const jsonTrustedRes = spawnSync(process.execPath, [daemonScript, "setup", "--json"], {
    encoding: "utf8",
    env: { ...baseEnv, NODE_EXTRA_CA_CERTS: expectedCaPath },
  });
  assert.equal(jsonTrustedRes.status, 0);
  const jsonTrusted = JSON.parse(jsonTrustedRes.stdout);
  assert.equal(jsonTrusted.caTrusted, true);
  assert.equal(jsonTrusted.caTrustedInEnv, true);

  // 4. `setup --shell --rc <tmpRc>` creates file once, updates idempotently on second run, and preserves content
  const rcFile = join(tmpHome, ".custom-bashrc");
  writeFileSync(rcFile, 'export PATH="$HOME/.local/bin:$PATH"\n', "utf8");

  const firstShellRes = spawnSync(
    process.execPath,
    [daemonScript, "setup", "--shell", "--rc", rcFile],
    { encoding: "utf8", env: baseEnv },
  );
  assert.equal(firstShellRes.status, 0);
  assert.match(firstShellRes.stdout, /Restart Claude Code/);
  const contentAfterFirst = readFileSync(rcFile, "utf8");
  assert.match(contentAfterFirst, /^export PATH=/m);
  assert.equal(contentAfterFirst.split("# personal-pin").length - 1, 1);
  assert.ok(contentAfterFirst.includes(expectedExport));

  const secondShellRes = spawnSync(
    process.execPath,
    [daemonScript, "setup", "--shell", "--rc", rcFile, "--json"],
    { encoding: "utf8", env: baseEnv },
  );
  assert.equal(secondShellRes.status, 0);
  const secondJson = JSON.parse(secondShellRes.stdout);
  assert.equal(secondJson.ok, true);
  assert.equal(secondJson.action, "shell-unchanged");
  assert.equal(readFileSync(rcFile, "utf8"), contentAfterFirst);

  // Also check updating an older `# personal-pin` entry in place without duplicating
  writeFileSync(rcFile, 'export NODE_EXTRA_CA_CERTS="/old/ca.pem" # personal-pin\n', "utf8");
  const updatedShellRes = spawnSync(
    process.execPath,
    [daemonScript, "setup", "--shell", "--rc", rcFile, "--json"],
    { encoding: "utf8", env: baseEnv },
  );
  assert.equal(updatedShellRes.status, 0);
  assert.equal(JSON.parse(updatedShellRes.stdout).action, "shell");
  assert.equal(readFileSync(rcFile, "utf8"), `${expectedExport}\n`);

  // 5. Reject symlink rc file and symlink parent directory
  const symlinkTarget = join(tmpHome, "real-target.rc");
  writeFileSync(symlinkTarget, "# untouched\n", "utf8");
  const symlinkRc = join(tmpHome, ".symlink.rc");
  symlinkSync(symlinkTarget, symlinkRc);
  const symRes = spawnSync(process.execPath, [daemonScript, "setup", "--shell", "--rc", symlinkRc], {
    encoding: "utf8",
    env: baseEnv,
  });
  assert.equal(symRes.status, 1);
  assert.match(symRes.stderr, /symlink/i);
  assert.equal(readFileSync(symlinkTarget, "utf8"), "# untouched\n");

  const symlinkDir = join(tmpHome, "linkdir");
  symlinkSync(outsideDir, symlinkDir);
  const symDirRes = spawnSync(
    process.execPath,
    [daemonScript, "setup", "--shell", "--rc", join(symlinkDir, ".bashrc")],
    { encoding: "utf8", env: baseEnv },
  );
  assert.equal(symDirRes.status, 1);
  assert.match(symDirRes.stderr, /symlink/i);

  // 6. Reject `--rc` outside `$HOME` (both direct path and traversal)
  const outsideRc = join(outsideDir, ".bashrc");
  const outsideRes = spawnSync(
    process.execPath,
    [daemonScript, "setup", "--shell", "--rc", outsideRc, "--json"],
    { encoding: "utf8", env: baseEnv },
  );
  assert.equal(outsideRes.status, 1);
  const outsideJson = JSON.parse(outsideRes.stdout);
  assert.equal(outsideJson.ok, false);
  assert.match(outsideJson.error, /outside HOME/);
  assert.equal(existsSync(outsideRc), false);

  const traversalRes = spawnSync(
    process.execPath,
    [daemonScript, "setup", "--shell", "--rc", join(tmpHome, "..", "outside", ".bashrc")],
    { encoding: "utf8", env: baseEnv },
  );
  assert.equal(traversalRes.status, 1);
  assert.match(traversalRes.stderr, /outside HOME/);
});

test("setup handles win32 unsupported platform, outdated Node, missing openssl, system mode, and interactive TTY via DI", async (t) => {
  const tmpDir = mkdtempSync(join(tmpdir(), "personal-pin-setup-di-"));
  t.after(() => rmSync(tmpDir, { recursive: true, force: true }));

  const tmpHome = join(tmpDir, "home");
  const stateDir = join(tmpDir, "state");
  mkdirSync(tmpHome, { recursive: true });
  const env = { HOME: tmpHome, SHELL: "/bin/zsh", PATH: process.env.PATH || "/usr/bin:/bin" };

  // 1. win32 non-JSON fails cleanly with actionable English message
  let out = "";
  let err = "";
  const winText = await runSetup(
    { setupMode: "print", json: false },
    {
      platform: "win32",
      env,
      stateDir,
      writeOut: (s) => {
        out += s;
      },
      writeErr: (s) => {
        err += s;
      },
    },
  );
  assert.equal(winText.exitCode, 1);
  assert.equal(winText.result.ok, false);
  assert.equal(winText.result.supported, false);
  assert.equal(out, "");
  assert.match(err, /Unsupported platform "win32"/);
  assert.match(err, /Linux and macOS/);

  // 2. win32 --json reports { ok: false, supported: false, ... }
  out = "";
  err = "";
  const winJsonRes = await runSetup(
    { setupMode: "", json: true },
    {
      platform: "win32",
      env,
      stateDir,
      writeOut: (s) => {
        out += s;
      },
      writeErr: (s) => {
        err += s;
      },
    },
  );
  assert.equal(winJsonRes.exitCode, 1);
  assert.equal(err, "");
  const winParsed = JSON.parse(out);
  assert.equal(winParsed.ok, false);
  assert.equal(winParsed.supported, false);
  assert.equal(winParsed.platform, "win32");
  assert.equal(winParsed.action, "unsupported");
  assert.equal(winParsed.caCertPath, null);

  // 3. Outdated Node.js and missing openssl fail cleanly
  out = "";
  err = "";
  const oldNode = await runSetup(
    { setupMode: "print", json: true },
    {
      platform: "linux",
      nodeVersion: "22.20.9",
      env,
      stateDir,
      writeOut: (s) => {
        out += s;
      },
      writeErr: (s) => {
        err += s;
      },
    },
  );
  assert.equal(oldNode.exitCode, 1);
  assert.equal(JSON.parse(out).nodeSupported, false);
  assert.match(JSON.parse(out).error, /Node\.js >= 22\.21\.0/);

  out = "";
  err = "";
  const noOpenssl = await runSetup(
    { setupMode: "print", json: true },
    {
      platform: "linux",
      env,
      stateDir,
      spawnFn: () => ({ error: new Error("spawn openssl ENOENT"), status: null, stdout: "", stderr: "" }),
      writeOut: (s) => {
        out += s;
      },
      writeErr: (s) => {
        err += s;
      },
    },
  );
  assert.equal(noOpenssl.exitCode, 1);
  assert.equal(JSON.parse(out).opensslAvailable, false);
  assert.match(JSON.parse(out).error, /openssl/i);

  // 4. macOS default rc resolves to ~/.zshrc, and --system --yes runs `security add-trusted-cert` without sudo
  assert.equal(resolveShellRcPath("", { HOME: tmpHome, SHELL: "/bin/bash" }, "darwin", { validateForWrite: false }), join(tmpHome, ".bashrc"));
  writeFileSync(join(tmpHome, ".zshrc"), "# existing\n", "utf8");
  assert.equal(resolveShellRcPath("", { HOME: tmpHome, SHELL: "/bin/bash" }, "darwin", { validateForWrite: false }), join(tmpHome, ".zshrc"));

  const darwinCalls = [];
  let darwinTrusted = false;
  out = "";
  const darwinSys = await runSetup(
    { setupMode: "system", setupYes: true, json: true },
    {
      platform: "darwin",
      env,
      stateDir,
      spawnFn: (bin, args) => {
        darwinCalls.push([bin, ...args]);
        if (bin === "openssl") return { status: 0, stdout: "OpenSSL 3.0.0\n", stderr: "" };
        if (bin === "security" && args[0] === "verify-cert") {
          return { status: darwinTrusted ? 0 : 1, stdout: "", stderr: "" };
        }
        if (bin === "security" && args[0] === "add-trusted-cert") {
          darwinTrusted = true;
          return { status: 0, stdout: "", stderr: "" };
        }
        return { status: 1, stdout: "", stderr: "" };
      },
      writeOut: (s) => {
        out += s;
      },
      writeErr: () => {},
    },
  );
  assert.equal(darwinSys.exitCode, 0);
  assert.equal(darwinSys.result.action, "system");
  assert.equal(darwinSys.result.caTrustedInOs, true);
  assert.equal(darwinSys.result.caTrusted, true);
  assert.ok(
    darwinCalls.some(
      (c) =>
        c[0] === "security" &&
        c[1] === "add-trusted-cert" &&
        c.includes("trustRoot") &&
        c.includes(join(tmpHome, "Library", "Keychains", "login.keychain-db")),
    ),
  );

  // 5. Linux --system as non-root (even with --yes) never invokes sudo; prints exact commands
  const linuxCalls = [];
  out = "";
  const linuxSysNonRoot = await runSetup(
    { setupMode: "system", setupYes: true, json: true },
    {
      platform: "linux",
      uid: 1000,
      env,
      stateDir,
      anchorPaths: [],
      existsFn: (p) => p === "/usr/local/share/ca-certificates" || p === "/etc/debian_version",
      commandExistsFn: (bin) => bin === "update-ca-certificates",
      spawnFn: (bin, args) => {
        linuxCalls.push([bin, ...args]);
        if (bin === "openssl") return { status: 0, stdout: "OpenSSL 3.0.0\n", stderr: "" };
        return { status: 1, stdout: "", stderr: "" };
      },
      writeOut: (s) => {
        out += s;
      },
      writeErr: () => {},
    },
  );
  assert.equal(linuxSysNonRoot.exitCode, 0);
  assert.equal(linuxSysNonRoot.result.action, "system-instructions");
  assert.equal(linuxCalls.some((c) => c[0] === "sudo" || c[0] === "update-ca-certificates"), false);
  assert.ok(linuxSysNonRoot.result.nextSteps.some((s) => s.includes("sudo update-ca-certificates")));

  // 6. Interactive TTY menu: choosing 1 updates shell rc; null (Ctrl+C / Ctrl+D) cancels cleanly
  out = "";
  const ttyCancel = await runSetup(
    { json: false },
    {
      platform: "linux",
      env,
      stateDir,
      anchorPaths: [],
      isTTY: true,
      promptFn: async () => null,
      writeOut: (s) => {
        out += s;
      },
      writeErr: () => {},
    },
  );
  assert.equal(ttyCancel.exitCode, 0);
  assert.equal(ttyCancel.result.action, "cancelled");
  assert.match(out, /\[1\] Shell profile/);
  assert.match(out, /\[2\] OS trust store/);
  assert.match(out, /\[3\] Print commands only/);
  assert.match(out, /Cancelled/);

  out = "";
  const ttyShell = await runSetup(
    { json: false },
    {
      platform: "linux",
      env,
      stateDir,
      anchorPaths: [],
      isTTY: true,
      promptFn: async () => "1",
      writeOut: (s) => {
        out += s;
      },
      writeErr: () => {},
    },
  );
  assert.equal(ttyShell.exitCode, 0);
  assert.equal(ttyShell.result.action, "shell");
  assert.match(readFileSync(join(tmpHome, ".zshrc"), "utf8"), /NODE_EXTRA_CA_CERTS=/);
});

test("OS trust detection (Linux anchors + macOS security verify-cert) and health snapshot expose caTrustedInEnv & caTrustedInOs", async (t) => {
  const tmpDir = mkdtempSync(join(tmpdir(), "personal-pin-os-trust-"));
  t.after(() => rmSync(tmpDir, { recursive: true, force: true }));

  const pki = createTestPki(tmpDir);
  const otherDir = join(tmpDir, "other");
  mkdirSync(otherDir, { recursive: true });
  const otherPki = createTestPki(otherDir);

  // 1. Linux anchor comparison (normalized PEM / SHA-256 fingerprint, including CRLF & bundle)
  const missingAnchor = join(tmpDir, "missing.crt");
  const wrongAnchor = join(tmpDir, "wrong.crt");
  const matchingAnchor = join(tmpDir, "personal-pin.crt");
  writeFileSync(wrongAnchor, otherPki.caPem, "utf8");

  assert.equal(
    isCaTrustedInOs(pki.caCertPath, { platform: "linux", anchorPaths: [missingAnchor, wrongAnchor] }),
    false,
  );

  // Match even with CRLF line endings and extra bundled cert
  const crlfBundled = `${otherPki.caPem}\n${pki.caPem.replace(/\n/g, "\r\n")}`;
  writeFileSync(matchingAnchor, crlfBundled, "utf8");
  assert.equal(
    isCaTrustedInOs(pki.caCertPath, { platform: "linux", anchorPaths: [missingAnchor, matchingAnchor] }),
    true,
  );

  // 2. macOS `security verify-cert -c <caCertPath>` with timeout 3000ms
  const verifyCalls = [];
  assert.equal(
    isCaTrustedInOs(pki.caCertPath, {
      platform: "darwin",
      spawnFn: (bin, args, opts) => {
        verifyCalls.push({ bin, args, opts });
        return { status: 0, stdout: "", stderr: "" };
      },
    }),
    true,
  );
  assert.deepEqual(verifyCalls[0]?.args, ["verify-cert", "-c", pki.caCertPath]);
  assert.equal(verifyCalls[0]?.opts?.timeout, 3000);
  assert.equal(
    isCaTrustedInOs(pki.caCertPath, {
      platform: "darwin",
      spawnFn: () => ({ status: 1, stdout: "", stderr: "not trusted" }),
    }),
    false,
  );

  // 3. Health snapshot exposes caTrusted, caTrustedInEnv, and caTrustedInOs
  const server = await createPinServer(
    { account: "default", port: 0, pinArtifacts: true, pinRc: true },
    {
      certDir: join(tmpDir, "certs"),
      caCertPath: pki.caCertPath,
      caKeyPath: pki.caKeyPath,
      credsPath: join(tmpDir, "missing-creds.json"),
      logFile: join(tmpDir, "daemon.log"),
      configFile: null,
      env: {},
      platform: "linux",
      caAnchorPaths: [matchingAnchor],
    },
  );
  t.after(() => server.close());

  const healthRes = await localHttpJson(server.port, "GET", "/__personal_pin_health", null, {}, server.controlToken);
  assert.equal(healthRes.statusCode, 200);
  assert.equal(healthRes.json.caTrustedInEnv, false);
  assert.equal(healthRes.json.caTrustedInOs, true);
  assert.equal(healthRes.json.caTrusted, true);
  assert.equal(isCaTrustedInEnv(pki.caCertPath, { NODE_EXTRA_CA_CERTS: pki.caCertPath }), true);
});

test("performance: 10 sequential streaming POST /v1/messages requests complete without Nagle stalls", async (t) => {
  const tmpDir = mkdtempSync(join(tmpdir(), "personal-pin-nodelay-"));
  t.after(() => rmSync(tmpDir, { recursive: true, force: true }));

  const pki = createTestPki(tmpDir);
  const credsPath = join(tmpDir, ".credentials.json");
  writeCredsAtomic(credsPath, { accessToken: "ptok-1", refreshToken: "rtok-1", expiresAt: Date.now() + 3600_000 });

  const upstreamServer = https.createServer(
    { key: pki.serverKey, cert: pki.serverCert, noDelay: true },
    (req, res) => {
      const chunks = [];
      req.on("data", (c) => chunks.push(c));
      req.on("end", () => {
        if (req.url === "/v1/messages" && req.method === "POST") {
          res.writeHead(200, { "Content-Type": "text/event-stream", "Cache-Control": "no-cache" });
          res.flushHeaders?.();
          res.write('event: message_start\ndata: {"ok":true}\n\n');
          setImmediate(() => {
            res.write('event: content_block_delta\ndata: {"delta":"fast"}\n\n');
            setImmediate(() => res.end("event: message_stop\ndata: {}\n\n"));
          });
          return;
        }
        res.writeHead(404);
        res.end("not_found");
      });
    },
  );
  await new Promise((resolve) => upstreamServer.listen(0, "127.0.0.1", resolve));
  const upstreamPort = upstreamServer.address().port;
  t.after(() => {
    upstreamServer.closeAllConnections?.();
    return new Promise((resolve) => upstreamServer.close(resolve));
  });

  const server = await createPinServer(
    { account: "default", port: 0, artifactMode: "all-to-one", pinRc: true, upstreamDirect: true },
    {
      certDir: join(tmpDir, "certs"),
      caCertPath: pki.caCertPath,
      caKeyPath: pki.caKeyPath,
      upstreamCaCert: pki.caPem,
      credsPath,
      configFile: null,
      logFile: join(tmpDir, "daemon.log"),
      upstreamHostMap: {
        "api.anthropic.com": { host: "127.0.0.1", port: upstreamPort, servername: "api.anthropic.com" },
      },
    },
  );
  t.after(() => server.close());

  const kaAgent = new https.Agent({ keepAlive: true, maxSockets: 1 });
  t.after(() => kaAgent.destroy());
  kaAgent.createConnection = (_opts, cb) => {
    openProxyTlsTunnel(server.port, "api.anthropic.com", pki.caPem).then(
      (tlsSock) => {
        tlsSock.setNoDelay?.(true);
        tlsSock._parent?.setNoDelay?.(true);
        cb(null, tlsSock);
      },
      (err) => cb(err),
    );
  };

  const sessionAuth = ["Bearer", "sess", "stream"].join("-");
  const sendStreamingMsg = (idx) =>
    new Promise((resolve, reject) => {
      const req = https.request(
        {
          hostname: "api.anthropic.com",
          port: 443,
          path: "/v1/messages",
          method: "POST",
          agent: kaAgent,
          headers: {
            Host: "api.anthropic.com",
            "Content-Type": "application/json",
            Accept: "text/event-stream",
            Authorization: sessionAuth,
          },
        },
        (res) => {
          const out = [];
          res.on("data", (c) => out.push(c));
          res.on("end", () =>
            resolve({
              statusCode: res.statusCode,
              body: Buffer.concat(out).toString("utf8"),
            }),
          );
        },
      );
      req.on("error", reject);
      req.write(`{"model":"claude","stream":true,"idx":${idx},`);
      setImmediate(() => req.end('"max_tokens":1}'));
    });

  const startedAt = performance.now();
  for (let i = 0; i < 10; i++) {
    const resp = await sendStreamingMsg(i);
    assert.equal(resp.statusCode, 200);
    assert.match(resp.body, /content_block_delta/);
    assert.match(resp.body, /message_stop/);
  }
  const elapsedMs = performance.now() - startedAt;
  assert.ok(elapsedMs < 250, `Expected 10 sequential streaming requests < 250ms, got ${elapsedMs.toFixed(2)}ms`);
});

test("health snapshot caches CA trust checks within TTL and invalidates on TTL expiry or env/file changes", async (t) => {
  const tmpDir = mkdtempSync(join(tmpdir(), "personal-pin-health-cache-"));
  t.after(() => rmSync(tmpDir, { recursive: true, force: true }));

  const pki = createTestPki(tmpDir);
  const envBundlePath = join(tmpDir, "env-ca-bundle.pem");
  writeFileSync(envBundlePath, "", "utf8");

  const envState = {};
  let osCalls = 0;
  let osTrusted = false;

  const server = await createPinServer(
    { account: "default", port: 0, pinArtifacts: true, pinRc: true },
    {
      certDir: join(tmpDir, "certs"),
      caCertPath: pki.caCertPath,
      caKeyPath: pki.caKeyPath,
      credsPath: join(tmpDir, "missing-creds.json"),
      logFile: join(tmpDir, "daemon.log"),
      configFile: null,
      env: envState,
      caTrustCacheTtlMs: 80,
      isCaTrustedInOsFn: () => {
        osCalls += 1;
        return osTrusted;
      },
    },
  );
  t.after(() => server.close());

  // 1. Multiple rapid health requests within TTL invoke isCaTrustedInOsFn once.
  for (let i = 0; i < 4; i++) {
    const res = await localHttpJson(server.port, "GET", "/__personal_pin_health", null, {}, server.controlToken);
    assert.equal(res.statusCode, 200);
    assert.equal(res.json.caTrustedInEnv, false);
    assert.equal(res.json.caTrustedInOs, false);
    assert.equal(res.json.caTrusted, false);
  }
  assert.equal(osCalls, 1);

  // 2. Changing env.NODE_EXTRA_CA_CERTS invalidates the cache key immediately before TTL expiry.
  envState.NODE_EXTRA_CA_CERTS = envBundlePath;
  const withEmptyBundle = await localHttpJson(server.port, "GET", "/__personal_pin_health", null, {}, server.controlToken);
  assert.equal(withEmptyBundle.statusCode, 200);
  assert.equal(withEmptyBundle.json.caTrustedInEnv, false);
  assert.equal(osCalls, 2);

  // 3. Updating the file referenced by NODE_EXTRA_CA_CERTS changes stat (mtime/size) and invalidates immediately.
  writeFileSync(envBundlePath, pki.caPem, "utf8");
  const withTrustedBundle = await localHttpJson(server.port, "GET", "/__personal_pin_health", null, {}, server.controlToken);
  assert.equal(withTrustedBundle.statusCode, 200);
  assert.equal(withTrustedBundle.json.caTrustedInEnv, true);
  assert.equal(withTrustedBundle.json.caTrusted, true);
  assert.equal(osCalls, 3);

  // 4. Flipping OS trust state remains cached until TTL expires, then re-evaluates.
  osTrusted = true;
  const stillCached = await localHttpJson(server.port, "GET", "/__personal_pin_health", null, {}, server.controlToken);
  assert.equal(stillCached.statusCode, 200);
  assert.equal(stillCached.json.caTrustedInOs, false);
  assert.equal(osCalls, 3);

  await new Promise((r) => setTimeout(r, 110));
  const afterTtl = await localHttpJson(server.port, "GET", "/__personal_pin_health", null, {}, server.controlToken);
  assert.equal(afterTtl.statusCode, 200);
  assert.equal(afterTtl.json.caTrustedInOs, true);
  assert.equal(afterTtl.json.caTrusted, true);
  assert.equal(osCalls, 4);
});

test("resolveSetupCliCommand and formatSetupPrintOutput handle missing PATH bin, quotes, and plugin cache paths", async (t) => {
  const tmpDir = mkdtempSync(join(tmpdir(), "personal-pin-setup-cli-cmd-"));
  t.after(() => rmSync(tmpDir, { recursive: true, force: true }));

  const tmpHome = join(tmpDir, "home");
  const stateDir = join(tmpDir, "state");
  mkdirSync(tmpHome, { recursive: true });

  // 1. Not on PATH + path with spaces & single quote -> shell-quoted `node '...'`
  const quotedScript = "/opt/my 'plugin' dir/bin/pin-daemon.mjs";
  const resolvedNoBin = resolveSetupCliCommand({ scriptPath: quotedScript, hasGlobalBin: false });
  assert.equal(resolvedNoBin.cliCommand, "node '/opt/my '\\''plugin'\\'' dir/bin/pin-daemon.mjs'");

  // 2. Even when personal-pin IS on PATH, plugin cache invocation forces `node '<cacheScript>'`
  const cacheScript = "/home/user/.claude/plugins/cache/personal-pin/personal-pin/0.2.0/bin/pin-daemon.mjs";
  const resolvedCache = resolveSetupCliCommand({ scriptPath: cacheScript, hasGlobalBin: true });
  assert.equal(resolvedCache.invokedViaPluginCache, true);
  assert.equal(resolvedCache.cliCommand, `node '${cacheScript}'`);

  // 3. Global bin on PATH and non-cache script -> uses `personal-pin`
  const resolvedGlobal = resolveSetupCliCommand({
    scriptPath: "/home/user/projects/personal-pin/bin/pin-daemon.mjs",
    hasGlobalBin: true,
  });
  assert.equal(resolvedGlobal.cliCommand, "personal-pin");

  // 4. formatSetupPrintOutput and runSetup honor DI scriptPath / hasGlobalBin
  const formattedCache = formatSetupPrintOutput({
    platform: "linux",
    nodeVersion: "22.22.2",
    opensslVersion: "OpenSSL 3.0.0",
    caCertPath: "/tmp/ca.pem",
    caSource: "standalone",
    caTrusted: false,
    caTrustedInEnv: false,
    caTrustedInOs: false,
    shellRcPath: join(tmpHome, ".bashrc"),
    scriptPath: cacheScript,
    hasGlobalBin: true,
    systemCommands: ["sudo trust anchor /tmp/ca.pem"],
  });
  assert.ok(formattedCache.includes(`  node '${cacheScript}' setup --shell\n`));
  assert.ok(formattedCache.includes(`  node '${cacheScript}' setup --system\n`));
  assert.equal(formattedCache.includes("  personal-pin setup --shell"), false);

  let runOut = "";
  const setupRes = await runSetup(
    { setupMode: "print", json: true },
    {
      platform: "linux",
      env: { HOME: tmpHome, SHELL: "/bin/bash", PATH: "/usr/bin:/bin" },
      stateDir,
      anchorPaths: [],
      hasGlobalBin: false,
      scriptPath: cacheScript,
      writeOut: (s) => {
        runOut += s;
      },
      writeErr: () => {},
    },
  );
  assert.equal(setupRes.exitCode, 0);
  const parsedOut = JSON.parse(runOut);
  assert.equal(parsedOut.nextSteps[0], `node '${cacheScript}' setup --shell`);
  assert.equal(parsedOut.nextSteps[1], `node '${cacheScript}' setup --system`);
});

test("mergeCallerCaTrust and CLI health commands (ensure, restart, status, json) merge caller NODE_EXTRA_CA_CERTS bundle", async (t) => {
  const tmpDir = mkdtempSync(join(tmpdir(), "personal-pin-caller-trust-"));
  t.after(() => rmSync(tmpDir, { recursive: true, force: true }));

  const pki = createTestPki(tmpDir);
  const otherDir = join(tmpDir, "other-ca");
  mkdirSync(otherDir, { recursive: true });
  const otherPki = createTestPki(otherDir);

  // 1. Pure unit tests for mergeCallerCaTrust
  const unitBundle = join(tmpDir, "unit-bundle.pem");
  writeFileSync(unitBundle, `${otherPki.caPem}\n${pki.caPem}`, "utf8");

  const baseHealth = {
    ok: true,
    pid: 42,
    port: 43118,
    caCertPath: pki.caCertPath,
    caSource: "standalone",
    caTrusted: false,
    caTrustedInEnv: false,
    caTrustedInOs: false,
  };
  assert.deepEqual(mergeCallerCaTrust(baseHealth, {}), baseHealth);
  assert.deepEqual(mergeCallerCaTrust(baseHealth, { NODE_EXTRA_CA_CERTS: unitBundle }), {
    ...baseHealth,
    caTrusted: true,
    caTrustedInEnv: true,
    caTrustedInOs: false,
  });
  assert.deepEqual(mergeCallerCaTrust(baseHealth, { SSL_CERT_FILE: pki.caCertPath }), {
    ...baseHealth,
    caTrusted: true,
    caTrustedInEnv: true,
    caTrustedInOs: false,
  });
  const offlineHealth = { ok: false, port: 43118 };
  assert.deepEqual(mergeCallerCaTrust(offlineHealth, { NODE_EXTRA_CA_CERTS: unitBundle }), offlineHealth);

  // 2. End-to-end CLI test: daemon runs without NODE_EXTRA_CA_CERTS, caller passes NODE_EXTRA_CA_CERTS bundle
  const stateDir = join(tmpDir, "state");
  const port = await getFreePort();
  const daemonScript = join(dirname(fileURLToPath(import.meta.url)), "..", "bin", "pin-daemon.mjs");
  const daemonCleanEnv = {
    ...process.env,
    PERSONAL_PIN_STATE_DIR: stateDir,
  };
  delete daemonCleanEnv.XDG_STATE_HOME;
  delete daemonCleanEnv.NODE_EXTRA_CA_CERTS;
  delete daemonCleanEnv.SSL_CERT_FILE;

  let trackedPid = null;
  t.after(async () => {
    const pidFile = join(stateDir, "daemon.pid");
    let pidToKill = trackedPid;
    if (existsSync(pidFile)) {
      const parsed = Number(readFileSync(pidFile, "utf8").trim());
      if (Number.isInteger(parsed) && parsed > 1) pidToKill = parsed;
    }
    if (pidToKill) {
      try {
        process.kill(pidToKill, "SIGTERM");
      } catch {}
      for (let i = 0; i < 30; i += 1) {
        await new Promise((r) => setTimeout(r, 100));
        const probe = await probeDaemonHealth(port, "", 150);
        if (probe.status === "offline") break;
      }
    }
  });

  // Start daemon with clean env (no NODE_EXTRA_CA_CERTS)
  const startRes = spawnSync(
    process.execPath,
    [daemonScript, "ensure", "--json", "--port", String(port)],
    { encoding: "utf8", env: daemonCleanEnv },
  );
  assert.equal(startRes.status, 0, startRes.stderr);
  const startHealth = JSON.parse(startRes.stdout);
  trackedPid = startHealth.pid;
  assert.equal(startHealth.ok, true);
  assert.equal(startHealth.caTrustedInEnv, false);
  assert.equal(startHealth.caTrusted, false);

  // Build caller CA bundle containing an unrelated CA + the daemon's standalone CA
  const callerBundle = join(tmpDir, "caller-ca-bundle.pem");
  writeFileSync(callerBundle, `${otherPki.caPem}\n${readFileSync(startHealth.caCertPath, "utf8")}`, "utf8");
  const callerEnv = { ...daemonCleanEnv, NODE_EXTRA_CA_CERTS: callerBundle };

  // Daemon itself still reports untrusted when queried from a clean caller
  const cleanStatusRes = spawnSync(
    process.execPath,
    [daemonScript, "status", "--json", "--port", String(port)],
    { encoding: "utf8", env: daemonCleanEnv },
  );
  assert.equal(cleanStatusRes.status, 0);
  const cleanStatusJson = JSON.parse(cleanStatusRes.stdout);
  assert.equal(cleanStatusJson.caTrustedInEnv, false);
  assert.equal(cleanStatusJson.caTrusted, false);

  // Caller with NODE_EXTRA_CA_CERTS bundle sees caTrustedInEnv: true & caTrusted: true across ensure, status, json, restart
  for (const args of [
    ["ensure", "--json", "--port", String(port)],
    ["status", "--json", "--port", String(port)],
    ["json", "--port", String(port)],
  ]) {
    const res = spawnSync(process.execPath, [daemonScript, ...args], { encoding: "utf8", env: callerEnv });
    assert.equal(res.status, 0, `${args.join(" ")} stderr: ${res.stderr}`);
    const parsed = JSON.parse(res.stdout);
    assert.equal(parsed.ok, true);
    assert.equal(parsed.pid, trackedPid);
    assert.equal(parsed.caTrustedInEnv, true, `${args.join(" ")} expected caTrustedInEnv=true`);
    assert.equal(parsed.caTrusted, true, `${args.join(" ")} expected caTrusted=true`);
  }

  const statusTextRes = spawnSync(
    process.execPath,
    [daemonScript, "status", "--port", String(port)],
    { encoding: "utf8", env: callerEnv },
  );
  assert.equal(statusTextRes.status, 0);
  assert.match(statusTextRes.stdout, /\(trusted in env\)/);
  assert.equal(/NOT trusted/.test(statusTextRes.stdout), false);

  // Daemon itself was not mutated by caller queries
  const cleanStatusAfterQueries = spawnSync(
    process.execPath,
    [daemonScript, "status", "--json", "--port", String(port)],
    { encoding: "utf8", env: daemonCleanEnv },
  );
  assert.equal(JSON.parse(cleanStatusAfterQueries.stdout).caTrustedInEnv, false);

  // restart --json merges caller env trust as well (even when daemon starts cleanly)
  const restartRes = spawnSync(
    process.execPath,
    [daemonScript, "restart", "--json", "--port", String(port)],
    { encoding: "utf8", env: callerEnv },
  );
  assert.equal(restartRes.status, 0, restartRes.stderr);
  const restartJson = JSON.parse(restartRes.stdout);
  trackedPid = restartJson.pid;
  assert.equal(restartJson.ok, true);
  assert.notEqual(restartJson.pid, startHealth.pid);
  assert.equal(restartJson.caTrustedInEnv, true);
  assert.equal(restartJson.caTrusted, true);
});

test("read-only and block modes: aliases, parseArgs, resolveEffectiveArtifactMode, isFilesApiPath, isAllowedInReadOnlyArtifactRpcBody, and classifyRoute", () => {
  assert.deepEqual(ARTIFACT_MODES, ["all-to-one", "all-to-all", "one-to-one", "read-only", "block", "off"]);

  for (const alias of ["read-only", "readonly", "ro", "so-ver", "somente-leitura", "no-upload", "READ_ONLY", "somente leitura"]) {
    assert.equal(normalizeArtifactMode(alias), "read-only");
  }
  for (const alias of ["block", "blocked", "deny", "none", "bloqueado", "bloquear", "nenhum", "BLOCKED"]) {
    assert.equal(normalizeArtifactMode(alias), "block");
  }

  const roParsed = parseArgs(["node", "pin-daemon.mjs", "serve", "--artifact-mode", "ro"], {});
  assert.equal(roParsed.artifactMode, "read-only");
  assert.equal(roParsed.artifactModeExplicit, true);
  assert.equal(roParsed.pinArtifacts, true);
  assert.equal(roParsed.artifactReadFallback, true);
  assert.equal(resolveEffectiveArtifactMode(roParsed), "read-only");

  const blockParsed = parseArgs(["node", "pin-daemon.mjs", "serve", "--artifact-mode", "block"], {});
  assert.equal(blockParsed.artifactMode, "block");
  assert.equal(blockParsed.artifactModeExplicit, true);
  assert.equal(blockParsed.pinArtifacts, false);
  assert.equal(blockParsed.artifactReadFallback, false);
  assert.equal(resolveEffectiveArtifactMode(blockParsed), "block");

  // pinArtifacts: false MUST NEVER downgrade explicit read-only or block to off
  const roWithPinFalse = parseArgs(
    ["node", "pin-daemon.mjs", "serve", "--pin-artifacts", "0", "--artifact-mode", "read-only"],
    {},
  );
  assert.equal(roWithPinFalse.artifactMode, "read-only");
  assert.equal(roWithPinFalse.pinArtifacts, true);
  assert.equal(roWithPinFalse.artifactReadFallback, true);
  assert.equal(resolveEffectiveArtifactMode(roWithPinFalse), "read-only");

  const blockWithPinFalse = parseArgs(
    ["node", "pin-daemon.mjs", "serve", "--pin-artifacts", "0", "--artifact-mode", "block"],
    {},
  );
  assert.equal(blockWithPinFalse.artifactMode, "block");
  assert.equal(blockWithPinFalse.pinArtifacts, false);
  assert.equal(blockWithPinFalse.artifactReadFallback, false);
  assert.equal(resolveEffectiveArtifactMode(blockWithPinFalse), "block");

  assert.equal(resolveEffectiveArtifactMode({ artifactMode: "read-only", pinArtifacts: false }), "read-only");
  assert.equal(resolveEffectiveArtifactMode({ artifactMode: "block", pinArtifacts: false }), "block");
  assert.equal(
    resolveEffectiveArtifactMode({ artifactMode: "read-only", artifactModeExplicit: false, pinArtifacts: false }),
    "read-only",
  );
  assert.equal(
    resolveEffectiveArtifactMode({ artifactMode: "block", artifactModeExplicit: false, pinArtifacts: false }),
    "block",
  );
  assert.equal(
    resolveEffectiveArtifactMode({ artifactMode: "all-to-one", artifactModeExplicit: false, pinArtifacts: false }),
    "off",
  );

  const shorthandRo = parseArgs(["node", "pin-daemon.mjs", "somente-leitura"], {});
  assert.equal(shorthandRo.cmd, "set-mode");
  assert.equal(shorthandRo.modeArg, "somente-leitura");
  const shorthandBlock = parseArgs(["node", "pin-daemon.mjs", "bloqueado"], {});
  assert.equal(shorthandBlock.cmd, "set-mode");
  assert.equal(shorthandBlock.modeArg, "bloqueado");

  // isFilesApiPath canonical matching
  for (const p of ["/v1/files", "/v1/files/", "/v1/files/file_123", "/v1/files/file_123/content", "/v1/%66iles", "/v1/files?limit=5"]) {
    assert.equal(isFilesApiPath(p), true, `expected isFilesApiPath(${p}) === true`);
  }
  for (const p of ["/v1/files2", "/v1/messages", "/v1/files/../messages", "/v1/files/../../etc/passwd", "/"]) {
    assert.equal(isFilesApiPath(p), false, `expected isFilesApiPath(${p}) === false`);
  }

  // isAllowedInReadOnlyArtifactRpcBody allowlist & fail-closed checks
  for (const method of [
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
  ]) {
    assert.equal(
      isAllowedInReadOnlyArtifactRpcBody(Buffer.from(JSON.stringify({ jsonrpc: "2.0", id: 1, method }))),
      true,
      `expected method ${method} to be allowed in read-only`,
    );
  }
  for (const callParams of [
    { name: "read_artifact", arguments: { id: "a1" } },
    { name: "list_artifacts" },
    { name: "getArtifact", arguments: {} },
    { name: "fetch_artifact" },
    { name: "view_artifact" },
    { name: "artifacts", arguments: { action: "read" } },
  ]) {
    assert.equal(
      isAllowedInReadOnlyArtifactRpcBody(
        Buffer.from(JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/call", params: callParams })),
      ),
      true,
    );
  }
  for (const blockedBody of [
    Buffer.alloc(0),
    Buffer.from("   "),
    Buffer.from("{invalid-json"),
    Buffer.from("123"),
    Buffer.from('"tools/list"'),
    Buffer.from(JSON.stringify([{ jsonrpc: "2.0", id: 1, method: "tools/list" }])),
    Buffer.from(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "resources/subscribe" })),
    Buffer.from(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "logging/setLevel" })),
    Buffer.from(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "create_artifact" } })),
    Buffer.from(
      JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "artifacts", arguments: { action: "publish" } } }),
    ),
    Buffer.from(
      JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "read_artifact_delete" } }),
    ),
    Buffer.from(JSON.stringify({ jsonrpc: "2.0", id: 1 })),
  ]) {
    assert.equal(isAllowedInReadOnlyArtifactRpcBody(blockedBody), false);
  }

  assert.equal(isArtifactsMcpRpcPath("api.anthropic.com", "/api/artifacts/mcp/"), true);
  assert.equal(isArtifactsMcpRpcPath("api.anthropic.com", "/v1/pages/mcp/"), true);
  assert.equal(isArtifactsMcpRpcPath("api.anthropic.com", "/v1/code/mcp/ccr-artifacts/"), true);
  assert.equal(isArtifactsMcpRpcPath("api.anthropic.com", "/v1/code/mcp/ccr-artifacts/sse"), false);

  // classifyRoute for read-only
  const roCfg = { artifactMode: "read-only", pinRc: true };
  assert.equal(classifyRoute("api.anthropic.com", "POST", "/v1/messages", roCfg), "inference");
  assert.equal(classifyRoute("api.anthropic.com", "POST", "/v1/environments/bridge", roCfg), "rc");
  assert.equal(classifyRoute("api.anthropic.com", "POST", "/v1/code/sessions/s1/worker/events", roCfg), "rc_worker");
  assert.equal(classifyRoute("api.anthropic.com", "GET", "/v1/files", roCfg), "pass");
  assert.equal(classifyRoute("api.anthropic.com", "HEAD", "/v1/files/f1", roCfg), "pass");
  assert.equal(classifyRoute("api.anthropic.com", "POST", "/v1/files", roCfg), "artifacts_blocked");
  assert.equal(classifyRoute("api.anthropic.com", "PUT", "/v1/files/f1", roCfg), "artifacts_blocked");
  assert.equal(classifyRoute("api.anthropic.com", "PATCH", "/v1/files/f1", roCfg), "artifacts_blocked");
  assert.equal(classifyRoute("api.anthropic.com", "DELETE", "/v1/files/f1", roCfg), "artifacts_blocked");
  assert.equal(classifyRoute("api.anthropic.com", "GET", "/api/artifacts/a1", roCfg), "artifacts_read");
  assert.equal(classifyRoute("api.anthropic.com", "GET", "/api/frame", roCfg), "artifacts_read");
  assert.equal(classifyRoute("api.anthropic.com", "HEAD", "/api/frame/f1", roCfg), "artifacts_read");
  assert.equal(classifyRoute("api.anthropic.com", "GET", "/v1/pages", roCfg), "artifacts_read");
  assert.equal(classifyRoute("api.anthropic.com", "GET", "/v1/pages/p1", roCfg), "artifacts_read");
  assert.equal(classifyRoute("api.anthropic.com", "POST", "/api/artifacts", roCfg), "artifacts_blocked");
  assert.equal(classifyRoute("api.anthropic.com", "POST", "/api/frame", roCfg), "artifacts_blocked");
  assert.equal(classifyRoute("api.anthropic.com", "POST", "/api/frame/deploy/direct", roCfg), "artifacts_blocked");
  assert.equal(classifyRoute("api.anthropic.com", "POST", "/v1/pages", roCfg), "artifacts_blocked");
  assert.equal(classifyRoute("api.anthropic.com", "PUT", "/v1/pages/p1", roCfg), "artifacts_blocked");
  assert.equal(classifyRoute("api.anthropic.com", "DELETE", "/api/artifacts/a1", roCfg), "artifacts_blocked");
  assert.equal(classifyRoute("api.anthropic.com", "GET", "/api/artifacts/mcp", roCfg), "artifacts_read");
  assert.equal(classifyRoute("api.anthropic.com", "POST", "/api/artifacts/mcp", roCfg), "artifacts");
  assert.equal(classifyRoute("api.anthropic.com", "POST", "/api/artifacts/mcp/", roCfg), "artifacts");
  assert.equal(classifyRoute("api.anthropic.com", "DELETE", "/api/artifacts/mcp", roCfg), "artifacts_blocked");
  assert.equal(classifyRoute("api.anthropic.com", "POST", "/v1/pages/mcp", roCfg), "artifacts");
  assert.equal(classifyRoute("api.anthropic.com", "POST", "/v1/pages/mcp/", roCfg), "artifacts");
  assert.equal(classifyRoute("api.anthropic.com", "POST", "/v1/code/mcp/ccr-artifacts", roCfg), "artifacts");
  assert.equal(classifyRoute("api.anthropic.com", "POST", "/v1/code/mcp/ccr-artifacts/", roCfg), "artifacts");
  assert.equal(classifyRoute("api.anthropic.com", "GET", "/v1/code/mcp/ccr-artifacts/sse", roCfg), "artifacts_read");
  assert.equal(classifyRoute("api.anthropic.com", "POST", "/v1/code/mcp/ccr-artifacts/sse", roCfg), "artifacts_blocked");
  assert.equal(classifyRoute("api.anthropic.com", "PUT", "/v1/code/mcp/ccr-artifacts", roCfg), "artifacts_blocked");
  assert.equal(classifyRoute("api.anthropic.com", "GET", "/v1/mcp_servers", roCfg), "artifacts_read");
  assert.equal(classifyRoute("api.anthropic.com", "POST", "/v1/mcp_servers", roCfg), "artifacts_blocked");
  assert.equal(classifyRoute("mcp-proxy.anthropic.com", "GET", "/mcp", roCfg), "artifacts_read");
  assert.equal(classifyRoute("mcp-proxy.anthropic.com", "HEAD", "/mcp", roCfg), "artifacts_read");
  assert.equal(classifyRoute("mcp-proxy.anthropic.com", "POST", "/mcp", roCfg), "artifacts");
  assert.equal(classifyRoute("mcp-proxy.anthropic.com", "DELETE", "/mcp", roCfg), "artifacts_blocked");

  // classifyRoute for block
  const blockCfg = { artifactMode: "block", pinRc: true };
  assert.equal(classifyRoute("api.anthropic.com", "POST", "/v1/messages", blockCfg), "inference");
  assert.equal(classifyRoute("api.anthropic.com", "POST", "/v1/environments/bridge", blockCfg), "rc");
  assert.equal(classifyRoute("api.anthropic.com", "POST", "/v1/code/sessions/s1/worker/events", blockCfg), "rc_worker");
  for (const [h, m, p] of [
    ["api.anthropic.com", "GET", "/v1/files"],
    ["api.anthropic.com", "HEAD", "/v1/files/f1"],
    ["api.anthropic.com", "POST", "/v1/files"],
    ["api.anthropic.com", "DELETE", "/v1/files/f1"],
    ["api.anthropic.com", "GET", "/api/artifacts/a1"],
    ["api.anthropic.com", "POST", "/api/artifacts"],
    ["api.anthropic.com", "GET", "/api/frame"],
    ["api.anthropic.com", "POST", "/api/frame"],
    ["api.anthropic.com", "POST", "/api/frame/deploy/direct"],
    ["api.anthropic.com", "GET", "/v1/pages"],
    ["api.anthropic.com", "POST", "/v1/pages"],
    ["api.anthropic.com", "GET", "/v1/pages/p1"],
    ["api.anthropic.com", "POST", "/api/artifacts/mcp"],
    ["api.anthropic.com", "POST", "/api/artifacts/mcp/"],
    ["api.anthropic.com", "POST", "/v1/pages/mcp"],
    ["api.anthropic.com", "POST", "/v1/pages/mcp/"],
    ["api.anthropic.com", "POST", "/v1/code/mcp/ccr-artifacts"],
    ["api.anthropic.com", "POST", "/v1/code/mcp/ccr-artifacts/"],
    ["api.anthropic.com", "GET", "/v1/code/mcp/ccr-artifacts/sse"],
    ["api.anthropic.com", "POST", "/v1/code/mcp/ccr-artifacts/sse"],
    ["api.anthropic.com", "GET", "/v1/mcp_servers"],
    ["api.anthropic.com", "POST", "/v1/mcp_servers"],
    ["mcp-proxy.anthropic.com", "GET", "/mcp"],
    ["mcp-proxy.anthropic.com", "POST", "/mcp"],
    ["mcp-proxy.anthropic.com", "DELETE", "/mcp"],
  ]) {
    assert.equal(classifyRoute(h, m, p, blockCfg), "artifacts_blocked", `expected ${m} ${h}${p} blocked`);
  }
});

test("live createPinServer enforcement in read-only, block, and hot-reload (0 upstream hits on blocked routes)", async (t) => {
  const tmpDir = mkdtempSync(join(tmpdir(), "personal-pin-enforce-"));
  t.after(() => rmSync(tmpDir, { recursive: true, force: true }));

  const pki = createTestPki(tmpDir);
  const configFile = join(tmpDir, "config.json");
  const defaultCreds = join(tmpDir, "default.credentials.json");
  const accountsBase = join(tmpDir, "accounts");
  const workDir = join(accountsBase, "work");
  mkdirSync(workDir, { recursive: true });

  const futureExp = Date.now() + 8 * 3600 * 1000;
  writeCredsAtomic(defaultCreds, {
    accessToken: "pin-tk1",
    expiresAt: futureExp,
    organizationUuid: "org-pin-default",
  });
  writeCredsAtomic(join(workDir, ".credentials.json"), {
    accessToken: "wrk-tk1",
    expiresAt: futureExp,
    organizationUuid: "org-work",
  });

  const capturedRequests = [];
  const upstreamUpgradeSockets = new Set();
  const upstreamServer = https.createServer({ key: pki.serverKey, cert: pki.serverCert }, (req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const body = Buffer.concat(chunks).toString("utf8");
      const entry = {
        host: req.headers.host,
        method: req.method,
        url: req.url,
        authorization: req.headers.authorization,
        body,
      };
      capturedRequests.push(entry);

      if (req.url === "/api/artifacts/in-work" && req.method === "GET") {
        if (entry.authorization === "Bearer wrk-tk1") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ ok: true, owner: "work" }));
          return;
        }
        res.writeHead(404, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "not_found" }));
        return;
      }

      if (req.url === "/api/artifacts/mcp" && req.method === "POST") {
        let parsed = null;
        try {
          parsed = JSON.parse(body);
        } catch {}
        if (parsed?.method === "tools/call" && parsed?.params?.name === "read_artifact") {
          if (entry.authorization === "Bearer wrk-tk1") {
            res.writeHead(200, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ jsonrpc: "2.0", id: parsed.id, result: { owner: "work" } }));
            return;
          }
          res.writeHead(403, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "forbidden" }));
          return;
        }
      }

      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true, authSeen: entry.authorization, url: req.url }));
    });
  });

  upstreamServer.on("upgrade", (req, socket) => {
    capturedRequests.push({ upgrade: true, host: req.headers.host, url: req.url, authorization: req.headers.authorization });
    upstreamUpgradeSockets.add(socket);
    socket.once("close", () => upstreamUpgradeSockets.delete(socket));
    socket.write("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n");
    socket.on("data", (chunk) => {
      if (!socket.destroyed) socket.write(chunk);
    });
  });

  await new Promise((resolve) => upstreamServer.listen(0, "127.0.0.1", resolve));
  const upstreamPort = upstreamServer.address().port;
  t.after(() => {
    for (const sock of upstreamUpgradeSockets) {
      if (!sock.destroyed) sock.destroy();
    }
    upstreamServer.closeAllConnections?.();
    return new Promise((resolve) => upstreamServer.close(resolve));
  });

  const server = await createPinServer(
    {
      account: "default",
      email: "you@example.com",
      port: 0,
      artifactMode: "read-only",
      artifactModeExplicit: true,
      pinArtifacts: false, // must NOT downgrade read-only to off
      pinRc: true,
      upstreamDirect: true,
    },
    {
      certDir: join(tmpDir, "certs"),
      caCertPath: pki.caCertPath,
      caKeyPath: pki.caKeyPath,
      upstreamCaCert: pki.caPem,
      defaultCredsPath: defaultCreds,
      accountsBaseDir: accountsBase,
      configFile,
      logFile: join(tmpDir, "daemon.log"),
      disableUpstreamProxy: true,
      upstreamHostMap: {
        "api.anthropic.com": { host: "127.0.0.1", port: upstreamPort, servername: "api.anthropic.com" },
        "mcp-proxy.anthropic.com": { host: "127.0.0.1", port: upstreamPort, servername: "mcp-proxy.anthropic.com" },
      },
    },
  );
  t.after(() => server.close());

  assert.equal(server.healthSnapshot().artifactMode, "read-only");
  assert.equal(server.healthSnapshot().pinArtifacts, true);
  assert.equal(server.healthSnapshot().artifactReadFallbackEnabled, true);

  // 1. read-only allowed operations: GET artifact (with fallback), MCP tools/list, MCP read_artifact, GET /v1/files, inference, /rc
  let resp = await proxyHttpsRequest(server.port, pki.caPem, {
    method: "GET",
    path: "/api/artifacts/in-work",
    headers: { Authorization: "Bearer sess-tok" },
  });
  assert.equal(resp.statusCode, 200);
  assert.equal(JSON.parse(resp.body).owner, "work");

  resp = await proxyHttpsRequest(server.port, pki.caPem, {
    host: "mcp-proxy.anthropic.com",
    method: "POST",
    path: "/mcp",
    headers: {
      Authorization: "Bearer sess-tok",
      "Content-Type": "application/json",
      Accept: "text/event-stream",
    },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
  });
  assert.equal(resp.statusCode, 200);
  assert.equal(JSON.parse(resp.body).authSeen, "Bearer pin-tk1");

  resp = await proxyHttpsRequest(server.port, pki.caPem, {
    method: "POST",
    path: "/api/artifacts/mcp",
    headers: { Authorization: "Bearer sess-tok", "Content-Type": "application/json" },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 2,
      method: "tools/call",
      params: { name: "read_artifact", arguments: { id: "a1" } },
    }),
  });
  assert.equal(resp.statusCode, 200);
  assert.equal(JSON.parse(resp.body).result.owner, "work");

  resp = await proxyHttpsRequest(server.port, pki.caPem, {
    method: "GET",
    path: "/v1/files/f1",
    headers: { Authorization: "Bearer sess-tok" },
  });
  assert.equal(resp.statusCode, 200);
  assert.equal(JSON.parse(resp.body).authSeen, "Bearer sess-tok");

  resp = await proxyHttpsRequest(server.port, pki.caPem, {
    method: "POST",
    path: "/v1/messages",
    headers: { Authorization: "Bearer sess-tok", "Content-Type": "application/json" },
    body: JSON.stringify({ model: "claude-opus-4-6", messages: [{ role: "user", content: "local file text" }] }),
  });
  assert.equal(resp.statusCode, 200);
  assert.equal(JSON.parse(resp.body).authSeen, "Bearer sess-tok");

  resp = await proxyHttpsRequest(server.port, pki.caPem, {
    method: "POST",
    path: "/v1/environments/bridge",
    headers: { Authorization: "Bearer sess-tok", "Content-Type": "application/json" },
    body: JSON.stringify({}),
  });
  assert.equal(resp.statusCode, 200);
  assert.equal(JSON.parse(resp.body).authSeen, "Bearer pin-tk1");

  // 2. read-only blocked operations MUST return 403 locally with ZERO upstream requests
  const hitsBeforeRoBlocks = capturedRequests.length;
  const jwtHeader = "Bearer aaa.bbb.ccc";
  const roBlockedCases = [
    { host: "api.anthropic.com", method: "POST", path: "/api/artifacts", headers: { Authorization: "Bearer sess-tok", "Content-Type": "application/json" }, body: "{}" },
    { host: "api.anthropic.com", method: "POST", path: "/v1/files", headers: { Authorization: "Bearer sess-tok", "Content-Type": "application/json" }, body: "{}" },
    { host: "api.anthropic.com", method: "POST", path: "/v1/%66iles", headers: { Authorization: "Bearer sess-tok" }, body: "data" },
    { host: "api.anthropic.com", method: "DELETE", path: "/v1/files/f1", headers: { Authorization: "Bearer sess-tok" } },
    {
      host: "mcp-proxy.anthropic.com",
      method: "POST",
      path: "/mcp",
      headers: { Authorization: "Bearer sess-tok", "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "create_artifact" } }),
    },
    {
      host: "api.anthropic.com",
      method: "POST",
      path: "/api/artifacts/mcp",
      headers: { Authorization: "Bearer sess-tok", "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 30, method: "tools/call", params: { name: "artifacts", arguments: { action: "publish" } } }),
    },
    {
      host: "api.anthropic.com",
      method: "POST",
      path: "/api/artifacts/mcp",
      headers: { Authorization: "Bearer sess-tok", "Content-Type": "application/json", Accept: "text/event-stream" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "create_artifact" } }),
    },
    {
      host: "api.anthropic.com",
      method: "POST",
      path: "/v1/code/mcp/ccr-artifacts",
      headers: { Authorization: "Bearer sess-tok", "Content-Type": "application/json" },
      body: JSON.stringify([{ jsonrpc: "2.0", id: 5, method: "tools/list" }]),
    },
    {
      host: "mcp-proxy.anthropic.com",
      method: "POST",
      path: "/mcp",
      headers: { Authorization: "Bearer sess-tok", "Content-Type": "application/json" },
      body: "{bad-json",
    },
    {
      host: "api.anthropic.com",
      method: "POST",
      path: "/v1/mcp_servers",
      headers: { Authorization: "Bearer sess-tok", "Content-Type": "application/json" },
      body: "{}",
    },
    // JWT Bearer attempts must NOT bypass read-only enforcement
    {
      host: "api.anthropic.com",
      method: "POST",
      path: "/api/artifacts",
      headers: { Authorization: jwtHeader, "Content-Type": "application/json" },
      body: "{}",
    },
    {
      host: "mcp-proxy.anthropic.com",
      method: "POST",
      path: "/mcp",
      headers: { Authorization: jwtHeader, "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 6, method: "tools/call", params: { name: "create_artifact" } }),
    },
    // Trailing-slash / subpath / exact-path edge cases must NOT fall through to RC or pass
    {
      host: "api.anthropic.com",
      method: "POST",
      path: "/v1/code/mcp/ccr-artifacts/",
      headers: { Authorization: "Bearer sess-tok", "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 61, method: "tools/call", params: { name: "create_artifact" } }),
    },
    {
      host: "api.anthropic.com",
      method: "POST",
      path: "/v1/code/mcp/ccr-artifacts/sse",
      headers: { Authorization: "Bearer sess-tok", "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 62, method: "tools/list" }),
    },
    {
      host: "api.anthropic.com",
      method: "POST",
      path: "/api/frame",
      headers: { Authorization: "Bearer sess-tok", "Content-Type": "application/json" },
      body: "{}",
    },
    {
      host: "api.anthropic.com",
      method: "POST",
      path: "/v1/pages",
      headers: { Authorization: "Bearer sess-tok", "Content-Type": "application/json" },
      body: "{}",
    },
  ];

  for (const tc of roBlockedCases) {
    const r = await proxyHttpsRequest(server.port, pki.caPem, tc);
    assert.equal(r.statusCode, 403, `expected 403 for ${tc.method} ${tc.host}${tc.path}, got ${r.statusCode}`);
    const parsed = JSON.parse(r.body);
    assert.equal(parsed.error, "personal_pin_blocked_by_mode");
    assert.equal(parsed.mode, "read-only");
  }

  // >2MB MCP POST (both explicit Content-Length > 2MB and chunked > 2MB) fails closed with 403 and 0 upstream requests
  const oversizeBuf = Buffer.alloc(2 * 1024 * 1024 + 512, 0x20);
  const oversizeClResp = await proxyHttpsRequest(server.port, pki.caPem, {
    host: "mcp-proxy.anthropic.com",
    method: "POST",
    path: "/mcp",
    headers: {
      Authorization: "Bearer sess-tok",
      "Content-Type": "application/json",
      "Content-Length": String(oversizeBuf.length),
    },
    body: oversizeBuf,
  });
  assert.equal(oversizeClResp.statusCode, 403);
  assert.equal(JSON.parse(oversizeClResp.body).error, "personal_pin_blocked_by_mode");

  const oversizeChunkedResp = await proxyHttpsRequest(server.port, pki.caPem, {
    host: "mcp-proxy.anthropic.com",
    method: "POST",
    path: "/mcp",
    headers: {
      Authorization: "Bearer sess-tok",
      "Content-Type": "application/json",
      "Transfer-Encoding": "chunked",
    },
    body: oversizeBuf,
  });
  assert.equal(oversizeChunkedResp.statusCode, 403);
  assert.equal(JSON.parse(oversizeChunkedResp.body).error, "personal_pin_blocked_by_mode");

  // WebSocket upgrades on mcp-proxy / artifacts / files rejected 403 in read-only (even with JWT)
  for (const [wsHost, wsPath] of [
    ["mcp-proxy.anthropic.com", "/mcp"],
    ["api.anthropic.com", "/api/artifacts/ws"],
    ["api.anthropic.com", "/v1/files/ws"],
  ]) {
    const wsSock = await openProxyTlsTunnel(server.port, wsHost, pki.caPem);
    const wsHead = await new Promise((resolve, reject) => {
      let data = "";
      wsSock.once("error", reject);
      wsSock.on("data", (c) => {
        data += c.toString("utf8");
        if (data.includes("\r\n\r\n")) resolve(data);
      });
      wsSock.write(
        `GET ${wsPath} HTTP/1.1\r\nHost: ${wsHost}\r\nAuthorization: ${jwtHeader}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n`,
      );
    });
    wsSock.destroy();
    assert.match(wsHead, /^HTTP\/1\.1 403 Forbidden/);
  }

  assert.equal(capturedRequests.length, hitsBeforeRoBlocks);
  const expectedRoBlocks = roBlockedCases.length + 2 + 3;
  assert.equal(server.healthSnapshot().counts.artifacts_blocked, expectedRoBlocks);
  assert.match(formatStatus(server.healthSnapshot(), { port: server.port }), new RegExp(`artifacts_blocked=${expectedRoBlocks}`));

  // 3. Hot-reload live to block -> ALL artifact & /v1/files reads/writes/MCP/WS return 403 with 0 upstream hits, while /v1/messages & /rc still work!
  const toBlock = await localHttpJson(
    server.port,
    "POST",
    "/__personal_pin_config",
    { artifactMode: "block" },
    {},
    server.controlToken,
  );
  assert.equal(toBlock.statusCode, 200);
  assert.equal(toBlock.json.artifactMode, "block");
  assert.equal(toBlock.json.pinArtifacts, false);
  assert.equal(toBlock.json.artifactReadFallbackEnabled, false);
  assert.equal(loadPersistedConfig(configFile).artifactMode, "block");

  const hitsBeforeBlock = capturedRequests.length;
  const blockCases = [
    { host: "api.anthropic.com", method: "GET", path: "/api/artifacts/in-work", headers: { Authorization: "Bearer sess-tok" } },
    { host: "api.anthropic.com", method: "POST", path: "/api/artifacts", headers: { Authorization: jwtHeader }, body: "{}" },
    { host: "api.anthropic.com", method: "GET", path: "/api/frame", headers: { Authorization: "Bearer sess-tok" } },
    { host: "api.anthropic.com", method: "GET", path: "/v1/pages", headers: { Authorization: "Bearer sess-tok" } },
    { host: "api.anthropic.com", method: "GET", path: "/v1/code/mcp/ccr-artifacts/", headers: { Authorization: "Bearer sess-tok" } },
    { host: "api.anthropic.com", method: "POST", path: "/v1/code/mcp/ccr-artifacts/sse", headers: { Authorization: "Bearer sess-tok" }, body: "{}" },
    { host: "api.anthropic.com", method: "GET", path: "/v1/files", headers: { Authorization: "Bearer sess-tok" } },
    { host: "api.anthropic.com", method: "POST", path: "/v1/files", headers: { Authorization: "Bearer sess-tok" }, body: "{}" },
    { host: "mcp-proxy.anthropic.com", method: "GET", path: "/mcp", headers: { Authorization: "Bearer sess-tok" } },
    {
      host: "mcp-proxy.anthropic.com",
      method: "POST",
      path: "/mcp",
      headers: { Authorization: "Bearer sess-tok", "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 7, method: "tools/list" }),
    },
    {
      host: "api.anthropic.com",
      method: "POST",
      path: "/api/artifacts/mcp",
      headers: { Authorization: jwtHeader, "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 8, method: "tools/call", params: { name: "read_artifact" } }),
    },
  ];
  for (const tc of blockCases) {
    const r = await proxyHttpsRequest(server.port, pki.caPem, tc);
    assert.equal(r.statusCode, 403);
    const parsed = JSON.parse(r.body);
    assert.equal(parsed.error, "personal_pin_blocked_by_mode");
    assert.equal(parsed.mode, "block");
  }
  assert.equal(capturedRequests.length, hitsBeforeBlock);
  assert.equal(server.healthSnapshot().counts.artifacts_blocked, expectedRoBlocks + blockCases.length);

  // Inference & RC still work in block mode
  resp = await proxyHttpsRequest(server.port, pki.caPem, {
    method: "POST",
    path: "/v1/messages",
    headers: { Authorization: "Bearer sess-tok", "Content-Type": "application/json" },
    body: JSON.stringify({ model: "claude-opus-4-6" }),
  });
  assert.equal(resp.statusCode, 200);
  assert.equal(JSON.parse(resp.body).authSeen, "Bearer sess-tok");

  resp = await proxyHttpsRequest(server.port, pki.caPem, {
    method: "POST",
    path: "/v1/environments/bridge",
    headers: { Authorization: "Bearer sess-tok", "Content-Type": "application/json" },
    body: JSON.stringify({}),
  });
  assert.equal(resp.statusCode, 200);
  assert.equal(JSON.parse(resp.body).authSeen, "Bearer pin-tk1");

  // 4. Hot-reload all-to-one -> read-only -> block -> all-to-one cycle restores normal pinned writes
  const toRoAgain = await localHttpJson(
    server.port,
    "POST",
    "/__personal_pin_config",
    { artifactMode: "read-only" },
    {},
    server.controlToken,
  );
  assert.equal(toRoAgain.statusCode, 200);
  assert.equal(toRoAgain.json.artifactMode, "read-only");

  const toBlockAgain = await localHttpJson(
    server.port,
    "POST",
    "/__personal_pin_config",
    { artifactMode: "block" },
    {},
    server.controlToken,
  );
  assert.equal(toBlockAgain.statusCode, 200);
  assert.equal(toBlockAgain.json.artifactMode, "block");

  const backToOne = await localHttpJson(
    server.port,
    "POST",
    "/__personal_pin_config",
    { artifactMode: "all-to-one" },
    {},
    server.controlToken,
  );
  assert.equal(backToOne.statusCode, 200);
  assert.equal(backToOne.json.artifactMode, "all-to-one");
  assert.equal(backToOne.json.pinArtifacts, true);
  assert.equal(backToOne.json.artifactReadFallbackEnabled, true);
  assert.equal(loadPersistedConfig(configFile).artifactMode, "all-to-one");

  resp = await proxyHttpsRequest(server.port, pki.caPem, {
    method: "POST",
    path: "/api/artifacts",
    headers: { Authorization: "Bearer sess-tok", "Content-Type": "application/json" },
    body: JSON.stringify({ title: "allowed-again" }),
  });
  assert.equal(resp.statusCode, 200);
  assert.equal(JSON.parse(resp.body).authSeen, "Bearer pin-tk1");

  // 5. CLI non-TTY help/modeUsage and persisted block startup via CLI ensure
  const daemonScript = join(dirname(fileURLToPath(import.meta.url)), "..", "bin", "pin-daemon.mjs");
  const cliStateDir = join(tmpDir, "cli-state");
  const cliPort = await getFreePort();
  const cliEnv = { ...process.env, PERSONAL_PIN_STATE_DIR: cliStateDir };
  delete cliEnv.XDG_STATE_HOME;
  const setBlockCli = spawnSync(process.execPath, [daemonScript, "block", "--port", String(cliPort)], {
    encoding: "utf8",
    env: cliEnv,
  });
  assert.equal(setBlockCli.status, 0);
  assert.match(setBlockCli.stdout, /Artifact mode saved: block/);
  const usageCli = spawnSync(process.execPath, [daemonScript, "--port", String(cliPort)], { encoding: "utf8", env: cliEnv });
  assert.equal(usageCli.status, 0);
  assert.match(usageCli.stdout, /4\. read-only:/);
  assert.match(usageCli.stdout, /5\. block:/);
  assert.match(usageCli.stdout, /6\. off:/);
  const helpCli = spawnSync(process.execPath, [daemonScript, "--help"], { encoding: "utf8", env: cliEnv });
  assert.equal(helpCli.status, 0);
  assert.match(helpCli.stdout, /all-to-one \| all-to-all \| one-to-one \| read-only \| block \| off/);

  let cliPid = null;
  t.after(async () => {
    if (cliPid) {
      try {
        process.kill(cliPid, "SIGTERM");
      } catch {}
      for (let i = 0; i < 30; i += 1) {
        await new Promise((r) => setTimeout(r, 100));
        const probe = await probeDaemonHealth(cliPort, "", 150);
        if (probe.status === "offline") break;
      }
    }
  });
  const ensureBlockCli = spawnSync(
    process.execPath,
    [daemonScript, "ensure", "--json", "--port", String(cliPort)],
    { encoding: "utf8", env: cliEnv },
  );
  assert.equal(ensureBlockCli.status, 0, ensureBlockCli.stderr);
  const ensureBlockHealth = JSON.parse(ensureBlockCli.stdout);
  cliPid = ensureBlockHealth.pid;
  assert.equal(ensureBlockHealth.ok, true);
  assert.equal(ensureBlockHealth.artifactMode, "block");
  assert.equal(ensureBlockHealth.pinArtifacts, false);
  assert.equal(ensureBlockHealth.artifactReadFallbackEnabled, false);
  assert.equal(ensureBlockHealth.counts.artifacts_blocked, 0);
});

test("hooks/register.ts supports read-only and block aliases, preserves them when pinArtifacts is false, and updates $.ui.status badges", async () => {
  // 1. userConfig preserves explicit read-only and block even if pinArtifacts is false
  for (const mode of ["read-only", "block"]) {
    const hCfg = createHookHarness(
      { targetAccount: "work", targetEmail: "work@example.com", proxyPort: 44118, artifactMode: mode, pinArtifacts: false },
      {
        processRun: async () => ({
          exitCode: 0,
          stdout: JSON.stringify({ ok: true, caTrusted: true, artifactMode: mode }),
          stderr: "",
        }),
      },
    );
    await hCfg.handlers.get("session.start")(hCfg.$, {}, async () => ({}));
    assert.ok(hCfg.runCalls[0].includes("--artifact-mode"));
    assert.equal(hCfg.runCalls[0][hCfg.runCalls[0].indexOf("--artifact-mode") + 1], mode);
    const expectedBadge =
      mode === "read-only" ? "work@example.com · read-only" : "block (rc pinned)";
    assert.equal(hCfg.statuses.at(-1), expectedBadge);
  }

  // 2. Live /personal-pin commands & aliases update $.ui.status for read-only and block (both pinRemoteControl true/false)
  const hLive = createHookHarness(
    { targetAccount: "work", targetEmail: "work@example.com", proxyPort: 44118 },
    {
      processRun: async (argv) => {
        if (argv.includes("ensure")) {
          return {
            exitCode: 0,
            stdout: JSON.stringify({ ok: true, caTrusted: true, artifactMode: "all-to-one" }),
            stderr: "",
          };
        }
        return { exitCode: 0, stdout: "ok", stderr: "" };
      },
    },
  );
  await hLive.handlers.get("session.start")(hLive.$, {}, async () => ({}));
  assert.match(hLive.registeredCommands[0]?.argumentHint || "", /\bread-only\|block\b/);

  for (const cmdArgs of ["read-only", "ro", "mode somente-leitura", "no_upload"]) {
    await hLive.handlers.get("command.run")(hLive.$, { args: cmdArgs });
    assert.equal(hLive.statuses.at(-1), "work@example.com · read-only");
  }
  for (const cmdArgs of ["block", "mode deny", "bloqueado", "none"]) {
    await hLive.handlers.get("command.run")(hLive.$, { args: cmdArgs });
    assert.equal(hLive.statuses.at(-1), "block (rc pinned)");
  }

  const hNoRcBlock = createHookHarness(
    { targetAccount: "work", targetEmail: "work@example.com", pinRemoteControl: false },
    {
      processRun: async (argv) => {
        if (argv.includes("ensure")) {
          return {
            exitCode: 0,
            stdout: JSON.stringify({ ok: true, caTrusted: true, artifactMode: "all-to-one" }),
            stderr: "",
          };
        }
        return { exitCode: 0, stdout: "ok", stderr: "" };
      },
    },
  );
  await hNoRcBlock.handlers.get("session.start")(hNoRcBlock.$, {}, async () => ({}));
  await hNoRcBlock.handlers.get("command.run")(hNoRcBlock.$, { args: "block" });
  assert.equal(hNoRcBlock.statuses.at(-1), "block");

  const helpOut = await hLive.handlers.get("command.run")(hLive.$, { args: "help" });
  assert.match(helpOut.text, /read-only \| block/);
  const invalidModeOut = await hLive.handlers.get("command.run")(hLive.$, { args: "mode bogus" });
  assert.match(invalidModeOut.text, /read-only, block, off/);
});

test("custom inference helpers: parseInferenceEndpoint, joinInferenceTargetPath, resolveInferenceModel, stripOauthBetaHeader, loadInferenceApiKey", (t) => {
  const tmpDir = mkdtempSync(join(tmpdir(), "personal-pin-infer-unit-"));
  t.after(() => rmSync(tmpDir, { recursive: true, force: true }));

  // 1. parseInferenceEndpoint
  assert.equal(parseInferenceEndpoint(""), null);
  assert.equal(parseInferenceEndpoint("   "), null);
  assert.equal(parseInferenceEndpoint(null), null);
  assert.equal(parseInferenceEndpoint(undefined), null);

  for (const badUrl of [
    "https://user:pass@api.kimi.com/coding",
    "https://user@api.kimi.com/coding",
    "https://@api.kimi.com/coding",
    "ftp://api.kimi.com/coding",
    "http://api.kimi.com/coding",
    "http://10.0.0.5:4000/v1",
    "https://169.254.169.254/latest",
    "https://[fe80::1]/v1",
    "https://[::ffff:169.254.169.254]/v1",
    "https://0.0.0.0/v1",
    "http://0.0.0.0:4000",
    "https://[::]/v1",
    "https://224.0.0.1/v1",
    "https://[ff02::1]/v1",
    "https://api.kimi.com/coding?foo=1",
    "https://api.kimi.com/coding#frag",
    "http://127.0.0.1:43118",
    "http://localhost:43118/v1",
    "http://[::1]:43118/v1",
    "https://127.0.0.1:43118",
  ]) {
    assert.throws(
      () => parseInferenceEndpoint(badUrl, { proxyPort: 43118, allowPrivate: true }),
      `Expected rejection for ${badUrl}`,
    );
  }

  for (const privUrl of [
    "https://10.0.0.5:8443/v1",
    "https://172.16.1.10/v1",
    "https://192.168.1.20/v1",
    "https://[fd00::1]:8443/v1",
    "https://llm.local/v1",
    "https://llm.internal/v1",
  ]) {
    assert.throws(() => parseInferenceEndpoint(privUrl, { proxyPort: 43118, allowPrivate: false }));
    const allowedPriv = parseInferenceEndpoint(privUrl, { proxyPort: 43118, allowPrivate: true });
    assert.ok(allowedPriv);
    assert.equal(allowedPriv.isLoopback, false);
  }

  // Non-loopback http: stays rejected even when allowPrivate=true
  assert.throws(() => parseInferenceEndpoint("http://192.168.1.20:4000", { proxyPort: 43118, allowPrivate: true }));

  const ext = parseInferenceEndpoint("https://api.kimi.com/coding", { proxyPort: 43118, allowPrivate: false });
  assert.deepEqual(ext, {
    origin: "https://api.kimi.com",
    host: "api.kimi.com",
    port: 443,
    pathname: "/coding",
    protocol: "https:",
    isLoopback: false,
    hostname: "api.kimi.com",
  });

  const lbHttp = parseInferenceEndpoint("http://[::1]:4000/v1", { proxyPort: 43118 });
  assert.deepEqual(lbHttp, {
    origin: "http://[::1]:4000",
    host: "[::1]:4000",
    port: 4000,
    pathname: "/v1",
    protocol: "http:",
    isLoopback: true,
    hostname: "::1",
  });

  const lbHttps = parseInferenceEndpoint("https://localhost:8443", { proxyPort: 43118 });
  assert.equal(lbHttps.isLoopback, true);
  assert.equal(lbHttps.port, 8443);

  // 2. joinInferenceTargetPath
  assert.equal(joinInferenceTargetPath("/", "/v1/messages"), "/v1/messages");
  assert.equal(joinInferenceTargetPath("/coding", "/v1/messages"), "/coding/v1/messages");
  assert.equal(joinInferenceTargetPath("/coding/", "/v1/messages?beta=true"), "/coding/v1/messages?beta=true");
  assert.equal(joinInferenceTargetPath("/v1", "/v1/messages"), "/v1/messages");
  assert.equal(joinInferenceTargetPath("/v1/", "/v1/messages/count_tokens?x=1"), "/v1/messages/count_tokens?x=1");
  assert.equal(joinInferenceTargetPath("/api/v1", "/v1/messages"), "/api/v1/messages");
  assert.equal(joinInferenceTargetPath("/api/v1", "/v1"), "/api/v1");
  assert.equal(joinInferenceTargetPath("/v10", "/v1/messages"), "/v10/v1/messages");

  // 3. resolveInferenceModel (including custom-ID passthrough)
  assert.equal(resolveInferenceModel("claude-sonnet-4-6", ""), "claude-sonnet-4-6");
  assert.equal(resolveInferenceModel("claude-sonnet-4-6", "  kimi-for-coding  "), "kimi-for-coding");
  assert.equal(resolveInferenceModel("opus[1m]", "kimi-for-coding"), "kimi-for-coding");
  assert.equal(resolveInferenceModel("haiku", "kimi-for-coding"), "kimi-for-coding");
  assert.equal(resolveInferenceModel("kimi-k2-thinking", "kimi-for-coding"), "kimi-k2-thinking");

  const tierSpec = "opus=kimi-k2-thinking,sonnet=kimi-for-coding,haiku=kimi-fast,default=kimi-default";
  assert.equal(resolveInferenceModel("claude-OPUS-4-6", tierSpec), "kimi-k2-thinking");
  assert.equal(resolveInferenceModel("claude-sonnet-4-6", tierSpec), "kimi-for-coding");
  assert.equal(resolveInferenceModel("claude-haiku-4-5-20251001", tierSpec), "kimi-fast");
  assert.equal(resolveInferenceModel("fable", tierSpec), "kimi-default");
  // Non-Claude /model IDs are preserved untouched even when tierSpec is configured
  for (const customId of ["kimi-k2-thinking", "glm-4.7", "deepseek-reasoner", "openai/gpt-5"]) {
    assert.equal(resolveInferenceModel(customId, tierSpec), customId);
  }
  assert.equal(resolveInferenceModel("claude-haiku-4-5", "opus=kimi-k2"), "claude-haiku-4-5");
  assert.throws(() => resolveInferenceModel("claude-sonnet-4-6", "bogus=kimi"));
  assert.throws(() => resolveInferenceModel("claude-sonnet-4-6", "opus="));

  // 4. stripOauthBetaHeader
  assert.equal(stripOauthBetaHeader(undefined), null);
  assert.equal(stripOauthBetaHeader("oauth-2025-04-20"), null);
  assert.equal(stripOauthBetaHeader("OAUTH-2025-04-20, oauth-extra"), null);
  assert.equal(
    stripOauthBetaHeader("oauth-2025-04-20, claude-code-20250219, interleaved-thinking-2025-05-14"),
    "claude-code-20250219,interleaved-thinking-2025-05-14",
  );
  assert.equal(
    stripOauthBetaHeader(["oauth-2025-04-20", "prompt-caching-2024-07-31"]),
    "prompt-caching-2024-07-31",
  );

  // 5. loadInferenceApiKey
  const keyVal = ["sk", "unit", "custom", "999"].join("-");
  const envVal = ["sk", "env", "custom", "888"].join("-");
  const keyFile = join(tmpDir, "infer.key");
  writeFileSync(keyFile, `  ${keyVal}\n`, { mode: 0o600 });
  chmodSync(keyFile, 0o600);
  assert.deepEqual(
    loadInferenceApiKey(
      { inferenceApiKeyFile: keyFile, inferenceApiKeyEnv: "MY_CUSTOM_KEY" },
      { MY_CUSTOM_KEY: envVal },
    ),
    { key: keyVal, source: "file" },
  );

  // Loose 0644 permissions rejected cleanly
  chmodSync(keyFile, 0o644);
  const looseRes = loadInferenceApiKey(
    { inferenceApiKeyFile: keyFile, inferenceApiKeyEnv: "MY_CUSTOM_KEY" },
    { MY_CUSTOM_KEY: envVal },
  );
  assert.equal(looseRes.source, "error");
  assert.equal(looseRes.key, "");
  assert.match(looseRes.error, /0600/);

  // Symlink rejected cleanly
  const symKey = join(tmpDir, "infer-link.key");
  symlinkSync(keyFile, symKey);
  const symRes = loadInferenceApiKey({ inferenceApiKeyFile: symKey }, {});
  assert.equal(symRes.source, "error");
  assert.match(symRes.error, /symlink/i);

  // Directory & empty file rejected cleanly
  const dirKey = join(tmpDir, "dir-key");
  mkdirSync(dirKey, { mode: 0o700 });
  assert.equal(loadInferenceApiKey({ inferenceApiKeyFile: dirKey }, {}).source, "error");
  const emptyKey = join(tmpDir, "empty.key");
  writeFileSync(emptyKey, "   \n", { mode: 0o600 });
  assert.equal(loadInferenceApiKey({ inferenceApiKeyFile: emptyKey }, {}).source, "error");

  // Env fallback
  assert.deepEqual(
    loadInferenceApiKey({ inferenceApiKeyFile: "", inferenceApiKeyEnv: "" }, { PERSONAL_PIN_INFERENCE_API_KEY: ` ${envVal} ` }),
    { key: envVal, source: "env" },
  );
  assert.deepEqual(loadInferenceApiKey({ inferenceApiKeyFile: "", inferenceApiKeyEnv: "CUSTOM_KEY_ENV" }, {}), {
    key: "",
    source: "none",
  });
  // 6. buildCustomInferenceHeaders
  const customTokHdr = ["sk", "hdr", "test", "555"].join("-");
  const builtHdrs = buildCustomInferenceHeaders(
    {
      Authorization: "Bearer old-oauth",
      "X-Api-Key": "old-key",
      "X-Organization-Uuid": "org-1",
      "X-Trusted-Device-Token": "dev-1",
      "X-Anthropic-Billing-Header": "bill-1",
      Cookie: "a=b",
      Connection: "keep-alive, x-custom-hop",
      "x-custom-hop": "drop-me",
      "Anthropic-Beta": "oauth-2025-04-20, claude-code-20250219",
      "Content-Type": "application/json",
      "Transfer-Encoding": "chunked",
    },
    {
      endpoint: { host: "api.kimi.com" },
      key: customTokHdr,
      authHeader: "bearer",
      contentLength: 42,
    },
  );
  assert.equal(builtHdrs.host, "api.kimi.com");
  assert.equal(builtHdrs.authorization, `Bearer ${customTokHdr}`);
  assert.equal(builtHdrs["x-api-key"], undefined);
  assert.equal(builtHdrs["x-organization-uuid"], undefined);
  assert.equal(builtHdrs["x-trusted-device-token"], undefined);
  assert.equal(builtHdrs["x-anthropic-billing-header"], undefined);
  assert.equal(builtHdrs.cookie, undefined);
  assert.equal(builtHdrs["x-custom-hop"], undefined);
  assert.equal(builtHdrs["anthropic-beta"], "claude-code-20250219");
  assert.equal(builtHdrs["content-length"], "42");
  assert.equal(builtHdrs["transfer-encoding"], undefined);
});

test("parseArgs, config.json persistence, ensureRunning restart on inference changes, formatStatus, and --help", async (t) => {
  const tmpDir = mkdtempSync(join(tmpdir(), "personal-pin-infer-cfg-"));
  t.after(() => rmSync(tmpDir, { recursive: true, force: true }));

  const defaults = parseArgs(["node", "pin-daemon.mjs", "status"], {});
  assert.equal(defaults.inferenceUrl, "");
  assert.equal(defaults.inferenceModel, "");
  assert.equal(defaults.inferenceAuthHeader, "x-api-key");
  assert.equal(defaults.inferenceApiKeyEnv, "PERSONAL_PIN_INFERENCE_API_KEY");
  assert.equal(defaults.inferenceApiKeyFile, "");

  const parsedFlags = parseArgs(
    [
      "node",
      "pin-daemon.mjs",
      "ensure",
      "--inference-url",
      "https://api.kimi.com/coding",
      "--inference-model",
      "opus=kimi-k2-thinking,default=kimi-for-coding",
      "--inference-auth-header",
      "BEARER",
      "--inference-api-key-env",
      "KIMI_API_KEY",
      "--inference-api-key-file",
      "/tmp/kimi.key",
    ],
    {},
  );
  assert.equal(parsedFlags.inferenceUrl, "https://api.kimi.com/coding");
  assert.equal(parsedFlags.inferenceModel, "opus=kimi-k2-thinking,default=kimi-for-coding");
  assert.equal(parsedFlags.inferenceAuthHeader, "bearer");
  assert.equal(parsedFlags.inferenceApiKeyEnv, "KIMI_API_KEY");
  assert.equal(parsedFlags.inferenceApiKeyFile, "/tmp/kimi.key");

  assert.throws(() =>
    parseArgs(["node", "pin-daemon.mjs", "ensure", "--inference-auth-header", "basic"], {}),
  );
  assert.throws(() =>
    parseArgs(["node", "pin-daemon.mjs", "ensure", "--inference-api-key-env", "bad-var"], {}),
  );
  assert.throws(() =>
    parseArgs(["node", "pin-daemon.mjs", "ensure", "--inference-url", "http://example.com/v1"], {}),
  );

  // config.json saves non-secret inference fields and never stores API keys
  const configFile = join(tmpDir, "config.json");
  const secretVal = ["sk", "never", "persisted", "001"].join("-");
  savePersistedConfig(
    {
      artifactMode: "all-to-one",
      account: "default",
      email: "",
      inferenceUrl: "https://api.kimi.com/coding/",
      inferenceModel: "kimi-for-coding",
      inferenceAuthHeader: "bearer",
      inferenceApiKeyEnv: "KIMI_API_KEY",
      inferenceApiKeyFile: "/tmp/kimi.key",
      apiKey: secretVal,
    },
    configFile,
  );
  const rawSaved = readFileSync(configFile, "utf8");
  assert.equal(rawSaved.includes(secretVal), false);
  const loadedCfg = loadPersistedConfig(configFile);
  assert.equal(loadedCfg.inferenceUrl, "https://api.kimi.com/coding");
  assert.equal(loadedCfg.inferenceModel, "kimi-for-coding");
  assert.equal(loadedCfg.inferenceAuthHeader, "bearer");
  assert.equal(loadedCfg.inferenceApiKeyEnv, "KIMI_API_KEY");
  assert.equal(loadedCfg.inferenceApiKeyFile, "/tmp/kimi.key");

  // formatStatus backward compatibility when disabled vs detailed line when enabled
  const offStatus = formatStatus(
    {
      ok: true,
      pid: 100,
      port: 43118,
      account: "default",
      pinArtifacts: true,
      pinRc: true,
      counts: { inference: 2, inference_custom: 0, artifacts: 1, artifacts_read: 0, artifacts_blocked: 0, rc: 0, rc_worker: 0, pass: 0 },
      inferenceCustom: { enabled: false, origin: "", host: "", model: "", authHeader: "x-api-key", keyConfigured: false, keySource: "none" },
    },
    { port: 43118 },
  );
  assert.equal(offStatus.includes("Custom inference:"), false);
  assert.equal(offStatus.includes("inference_custom="), false);

  const onStatus = formatStatus(
    {
      ok: true,
      pid: 100,
      port: 43118,
      account: "default",
      pinArtifacts: true,
      pinRc: true,
      counts: { inference: 0, inference_custom: 4, artifacts: 0, artifacts_read: 0, artifacts_blocked: 0, rc: 0, rc_worker: 0, pass: 0 },
      inferenceCustom: {
        enabled: true,
        origin: "https://api.kimi.com",
        host: "api.kimi.com",
        model: "kimi-for-coding",
        authHeader: "x-api-key",
        keyConfigured: true,
        keySource: "env",
      },
    },
    { port: 43118 },
  );
  assert.match(onStatus, /inference_custom=4/);
  assert.match(onStatus, /Custom inference: api\.kimi\.com \| model=kimi-for-coding \| auth=x-api-key \| key=OK \(env\) \| requests=4/);

  // --help documents inference flags, env vars, and models subcommand
  const daemonScript = join(dirname(fileURLToPath(import.meta.url)), "..", "bin", "pin-daemon.mjs");
  const helpRes = spawnSync(process.execPath, [daemonScript, "--help"], { encoding: "utf8" });
  assert.equal(helpRes.status, 0);
  for (const needle of [
    "--inference-url",
    "--inference-model",
    "--inference-auth-header",
    "--inference-api-key-env",
    "--inference-api-key-file",
    "PERSONAL_PIN_INFERENCE_URL",
    "PERSONAL_PIN_ALLOW_PRIVATE_INFERENCE",
    "personal-pin models",
    "--sync",
    "--clear",
  ]) {
    assert.ok(helpRes.stdout.includes(needle), `Missing ${needle} in --help`);
  }

  // ensureRunning automatically restarts daemon when inference config changes
  const stateDir = join(tmpDir, "state");
  const livePort = await getFreePort();
  const baseOpts = {
    stateDir,
    pidFile: join(stateDir, "daemon.pid"),
    tokenFile: join(stateDir, "control.token"),
    lockFile: join(stateDir, "daemon.lock"),
    configFile: join(stateDir, "config.json"),
  };
  const prevStateEnv = process.env.PERSONAL_PIN_STATE_DIR;
  process.env.PERSONAL_PIN_STATE_DIR = stateDir;
  let lastPid = null;
  t.after(async () => {
    if (prevStateEnv === undefined) delete process.env.PERSONAL_PIN_STATE_DIR;
    else process.env.PERSONAL_PIN_STATE_DIR = prevStateEnv;
    if (lastPid) {
      try {
        process.kill(lastPid, "SIGTERM");
      } catch {}
      for (let i = 0; i < 30; i += 1) {
        await new Promise((r) => setTimeout(r, 100));
        const p = await probeDaemonHealth(livePort, "", 150);
        if (p.status === "offline") break;
      }
    }
  });

  const baseCfg = {
    account: "default",
    accountExplicit: true,
    email: "",
    emailExplicit: true,
    port: livePort,
    pinArtifacts: true,
    artifactReadFallback: true,
    artifactMode: "all-to-one",
    artifactModeExplicit: true,
    pinRc: true,
    upstreamDirect: true,
    upstreamProxyPort: 0,
  };
  const h1 = await ensureRunning(baseCfg, false, baseOpts);
  lastPid = h1.pid;
  assert.equal(h1.inferenceCustom.enabled, false);

  const customPortUnused = await getFreePort();
  const h2 = await ensureRunning(
    {
      ...baseCfg,
      inferenceUrl: `http://127.0.0.1:${customPortUnused}/v1`,
      inferenceUrlExplicit: true,
      inferenceModel: "kimi-for-coding",
      inferenceModelExplicit: true,
    },
    false,
    baseOpts,
  );
  lastPid = h2.pid;
  assert.notEqual(h2.pid, h1.pid);
  assert.equal(h2.inferenceCustom.enabled, true);
  assert.equal(h2.inferenceCustom.model, "kimi-for-coding");
  assert.equal(loadPersistedConfig(baseOpts.configFile).inferenceModel, "kimi-for-coding");

  // Changing inferenceModel triggers restart cleanly
  const h3 = await ensureRunning(
    {
      ...baseCfg,
      inferenceUrl: `http://127.0.0.1:${customPortUnused}/v1`,
      inferenceUrlExplicit: true,
      inferenceModel: "kimi-k2-thinking",
      inferenceModelExplicit: true,
    },
    false,
    baseOpts,
  );
  lastPid = h3.pid;
  assert.notEqual(h3.pid, h2.pid);
  assert.equal(h3.inferenceCustom.model, "kimi-k2-thinking");

  // Clearing inferenceUrl back to "" turns feature OFF on restart
  const h4 = await ensureRunning(
    {
      ...baseCfg,
      inferenceUrl: "",
      inferenceUrlExplicit: true,
      inferenceModel: "",
      inferenceModelExplicit: true,
    },
    false,
    baseOpts,
  );
  lastPid = h4.pid;
  assert.notEqual(h4.pid, h3.pid);
  assert.equal(h4.inferenceCustom.enabled, false);
});

test("live createPinServer split-routing, secret isolation, model rewriting, SSE streaming, SSRF DNS protection, and fail-closed 503", async (t) => {
  const tmpDir = mkdtempSync(join(tmpdir(), "personal-pin-infer-live-"));
  t.after(() => rmSync(tmpDir, { recursive: true, force: true }));

  const pkiDir = join(tmpDir, "pki");
  mkdirSync(pkiDir, { recursive: true });
  const caKey = join(pkiDir, "ca.key");
  const caCert = join(pkiDir, "ca.pem");
  runOpenssl([
    "req", "-x509", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
    "-nodes", "-keyout", caKey, "-out", caCert, "-days", "1", "-subj", "/CN=Custom-Test-CA",
  ]);
  const srvKey = join(pkiDir, "srv.key");
  const srvCsr = join(pkiDir, "srv.csr");
  const srvExt = join(pkiDir, "srv.ext");
  const srvCert = join(pkiDir, "srv.pem");
  writeFileSync(
    srvExt,
    [
      "basicConstraints=CA:FALSE",
      "keyUsage=digitalSignature,keyEncipherment",
      "extendedKeyUsage=serverAuth",
      "subjectAltName=DNS:api.anthropic.com,DNS:mcp-proxy.anthropic.com,DNS:custom.provider.test,DNS:localhost,IP:127.0.0.1",
    ].join("\n") + "\n",
  );
  runOpenssl([
    "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
    "-nodes", "-keyout", srvKey, "-out", srvCsr, "-subj", "/CN=api.anthropic.com",
  ]);
  runOpenssl([
    "x509", "-req", "-in", srvCsr, "-CA", caCert, "-CAkey", caKey, "-CAcreateserial",
    "-out", srvCert, "-days", "1", "-sha256", "-extfile", srvExt,
  ]);
  const pki = {
    caCertPath: caCert,
    caKeyPath: caKey,
    caPem: readFileSync(caCert, "utf8"),
    serverKey: readFileSync(srvKey),
    serverCert: readFileSync(srvCert),
  };

  const credsPath = join(tmpDir, ".credentials.json");
  const pinnedTok = ["pinned", "oauth", "secret", "111"].join("-");
  const sessionTok = ["session", "oauth", "secret", "222"].join("-");
  const customKey = ["sk", "custom", "endpoint", "777"].join("-");
  writeCredsAtomic(credsPath, {
    accessToken: pinnedTok,
    refreshToken: ["pinned", "refresh", "111"].join("-"),
    expiresAt: Date.now() + 8 * 3600 * 1000,
    organizationUuid: "org-pinned-acct",
  });

  const anthropicReqs = [];
  const anthropicServer = https.createServer({ key: pki.serverKey, cert: pki.serverCert }, (req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      anthropicReqs.push({
        method: req.method,
        url: req.url,
        headers: { ...req.headers },
        body: Buffer.concat(chunks).toString("utf8"),
      });
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ upstream: "anthropic", url: req.url }));
    });
  });
  await new Promise((r) => anthropicServer.listen(0, "127.0.0.1", r));
  const anthropicPort = anthropicServer.address().port;

  const customReqs = [];
  const customServer = https.createServer({ key: pki.serverKey, cert: pki.serverCert }, (req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const bodyStr = Buffer.concat(chunks).toString("utf8");
      customReqs.push({
        method: req.method,
        url: req.url,
        headers: { ...req.headers },
        body: bodyStr,
      });
      if (req.url === "/coding/v1/messages" && bodyStr.includes('"stream":true')) {
        res.writeHead(200, { "Content-Type": "text/event-stream", "Cache-Control": "no-cache" });
        res.write('event: message_start\ndata: {"type":"message_start"}\n\n');
        setTimeout(() => {
          res.write('event: message_stop\ndata: {"type":"message_stop"}\n\n');
          res.end();
        }, 15);
        return;
      }
      if (req.url?.startsWith("/coding/v1/models")) {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ data: [{ id: "kimi-k2-thinking", display_name: "Kimi K2 Thinking" }] }));
        return;
      }
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ upstream: "custom", url: req.url, body: bodyStr ? JSON.parse(bodyStr) : null }));
    });
  });
  await new Promise((r) => customServer.listen(0, "127.0.0.1", r));
  const customPort = customServer.address().port;

  t.after(async () => {
    anthropicServer.closeAllConnections?.();
    customServer.closeAllConnections?.();
    await Promise.all([
      new Promise((r) => anthropicServer.close(r)),
      new Promise((r) => customServer.close(r)),
    ]);
  });

  // 1. Default OFF: POST /v1/messages and GET /v1/models go to Anthropic upstream
  const offServer = await createPinServer(
    { account: "personal", port: 0, inferenceUrl: "" },
    {
      certDir: join(tmpDir, "certs-off"),
      caCertPath: pki.caCertPath,
      caKeyPath: pki.caKeyPath,
      upstreamCaCert: pki.caPem,
      credsPath,
      configFile: null,
      logFile: join(tmpDir, "off.log"),
      disableUpstreamProxy: true,
      upstreamHostMap: {
        "api.anthropic.com": { host: "127.0.0.1", port: anthropicPort, servername: "api.anthropic.com" },
        "mcp-proxy.anthropic.com": { host: "127.0.0.1", port: anthropicPort, servername: "mcp-proxy.anthropic.com" },
      },
    },
  );
  t.after(() => offServer.close());
  assert.equal(offServer.healthSnapshot().inferenceCustom.enabled, false);

  const offMsg = await proxyHttpsRequest(offServer.port, pki.caPem, {
    method: "POST",
    path: "/v1/messages",
    headers: { Authorization: `Bearer ${sessionTok}`, "Content-Type": "application/json" },
    body: JSON.stringify({ model: "claude-sonnet-4-6", messages: [] }),
  });
  assert.equal(offMsg.statusCode, 200);
  assert.equal(JSON.parse(offMsg.body).upstream, "anthropic");
  const offModels = await proxyHttpsRequest(offServer.port, pki.caPem, {
    method: "GET",
    path: "/v1/models",
    headers: { Authorization: `Bearer ${sessionTok}` },
  });
  assert.equal(offModels.statusCode, 200);
  assert.equal(JSON.parse(offModels.body).upstream, "anthropic");
  assert.equal(customReqs.length, 0);
  assert.equal(offServer.healthSnapshot().counts.inference_custom, 0);

  // 2. Opt-in ON with split routing, x-api-key header, model rewriting + custom-ID passthrough, SSE, and isolation
  anthropicReqs.length = 0;
  customReqs.length = 0;
  const keyFile = join(tmpDir, "custom.key");
  writeFileSync(keyFile, `${customKey}\n`, { mode: 0o600 });
  chmodSync(keyFile, 0o600);

  const onServer = await createPinServer(
    {
      account: "personal",
      port: 0,
      inferenceUrl: "https://custom.provider.test/coding",
      inferenceModel: "opus=kimi-k2-thinking,default=kimi-for-coding",
      inferenceAuthHeader: "x-api-key",
      inferenceApiKeyFile: keyFile,
      pinArtifacts: true,
      pinRc: true,
    },
    {
      certDir: join(tmpDir, "certs-on"),
      caCertPath: pki.caCertPath,
      caKeyPath: pki.caKeyPath,
      upstreamCaCert: pki.caPem,
      credsPath,
      configFile: null,
      logFile: join(tmpDir, "on.log"),
      disableUpstreamProxy: true,
      upstreamHostMap: {
        "api.anthropic.com": { host: "127.0.0.1", port: anthropicPort, servername: "api.anthropic.com" },
        "mcp-proxy.anthropic.com": { host: "127.0.0.1", port: anthropicPort, servername: "mcp-proxy.anthropic.com" },
        "custom.provider.test": { host: "127.0.0.1", port: customPort, servername: "custom.provider.test" },
      },
    },
  );
  t.after(() => onServer.close());

  const snap = onServer.healthSnapshot();
  assert.equal(snap.inferenceCustom.enabled, true);
  assert.equal(snap.inferenceCustom.keyConfigured, true);
  assert.equal(snap.inferenceCustom.keySource, "file");
  assert.equal(JSON.stringify(snap).includes(customKey), false);

  // POST /v1/messages with Claude model -> rewritten via tier map, OAuth stripped, custom key injected
  const customMsg = await proxyHttpsRequest(onServer.port, pki.caPem, {
    method: "POST",
    path: "/v1/messages?beta=true",
    headers: {
      Authorization: `Bearer ${sessionTok}`,
      "X-Organization-Uuid": "org-session",
      "X-Trusted-Device-Token": ["dev", "sess", "001"].join("-"),
      "X-Anthropic-Billing-Header": "cc-billing",
      Cookie: "session=secret",
      "Anthropic-Beta": "oauth-2025-04-20, claude-code-20250219, interleaved-thinking-2025-05-14",
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ model: "claude-opus-4-6", messages: [{ role: "user", content: "hi" }] }),
  });
  assert.equal(customMsg.statusCode, 200);
  assert.equal(anthropicReqs.length, 0);
  assert.equal(customReqs.length, 1);
  assert.equal(customReqs[0].url, "/coding/v1/messages?beta=true");
  assert.equal(customReqs[0].headers["x-api-key"], customKey);
  assert.equal(customReqs[0].headers.authorization, undefined);
  assert.equal(customReqs[0].headers["x-organization-uuid"], undefined);
  assert.equal(customReqs[0].headers["x-trusted-device-token"], undefined);
  assert.equal(customReqs[0].headers["x-anthropic-billing-header"], undefined);
  assert.equal(customReqs[0].headers.cookie, undefined);
  assert.equal(customReqs[0].headers["anthropic-beta"], "claude-code-20250219,interleaved-thinking-2025-05-14");
  assert.equal(customReqs[0].headers.host, "custom.provider.test");
  assert.equal(JSON.parse(customReqs[0].body).model, "kimi-k2-thinking");

  // POST /v1/messages with custom /model ID -> preserved untouched!
  const passthroughMsg = await proxyHttpsRequest(onServer.port, pki.caPem, {
    method: "POST",
    path: "/v1/messages",
    headers: { Authorization: `Bearer ${sessionTok}`, "Content-Type": "application/json" },
    body: JSON.stringify({ model: "glm-4.7", messages: [] }),
  });
  assert.equal(passthroughMsg.statusCode, 200);
  assert.equal(JSON.parse(customReqs.at(-1).body).model, "glm-4.7");

  // POST /v1/messages/count_tokens -> custom endpoint
  const countTokRes = await proxyHttpsRequest(onServer.port, pki.caPem, {
    method: "POST",
    path: "/v1/messages/count_tokens",
    headers: { Authorization: `Bearer ${sessionTok}`, "Content-Type": "application/json" },
    body: JSON.stringify({ model: "claude-sonnet-4-6", messages: [] }),
  });
  assert.equal(countTokRes.statusCode, 200);
  assert.equal(customReqs.at(-1).url, "/coding/v1/messages/count_tokens");
  assert.equal(JSON.parse(customReqs.at(-1).body).model, "kimi-for-coding");

  // SSE streaming from custom endpoint
  const sseRes = await proxyHttpsRequest(onServer.port, pki.caPem, {
    method: "POST",
    path: "/v1/messages",
    headers: { Authorization: `Bearer ${sessionTok}`, "Content-Type": "application/json", Accept: "text/event-stream" },
    body: JSON.stringify({ model: "claude-sonnet-4-6", stream: true, messages: [] }),
  });
  assert.equal(sseRes.statusCode, 200);
  assert.match(sseRes.body, /message_start/);
  assert.match(sseRes.body, /message_stop/);

  // GET /v1/models and GET /v1/models/* -> custom endpoint with OAuth stripped
  const customModelsRes = await proxyHttpsRequest(onServer.port, pki.caPem, {
    method: "GET",
    path: "/v1/models",
    headers: { Authorization: `Bearer ${sessionTok}`, "Anthropic-Beta": "oauth-2025-04-20" },
  });
  assert.equal(customModelsRes.statusCode, 200);
  assert.equal(customReqs.at(-1).url, "/coding/v1/models");
  assert.equal(customReqs.at(-1).headers.authorization, undefined);
  assert.equal(customReqs.at(-1).headers["anthropic-beta"], undefined);
  assert.equal(customReqs.at(-1).headers["x-api-key"], customKey);
  assert.equal(anthropicReqs.length, 0);

  // Non-inference routes (/api/claude_code/*, /v1/sessions*, /v1/oauth/*) go ONLY to Anthropic and NEVER get customKey!
  for (const [routePath, expectedAuth] of [
    ["/api/claude_code/check", `Bearer ${sessionTok}`],
    ["/v1/oauth/token", `Bearer ${sessionTok}`],
    ["/v1/sessions/sess_1", `Bearer ${pinnedTok}`],
    ["/v1/environments/bridge", `Bearer ${pinnedTok}`],
  ]) {
    const r = await proxyHttpsRequest(onServer.port, pki.caPem, {
      method: "GET",
      path: routePath,
      headers: { Authorization: `Bearer ${sessionTok}` },
    });
    assert.equal(r.statusCode, 200);
    assert.equal(JSON.parse(r.body).upstream, "anthropic");
    const lastAnthropic = anthropicReqs.at(-1);
    assert.equal(lastAnthropic.url, routePath);
    assert.equal(lastAnthropic.headers.authorization, expectedAuth);
    assert.equal(lastAnthropic.headers["x-api-key"], undefined);
  }
  const afterHealth = onServer.healthSnapshot();
  assert.equal(afterHealth.counts.inference, 0);
  assert.equal(afterHealth.counts.inference_custom, 5);

  // Oversized JSON body (>16MB, both Content-Length and chunked) fails closed with 413 when model rewriting is active
  const oversizeBuf = Buffer.alloc(16 * 1024 * 1024 + 512, 0x20);
  const bigRes = await proxyHttpsRequest(onServer.port, pki.caPem, {
    method: "POST",
    path: "/v1/messages",
    headers: {
      Authorization: `Bearer ${sessionTok}`,
      "Content-Type": "application/json",
      "Content-Length": String(oversizeBuf.length),
    },
    body: oversizeBuf,
  });
  assert.equal(bigRes.statusCode, 413);
  assert.equal(JSON.parse(bigRes.body).error.type, "request_too_large");

  const bigChunkedRes = await proxyHttpsRequest(onServer.port, pki.caPem, {
    method: "POST",
    path: "/v1/messages",
    headers: {
      Authorization: `Bearer ${sessionTok}`,
      "Content-Type": "application/json",
      "Transfer-Encoding": "chunked",
    },
    body: oversizeBuf,
  });
  assert.equal(bigChunkedRes.statusCode, 413);
  assert.equal(JSON.parse(bigChunkedRes.body).error.type, "request_too_large");

  // 3. Bearer auth mode live check + fail-closed 503 when key missing on external HTTPS (never falls back to Anthropic)
  const bearerProxy = await createPinServer(
    {
      account: "personal",
      port: 0,
      inferenceUrl: "https://custom.provider.test/coding",
      inferenceAuthHeader: "bearer",
      inferenceApiKeyEnv: "CUSTOM_BEARER_KEY",
    },
    {
      certDir: join(tmpDir, "certs-bearer"),
      caCertPath: pki.caCertPath,
      caKeyPath: pki.caKeyPath,
      upstreamCaCert: pki.caPem,
      credsPath,
      configFile: null,
      logFile: join(tmpDir, "bearer.log"),
      disableUpstreamProxy: true,
      env: { CUSTOM_BEARER_KEY: customKey },
      upstreamHostMap: {
        "api.anthropic.com": { host: "127.0.0.1", port: anthropicPort, servername: "api.anthropic.com" },
        "custom.provider.test": { host: "127.0.0.1", port: customPort, servername: "custom.provider.test" },
      },
    },
  );
  t.after(() => bearerProxy.close());
  const bearerMsg = await proxyHttpsRequest(bearerProxy.port, pki.caPem, {
    method: "POST",
    path: "/v1/messages",
    headers: { Authorization: `Bearer ${sessionTok}`, "Content-Type": "application/json" },
    body: JSON.stringify({ model: "claude-sonnet-4-6", messages: [] }),
  });
  assert.equal(bearerMsg.statusCode, 200);
  assert.equal(customReqs.at(-1).headers.authorization, `Bearer ${customKey}`);
  assert.equal(customReqs.at(-1).headers["x-api-key"], undefined);

  const beforeFailCount = anthropicReqs.length;
  const missingKeyServer = await createPinServer(
    {
      account: "personal",
      port: 0,
      inferenceUrl: "https://custom.provider.test/v1",
      inferenceAuthHeader: "bearer",
      inferenceApiKeyEnv: "UNSET_CUSTOM_KEY_FOR_TEST",
    },
    {
      certDir: join(tmpDir, "certs-missing"),
      caCertPath: pki.caCertPath,
      caKeyPath: pki.caKeyPath,
      upstreamCaCert: pki.caPem,
      credsPath,
      configFile: null,
      logFile: join(tmpDir, "missing.log"),
      disableUpstreamProxy: true,
      env: {},
      upstreamHostMap: {
        "api.anthropic.com": { host: "127.0.0.1", port: anthropicPort, servername: "api.anthropic.com" },
      },
    },
  );
  t.after(() => missingKeyServer.close());
  assert.equal(missingKeyServer.healthSnapshot().inferenceCustom.keyConfigured, false);
  const fail503 = await proxyHttpsRequest(missingKeyServer.port, pki.caPem, {
    method: "POST",
    path: "/v1/messages",
    headers: { Authorization: `Bearer ${sessionTok}`, "Content-Type": "application/json" },
    body: JSON.stringify({ model: "claude-sonnet-4-6", messages: [] }),
  });
  assert.equal(fail503.statusCode, 503);
  assert.equal(JSON.parse(fail503.body).error.type, "configuration_error");
  assert.equal(anthropicReqs.length, beforeFailCount);

  // 4. Keyless loopback HTTP works and receives no OAuth headers
  const lbReqs = [];
  const lbHttpServer = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      lbReqs.push({ url: req.url, headers: { ...req.headers }, body: Buffer.concat(chunks).toString("utf8") });
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true }));
    });
  });
  await new Promise((r) => lbHttpServer.listen(0, "127.0.0.1", r));
  const lbPort = lbHttpServer.address().port;
  t.after(() => new Promise((r) => lbHttpServer.close(r)));

  const lbProxy = await createPinServer(
    {
      account: "personal",
      port: 0,
      inferenceUrl: `http://127.0.0.1:${lbPort}/v1`,
      inferenceAuthHeader: "bearer",
      inferenceApiKeyEnv: "UNSET_KEY_FOR_LB",
    },
    {
      certDir: join(tmpDir, "certs-lb"),
      caCertPath: pki.caCertPath,
      caKeyPath: pki.caKeyPath,
      credsPath,
      configFile: null,
      logFile: join(tmpDir, "lb.log"),
      disableUpstreamProxy: true,
      env: {},
    },
  );
  t.after(() => lbProxy.close());
  const lbRes = await proxyHttpsRequest(lbProxy.port, pki.caPem, {
    method: "POST",
    path: "/v1/messages",
    headers: { Authorization: `Bearer ${sessionTok}`, "Content-Type": "application/json" },
    body: JSON.stringify({ model: "claude-sonnet-4-6", messages: [] }),
  });
  assert.equal(lbRes.statusCode, 200);
  assert.equal(lbReqs[0].url, "/v1/messages");
  assert.equal(lbReqs[0].headers.authorization, undefined);
  assert.equal(lbReqs[0].headers["x-api-key"], undefined);

  // 5. DNS rebinding SSRF check rejects IMDS/private resolved IP on non-loopback HTTPS before connecting
  const ssrfProxy = await createPinServer(
    {
      account: "personal",
      port: 0,
      inferenceUrl: "https://rebind.example.test/v1",
      inferenceApiKeyEnv: "REBIND_TEST_KEY",
    },
    {
      certDir: join(tmpDir, "certs-ssrf"),
      caCertPath: pki.caCertPath,
      caKeyPath: pki.caKeyPath,
      credsPath,
      configFile: null,
      logFile: join(tmpDir, "ssrf.log"),
      disableUpstreamProxy: true,
      env: { REBIND_TEST_KEY: customKey },
      dnsLookupFn: async () => [{ address: "169.254.169.254", family: 4 }],
    },
  );
  t.after(() => ssrfProxy.close());
  const ssrfRes = await proxyHttpsRequest(ssrfProxy.port, pki.caPem, {
    method: "POST",
    path: "/v1/messages",
    headers: { Authorization: `Bearer ${sessionTok}`, "Content-Type": "application/json" },
    body: JSON.stringify({ model: "claude-sonnet-4-6", messages: [] }),
  });
  assert.equal(ssrfRes.statusCode, 403);
  assert.equal(JSON.parse(ssrfRes.body).error.type, "forbidden_error");
});

test("personal-pin models parsing, /v1/models discovery, 404 fallback, --sync backup/idempotency/--replace, and --clear", async (t) => {
  const tmpDir = mkdtempSync(join(tmpdir(), "personal-pin-models-"));
  t.after(() => rmSync(tmpDir, { recursive: true, force: true }));

  // 1. parseModelsListResponse & extractFallbackModelsFromSpec
  assert.deepEqual(
    parseModelsListResponse({
      data: [
        { id: "kimi-k2-thinking", display_name: "Kimi K2 Thinking" },
        { id: "kimi-for-coding" },
      ],
    }),
    [
      { id: "kimi-k2-thinking", label: "Kimi K2 Thinking", description: "" },
      { id: "kimi-for-coding", label: "kimi-for-coding", description: "" },
    ],
  );
  assert.deepEqual(
    parseModelsListResponse({
      models: [{ name: "glm-4.7", description: "GLM 4.7" }],
    }),
    [{ id: "glm-4.7", label: "glm-4.7", description: "GLM 4.7" }],
  );
  assert.deepEqual(extractFallbackModelsFromSpec("opus=k2,sonnet=k1,default=k1"), [
    { id: "k2", label: "k2", description: "" },
    { id: "k1", label: "k1", description: "" },
  ]);

  // 2. Live HTTP loopback mock for models list + 404 fallback
  let return404 = false;
  const modelReqs = [];
  const customModelsSrv = http.createServer((req, res) => {
    modelReqs.push({ url: req.url, headers: { ...req.headers } });
    if (return404) {
      res.writeHead(404, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "not_found" }));
      return;
    }
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(
      JSON.stringify({
        data: [
          { id: "kimi-k2-thinking", display_name: "Kimi K2 Thinking" },
          { id: "kimi-for-coding", display_name: "Kimi Coding" },
          { id: "other-model", display_name: "Other Model" },
        ],
      }),
    );
  });
  await new Promise((r) => customModelsSrv.listen(0, "127.0.0.1", r));
  const mPort = customModelsSrv.address().port;
  t.after(() => new Promise((r) => customModelsSrv.close(r)));

  const settingsPath = join(tmpDir, ".claude", "settings.json");
  mkdirSync(dirname(settingsPath), { recursive: true });
  writeFileSync(
    settingsPath,
    JSON.stringify({
      theme: "dark",
      modelPicker: {
        options: [{ model: "user-owned-model", label: "User Owned", description: "Manual entry", behavesAs: "claude-opus-4-6" }],
      },
    }),
    { mode: 0o600 },
  );

  const testBearer = ["sk", "models", "bearer", "321"].join("-");
  const fetched = await fetchCustomModels(
    {
      inferenceUrl: `http://127.0.0.1:${mPort}/v1`,
      inferenceAuthHeader: "bearer",
      inferenceApiKeyEnv: "MODELS_TEST_KEY",
    },
    { env: { MODELS_TEST_KEY: testBearer } },
  );
  assert.equal(fetched.models.length, 3);
  assert.equal(modelReqs[0].url, "/v1/models");
  assert.equal(modelReqs[0].headers.authorization, `Bearer ${testBearer}`);

  // --sync with filter + backup + user option preservation + idempotency
  const outBuf = [];
  const syncRes1 = await runModelsCommand(
    {
      cmd: "models",
      inferenceUrl: `http://127.0.0.1:${mPort}/v1`,
      inferenceAuthHeader: "bearer",
      inferenceApiKeyEnv: "MODELS_TEST_KEY",
      modelsSync: true,
      modelsFilter: "kimi",
      modelsBehavesAs: "claude-sonnet-4-6",
      modelsSettingsPath: settingsPath,
      json: true,
    },
    { env: { HOME: tmpDir, MODELS_TEST_KEY: testBearer }, configFile: null, writeOut: (s) => outBuf.push(s) },
  );
  assert.equal(syncRes1.syncedCount, 2);
  assert.equal(syncRes1.replaceBuiltInOptions, false);
  assert.ok(syncRes1.backupPath && existsSync(syncRes1.backupPath));
  assert.equal(statSync(syncRes1.backupPath).mode & 0o777, 0o600);

  const afterSync1 = JSON.parse(readFileSync(settingsPath, "utf8"));
  assert.equal(afterSync1.theme, "dark");
  assert.equal(afterSync1.modelPicker.replaceBuiltInOptions, false);
  assert.equal(afterSync1.modelPicker.options.length, 3);
  assert.equal(afterSync1.modelPicker.options[0].model, "user-owned-model");
  assert.equal(afterSync1.modelPicker.options[1].description, `Custom via 127.0.0.1:${mPort} [personal-pin]`);
  assert.equal(afterSync1.modelPicker.options[1].behavesAs, "claude-sonnet-4-6");

  // Re-running --sync with --replace is idempotent and sets replaceBuiltInOptions: true
  const syncRes2 = await runModelsCommand(
    {
      cmd: "models",
      inferenceUrl: `http://127.0.0.1:${mPort}/v1`,
      modelsSync: true,
      modelsReplace: true,
      modelsFilter: "kimi",
      modelsBehavesAs: "claude-opus-4-6",
      modelsSettingsPath: settingsPath,
    },
    { env: { HOME: tmpDir, MODELS_TEST_KEY: testBearer }, configFile: null, writeOut: () => {} },
  );
  assert.equal(syncRes2.syncedCount, 2);
  const afterSync2 = JSON.parse(readFileSync(settingsPath, "utf8"));
  assert.equal(afterSync2.modelPicker.replaceBuiltInOptions, true);
  assert.equal(afterSync2.modelPicker.options.length, 3);
  assert.equal(afterSync2.modelPicker.options[1].behavesAs, "claude-opus-4-6");

  // 404 fallback to inferenceModel
  return404 = true;
  const fallbackRes = await runModelsCommand(
    {
      cmd: "models",
      inferenceUrl: `http://127.0.0.1:${mPort}/v1`,
      inferenceModel: "opus=kimi-k2-thinking,default=kimi-for-coding",
      modelsSync: true,
      modelsBehavesAs: "claude-sonnet-4-6",
      modelsSettingsPath: settingsPath,
    },
    { env: { HOME: tmpDir }, configFile: null, writeOut: () => {} },
  );
  assert.equal(fallbackRes.source, "inferenceModel_fallback");
  assert.equal(fallbackRes.syncedCount, 2);

  // --clear removes [personal-pin] rows while preserving user rows
  const clearRes1 = await runModelsCommand(
    { cmd: "models", modelsClear: true, modelsSettingsPath: settingsPath },
    { env: { HOME: tmpDir }, configFile: null, writeOut: () => {} },
  );
  assert.equal(clearRes1.clearedCount, 2);
  assert.equal(clearRes1.remainingCount, 1);
  const afterClear1 = JSON.parse(readFileSync(settingsPath, "utf8"));
  assert.equal(afterClear1.modelPicker.options.length, 1);
  assert.equal(afterClear1.modelPicker.options[0].model, "user-owned-model");

  // --clear deletes modelPicker completely when no options remain
  const clearAllPath = join(tmpDir, "only-pin-settings.json");
  syncModelsToSettings({
    settingsPath: clearAllPath,
    models: [{ id: "glm-4.7", label: "GLM 4.7" }],
    host: "open.bigmodel.cn",
  });
  const clearRes2 = clearModelsFromSettings({ settingsPath: clearAllPath });
  assert.equal(clearRes2.clearedCount, 1);
  assert.equal(clearRes2.remainingCount, 0);
  const afterClear2 = JSON.parse(readFileSync(clearAllPath, "utf8"));
  assert.equal("modelPicker" in afterClear2, false);
});

test("hooks/register.ts custom inference flag forwarding, /rc conflict warning, status badge, ANTHROPIC_CUSTOM_MODEL_OPTION, and /personal-pin models", async () => {
  // 1. Flag forwarding + /rc conflict warning + auto ANTHROPIC_CUSTOM_MODEL_OPTION* + status badge
  const hCustom = createHookHarness(
    {
      targetAccount: "personal",
      targetEmail: "pin@example.com",
      proxyPort: 43118,
      inferenceUrl: "https://api.kimi.com/coding",
      inferenceModel: "kimi-for-coding",
      inferenceAuthHeader: "bearer",
      inferenceApiKeyEnv: "KIMI_KEY",
    },
    {
      env: {
        ANTHROPIC_BASE_URL: "https://api.kimi.com/coding",
        ANTHROPIC_API_KEY: ["sk", "conflict", "001"].join("-"),
      },
      processRun: async (argv) => {
        if (argv.includes("models")) {
          return { exitCode: 0, stdout: "[personal-pin] Synced 2 custom model(s).", stderr: "" };
        }
        return {
          exitCode: 0,
          stdout: JSON.stringify({
            ok: true,
            caTrusted: true,
            artifactMode: "all-to-one",
            inferenceCustom: {
              enabled: true,
              origin: "https://api.kimi.com",
              host: "api.kimi.com",
              model: "kimi-for-coding",
              authHeader: "bearer",
              keyConfigured: true,
              keySource: "env",
            },
          }),
          stderr: "",
        };
      },
    },
  );
  await hCustom.handlers.get("session.start")(hCustom.$, {}, async () => ({}));
  assert.deepEqual(hCustom.runCalls[0], [
    "node",
    "/plugin-root/bin/pin-daemon.mjs",
    "ensure",
    "--json",
    "--account",
    "personal",
    "--email",
    "pin@example.com",
    "--port",
    "43118",
    "--pin-artifacts",
    "1",
    "--artifact-read-fallback",
    "1",
    "--pin-rc",
    "1",
    "--quota-failover",
    "0",
    "--inference-url",
    "https://api.kimi.com/coding",
    "--inference-model",
    "kimi-for-coding",
    "--inference-auth-header",
    "bearer",
    "--inference-api-key-env",
    "KIMI_KEY",
    "--inference-api-key-file",
    "",
  ]);
  assert.equal(hCustom.statuses.at(-1), "pin@example.com · all-to-one · llm:api.kimi.com (kimi-for-coding)");
  assert.ok(hCustom.toasts.some((t) => /ANTHROPIC_BASE_URL.*ANTHROPIC_API_KEY.*hides \/rc/.test(t.msg)));
  assert.ok(hCustom.logs.some((l) => l.opts?.to === "transcript" && /hides \/rc/.test(l.msg)));
  assert.equal(hCustom.envMap.get("ANTHROPIC_CUSTOM_MODEL_OPTION"), "kimi-for-coding");
  assert.equal(hCustom.envMap.get("ANTHROPIC_CUSTOM_MODEL_OPTION_NAME"), "kimi-for-coding");
  assert.equal(hCustom.envMap.get("ANTHROPIC_CUSTOM_MODEL_OPTION_DESCRIPTION"), "Custom inference via api.kimi.com");

  // 2. Missing key on external endpoint shows llm:!key + toast warning; keyless loopback stays quiet
  const hMissingKey = createHookHarness(
    { targetAccount: "default", inferenceUrl: "https://api.kimi.com/coding" },
    {
      processRun: async () => ({
        exitCode: 0,
        stdout: JSON.stringify({
          ok: true,
          caTrusted: true,
          artifactMode: "all-to-one",
          inferenceCustom: {
            enabled: true,
            origin: "https://api.kimi.com",
            host: "api.kimi.com",
            model: "",
            authHeader: "x-api-key",
            keyConfigured: false,
            keySource: "none",
          },
        }),
        stderr: "",
      }),
    },
  );
  await hMissingKey.handlers.get("session.start")(hMissingKey.$, {}, async () => ({}));
  assert.equal(hMissingKey.statuses.at(-1), "default · all-to-one · llm:!key");
  assert.ok(hMissingKey.toasts.some((t) => /fail closed \(HTTP 503\)/.test(t.msg)));
  assert.equal(hMissingKey.envMap.get("ANTHROPIC_CUSTOM_MODEL_OPTION"), undefined);

  const hLoopback = createHookHarness(
    { targetAccount: "default", inferenceUrl: "http://127.0.0.1:4000/v1" },
    {
      processRun: async () => ({
        exitCode: 0,
        stdout: JSON.stringify({
          ok: true,
          caTrusted: true,
          artifactMode: "all-to-one",
          inferenceCustom: {
            enabled: true,
            origin: "http://127.0.0.1:4000",
            host: "127.0.0.1:4000",
            model: "",
            authHeader: "x-api-key",
            keyConfigured: false,
            keySource: "none",
          },
        }),
        stderr: "",
      }),
    },
  );
  await hLoopback.handlers.get("session.start")(hLoopback.$, {}, async () => ({}));
  assert.equal(hLoopback.toasts.length, 0);
  assert.equal(hLoopback.statuses.at(-1), "default · all-to-one · llm:127.0.0.1:4000");

  // 3. /personal-pin models command forwarding and validation
  const resSync = await hCustom.handlers.get("command.run")(hCustom.$, {
    args: "models --sync --replace --behaves-as claude-sonnet-4-6",
  });
  assert.equal(resSync.text, "[personal-pin] Synced 2 custom model(s).");
  assert.deepEqual(hCustom.runCalls.at(-1), [
    "node",
    "/plugin-root/bin/pin-daemon.mjs",
    "models",
    "--sync",
    "--replace",
    "--behaves-as",
    "claude-sonnet-4-6",
    "--port",
    "43118",
    "--inference-url",
    "https://api.kimi.com/coding",
    "--inference-model",
    "kimi-for-coding",
    "--inference-auth-header",
    "bearer",
    "--inference-api-key-env",
    "KIMI_KEY",
    "--inference-api-key-file",
    "",
  ]);

  const badModels = await hCustom.handlers.get("command.run")(hCustom.$, { args: "models --bogus" });
  assert.match(badModels.text, /Unsupported argument/);

  const parsedBad = parsePluginConfig({ inferenceApiKeyEnv: "bad-env" });
  assert.match(parsedBad.configError, /Invalid inferenceApiKeyEnv/);
  assert.equal(formatStatusBadge(parsePluginConfig({ targetAccount: "default" }), "all-to-one", null), "default · all-to-one");
});

test("status badges never repeat the plugin name that Claude Code already prefixes", () => {
  const cfg = parsePluginConfig({ targetAccount: "default", targetEmail: "work@example.com" });
  for (const mode of ["all-to-one", "all-to-all", "one-to-one", "read-only", "block", "off"]) {
    for (const pinRemoteControl of [true, false]) {
      const badge = formatStatusBadge({ ...cfg, pinRemoteControl }, mode, null);
      assert.doesNotMatch(badge, /^personal-pin:/, `badge for ${mode} must not start with the plugin name`);
    }
  }
});

test("security hardening: NAT64/mapped-IPv6 SSRF, --settings HOME/symlink containment, Keychain stdin-only writes, and CRLF cred hygiene", async (t) => {
  const tmpDir = mkdtempSync(join(tmpdir(), "personal-pin-sec-"));
  t.after(() => rmSync(tmpDir, { recursive: true, force: true }));

  // 1. NAT64, Teredo, documentation, discard, TEST-NET-2/3, and IPv4-mapped loopback SSRF defenses
  for (const blocked of [
    "64:ff9b::169.254.169.254",
    "64:ff9b::127.0.0.1",
    "64:ff9b::10.0.0.1",
    "64:ff9b:1::1",
    "2001::1",
    "2001:db8::1",
    "100::1",
    "198.51.100.1",
    "203.0.113.1",
  ]) {
    assert.equal(isBlockedConnectTarget(blocked), true, `expected ${blocked} to be blocked`);
  }
  for (const badUrl of [
    "https://[::ffff:127.0.0.1]:43118",
    "https://[::ffff:127.0.0.1]:4000",
    "https://[64:ff9b::169.254.169.254]/v1",
    "https://[64:ff9b::127.0.0.1]/v1",
    "https://[2001:db8::1]/v1",
  ]) {
    assert.throws(
      () => parseInferenceEndpoint(badUrl, { proxyPort: 43118 }),
      /blocked IP range|proxy port/i,
      `expected parseInferenceEndpoint to reject ${badUrl}`,
    );
  }
  assert.match(
    parsePluginConfig({ inferenceUrl: "https://[::ffff:127.0.0.1]:43118", proxyPort: 43118 }).configError,
    /not allowed/i,
  );
  assert.match(
    parsePluginConfig({ inferenceUrl: "https://[64:ff9b::169.254.169.254]/v1", proxyPort: 43118 }).configError,
    /not allowed/i,
  );
  assert.match(
    parsePluginConfig({ inferenceUrl: "http://127.0.0.2:43118", proxyPort: 43118 }).configError,
    /proxyPort 43118/,
  );

  // 2. --settings path containment inside $HOME, ancestor symlink escape rejection, and .json enforcement
  const fakeHome = join(tmpDir, "home");
  const outsideDir = join(tmpDir, "outside");
  mkdirSync(join(fakeHome, ".claude"), { recursive: true });
  mkdirSync(outsideDir, { recursive: true });
  symlinkSync(outsideDir, join(fakeHome, "linked-dir"));
  writeFileSync(join(outsideDir, "real.json"), "{}\n", { mode: 0o600 });
  symlinkSync(join(outsideDir, "real.json"), join(fakeHome, ".claude", "link-settings.json"));

  assert.equal(
    resolveSafeSettingsPath("", { HOME: fakeHome }),
    join(fakeHome, ".claude", "settings.json"),
  );
  assert.throws(
    () => resolveSafeSettingsPath(join(outsideDir, "real.json"), { HOME: fakeHome }),
    /outside HOME/i,
  );
  assert.throws(
    () => resolveSafeSettingsPath(join(fakeHome, "linked-dir", "sub", "settings.json"), { HOME: fakeHome }),
    /symlink/i,
  );
  assert.throws(
    () => resolveSafeSettingsPath(join(fakeHome, ".claude", "link-settings.json"), { HOME: fakeHome }),
    /symlink/i,
  );
  assert.throws(
    () => resolveSafeSettingsPath(join(fakeHome, ".bashrc"), { HOME: fakeHome }),
    /non-\.json/i,
  );
  await assert.rejects(
    () =>
      runModelsCommand(
        { cmd: "models", modelsClear: true, modelsSettingsPath: join(outsideDir, "real.json") },
        { env: { HOME: fakeHome }, configFile: null, writeOut: () => {} },
      ),
    /outside HOME/i,
  );

  // 3. writeMacOsKeychainCreds passes secrets only via `security -i` stdin (never argv) and read decodes hex fallback
  const calls = [];
  const fakeToken = ["oat", "secret", "never", "in", "argv"].join("-");
  const okWrite = writeMacOsKeychainCreds(
    { claudeAiOauth: { accessToken: fakeToken, refreshToken: "rt-1", expiresAt: 9999999999999 } },
    "Claude Code-credentials",
    (cmd, args, opts) => {
      calls.push({ cmd, args, opts });
      if (args[0] === "find-generic-password") {
        return { status: 0, stdout: '"acct"<blob>="testuser"\n', stderr: "" };
      }
      return { status: 0, stdout: "", stderr: "" };
    },
  );
  assert.equal(okWrite, true);
  assert.equal(calls.length, 2);
  assert.equal(calls[1].cmd, "security");
  assert.deepEqual(calls[1].args, ["-i"]);
  assert.equal(calls[1].args.join(" ").includes(fakeToken), false);
  assert.match(calls[1].opts.input, /^add-generic-password -U -a "testuser" -s "Claude Code-credentials" -X [0-9a-f]+\n$/);
  const hexMatch = calls[1].opts.input.match(/-X ([0-9a-f]+)\n$/);
  assert.ok(hexMatch);
  const decodedPayload = JSON.parse(Buffer.from(hexMatch[1], "hex").toString("utf8"));
  assert.equal(decodedPayload.claudeAiOauth.accessToken, fakeToken);

  // Reject quote/newline injection in Keychain account attribute
  const badWrite = writeMacOsKeychainCreds(
    { claudeAiOauth: { accessToken: fakeToken } },
    "Claude Code-credentials",
    (_cmd, args) => {
      if (args[0] === "find-generic-password") {
        return { status: 0, stdout: '"acct"<blob>="bad\nuser"\n', stderr: "" };
      }
      throw new Error("should not invoke security -i for invalid account attribute");
    },
  );
  assert.equal(badWrite, false);

  // readMacOsKeychainCreds handles hex-encoded output fallback
  const hexRead = readMacOsKeychainCreds("Claude Code-credentials", () => ({
    status: 0,
    stdout: `${hexMatch[1]}\n`,
    stderr: "",
  }));
  assert.equal(hexRead?.parsed?.claudeAiOauth?.accessToken, fakeToken);

  // 4. Malformed credentials with CRLF control chars are rejected before header injection
  const badCredsPath = join(tmpDir, "crlf-creds.json");
  writeFileSync(
    badCredsPath,
    JSON.stringify({
      claudeAiOauth: {
        accessToken: "tok\r\nX-Injected: evil",
        organizationUuid: "org\r\nBad: 1",
        expiresAt: Date.now() + 3_600_000,
      },
    }),
    { mode: 0o600 },
  );
  const badStore = createAuthStore({ credsPath: badCredsPath, claudeJsonPath: join(tmpDir, "none.json") });
  assert.equal(await badStore.getPinnedAuth("default"), null);
});

test("quota failover helpers: normalizeHarnessId, retry-after parsing, and quota exhaustion detection", () => {
  assert.deepEqual(HARNESS_IDS, ["claude", "codex", "kimi", "agy"]);
  assert.equal(normalizeHarnessId("claude"), "claude");
  assert.equal(normalizeHarnessId("codex"), "codex");
  assert.equal(normalizeHarnessId("kimi"), "kimi");
  assert.equal(normalizeHarnessId("agy"), "agy");
  assert.equal(normalizeHarnessId("antigravity"), "agy");
  assert.equal(normalizeHarnessId("ANTIGRAVITY"), "agy");
  assert.equal(normalizeHarnessId("Agy"), "agy");
  assert.equal(normalizeHarnessId("opencode"), null);
  assert.equal(normalizeHarnessId(""), null);
  assert.equal(normalizeHarnessId(42), null);

  const now = Date.now();
  assert.equal(parseRetryAfterMs("30", now), 30_000);
  assert.equal(parseRetryAfterMs("0", now), null);
  assert.equal(parseRetryAfterMs("-5", now), null);
  assert.equal(parseRetryAfterMs("abc", now), null);
  assert.equal(parseRetryAfterMs(new Date(now + 60_000).toUTCString(), now) !== null, true);
  assert.equal(parseRetryAfterMs(new Date(now - 60_000).toUTCString(), now), null);

  // HTTP 429 always signals quota, with or without a parseable body.
  assert.deepEqual(detectQuotaExhaustion(429, {}, Buffer.alloc(0)), { hit: true, reason: "http_429", retryAfterMs: null });
  assert.equal(
    detectQuotaExhaustion(429, { "retry-after": "45" }, Buffer.from(JSON.stringify({ error: { type: "rate_limit" } }))).retryAfterMs,
    45_000,
  );
  // Error body types: rate_limit / quota_exceeded / usage_limit (both envelope shapes).
  assert.equal(detectQuotaExhaustion(400, {}, Buffer.from(JSON.stringify({ error: { type: "rate_limit" } }))).hit, true);
  assert.equal(detectQuotaExhaustion(403, {}, Buffer.from(JSON.stringify({ error: { type: "quota_exceeded" } }))).reason, "error_quota_exceeded");
  assert.equal(detectQuotaExhaustion(401, {}, Buffer.from(JSON.stringify({ error: { error: { type: "usage_limit" } } }))).reason, "error_usage_limit");
  assert.equal(detectQuotaExhaustion(400, {}, Buffer.from(JSON.stringify({ type: "rate_limit" }))).hit, true);
  // Relative retry hint inside the error message.
  assert.equal(
    detectQuotaExhaustion(429, {}, Buffer.from(JSON.stringify({ error: { type: "usage_limit", message: "Usage limit reached, retry after: 5 minutes" } }))).retryAfterMs,
    300_000,
  );
  // Rate-limit headers reporting 100% usage.
  assert.equal(detectQuotaExhaustion(200, { "x-ratelimit-unified-used-percentage": "100" }, null).hit, true);
  assert.equal(detectQuotaExhaustion(200, { "anthropic-ratelimit-unified-5h-used": "100" }, null).reason, "ratelimit_headers");
  // No signal cases.
  assert.equal(detectQuotaExhaustion(200, {}, Buffer.from("{}")).hit, false);
  assert.equal(detectQuotaExhaustion(500, {}, Buffer.from(JSON.stringify({ error: { type: "api_error" } }))).hit, false);
  assert.equal(detectQuotaExhaustion(400, {}, Buffer.from(JSON.stringify({ error: { type: "authentication_error" } }))).hit, false);
  assert.equal(detectQuotaExhaustion(429.5, {}, null).hit, true);

  assert.equal(DEFAULT_QUOTA_FAILOVER_COOLDOWN_MS, 300_000);
});

test("quota failover discovery: harness accounts in ai-harness layout, symlink/traversal rejection, and connection specs", (t) => {
  const tmpDir = mkdtempSync(join(tmpdir(), "personal-pin-harness-"));
  t.after(() => rmSync(tmpDir, { recursive: true, force: true }));
  const root = join(tmpDir, "accounts-root");
  mkdirSync(root, { recursive: true });

  const mkAccount = (dir, credRel) => {
    const acctDir = join(root, dir);
    mkdirSync(join(acctDir, ...credRel.split("/").slice(0, -1).filter(Boolean)), { recursive: true });
    const creds = join(acctDir, credRel);
    writeFileSync(creds, JSON.stringify({ token: `tok-${dir.replace(/\//g, "-")}` }), { mode: 0o600 });
    return acctDir;
  };
  mkAccount("claude/personal", ".credentials.json");
  mkAccount("claude/work", ".credentials.json");
  mkAccount("codex/main", "auth.json");
  mkAccount("kimi/dev", "credentials/kimi-code.json");
  mkAccount("antigravity/main", ".gemini/antigravity-oauth-token");
  // Same account name in different harnesses must not collide.
  mkdirSync(join(root, "claude", "empty-claude"), { recursive: true });
  symlinkSync(mkAccount("claude/real-target", ".credentials.json"), join(root, "claude", "linked"));
  mkdirSync(join(root, "claude", "bad..name"), { recursive: true });
  writeFileSync(join(root, "claude", "bad..name", ".credentials.json"), "{}", { mode: 0o600 });
  // Literal 'agy' directory is NOT the ai-harness layout (canonical dir is 'antigravity').
  mkdirSync(join(root, "agy", "stray"), { recursive: true });
  writeFileSync(join(root, "agy", "stray", ".credentials.json"), "{}", { mode: 0o600 });

  assert.deepEqual(
    discoverHarnessAccounts("claude", root).map((a) => a.account).sort(),
    ["personal", "real-target", "work"],
  );
  assert.deepEqual(
    discoverHarnessAccounts("codex", root).map((a) => a.account),
    ["main"],
  );
  assert.deepEqual(
    discoverHarnessAccounts("kimi", root).map((a) => a.account),
    ["dev"],
  );
  // 'agy' and 'antigravity' are synonyms and both read <root>/antigravity/.
  assert.deepEqual(discoverHarnessAccounts("agy", root).map((a) => a.account), ["main"]);
  assert.deepEqual(discoverHarnessAccounts("antigravity", root).map((a) => a.account), ["main"]);
  assert.deepEqual(discoverHarnessAccounts("bogus", root), []);

  // Connection spec parsing: harness:account=/abs/path with alias support and strict validation.
  assert.deepEqual(parseHarnessConnectionSpec("claude:work=/tmp/creds.json"), {
    harness: "claude",
    account: "work",
    credsPath: resolve("/tmp/creds.json"),
  });
  assert.deepEqual(parseHarnessConnectionSpec("antigravity:pers=/tmp/a token.json").harness, "agy");
  assert.deepEqual(
    parseHarnessConnections("claude:a=/tmp/a.json, agy:b=/tmp/b.json,claude:a=/tmp/a.json").map((c) => `${c.harness}:${c.account}`),
    ["claude:a", "agy:b"],
  );
  for (const bad of [
    "claude=/tmp/x.json",
    "claude:=/tmp/x.json",
    "claude:a",
    "claude:a=relative/path.json",
    "claude:a=~/x.json",
    "unknown:a=/tmp/x.json",
    "claude:../evil=/tmp/x.json",
    "claude:a=/tmp/x.json\x1b[0m",
    "",
    "claude:a=/tmp/x.json,",
  ]) {
    if (bad === "claude:a=/tmp/x.json,") {
      assert.deepEqual(parseHarnessConnections(bad).length, 1);
      continue;
    }
    assert.throws(() => parseHarnessConnectionSpec(bad), undefined, `Expected rejection for ${JSON.stringify(bad)}`);
  }
});

test("quota store: ai-harness-compatible quota-usage files drive the 100% local quota check", (t) => {
  const tmpDir = mkdtempSync(join(tmpdir(), "personal-pin-quota-store-"));
  t.after(() => rmSync(tmpDir, { recursive: true, force: true }));
  const root = join(tmpDir, "root");
  const quotaDir = join(root, "quota-usage");
  mkdirSync(quotaDir, { recursive: true });

  const now = Date.now();
  const writeUsage = (harness, account, windows) => {
    const key = `${normalizeHarnessId(harness) === "agy" ? "antigravity" : normalizeHarnessId(harness)}@${account}`;
    const file = join(quotaDir, `${createHash("sha256").update(key).digest("hex")}.json`);
    writeFileSync(file, JSON.stringify({ observedAt: now, windows }), { mode: 0o600 });
    return file;
  };

  writeUsage("claude", "personal", [{ id: "5h", used: 100, resetsAt: now + 3_600_000 }]);
  assert.deepEqual(readHarnessQuotaUsage(root, "claude", "personal", now), { observedAt: now, remaining: 0 });
  // antigravity dir + agy alias share the same key space.
  writeUsage("antigravity", "main", [{ used: 42, resetsAt: now + 3_600_000 }]);
  assert.equal(readHarnessQuotaUsage(root, "agy", "main", now).remaining, 58);
  // Stale observations and expired windows are ignored.
  const codexFile = writeUsage("codex", "main", [{ used: 100, resetsAt: now + 3_600_000 }]);
  const stale = JSON.parse(readFileSync(codexFile, "utf8"));
  stale.observedAt = now - 16 * 60_000;
  writeFileSync(codexFile, JSON.stringify(stale), { mode: 0o600 });
  assert.equal(readHarnessQuotaUsage(root, "codex", "main", now), null);
  writeUsage("kimi", "dev", [{ used: 100, resetsAt: now - 1000 }]);
  assert.equal(readHarnessQuotaUsage(root, "kimi", "dev", now), null);
  // Missing file and symlinked files return null.
  assert.equal(readHarnessQuotaUsage(root, "claude", "ghost", now), null);
  const symTarget = writeUsage("claude", "sym", [{ used: 10, resetsAt: now + 1000 }]);
  const symKey = `claude@linked`;
  const symFile = join(quotaDir, `${createHash("sha256").update(symKey).digest("hex")}.json`);
  symlinkSync(symTarget, symFile);
  assert.equal(readHarnessQuotaUsage(root, "claude", "linked", now), null);
});

test("parseArgs and config.json persistence cover quota failover flags, env vars, and cooldown validation", (t) => {
  const tmpDir = mkdtempSync(join(tmpdir(), "personal-pin-qf-cfg-"));
  t.after(() => rmSync(tmpDir, { recursive: true, force: true }));

  const defaults = parseArgs(["node", "pin-daemon.mjs", "status"], {});
  assert.equal(defaults.quotaFailover, false);
  assert.equal(defaults.quotaFailoverExplicit, false);
  assert.equal(defaults.quotaFailoverCooldownMs, 300_000);
  assert.deepEqual(defaults.harnessAccounts, []);

  assert.equal(parseArgs(["node", "pin-daemon.mjs", "ensure", "--quota-failover"], {}).quotaFailover, true);
  assert.equal(parseArgs(["node", "pin-daemon.mjs", "ensure", "--quota-failover", "1"], {}).quotaFailover, true);
  assert.equal(parseArgs(["node", "pin-daemon.mjs", "ensure", "--quota-failover", "0"], {}).quotaFailover, false);
  assert.equal(
    parseArgs(["node", "pin-daemon.mjs", "ensure", "--no-quota-failover"], { PERSONAL_PIN_QUOTA_FAILOVER: "1" }).quotaFailover,
    false,
  );
  const envOn = parseArgs(["node", "pin-daemon.mjs", "ensure"], { PERSONAL_PIN_QUOTA_FAILOVER: "1" });
  assert.equal(envOn.quotaFailover, true);
  assert.equal(envOn.quotaFailoverExplicit, true);

  const cd = parseArgs(["node", "pin-daemon.mjs", "ensure", "--quota-failover-cooldown-ms", "45000"], {});
  assert.equal(cd.quotaFailoverCooldownMs, 45_000);
  assert.throws(
    () => parseArgs(["node", "pin-daemon.mjs", "ensure", "--quota-failover-cooldown-ms", "500"], {}),
    /Invalid --quota-failover-cooldown-ms/,
  );
  assert.throws(
    () => parseArgs(["node", "pin-daemon.mjs", "ensure"], { PERSONAL_PIN_QUOTA_FAILOVER_COOLDOWN_MS: "nope" }),
    /PERSONAL_PIN_QUOTA_FAILOVER_COOLDOWN_MS/,
  );
  assert.throws(
    () => parseArgs(["node", "pin-daemon.mjs", "ensure", "--harness-accounts", "claude:../evil=/tmp/x.json"], {}),
    /Invalid harness connection/,
  );
  assert.throws(
    () => parseArgs(["node", "pin-daemon.mjs", "status", "--harness", "agy"], {}),
    /only valid with "accounts" or "failover"/,
  );

  // config.json round-trip: quotaFailover + cooldown persisted, secrets never written.
  const configFile = join(tmpDir, "config.json");
  savePersistedConfig({ artifactMode: "all-to-one", account: "default", email: "", quotaFailover: true, quotaFailoverCooldownMs: 12_345 }, configFile);
  const loaded = loadPersistedConfig(configFile);
  assert.equal(loaded.quotaFailover, true);
  assert.equal(loaded.quotaFailoverCooldownMs, 12_345);
  const rawSaved = readFileSync(configFile, "utf8");
  assert.match(rawSaved, /"quotaFailover": true/);
  assert.doesNotMatch(rawSaved, /accessToken|refreshToken|sk-/);
  // Backward compatibility: legacy config files without the new fields load as disabled.
  const legacyFile = join(tmpDir, "legacy.json");
  writeFileSync(legacyFile, JSON.stringify({ artifactMode: "all-to-one", account: "default" }), { mode: 0o600 });
  const legacy = loadPersistedConfig(legacyFile);
  assert.equal(legacy.quotaFailover, undefined);
  assert.equal(legacy.quotaFailoverCooldownMs, undefined);
});

test("end-to-end quota failover: 429 rotation, transparent retry, header hygiene, cooldown expiry, all-exhausted, and flag-off compat", async (t) => {
  const tmpDir = mkdtempSync(join(tmpdir(), "personal-pin-failover-e2e-"));
  t.after(() => rmSync(tmpDir, { recursive: true, force: true }));

  const pki = createTestPki(tmpDir);
  const accountsRoot = join(tmpDir, "ai-harness-accounts");
  const personalDir = join(accountsRoot, "claude", "personal");
  const workDir = join(accountsRoot, "claude", "work");
  mkdirSync(personalDir, { recursive: true });
  mkdirSync(workDir, { recursive: true });

  const futureExp = Date.now() + 8 * 3600 * 1000;
  writeCredsAtomic(join(personalDir, ".credentials.json"), {
    accessToken: "tok-personal",
    expiresAt: futureExp,
    organizationUuid: "org-personal",
  });
  writeCredsAtomic(join(workDir, ".credentials.json"), {
    accessToken: "tok-work",
    expiresAt: futureExp,
    organizationUuid: "org-work",
  });
  const emptyLegacyDir = join(tmpDir, "legacy-claude-accounts");
  mkdirSync(emptyLegacyDir, { recursive: true });
  const aiHarnessCredsPath = (acct) => join(accountsRoot, "claude", acct, ".credentials.json");

  const captured = [];
  let mode = "personal_429_then_work_ok";
  const upstreamServer = https.createServer({ key: pki.serverKey, cert: pki.serverCert }, (req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const entry = {
        url: req.url,
        method: req.method,
        authorization: req.headers.authorization,
        orgUuid: req.headers["x-organization-uuid"],
        device: req.headers["x-trusted-device-token"],
        cookie: req.headers.cookie,
        body: Buffer.concat(chunks).toString("utf8"),
      };
      captured.push(entry);
      const respond429 = (retryAfter, type = "rate_limit") => {
        const headers = { "Content-Type": "application/json" };
        if (retryAfter !== null) headers["retry-after"] = String(retryAfter);
        res.writeHead(429, headers);
        res.end(JSON.stringify({ error: { type, message: "quota exhausted" } }));
      };

      if (entry.url !== "/v1/messages") {
        // RC + artifacts endpoints must stay pinned to the pinned account.
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ ok: true, authSeen: entry.authorization, orgSeen: entry.orgUuid }));
        return;
      }

      if (mode === "all_429") {
        respond429(null, "usage_limit");
        return;
      }
      if (entry.authorization === "Bearer tok-personal") {
        respond429(1); // 1s cooldown via Retry-After
        return;
      }
      if (entry.authorization === "Bearer tok-work") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ ok: true, authSeen: entry.authorization, orgSeen: entry.orgUuid }));
        return;
      }
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true, authSeen: entry.authorization }));
    });
  });
  await new Promise((resolve) => upstreamServer.listen(0, "127.0.0.1", resolve));
  const upstreamPort = upstreamServer.address().port;
  t.after(() => {
    upstreamServer.closeAllConnections?.();
    return new Promise((resolve) => upstreamServer.close(resolve));
  });

  const server = await createPinServer(
    {
      account: "personal",
      email: "pin@example.invalid",
      port: 0,
      pinArtifacts: true,
      pinRc: true,
      upstreamDirect: true,
      quotaFailover: true,
      quotaFailoverCooldownMs: 60_000,
    },
    {
      certDir: join(tmpDir, "certs"),
      caCertPath: pki.caCertPath,
      caKeyPath: pki.caKeyPath,
      upstreamCaCert: pki.caPem,
      accountsRoot,
      credsPath: aiHarnessCredsPath,
      accountsBaseDir: emptyLegacyDir,
      defaultCredsPath: join(tmpDir, "missing-default-creds.json"),
      configFile: null,
      logFile: join(tmpDir, "daemon.log"),
      disableUpstreamProxy: true,
      upstreamHostMap: {
        "api.anthropic.com": { host: "127.0.0.1", port: upstreamPort, servername: "api.anthropic.com" },
        "mcp-proxy.anthropic.com": { host: "127.0.0.1", port: upstreamPort, servername: "mcp-proxy.anthropic.com" },
      },
    },
  );
  t.after(() => server.close());

  assert.equal(server.healthSnapshot().quotaFailover.enabled, true);
  assert.deepEqual(
    server.healthSnapshot().quotaFailover.harnesses.claude.accounts.map((a) => `${a.account}:${a.source}:${a.status}`).sort(),
    ["personal:pinned:active", "work:discovered:active"],
  );

  const chatBody = JSON.stringify({ model: "claude-sonnet-4-6", messages: [{ role: "user", content: "quota failover e2e" }] });

  // 1. Session token (personal account) hits 429 -> transparent retry on work account, body intact,
  //    cross-account headers rewritten safely.
  const before1 = captured.length;
  const resp1 = await proxyHttpsRequest(server.port, pki.caPem, {
    method: "POST",
    path: "/v1/messages",
    headers: {
      Authorization: "Bearer tok-personal",
      "X-Organization-Uuid": "org-personal",
      "X-Trusted-Device-Token": "dev-personal",
      Cookie: "session=secret-cookie",
      "Content-Type": "application/json",
    },
    body: chatBody,
  });
  assert.equal(resp1.statusCode, 200);
  const reqs1 = captured.slice(before1);
  assert.equal(reqs1.length, 2);
  assert.equal(reqs1[0].authorization, "Bearer tok-personal");
  assert.equal(reqs1[1].authorization, "Bearer tok-work");
  assert.equal(reqs1[1].orgUuid, "org-work");
  assert.equal(reqs1[1].device, undefined);
  assert.equal(reqs1[1].cookie, undefined);
  assert.equal(reqs1[1].body, chatBody);
  assert.equal(JSON.parse(resp1.body).authSeen, "Bearer tok-work");

  // Rotation metadata exposed on the control plane.
  let snap = server.healthSnapshot();
  assert.equal(snap.quotaFailover.rotations, 1);
  assert.equal(snap.quotaFailover.lastFrom, "personal");
  assert.equal(snap.quotaFailover.lastTo, "work");
  assert.equal(snap.quotaFailover.lastHarness, "claude");
  assert.equal(snap.quotaFailover.harnesses.claude.activeAccount, "work");
  assert.equal(snap.quotaFailover.harnesses.claude.previousAccount, "personal");
  assert.equal(snap.quotaFailover.harnesses.claude.resumeHint, "claude --resume");
  const personalEntry = snap.quotaFailover.harnesses.claude.accounts.find((a) => a.account === "personal");
  assert.equal(personalEntry.status, "cooldown");
  assert.ok(personalEntry.cooldownUntil);
  // Sanitization: no token material anywhere in the health JSON.
  const snapStr = JSON.stringify(snap);
  assert.equal(snapStr.includes("tok-personal"), false);
  assert.equal(snapStr.includes("tok-work"), false);

  // 2. Immediate second request: personal is in cooldown -> proactively skipped, single upstream hit.
  const before2 = captured.length;
  const resp2 = await proxyHttpsRequest(server.port, pki.caPem, {
    method: "POST",
    path: "/v1/messages",
    headers: { Authorization: "Bearer tok-personal", "Content-Type": "application/json" },
    body: chatBody,
  });
  assert.equal(resp2.statusCode, 200);
  const reqs2 = captured.slice(before2);
  assert.equal(reqs2.length, 1);
  assert.equal(reqs2[0].authorization, "Bearer tok-work");
  assert.equal(JSON.stringify(snap).match(/"rotations":1/) !== null, true);

  // 3. Artifacts and Remote Control remain strictly pinned even while personal is in cooldown.
  const rcResp = await proxyHttpsRequest(server.port, pki.caPem, {
    method: "POST",
    path: "/v1/environments/bridge",
    headers: { Authorization: "Bearer tok-personal", "Content-Type": "application/json" },
    body: "{}",
  });
  assert.equal(rcResp.statusCode, 200);
  assert.equal(JSON.parse(rcResp.body).authSeen, "Bearer tok-personal");
  const artResp = await proxyHttpsRequest(server.port, pki.caPem, {
    method: "POST",
    path: "/api/frame/deploy/direct",
    headers: { Authorization: "Bearer tok-personal", "Content-Type": "application/json" },
    body: "{}",
  });
  assert.equal(artResp.statusCode, 200);
  assert.equal(JSON.parse(artResp.body).authSeen, "Bearer tok-personal");

  // 4. Cooldown expiry (Retry-After was 1s): personal is eligible again and rotation repeats.
  await new Promise((r) => setTimeout(r, 1200));
  const before4 = captured.length;
  const resp4 = await proxyHttpsRequest(server.port, pki.caPem, {
    method: "POST",
    path: "/v1/messages",
    headers: { Authorization: "Bearer tok-personal", "Content-Type": "application/json" },
    body: chatBody,
  });
  assert.equal(resp4.statusCode, 200);
  const reqs4 = captured.slice(before4);
  assert.equal(reqs4.length, 2);
  assert.equal(reqs4[0].authorization, "Bearer tok-personal");
  assert.equal(reqs4[1].authorization, "Bearer tok-work");
  snap = server.healthSnapshot();
  assert.equal(snap.quotaFailover.rotations, 1, "serving account did not change; no new rotation");
  assert.equal(snap.quotaFailover.harnesses.claude.activeAccount, "work");

  // 5. All accounts exhausted -> last 429 is returned transparently, each account tried at most once.
  await new Promise((r) => setTimeout(r, 1200)); // let personal's 1s Retry-After cooldown expire
  mode = "all_429";
  const before5 = captured.length;
  const resp5 = await proxyHttpsRequest(server.port, pki.caPem, {
    method: "POST",
    path: "/v1/messages",
    headers: { Authorization: "Bearer tok-personal", "Content-Type": "application/json" },
    body: chatBody,
  });
  assert.equal(resp5.statusCode, 429);
  assert.deepEqual(JSON.parse(resp5.body), { error: { type: "usage_limit", message: "quota exhausted" } });
  const reqs5 = captured.slice(before5);
  assert.equal(reqs5.length, 2);
  assert.deepEqual([...new Set(reqs5.map((r) => r.authorization))].sort(), ["Bearer tok-personal", "Bearer tok-work"]);
  // status line + formatting helpers never leak tokens and show rotation metadata
  const statusText = formatStatus(server.healthSnapshot(), { port: server.port });
  assert.match(statusText, /Quota Failover: ON/);
  assert.equal(statusText.includes("tok-personal"), false);
  const daemonLog = readFileSync(join(tmpDir, "daemon.log"), "utf8");
  assert.equal(daemonLog.includes("tok-personal"), false, "daemon log must never contain token material");
  assert.equal(daemonLog.includes("tok-work"), false, "daemon log must never contain token material");

  // 6. Backward compatibility: flag OFF passes 429 straight through with zero rotation.
  const offServer = await createPinServer(
    {
      account: "personal",
      email: "",
      port: 0,
      pinArtifacts: true,
      pinRc: true,
      upstreamDirect: true,
      quotaFailover: false,
    },
    {
      certDir: join(tmpDir, "certs-off"),
      caCertPath: pki.caCertPath,
      caKeyPath: pki.caKeyPath,
      upstreamCaCert: pki.caPem,
      accountsRoot,
      credsPath: aiHarnessCredsPath,
      accountsBaseDir: emptyLegacyDir,
      defaultCredsPath: join(tmpDir, "missing-default-creds.json"),
      configFile: null,
      logFile: join(tmpDir, "off.log"),
      disableUpstreamProxy: true,
      upstreamHostMap: {
        "api.anthropic.com": { host: "127.0.0.1", port: upstreamPort, servername: "api.anthropic.com" },
      },
    },
  );
  t.after(() => offServer.close());
  assert.equal(offServer.healthSnapshot().quotaFailover.enabled, false);
  const beforeOff = captured.length;
  const offResp = await proxyHttpsRequest(offServer.port, pki.caPem, {
    method: "POST",
    path: "/v1/messages",
    headers: { Authorization: "Bearer tok-personal", "Content-Type": "application/json" },
    body: chatBody,
  });
  assert.equal(offResp.statusCode, 429);
  assert.equal(captured.length - beforeOff, 1);
  assert.equal(offServer.healthSnapshot().quotaFailover.rotations, 0);
  assert.equal(offServer.healthSnapshot().quotaFailover.harnesses.claude.activeAccount, null);
});

test("multi-harness: 4 harnesses discovered concurrently, 100% local quota pre-check, secret-free status, hot-reload, and CLI accounts/failover", async (t) => {
  const tmpDir = mkdtempSync(join(tmpdir(), "personal-pin-multi-harness-"));
  t.after(() => rmSync(tmpDir, { recursive: true, force: true }));

  const pki = createTestPki(tmpDir);
  const accountsRoot = join(tmpDir, "ai-harness-accounts");
  const emptyLegacyDir = join(tmpDir, "legacy");
  mkdirSync(emptyLegacyDir, { recursive: true });

  const futureExp = Date.now() + 8 * 3600 * 1000;
  const tokens = {
    "claude/personal": "mh-tok-claude-personal",
    "claude/work": "mh-tok-claude-work",
    "codex/main": "mh-tok-codex-main",
    "kimi/dev": "mh-tok-kimi-dev",
    "antigravity/main": "mh-tok-agy-main",
  };
  const mk = (rel, credFile) => {
    const dir = join(accountsRoot, rel);
    mkdirSync(join(dir, ...credFile.split("/").slice(0, -1).filter(Boolean)), { recursive: true });
    writeCredsAtomic(join(dir, credFile), { accessToken: tokens[rel], expiresAt: futureExp });
    return dir;
  };
  mk("claude/personal", ".credentials.json");
  mk("claude/work", ".credentials.json");
  mk("codex/main", "auth.json");
  mk("kimi/dev", "credentials/kimi-code.json");
  mk("antigravity/main", ".gemini/antigravity-oauth-token");

  // Local quota store marks claude@personal at 100% -> proactive skip before any upstream call.
  const quotaDir = join(accountsRoot, "quota-usage");
  mkdirSync(quotaDir, { recursive: true });
  const personalKey = `claude@personal`;
  writeFileSync(
    join(quotaDir, `${createHash("sha256").update(personalKey).digest("hex")}.json`),
    JSON.stringify({ observedAt: Date.now(), windows: [{ id: "5h", used: 100, resetsAt: Date.now() + 3_600_000 }] }),
    { mode: 0o600 },
  );

  const captured = [];
  const upstreamServer = https.createServer({ key: pki.serverKey, cert: pki.serverCert }, (req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      captured.push({ url: req.url, authorization: req.headers.authorization });
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true, authSeen: req.headers.authorization }));
    });
  });
  await new Promise((resolve) => upstreamServer.listen(0, "127.0.0.1", resolve));
  const upstreamPort = upstreamServer.address().port;
  t.after(() => {
    upstreamServer.closeAllConnections?.();
    return new Promise((resolve) => upstreamServer.close(resolve));
  });

  const server = await createPinServer(
    {
      account: "personal",
      email: "",
      port: 0,
      pinArtifacts: true,
      pinRc: true,
      upstreamDirect: true,
      quotaFailover: true,
      quotaFailoverCooldownMs: 60_000,
      harnessAccounts: [{ harness: "kimi", account: "extra", credsPath: join(tmpDir, "registered-kimi.json") }],
    },
    {
      certDir: join(tmpDir, "certs"),
      caCertPath: pki.caCertPath,
      caKeyPath: pki.caKeyPath,
      upstreamCaCert: pki.caPem,
      accountsRoot,
      credsPath: (acct) => join(accountsRoot, "claude", acct, ".credentials.json"),
      accountsBaseDir: emptyLegacyDir,
      defaultCredsPath: join(tmpDir, "missing-default.json"),
      configFile: null,
      logFile: join(tmpDir, "daemon.log"),
      disableUpstreamProxy: true,
      upstreamHostMap: {
        "api.anthropic.com": { host: "127.0.0.1", port: upstreamPort, servername: "api.anthropic.com" },
      },
    },
  );
  t.after(() => server.close());

  // 1. Pool lists all 4 harnesses with independent state; registered connection included; no secrets leaked.
  const snap = server.healthSnapshot();
  const qf = snap.quotaFailover;
  assert.equal(qf.enabled, true);
  assert.deepEqual(
    qf.harnesses.claude.accounts.map((a) => `${a.account}:${a.source}:${a.status}`).sort(),
    ["personal:pinned:cooldown", "work:discovered:active"],
  );
  assert.equal(qf.harnesses.codex.accounts[0].account, "main");
  assert.equal(qf.harnesses.kimi.accounts.map((a) => a.account).sort().join(","), "dev,extra");
  assert.equal(qf.harnesses.kimi.accounts.find((a) => a.account === "extra").source, "registered");
  assert.equal(qf.harnesses.agy.accounts[0].account, "main");
  assert.equal(qf.harnesses.agy.accounts[0].credsOk, true);
  assert.equal(qf.harnesses.agy.resumeHint, "agy --resume");
  assert.equal(qf.harnesses.codex.resumeHint, "codex exec resume");
  const snapStr = JSON.stringify(snap);
  for (const tok of Object.values(tokens)) assert.equal(snapStr.includes(tok), false, `token leaked: ${tok}`);
  // accountsRoot env default resolution sanity.
  assert.equal(resolveAccountsRoot({ HOME: "/tmp/x-home" }), join("/tmp/x-home", ".local", "share", "ai-harness", "accounts"));
  assert.equal(resolveAccountsRoot({ HOME: "/tmp/x-home", PERSONAL_PIN_ACCOUNTS_ROOT: "/tmp/root" }), "/tmp/root");

  // 2. 100% local quota pre-check: personal (the pinned + session account) is never hit upstream;
  //    request rotates straight to work. kimi/codex/agy pools stay untouched (independent state).
  const before2 = captured.length;
  const resp2 = await proxyHttpsRequest(server.port, pki.caPem, {
    method: "POST",
    path: "/v1/messages",
    headers: { Authorization: `Bearer ${tokens["claude/personal"]}`, "Content-Type": "application/json" },
    body: JSON.stringify({ model: "claude-opus-4-6", messages: [] }),
  });
  assert.equal(resp2.statusCode, 200);
  const reqs2 = captured.slice(before2);
  assert.equal(reqs2.length, 1);
  assert.equal(reqs2[0].authorization, `Bearer ${tokens["claude/work"]}`);
  const snap2 = server.healthSnapshot().quotaFailover;
  assert.equal(snap2.harnesses.claude.activeAccount, "work");
  assert.equal(snap2.harnesses.claude.previousAccount, "personal");
  assert.equal(snap2.harnesses.kimi.activeAccount, null);
  assert.equal(snap2.harnesses.codex.rotations, 0);
  assert.equal(snap2.harnesses.agy.rotations, 0);
  assert.equal(snap2.lastReason, "quota_failover");

  // 3. Concurrent requests rotate independently without tripping over each other.
  const concurrent = await Promise.all(
    Array.from({ length: 6 }, (_, idx) =>
      proxyHttpsRequest(server.port, pki.caPem, {
        method: "POST",
        path: `/v1/messages?c=${idx}`,
        headers: { Authorization: `Bearer ${tokens["claude/personal"]}`, "Content-Type": "application/json" },
        body: JSON.stringify({ model: "claude-sonnet-4-6", messages: [], idx }),
      }),
    ),
  );
  for (const r of concurrent) {
    assert.equal(r.statusCode, 200);
    assert.equal(JSON.parse(r.body).authSeen, `Bearer ${tokens["claude/work"]}`);
  }

  // 4. Hot-reload via authenticated POST /__personal_pin_config (disable + cooldown update + invalid).
  const disableRes = await localHttpJson(server.port, "POST", "/__personal_pin_config", { quotaFailover: false }, {}, server.controlToken);
  assert.equal(disableRes.statusCode, 200);
  assert.equal(disableRes.json.quotaFailover.enabled, false);
  const cdRes = await localHttpJson(
    server.port,
    "POST",
    "/__personal_pin_config",
    { quotaFailover: true, quotaFailoverCooldownMs: 9_999 },
    {},
    server.controlToken,
  );
  assert.equal(cdRes.statusCode, 200);
  assert.equal(cdRes.json.quotaFailover.enabled, true);
  assert.equal(cdRes.json.quotaFailover.cooldownMs, 9_999);
  const invalidRes = await localHttpJson(server.port, "POST", "/__personal_pin_config", { quotaFailover: "yes" }, {}, server.controlToken);
  assert.equal(invalidRes.statusCode, 400);
  assert.equal(invalidRes.json.error, "invalid_quota_failover");
  const invalidCd = await localHttpJson(server.port, "POST", "/__personal_pin_config", { quotaFailoverCooldownMs: 10 }, {}, server.controlToken);
  assert.equal(invalidCd.statusCode, 400);
  assert.equal(invalidCd.json.error, "invalid_quota_failover_cooldown_ms");

  // 5. Dedicated accounts endpoint + formatting helpers stay secret-free.
  const acctRes = await localHttpJson(server.port, "GET", "/__personal_pin_accounts", null, {}, server.controlToken);
  assert.equal(acctRes.statusCode, 200);
  assert.equal(acctRes.json.quotaFailover.harnesses.agy.accounts[0].account, "main");
  assert.equal(JSON.stringify(acctRes.json).includes(tokens["antigravity/main"]), false);
  assert.equal((await localHttpJson(server.port, "GET", "/__personal_pin_accounts")).statusCode, 401);
  const acctText = formatAccountsOutput({ ok: true, port: server.port, quotaFailover: acctRes.json.quotaFailover });
  assert.match(acctText, /claude: 2 connection\(s\)/);
  assert.match(acctText, /kimi: 2 connection\(s\)/);
  assert.match(acctText, /agy: 1 connection\(s\)/);
  assert.equal(acctText.includes(tokens["kimi/dev"]), false);
  const foText = formatFailoverOutput({ ok: true, port: server.port, quotaFailover: acctRes.json.quotaFailover });
  assert.match(foText, /Quota Failover: ON \(cooldown=9999ms/);
  assert.match(foText, /claude: active=work previous=personal/);
  assert.match(foText, /resume="claude --resume"/);
  const badHarnessText = formatAccountsOutput({ ok: true, port: server.port, quotaFailover: acctRes.json.quotaFailover }, "nope");
  assert.match(badHarnessText, /Unknown harness/);

  // 6. CLI end-to-end: real daemon lifecycle with accounts root env; accounts/failover/status --json.
  const stateDir = join(tmpDir, "cli-state");
  const cliPort = await getFreePort();
  const daemonScript = join(dirname(fileURLToPath(import.meta.url)), "..", "bin", "pin-daemon.mjs");
  const cliEnv = {
    ...process.env,
    PERSONAL_PIN_STATE_DIR: stateDir,
    PERSONAL_PIN_ACCOUNTS_ROOT: accountsRoot,
    PERSONAL_PIN_ACCOUNTS_DIR: emptyLegacyDir,
    PERSONAL_PIN_QUOTA_FAILOVER: "1",
  };
  delete cliEnv.XDG_STATE_HOME;
  let cliPid = null;
  t.after(async () => {
    if (cliPid) {
      try {
        process.kill(cliPid, "SIGTERM");
      } catch {}
      for (let i = 0; i < 30; i += 1) {
        await new Promise((r) => setTimeout(r, 100));
        const probe = await probeDaemonHealth(cliPort, "", 150);
        if (probe.status === "offline") break;
      }
    }
  });
  const ensureRes = spawnSync(process.execPath, [daemonScript, "ensure", "--json", "--port", String(cliPort)], {
    encoding: "utf8",
    env: cliEnv,
  });
  assert.equal(ensureRes.status, 0, ensureRes.stderr);
  const ensureHealth = JSON.parse(ensureRes.stdout);
  cliPid = ensureHealth.pid;
  assert.equal(ensureHealth.ok, true);
  assert.equal(ensureHealth.quotaFailover.enabled, true);
  // Default-pinned account "default" has no creds in the ai-harness root here, but discovery still lists real dirs.
  assert.equal(ensureHealth.quotaFailover.harnesses.codex.accounts[0].account, "main");
  assert.equal(ensureHealth.quotaFailover.harnesses.agy.accounts[0].account, "main");

  const acctJsonRes = spawnSync(
    process.execPath,
    [daemonScript, "accounts", "--harness", "antigravity", "--json", "--port", String(cliPort)],
    { encoding: "utf8", env: cliEnv },
  );
  assert.equal(acctJsonRes.status, 0, acctJsonRes.stderr);
  const acctJson = JSON.parse(acctJsonRes.stdout);
  assert.equal(acctJson.ok, true);
  assert.deepEqual(Object.keys(acctJson.harnesses), ["agy"]);
  assert.equal(acctJson.harnesses.agy.accounts[0].account, "main");

  const acctTextRes = spawnSync(process.execPath, [daemonScript, "accounts", "--port", String(cliPort)], {
    encoding: "utf8",
    env: cliEnv,
  });
  assert.equal(acctTextRes.status, 0);
  assert.match(acctTextRes.stdout, /claude:/);
  assert.match(acctTextRes.stdout, /codex:/);
  assert.match(acctTextRes.stdout, /kimi:/);
  assert.match(acctTextRes.stdout, /agy:/);
  assert.equal(acctTextRes.stdout.includes("mh-tok-"), false);

  const foJsonRes = spawnSync(process.execPath, [daemonScript, "failover", "--json", "--port", String(cliPort)], {
    encoding: "utf8",
    env: cliEnv,
  });
  assert.equal(foJsonRes.status, 0, foJsonRes.stderr);
  const foJson = JSON.parse(foJsonRes.stdout);
  assert.equal(foJson.quotaFailover.enabled, true);
  assert.equal(foJson.quotaFailover.harnesses.claude.resumeHint, "claude --resume");

  const foTextRes = spawnSync(process.execPath, [daemonScript, "failover", "--port", String(cliPort)], {
    encoding: "utf8",
    env: cliEnv,
  });
  assert.equal(foTextRes.status, 0);
  assert.match(foTextRes.stdout, /Quota Failover: ON/);

  // 7. ensureRunning hot-patches quotaFailover on a live daemon (no restart) and persists config.json.
  const stateDir2 = join(tmpDir, "cli-state2");
  const cliPort2 = await getFreePort();
  const cliEnv2 = { ...cliEnv, PERSONAL_PIN_STATE_DIR: stateDir2 };
  delete cliEnv2.PERSONAL_PIN_QUOTA_FAILOVER;
  let cliPid2 = null;
  t.after(async () => {
    if (cliPid2) {
      try {
        process.kill(cliPid2, "SIGTERM");
      } catch {}
      for (let i = 0; i < 30; i += 1) {
        await new Promise((r) => setTimeout(r, 100));
        const probe = await probeDaemonHealth(cliPort2, "", 150);
        if (probe.status === "offline") break;
      }
    }
  });
  const ensureOff = spawnSync(process.execPath, [daemonScript, "ensure", "--json", "--port", String(cliPort2)], {
    encoding: "utf8",
    env: cliEnv2,
  });
  assert.equal(ensureOff.status, 0, ensureOff.stderr);
  cliPid2 = ensureOff.stdout ? JSON.parse(ensureOff.stdout).pid : null;
  assert.equal(JSON.parse(ensureOff.stdout).quotaFailover.enabled, false);
  const ensureOn = spawnSync(
    process.execPath,
    [daemonScript, "ensure", "--json", "--quota-failover", "--port", String(cliPort2)],
    { encoding: "utf8", env: cliEnv2 },
  );
  assert.equal(ensureOn.status, 0, ensureOn.stderr);
  const ensureOnHealth = JSON.parse(ensureOn.stdout);
  assert.equal(ensureOnHealth.pid, cliPid2, "quotaFailover must hot-patch without restart");
  assert.equal(ensureOnHealth.quotaFailover.enabled, true);
  const persisted = loadPersistedConfig(join(stateDir2, "config.json"));
  assert.equal(persisted.quotaFailover, true);
});

test("hooks/register.ts quota failover: userConfig flag, lifecycle args, badge, and /personal-pin accounts|failover", async () => {
  // 1. userConfig parsing: boolean flag validated, defaults off.
  assert.equal(parsePluginConfig({ targetAccount: "default" }).quotaFailover, false);
  assert.equal(parsePluginConfig({ targetAccount: "default", quotaFailover: true }).quotaFailover, true);
  assert.equal(parsePluginConfig({ targetAccount: "default", quotaFailover: false }).quotaFailover, false);
  assert.match(parsePluginConfig({ targetAccount: "default", quotaFailover: "yes" }).configError, /quotaFailover must be a boolean/);

  // 2. Lifecycle args forward the flag (on and off) and the badge shows fo:on from live health.
  const hOn = createHookHarness(
    { targetAccount: "personal", targetEmail: "pin@example.com", proxyPort: 43118, quotaFailover: true },
    {
      processRun: async () => ({
        exitCode: 0,
        stdout: JSON.stringify({
          ok: true,
          caTrusted: true,
          artifactMode: "all-to-one",
          quotaFailover: { enabled: true, rotations: 1, harnesses: { claude: { activeAccount: "work" } } },
        }),
        stderr: "",
      }),
    },
  );
  await hOn.handlers.get("session.start")(hOn.$, {}, async () => ({}));
  const onArgs = hOn.runCalls[0];
  assert.equal(onArgs[onArgs.indexOf("--quota-failover") + 1], "1");
  assert.equal(hOn.statuses.at(-1), "pin@example.com · all-to-one · fo:on");

  const hOff = createHookHarness(
    { targetAccount: "personal", proxyPort: 43118 },
    {
      processRun: async () => ({
        exitCode: 0,
        stdout: JSON.stringify({ ok: true, caTrusted: true, artifactMode: "all-to-one", quotaFailover: { enabled: false } }),
        stderr: "",
      }),
    },
  );
  await hOff.handlers.get("session.start")(hOff.$, {}, async () => ({}));
  const offArgs = hOff.runCalls[0];
  assert.equal(offArgs[offArgs.indexOf("--quota-failover") + 1], "0");
  assert.equal(hOff.statuses.at(-1), "personal · all-to-one");

  // 3. Invalid quotaFailover config fails closed before running any daemon command.
  const hBad = createHookHarness({ targetAccount: "default", quotaFailover: "on" });
  await hBad.handlers.get("session.start")(hBad.$, {}, async () => ({}));
  assert.equal(hBad.runCalls.length, 0);
  assert.equal(hBad.statuses.at(-1), "inactive (/personal-pin status)");
  const badOut = await hBad.handlers.get("command.run")(hBad.$, { args: "failover" });
  assert.match(badOut.text, /Invalid plugin configuration/);

  // 4. /personal-pin accounts & failover forward to the daemon with --port; --harness alias supported.
  const hCmd = createHookHarness(
    { targetAccount: "work", targetEmail: "work@example.com", proxyPort: 44118 },
    {
      processRun: async () => ({
        exitCode: 0,
        stdout: "[personal-pin] Accounts (ai-harness root: /root)",
        stderr: "",
      }),
    },
  );
  await hCmd.handlers.get("session.start")(hCmd.$, {}, async () => ({}));
  const accountsOut = await hCmd.handlers.get("command.run")(hCmd.$, { args: "accounts" });
  assert.match(accountsOut.text, /Accounts/);
  assert.deepEqual(hCmd.runCalls.at(-1), [
    "node",
    "/plugin-root/bin/pin-daemon.mjs",
    "accounts",
    "--port",
    "44118",
  ]);
  const accountsHarnessOut = await hCmd.handlers.get("command.run")(hCmd.$, { args: "accounts --harness antigravity" });
  assert.match(accountsHarnessOut.text, /Accounts/);
  assert.deepEqual(hCmd.runCalls.at(-1), [
    "node",
    "/plugin-root/bin/pin-daemon.mjs",
    "accounts",
    "--harness",
    "antigravity",
    "--port",
    "44118",
  ]);
  const failoverOut = await hCmd.handlers.get("command.run")(hCmd.$, { args: "failover" });
  assert.match(failoverOut.text, /Accounts/);
  assert.deepEqual(hCmd.runCalls.at(-1), [
    "node",
    "/plugin-root/bin/pin-daemon.mjs",
    "failover",
    "--port",
    "44118",
  ]);
  const badHarnessFlag = await hCmd.handlers.get("command.run")(hCmd.$, { args: "accounts --bogus" });
  assert.match(badHarnessFlag.text, /Unsupported flag/);
  assert.match(badHarnessFlag.text, /only --harness/);
  const missingHarness = await hCmd.handlers.get("command.run")(hCmd.$, { args: "accounts --harness" });
  assert.match(missingHarness.text, /Missing or invalid value for --harness/);
  const extraHarness = await hCmd.handlers.get("command.run")(hCmd.$, { args: "accounts extra" });
  assert.match(extraHarness.text, /Unexpected extra arguments/);
  const extraFailover = await hCmd.handlers.get("command.run")(hCmd.$, { args: "failover extra" });
  assert.match(extraFailover.text, /Unexpected extra arguments/);
  // --harness is not allowed for failover inside chat.
  const runsBeforeRejects = hCmd.runCalls.length;
  const failoverHarness = await hCmd.handlers.get("command.run")(hCmd.$, { args: "failover --harness agy" });
  assert.match(failoverHarness.text, /not allowed/);
  assert.equal(hCmd.runCalls.length, runsBeforeRejects, "rejected commands must not spawn the daemon");

  // 5. Command registration hint and usage include the new subcommands; badge never repeats the plugin name.
  assert.match(hCmd.registeredCommands[0]?.argumentHint || "", /\baccounts\|failover\b/);
  const helpOut = await hCmd.handlers.get("command.run")(hCmd.$, { args: "help" });
  assert.match(helpOut.text, /accounts \[--harness <harness>\]/);
  assert.match(helpOut.text, /failover\s+Show quota failover state/);
  for (const pinRc of [true, false]) {
    const badge = formatStatusBadge(
      { ...parsePluginConfig({ targetAccount: "default", quotaFailover: true }), pinRemoteControl: pinRc },
      "all-to-one",
      { quotaFailover: { enabled: true } },
    );
    assert.doesNotMatch(badge, /^personal-pin:/);
    assert.match(badge, /· fo:on$/);
  }
  const disabledBadge = formatStatusBadge(parsePluginConfig({ targetAccount: "default" }), "all-to-one", {
    quotaFailover: { enabled: false },
  });
  assert.doesNotMatch(disabledBadge, /fo:on/);
});


test("local YAML config: parseYaml/stringifyYaml round-trip, malformed input rejection, normalizeLocalConfig validation", () => {
  const sample = `account: account-a
email: user@example.com
quotaFailover: true
quotaFailoverCooldownMs: 300000
accountsRoot: ~/.local/share/ai-harness/accounts
customKey: keep-me
harnesses:
  claude:
    accounts: [account-a, account-b]
  codex:
    endpoint: https://api.openai.com/v1
    protocol: openai
    models:
      - id: gpt-5-codex
        alias: codex
      - gpt-5
  kimi:
    endpoint: https://api.kimi.com/coding
    protocol: anthropic
    accounts:
      - account-b
    models:
      - kimi-k2-thinking
`;
  const parsed = parseYaml(sample);
  assert.equal(parsed.account, "account-a");
  assert.equal(parsed.email, "user@example.com");
  assert.equal(parsed.quotaFailover, true);
  assert.equal(parsed.quotaFailoverCooldownMs, 300000);
  assert.equal(parsed.customKey, "keep-me");
  assert.deepEqual(parsed.harnesses.claude.accounts, ["account-a", "account-b"]);
  assert.deepEqual(parsed.harnesses.codex.models[0], { id: "gpt-5-codex", alias: "codex" });
  assert.equal(parsed.harnesses.codex.models[1], "gpt-5");
  assert.deepEqual(parsed.harnesses.kimi.accounts, ["account-b"]);

  // Round-trip: serialize then re-parse produces identical data.
  const serialized = stringifyYaml(parsed);
  assert.deepEqual(parseYaml(serialized), parsed);
  assert.match(serialized, /customKey: keep-me/);

  const norm = normalizeLocalConfig(parsed);
  assert.equal(norm.account, "account-a");
  assert.equal(norm.harnesses.codex.protocol, "openai");
  assert.deepEqual(norm.harnesses.codex.models, [
    { id: "gpt-5-codex", alias: "codex" },
    { id: "gpt-5" },
  ]);
  assert.deepEqual(norm.harnesses.kimi.accounts, ["account-b"]);
  assert.equal(norm.harnesses.claude.endpoint, undefined);
  // Normalization is idempotent and drops invalid entries.
  assert.deepEqual(normalizeLocalConfig(normalizeLocalConfig({ ...parsed, quotaFailoverCooldownMs: 10 })).quotaFailoverCooldownMs, undefined);
  assert.deepEqual(
    normalizeLocalConfig({ harnesses: { codex: { accounts: ["ok", "../evil", "bad name", 42, "ok"] } } }).harnesses.codex.accounts,
    ["ok"],
  );
  assert.equal(normalizeLocalConfig({ harnesses: { agy: { protocol: "bogus", authHeader: "weird" } } }).harnesses.agy, undefined);

  // resolveLocalConfigPath precedence.
  assert.equal(
    resolveLocalConfigPath({ HOME: "/tmp/fake-home" }),
    join("/tmp/fake-home", ".config", "personal-pin", "config.yaml"),
  );
  assert.equal(
    resolveLocalConfigPath({ HOME: "/tmp/fake-home", XDG_CONFIG_HOME: "/tmp/xdg" }),
    join("/tmp/xdg", "personal-pin", "config.yaml"),
  );
  assert.equal(
    resolveLocalConfigPath({ HOME: "/tmp/fake-home", PERSONAL_PIN_CONFIG: "/tmp/custom/my.yaml" }),
    "/tmp/custom/my.yaml",
  );
  assert.equal(resolveLocalConfigPath({ HOME: "/tmp/fake-home", PERSONAL_PIN_CONFIG: "/tmp/env.yaml" }, "/tmp/explicit.yaml"), "/tmp/explicit.yaml");
  assert.throws(() => resolveLocalConfigPath({ HOME: "/tmp/h", PERSONAL_PIN_CONFIG: "bad\npath" }), /control characters/);

  // Malformed YAML must throw/reject cleanly.
  assert.throws(() => parseYaml("a:\n\t- x"), /tabs/);
  assert.throws(() => parseYaml("a: {x: 1}"), /Flow mappings/);
  assert.throws(() => parseYaml("a:\n  b: 1\n c: 2"), /parse error/);
  assert.throws(() => parseYaml("- just\na-seq: 1"), /parse error/);
  assert.deepEqual(parseYaml(""), {});
  assert.deepEqual(parseYaml("# only a comment\n"), {});

  // readLocalConfigFile / loadServerLocalConfig behavior on missing and malformed files.
  const missing = readLocalConfigFile("/tmp/definitely-not-present-personal-pin.yaml");
  assert.equal(missing.exists, false);
  assert.equal(missing.error, null);
});

test("harness routing helpers: parseHarnessModelRef, buildUnifiedModelCatalog, readHarnessAccessToken, harnessCredentialPath", (t) => {
  const tmpDir = mkdtempSync(join(tmpdir(), "personal-pin-harness-helpers-"));
  t.after(() => rmSync(tmpDir, { recursive: true, force: true }));

  const configs = normalizeLocalConfig({
    harnesses: {
      claude: { accounts: ["account-a"] },
      codex: { protocol: "openai", models: [{ id: "gpt-5-codex", alias: "codex" }] },
      kimi: { models: [{ id: "kimi-k2-thinking" }] },
      agy: { models: [{ id: "gemini-3-pro", alias: "agy-pro" }] },
    },
  }).harnesses;

  // Prefix routing (claude works without a claude harness config entry).
  assert.deepEqual(parseHarnessModelRef("kimi/kimi-k2-thinking", configs), { harness: "kimi", model: "kimi-k2-thinking", via: "prefix" });
  assert.deepEqual(parseHarnessModelRef("antigravity/gemini-3-pro", configs), { harness: "agy", model: "gemini-3-pro", via: "prefix" });
  assert.deepEqual(parseHarnessModelRef("agy/openai/gpt-5", configs), { harness: "agy", model: "openai/gpt-5", via: "prefix" });
  assert.deepEqual(parseHarnessModelRef("claude/claude-sonnet-4-6", configs), { harness: "claude", model: "claude-sonnet-4-6", via: "prefix" });
  // Alias routing.
  assert.deepEqual(parseHarnessModelRef("codex", configs), { harness: "codex", model: "gpt-5-codex", via: "alias" });
  assert.deepEqual(parseHarnessModelRef("agy-pro", configs), { harness: "agy", model: "gemini-3-pro", via: "alias" });
  // No route for plain models, unknown prefixes, or garbage.
  assert.equal(parseHarnessModelRef("claude-sonnet-4-6", configs), null);
  assert.equal(parseHarnessModelRef("openai/gpt-5", configs), null);
  assert.equal(parseHarnessModelRef("", configs), null);
  assert.equal(parseHarnessModelRef("kimi/", configs), null);
  assert.equal(parseHarnessModelRef(42, configs), null);

  const catalog = buildUnifiedModelCatalog(configs);
  assert.deepEqual(
    catalog.map((m) => m.id),
    ["codex/gpt-5-codex", "kimi/kimi-k2-thinking", "agy/gemini-3-pro"],
  );
  assert.equal(catalog[0].harness, "codex");
  assert.equal(catalog[1].alias, null);

  // Token extraction per harness credential layout (best effort, never throws).
  const codexCreds = join(tmpDir, "auth.json");
  writeFileSync(codexCreds, JSON.stringify({ tokens: { access_token: "codex-tok-1" }, OPENAI_API_KEY: "codex-key-1" }), { mode: 0o600 });
  assert.equal(readHarnessAccessToken("codex", codexCreds), "codex-tok-1");
  const kimiCreds = join(tmpDir, "kimi-code.json");
  writeFileSync(kimiCreds, JSON.stringify({ api_key: "kimi-key-1" }), { mode: 0o600 });
  assert.equal(readHarnessAccessToken("kimi", kimiCreds), "kimi-key-1");
  const agyCreds = join(tmpDir, "antigravity-oauth-token");
  writeFileSync(agyCreds, JSON.stringify({ accessToken: "agy-tok-1" }), { mode: 0o600 });
  assert.equal(readHarnessAccessToken("agy", agyCreds), "agy-tok-1");
  assert.equal(readHarnessAccessToken("claude", agyCreds), null);
  assert.equal(readHarnessAccessToken("kimi", join(tmpDir, "missing.json")), null);
  const emptyCreds = join(tmpDir, "empty.json");
  writeFileSync(emptyCreds, "{}", { mode: 0o600 });
  assert.equal(readHarnessAccessToken("kimi", emptyCreds), null);
  const weirdCreds = join(tmpDir, "weird.json");
  writeFileSync(weirdCreds, JSON.stringify({ token: "bad\ncontrol" }), { mode: 0o600 });
  assert.equal(readHarnessAccessToken("agy", weirdCreds), null);
  const symlinkTarget = join(tmpDir, "real.json");
  writeFileSync(symlinkTarget, JSON.stringify({ token: "symlink-tok" }), { mode: 0o600 });
  const symlinkCreds = join(tmpDir, "linked.json");
  symlinkSync(symlinkTarget, symlinkCreds);
  assert.equal(readHarnessAccessToken("kimi", symlinkCreds), null);

  // harnessCredentialPath resolves the first credential marker that exists on disk.
  const root = join(tmpDir, "accounts-root");
  mkdirSync(join(root, "kimi", "dev", "credentials"), { recursive: true });
  writeFileSync(join(root, "kimi", "dev", "credentials", "kimi-code.json"), "{}", { mode: 0o600 });
  assert.equal(harnessCredentialPath("kimi", "dev", root), join(root, "kimi", "dev", "credentials", "kimi-code.json"));
  assert.equal(harnessCredentialPath("kimi", "ghost", root), join(root, "kimi", "ghost", "credentials", "kimi-code.json"));
  assert.equal(harnessCredentialPath("kimi", "../evil", root), null);
});

test("protocol translators: Anthropic->OpenAI request, OpenAI JSON->Anthropic, SSE stream->Anthropic events, error mapping", async () => {
  // 1. Anthropic -> OpenAI request translation (system/user/assistant/tools/tool_result/tool_choice).
  const translated = translateAnthropicMessagesToOpenAi({
    model: "gemini-3-pro",
    max_tokens: 64,
    temperature: 0.2,
    system: [{ type: "text", text: "Be helpful." }],
    messages: [
      { role: "user", content: "weather?" },
      {
        role: "assistant",
        content: [
          { type: "tool_use", id: "call_1", name: "get_weather", input: { city: "Lisbon" } },
          { type: "text", text: "Checking." },
        ],
      },
      {
        role: "user",
        content: [
          { type: "tool_result", tool_use_id: "call_1", content: "sunny 22C" },
          { type: "text", text: "and tomorrow?" },
        ],
      },
    ],
    tools: [{ name: "get_weather", description: "Get weather", input_schema: { type: "object", properties: { city: { type: "string" } } } }],
    tool_choice: { type: "auto" },
    stream: true,
  });
  assert.equal(translated.ok, true);
  assert.equal(translated.value.model, "gemini-3-pro");
  assert.equal(translated.value.max_tokens, 64);
  assert.equal(translated.value.temperature, 0.2);
  assert.equal(translated.value.stream, true);
  assert.deepEqual(translated.value.messages[0], { role: "system", content: "Be helpful." });
  assert.deepEqual(translated.value.messages[1], { role: "user", content: "weather?" });
  assert.equal(translated.value.messages[2].role, "assistant");
  assert.equal(translated.value.messages[2].content, "Checking.");
  assert.deepEqual(translated.value.messages[2].tool_calls, [
    { id: "call_1", type: "function", function: { name: "get_weather", arguments: '{"city":"Lisbon"}' } },
  ]);
  assert.deepEqual(translated.value.messages[3], { role: "tool", tool_call_id: "call_1", content: "sunny 22C" });
  assert.deepEqual(translated.value.messages[4], { role: "user", content: "and tomorrow?" });
  assert.deepEqual(translated.value.tools, [
    { type: "function", function: { name: "get_weather", description: "Get weather", parameters: { type: "object", properties: { city: { type: "string" } } } } },
  ]);
  assert.equal(translated.value.tool_choice, "auto");
  // tool_choice variants + stop sequences.
  const tcAny = translateAnthropicMessagesToOpenAi({ model: "m", messages: [], tool_choice: { type: "any" } });
  assert.equal(tcAny.value.tool_choice, "required");
  const tcTool = translateAnthropicMessagesToOpenAi({ model: "m", messages: [], tool_choice: { type: "tool", name: "get_weather" } });
  assert.deepEqual(tcTool.value.tool_choice, { type: "function", function: { name: "get_weather" } });
  const withStop = translateAnthropicMessagesToOpenAi({ model: "m", messages: [], stop_sequences: ["END", 42, "STOP"] });
  assert.deepEqual(withStop.value.stop, ["END", "STOP"]);
  assert.equal(translateAnthropicMessagesToOpenAi(null).ok, false);
  assert.equal(translateAnthropicMessagesToOpenAi([1]).ok, false);

  // 2. OpenAI JSON response -> Anthropic message.
  const anthropicMsg = translateOpenAiChatCompletionToAnthropic(
    {
      id: "chatcmpl-123",
      model: "gemini-3-pro",
      choices: [
        {
          index: 0,
          message: {
            role: "assistant",
            content: "",
            tool_calls: [{ id: "call_1", type: "function", function: { name: "get_weather", arguments: '{"city":"Porto"}' } }],
          },
          finish_reason: "tool_calls",
        },
      ],
      usage: { prompt_tokens: 12, completion_tokens: 7, total_tokens: 19 },
    },
    "gemini-3-pro",
  );
  assert.equal(anthropicMsg.type, "message");
  assert.equal(anthropicMsg.role, "assistant");
  assert.equal(anthropicMsg.id, "chatcmpl-123");
  assert.equal(anthropicMsg.stop_reason, "tool_use");
  assert.deepEqual(anthropicMsg.usage, { input_tokens: 12, output_tokens: 7 });
  assert.deepEqual(anthropicMsg.content, [{ type: "tool_use", id: "call_1", name: "get_weather", input: { city: "Porto" } }]);

  const textMsg = translateOpenAiChatCompletionToAnthropic(
    { choices: [{ message: { role: "assistant", content: "Hi there" }, finish_reason: "stop" }], usage: { prompt_tokens: 1, completion_tokens: 2 } },
    "fallback-model",
  );
  assert.deepEqual(textMsg.content, [{ type: "text", text: "Hi there" }]);
  assert.equal(textMsg.stop_reason, "end_turn");
  assert.equal(textMsg.model, "fallback-model");
  assert.equal(textMsg.type, "message");

  // 3. OpenAI SSE -> Anthropic SSE event stream (text + tool calls + usage).
  const sseTransform = createOpenAiToAnthropicSseTransform({ model: "gemini-3-pro", messageId: "msg_test" });
  const sseChunks = [];
  sseTransform.on("data", (c) => sseChunks.push(c.toString()));
  const sseDone = new Promise((resolve) => sseTransform.on("end", resolve));
  sseTransform.write(
    'data: {"id":"chatcmpl-1","choices":[{"index":0,"delta":{"role":"assistant"},"finish_reason":null}]}\n\n' +
      'data: {"id":"chatcmpl-1","choices":[{"index":0,"delta":{"content":"Hel"},"finish_reason":null}]}\n\n' +
      'data: {"id":"chatcmpl-1","choices":[{"index":0,"delta":{"content":"lo"},"finish_reason":null}]}\n\n' +
      'data: {"id":"chatcmpl-1","choices":[{"index":0,"delta":{},"finish_reason":"stop"}],"usage":{"prompt_tokens":3,"completion_tokens":2}}\n\n' +
      "data: [DONE]\n\n",
  );
  sseTransform.end();
  await sseDone;
  const sseOut = sseChunks.join("");
  assert.match(sseOut, /event: message_start\ndata: \{"type":"message_start","message":\{"id":"msg_test"/);
  assert.match(sseOut, /event: content_block_start\ndata: \{"type":"content_block_start","index":0,"content_block":\{"type":"text","text":""\}\}/);
  assert.match(sseOut, /event: content_block_delta\ndata: \{"type":"content_block_delta","index":0,"delta":\{"type":"text_delta","text":"Hel"\}\}/);
  assert.match(sseOut, /event: content_block_delta\ndata: \{"type":"content_block_delta","index":0,"delta":\{"type":"text_delta","text":"lo"\}\}/);
  assert.match(sseOut, /event: content_block_stop\ndata: \{"type":"content_block_stop","index":0\}/);
  assert.match(sseOut, /event: message_delta\ndata: \{"type":"message_delta","delta":\{"stop_reason":"end_turn","stop_sequence":null\},"usage":\{"output_tokens":2\}\}/);
  assert.match(sseOut, /event: message_stop\ndata: \{"type":"message_stop"\}/);

  // Tool-call streaming + malformed chunk safety (no crash, clean termination).
  const toolTransform = createOpenAiToAnthropicSseTransform({ model: "m" });
  const toolChunks = [];
  toolTransform.on("data", (c) => toolChunks.push(c.toString()));
  const toolDone = new Promise((resolve) => toolTransform.on("end", resolve));
  toolTransform.write(
    'data: {"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call_9","function":{"name":"get_weather","arguments":"{\\"city\\":"}}]},"finish_reason":null}]}\n\n' +
      "data: {broken-json\n\n" +
      'data: {"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"\\"Lisbon\\"}"}}]},"finish_reason":null}]}\n\n' +
      'data: {"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}\n\n',
  );
  toolTransform.end();
  await toolDone;
  const toolOut = toolChunks.join("");
  assert.match(toolOut, /"type":"tool_use","id":"call_9","name":"get_weather"/);
  assert.match(toolOut, /"type":"input_json_delta","partial_json":"\{\\"city\\":"\}/);
  assert.match(toolOut, /"stop_reason":"tool_use"/);
  assert.match(toolOut, /event: message_stop/);

  // Stream terminated mid-way without [DONE] still closes cleanly.
  const abortTransform = createOpenAiToAnthropicSseTransform({ model: "m" });
  const abortChunks = [];
  abortTransform.on("data", (c) => abortChunks.push(c.toString()));
  const abortDone = new Promise((resolve) => abortTransform.on("end", resolve));
  abortTransform.write('data: {"choices":[{"index":0,"delta":{"content":"partial"},"finish_reason":null}]}\n\n');
  abortTransform.end();
  await abortDone;
  assert.match(abortChunks.join(""), /event: message_stop/);

  // 4. Error mapping + SSE serializer.
  assert.equal(mapOpenAiErrorType("insufficient_quota"), "quota_exceeded");
  assert.equal(mapOpenAiErrorType("rate_limit_exceeded"), "rate_limit");
  assert.equal(mapOpenAiErrorType("invalid_request_error"), "invalid_request_error");
  assert.equal(mapOpenAiErrorType("authentication_error"), "authentication_error");
  assert.equal(mapOpenAiErrorType("whatever"), "api_error");
  assert.equal(serializeAnthropicSseEvent("ping", { type: "ping" }), 'event: ping\ndata: {"type":"ping"}\n\n');
});


test("sync-ai-harness: discovers /tmp fixtures, preserves manual YAML customizations, writes 0600 with zero tokens, dry-run and CLI", async (t) => {
  const tmpDir = mkdtempSync(join(tmpdir(), "personal-pin-sync-harness-"));
  t.after(() => rmSync(tmpDir, { recursive: true, force: true }));

  const accountsRoot = join(tmpDir, "ai-harness-accounts");
  const mkAccount = (dir, credRel, payload) => {
    const acctDir = join(accountsRoot, dir);
    mkdirSync(join(acctDir, ...credRel.split("/").slice(0, -1).filter(Boolean)), { recursive: true });
    writeFileSync(join(acctDir, credRel), JSON.stringify(payload), { mode: 0o600 });
    return acctDir;
  };
  mkAccount("claude/account-a", ".credentials.json", { claudeAiOauth: { accessToken: "claude-tok-a", expiresAt: Date.now() + 3600_000 } });
  mkAccount("claude/account-b", ".credentials.json", { claudeAiOauth: { accessToken: "claude-tok-b", expiresAt: Date.now() + 3600_000 } });
  mkAccount("codex/account-a", "auth.json", { tokens: { access_token: "codex-s3cr3t-token-1" } });
  mkAccount("kimi/account-b", "credentials/kimi-code.json", { api_key: "kimi-s3cr3t-token-1" });
  mkAccount("antigravity/account-a", ".gemini/antigravity-oauth-token", { access_token: "agy-s3cr3t-token-1" });
  // Symlinked and invalid accounts must be skipped by discovery (and therefore absent from YAML).
  const symlinkTarget = mkAccount("claude/real", ".credentials.json", { claudeAiOauth: { accessToken: "claude-tok-real" } });
  symlinkSync(symlinkTarget, join(accountsRoot, "claude", "linked"));
  mkdirSync(join(accountsRoot, "claude", "bad..name"), { recursive: true });

  const configPath = join(tmpDir, "config", "config.yaml");
  mkdirSync(dirname(configPath), { recursive: true });
  writeFileSync(
    configPath,
    [
      "# manual header comment",
      "account: account-a",
      "quotaFailover: false",
      "harnesses:",
      "  codex:",
      "    endpoint: https://api.openai.com/v1",
      "    protocol: openai",
      "    models:",
      "      - id: gpt-5-codex",
      "        alias: codex",
      "",
    ].join("\n"),
    { mode: 0o600 },
  );

  const env = { ...process.env, HOME: tmpDir };
  delete env.PERSONAL_PIN_ACCOUNTS_ROOT;
  delete env.PERSONAL_PIN_CONFIG;

  // 1. Dry run must not write.
  const dryOut = [];
  const dryRes = await runSyncAiHarness(
    { configPath, syncAccountsRoot: accountsRoot, syncDryRun: true, json: true },
    { env, writeOut: (s) => dryOut.push(s) },
  );
  assert.equal(dryRes.ok, true);
  assert.equal(dryRes.action, "dry-run");
  assert.equal(dryRes.changed, true);
  assert.equal(dryRes.dryRun, true);
  assert.equal(existsSync(configPath), true);
  const beforeDry = readFileSync(configPath, "utf8");
  assert.equal(beforeDry.includes("codex-s3cr3t-token-1"), false);
  assert.equal(JSON.parse(dryOut.join("")).discovered.codex.join(","), "account-a");

  // 2. Real sync updates account lists while preserving manual customizations.
  const syncRes = await runSyncAiHarness(
    { configPath, syncAccountsRoot: accountsRoot, json: true },
    { env, writeOut: () => {} },
  );
  assert.equal(syncRes.ok, true);
  assert.equal(syncRes.action, "write");
  assert.equal(syncRes.changed, true);
  assert.equal(statSync(configPath).mode & 0o777, 0o600);
  assert.equal(statSync(dirname(configPath)).mode & 0o777, 0o700);
  const syncedText = readFileSync(configPath, "utf8");
  assert.match(syncedText, /quotaFailover: false/);
  assert.match(syncedText, /endpoint: "https:\/\/api\.openai\.com\/v1"/);
  assert.match(syncedText, /alias: codex/);
  const syncedParsed = parseYaml(syncedText);
  assert.deepEqual(syncedParsed.harnesses.claude.accounts.sort(), ["account-a", "account-b", "real"]);
  assert.deepEqual(syncedParsed.harnesses.codex.accounts, ["account-a"]);
  assert.deepEqual(syncedParsed.harnesses.kimi.accounts, ["account-b"]);
  assert.deepEqual(syncedParsed.harnesses.agy.accounts, ["account-a"]);
  // Zero secrets in YAML.
  for (const secret of ["codex-s3cr3t-token-1", "kimi-s3cr3t-token-1", "agy-s3cr3t-token-1", "claude-tok-a"]) {
    assert.equal(syncedText.includes(secret), false, `secret leaked into YAML: ${secret}`);
  }

  // 3. Re-run is idempotent (unchanged), including after adding a new discovered account then removing it.
  const secondRes = await runSyncAiHarness({ configPath, syncAccountsRoot: accountsRoot }, { env, writeOut: () => {} });
  assert.equal(secondRes.action, "unchanged");
  assert.equal(secondRes.changed, false);

  mkAccount("kimi/account-c", "credentials/kimi-code.json", { api_key: "kimi-s3cr3t-token-2" });
  const thirdRes = await runSyncAiHarness({ configPath, syncAccountsRoot: accountsRoot, json: true }, { env, writeOut: () => {} });
  assert.equal(thirdRes.action, "write");
  assert.equal(thirdRes.accountsUpdated >= 1, true);
  assert.deepEqual(parseYaml(readFileSync(configPath, "utf8")).harnesses.kimi.accounts, ["account-b", "account-c"]);

  // 4. CLI end-to-end via spawned process with --accounts-root/--config/--json.
  const daemonScript = join(dirname(fileURLToPath(import.meta.url)), "..", "bin", "pin-daemon.mjs");
  const cliRes = spawnSync(
    process.execPath,
    [daemonScript, "sync-ai-harness", "--accounts-root", accountsRoot, "--config", join(tmpDir, "cli-config.yaml"), "--json"],
    { encoding: "utf8", env },
  );
  assert.equal(cliRes.status, 0, cliRes.stderr);
  const cliJson = JSON.parse(cliRes.stdout);
  assert.equal(cliJson.ok, true);
  assert.equal(cliJson.changed, true);
  assert.equal(statSync(join(tmpDir, "cli-config.yaml")).mode & 0o777, 0o600);

  // 5. Flags are rejected outside sync-ai-harness.
  assert.throws(
    () => parseArgs(["node", "pin-daemon.mjs", "status", "--accounts-root", "/tmp/x"], {}),
    /only valid with "sync-ai-harness"/,
  );
  assert.throws(
    () => parseArgs(["node", "pin-daemon.mjs", "status", "--dry-run"], {}),
    /only valid with "sync-ai-harness"/,
  );
  assert.equal(parseArgs(["node", "pin-daemon.mjs", "sync-ai-harness", "--dry-run"], {}).syncDryRun, true);
  assert.equal(parseArgs(["node", "pin-daemon.mjs", "sync-ai-harness", "--accounts-root", "/tmp/root"], {}).syncAccountsRoot, "/tmp/root");
  assert.throws(() => parseArgs(["node", "pin-daemon.mjs", "sync-ai-harness", "--config"], {}), /Missing value for --config/);
  assert.throws(() => parseArgs(["node", "pin-daemon.mjs", "sync-ai-harness", "--config", "--dry-run"], {}), /Invalid --config path/);

  // 6. Unified model listing + --sync from the local config (catalog ids are harness-prefixed).
  const listOut = [];
  const listRes = await runModelsCommand(
    { cmd: "models", configPath, json: true },
    { env, configFile: null, writeOut: (s) => listOut.push(s) },
  );
  assert.equal(listRes.source, "local-config");
  assert.deepEqual(
    listRes.models.map((m) => m.id),
    ["codex/gpt-5-codex"],
  );
  const settingsPath = join(tmpDir, "settings.json");
  const syncModelsRes = await runModelsCommand(
    { cmd: "models", configPath, modelsSync: true, modelsSettingsPath: settingsPath, modelsBehavesAs: "claude-sonnet-4-6" },
    { env, configFile: null, writeOut: () => {} },
  );
  assert.equal(syncModelsRes.syncedCount, 1);
  const syncedSettings = JSON.parse(readFileSync(settingsPath, "utf8"));
  assert.equal(syncedSettings.modelPicker.options[0].model, "codex/gpt-5-codex");
});

test("daemon loads local YAML config via PERSONAL_PIN_CONFIG and --config (pinned account, failover knobs, harness routing)", async (t) => {
  const tmpDir = mkdtempSync(join(tmpdir(), "personal-pin-local-cfg-"));
  t.after(() => rmSync(tmpDir, { recursive: true, force: true }));

  const pki = createTestPki(tmpDir);
  const accountsRoot = join(tmpDir, "ai-harness-accounts");
  mkdirSync(join(accountsRoot, "claude", "account-a"), { recursive: true });
  writeCredsAtomic(join(accountsRoot, "claude", "account-a", ".credentials.json"), {
    accessToken: "yaml-claude-tok",
    expiresAt: Date.now() + 8 * 3600_000,
    organizationUuid: "org-yaml",
  });
  const emptyLegacy = join(tmpDir, "legacy");
  mkdirSync(emptyLegacy, { recursive: true });

  const configPath = join(tmpDir, "config.yaml");
  writeFileSync(
    configPath,
    [
      "account: account-a",
      "email: user@example.com",
      "quotaFailover: true",
      "quotaFailoverCooldownMs: 45000",
      `accountsRoot: ${accountsRoot}`,
      "harnesses:",
      "  kimi:",
      "    endpoint: https://kimi.harness.test/coding",
      "    protocol: anthropic",
      "    accounts: [account-b]",
      "    models:",
      "      - id: kimi-k2-thinking",
      "",
    ].join("\n"),
    { mode: 0o600 },
  );

  const upstreamServer = https.createServer({ key: pki.serverKey, cert: pki.serverCert }, (req, res) => {
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ ok: true, authSeen: req.headers.authorization }));
  });
  await new Promise((resolve) => upstreamServer.listen(0, "127.0.0.1", resolve));
  const upstreamPort = upstreamServer.address().port;
  t.after(() => {
    upstreamServer.closeAllConnections?.();
    return new Promise((resolve) => upstreamServer.close(resolve));
  });

  // 1. In-process server with explicit --config style path (deps.configPath).
  const server = await createPinServer(
    { account: "default", email: "", port: 0, pinArtifacts: true, pinRc: true, upstreamDirect: true },
    {
      certDir: join(tmpDir, "certs"),
      caCertPath: pki.caCertPath,
      caKeyPath: pki.caKeyPath,
      upstreamCaCert: pki.caPem,
      configPath,
      accountsBaseDir: emptyLegacy,
      defaultCredsPath: join(tmpDir, "missing-default.json"),
      credsPath: (acct) => join(accountsRoot, "claude", acct, ".credentials.json"),
      configFile: null,
      logFile: join(tmpDir, "daemon.log"),
      disableUpstreamProxy: true,
      upstreamHostMap: {
        "api.anthropic.com": { host: "127.0.0.1", port: upstreamPort, servername: "api.anthropic.com" },
        "mcp-proxy.anthropic.com": { host: "127.0.0.1", port: upstreamPort, servername: "mcp-proxy.anthropic.com" },
      },
    },
  );
  t.after(() => server.close());
  const snap = server.healthSnapshot();
  assert.equal(snap.account, "account-a", "YAML account overrides the 'default' fallback");
  assert.equal(snap.email, "user@example.com");
  assert.equal(snap.quotaFailover.enabled, true);
  assert.equal(snap.quotaFailover.cooldownMs, 45000);
  assert.deepEqual(snap.multiHarness.configuredHarnesses, ["kimi"]);
  assert.equal(snap.multiHarness.catalogSize, 1);

  // RC stays pinned to the YAML Claude account.
  const rcResp = await proxyHttpsRequest(server.port, pki.caPem, {
    method: "POST",
    path: "/v1/environments/bridge",
    headers: { Authorization: "Bearer session-tok", "Content-Type": "application/json" },
    body: "{}",
  });
  assert.equal(rcResp.statusCode, 200);
  assert.equal(JSON.parse(rcResp.body).authSeen, "Bearer yaml-claude-tok");

  // 2. Full daemon lifecycle via PERSONAL_PIN_CONFIG env.
  const stateDir = join(tmpDir, "state");
  const cliPort = await getFreePort();
  const daemonScript = join(dirname(fileURLToPath(import.meta.url)), "..", "bin", "pin-daemon.mjs");
  const cliEnv = { ...process.env, PERSONAL_PIN_STATE_DIR: stateDir, PERSONAL_PIN_CONFIG: configPath, PERSONAL_PIN_ACCOUNTS_DIR: emptyLegacy };
  delete cliEnv.XDG_STATE_HOME;
  delete cliEnv.PERSONAL_PIN_ACCOUNTS_ROOT;
  let cliPid = null;
  t.after(async () => {
    if (cliPid) {
      try {
        process.kill(cliPid, "SIGTERM");
      } catch {}
      for (let i = 0; i < 30; i += 1) {
        await new Promise((r) => setTimeout(r, 100));
        const probe = await probeDaemonHealth(cliPort, "", 150);
        if (probe.status === "offline") break;
      }
    }
  });
  const ensureRes = spawnSync(process.execPath, [daemonScript, "ensure", "--json", "--port", String(cliPort)], {
    encoding: "utf8",
    env: cliEnv,
  });
  assert.equal(ensureRes.status, 0, ensureRes.stderr);
  const ensureHealth = JSON.parse(ensureRes.stdout);
  cliPid = ensureHealth.pid;
  assert.equal(ensureHealth.ok, true);
  assert.equal(ensureHealth.account, "account-a");
  assert.equal(ensureHealth.quotaFailover.enabled, true);
  assert.equal(ensureHealth.multiHarness.configuredHarnesses[0], "kimi");
  assert.equal(ensureHealth.quotaFailover.harnesses.kimi.accounts[0].account, "account-b");
  assert.equal(ensureHealth.quotaFailover.harnesses.kimi.accounts[0].source, "config");

  // 3. --config flag works the same on a second daemon.
  const stateDir2 = join(tmpDir, "state2");
  const cliPort2 = await getFreePort();
  const cliEnv2 = { ...process.env, PERSONAL_PIN_STATE_DIR: stateDir2, PERSONAL_PIN_ACCOUNTS_DIR: emptyLegacy };
  delete cliEnv2.PERSONAL_PIN_CONFIG;
  let cliPid2 = null;
  t.after(async () => {
    if (cliPid2) {
      try {
        process.kill(cliPid2, "SIGTERM");
      } catch {}
      for (let i = 0; i < 30; i += 1) {
        await new Promise((r) => setTimeout(r, 100));
        const probe = await probeDaemonHealth(cliPort2, "", 150);
        if (probe.status === "offline") break;
      }
    }
  });
  const ensureRes2 = spawnSync(
    process.execPath,
    [daemonScript, "ensure", "--json", "--port", String(cliPort2), "--config", configPath],
    { encoding: "utf8", env: cliEnv2 },
  );
  assert.equal(ensureRes2.status, 0, ensureRes2.stderr);
  const ensureHealth2 = JSON.parse(ensureRes2.stdout);
  cliPid2 = ensureHealth2.pid;
  assert.equal(ensureHealth2.account, "account-a");
  assert.equal(ensureHealth2.multiHarness.catalogSize, 1);
});


function createHarnessPki(dir, hosts) {
  const caKey = join(dir, "ca.key");
  const caCert = join(dir, "ca.pem");
  runOpenssl([
    "req", "-x509", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
    "-nodes", "-keyout", caKey, "-out", caCert, "-days", "1", "-subj", "/CN=Harness-Test-CA",
  ]);
  const srvKey = join(dir, "srv.key");
  const srvCsr = join(dir, "srv.csr");
  const srvExt = join(dir, "srv.ext");
  const srvCert = join(dir, "srv.pem");
  writeFileSync(
    srvExt,
    [
      "basicConstraints=CA:FALSE",
      "keyUsage=digitalSignature,keyEncipherment",
      "extendedKeyUsage=serverAuth",
      `subjectAltName=${hosts.map((h) => `DNS:${h}`).join(",")}`,
    ].join("\n") + "\n",
  );
  runOpenssl([
    "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
    "-nodes", "-keyout", srvKey, "-out", srvCsr, "-subj", "/CN=harness.test",
  ]);
  runOpenssl([
    "x509", "-req", "-in", srvCsr, "-CA", caCert, "-CAkey", caKey, "-CAcreateserial",
    "-out", srvCert, "-days", "1", "-sha256", "-extfile", srvExt,
  ]);
  return {
    caCertPath: caCert,
    caKeyPath: caKey,
    caPem: readFileSync(caCert, "utf8"),
    serverKey: readFileSync(srvKey),
    serverCert: readFileSync(srvCert),
  };
}

test("multi-harness inference routing e2e: anthropic+openai protocols, JSON+SSE+tools, harness failover, strict RC/Artifacts pinning, /v1/models catalog", async (t) => {
  const tmpDir = mkdtempSync(join(tmpdir(), "personal-pin-mh-routing-"));
  t.after(() => rmSync(tmpDir, { recursive: true, force: true }));

  const pkiDir = join(tmpDir, "pki");
  mkdirSync(pkiDir, { recursive: true });
  const pki = createHarnessPki(pkiDir, ["api.anthropic.com", "mcp-proxy.anthropic.com", "kimi.harness.test", "agy.harness.test"]);

  const accountsRoot = join(tmpDir, "ai-harness-accounts");
  const emptyLegacy = join(tmpDir, "legacy");
  mkdirSync(emptyLegacy, { recursive: true });
  mkdirSync(join(accountsRoot, "claude", "personal"), { recursive: true });
  writeCredsAtomic(join(accountsRoot, "claude", "personal", ".credentials.json"), {
    accessToken: "claude-pin-token",
    expiresAt: Date.now() + 8 * 3600_000,
    organizationUuid: "org-pin",
  });
  mkdirSync(join(accountsRoot, "kimi", "dev", "credentials"), { recursive: true });
  writeFileSync(join(accountsRoot, "kimi", "dev", "credentials", "kimi-code.json"), JSON.stringify({ access_token: "kimi-dev-token" }), { mode: 0o600 });
  mkdirSync(join(accountsRoot, "kimi", "prod", "credentials"), { recursive: true });
  writeFileSync(join(accountsRoot, "kimi", "prod", "credentials", "kimi-code.json"), JSON.stringify({ access_token: "kimi-prod-token" }), { mode: 0o600 });
  mkdirSync(join(accountsRoot, "antigravity", "main", ".gemini"), { recursive: true });
  writeFileSync(join(accountsRoot, "antigravity", "main", ".gemini", "antigravity-oauth-token"), JSON.stringify({ access_token: "agy-main-token" }), { mode: 0o600 });

  const localConfig = {
    account: "personal",
    quotaFailover: true,
    harnesses: {
      kimi: {
        endpoint: "https://kimi.harness.test/coding",
        protocol: "anthropic",
        accounts: ["dev", "prod"],
        models: [{ id: "kimi-k2-thinking" }],
      },
      agy: {
        endpoint: "https://agy.harness.test/v1",
        protocol: "openai",
        accounts: ["main"],
        models: [{ id: "gemini-3-pro", alias: "agy-pro" }],
      },
      codex: {
        protocol: "openai",
        accounts: ["account-a"],
        models: [{ id: "gpt-5-codex" }],
      },
    },
  };

  const anthropicReqs = [];
  const anthropicServer = https.createServer({ key: pki.serverKey, cert: pki.serverCert }, (req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      anthropicReqs.push({ url: req.url, authorization: req.headers.authorization, body: Buffer.concat(chunks).toString("utf8") });
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true, authSeen: req.headers.authorization }));
    });
  });
  await new Promise((resolve) => anthropicServer.listen(0, "127.0.0.1", resolve));
  const anthropicPort = anthropicServer.address().port;

  const kimiReqs = [];
  let kimiMode = "dev_429_then_prod_ok";
  const kimiServer = https.createServer({ key: pki.serverKey, cert: pki.serverCert }, (req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const body = Buffer.concat(chunks).toString("utf8");
      kimiReqs.push({ url: req.url, authorization: req.headers.authorization, body });
      if (kimiMode === "all_429" || req.headers.authorization === "Bearer kimi-dev-token") {
        res.writeHead(429, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: { type: "rate_limit", message: "kimi quota exhausted" } }));
        return;
      }
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          id: "msg_kimi_1",
          type: "message",
          role: "assistant",
          model: "kimi-k2-thinking",
          content: [{ type: "text", text: "kimi answer" }],
          stop_reason: "end_turn",
          usage: { input_tokens: 3, output_tokens: 4 },
        }),
      );
    });
  });
  await new Promise((resolve) => kimiServer.listen(0, "127.0.0.1", resolve));
  const kimiPort = kimiServer.address().port;

  const agyReqs = [];
  const agyServer = https.createServer({ key: pki.serverKey, cert: pki.serverCert }, (req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const body = Buffer.concat(chunks).toString("utf8");
      agyReqs.push({ url: req.url, authorization: req.headers.authorization, body });
      let parsed = null;
      try {
        parsed = JSON.parse(body);
      } catch {
        parsed = null;
      }
      if (parsed?.stream === true) {
        res.writeHead(200, { "Content-Type": "text/event-stream", "Cache-Control": "no-cache" });
        res.write('data: {"id":"chatcmpl-1","choices":[{"index":0,"delta":{"role":"assistant"},"finish_reason":null}]}\n\n');
        res.write('data: {"id":"chatcmpl-1","choices":[{"index":0,"delta":{"content":"streamed "},"finish_reason":null}]}\n\n');
        res.write('data: {"id":"chatcmpl-1","choices":[{"index":0,"delta":{"content":"answer"},"finish_reason":null}]}\n\n');
        res.write('data: {"id":"chatcmpl-1","choices":[{"index":0,"delta":{},"finish_reason":"stop"}],"usage":{"prompt_tokens":2,"completion_tokens":5}}\n\n');
        res.end("data: [DONE]\n\n");
        return;
      }
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          id: "chatcmpl-agy-1",
          model: "gemini-3-pro",
          choices: [
            {
              index: 0,
              message: {
                role: "assistant",
                content: "",
                tool_calls: [{ id: "call_1", type: "function", function: { name: "get_weather", arguments: '{"city":"Porto"}' } }],
              },
              finish_reason: "tool_calls",
            },
          ],
          usage: { prompt_tokens: 9, completion_tokens: 6, total_tokens: 15 },
        }),
      );
    });
  });
  await new Promise((resolve) => agyServer.listen(0, "127.0.0.1", resolve));
  const agyPort = agyServer.address().port;

  t.after(() => {
    anthropicServer.closeAllConnections?.();
    kimiServer.closeAllConnections?.();
    agyServer.closeAllConnections?.();
    return Promise.all([
      new Promise((resolve) => anthropicServer.close(resolve)),
      new Promise((resolve) => kimiServer.close(resolve)),
      new Promise((resolve) => agyServer.close(resolve)),
    ]);
  });

  const server = await createPinServer(
    {
      account: "default",
      email: "",
      port: 0,
      pinArtifacts: true,
      pinRc: true,
      upstreamDirect: true,
    },
    {
      certDir: join(tmpDir, "certs"),
      caCertPath: pki.caCertPath,
      caKeyPath: pki.caKeyPath,
      upstreamCaCert: pki.caPem,
      localConfig,
      accountsRoot,
      accountsBaseDir: emptyLegacy,
      defaultCredsPath: join(tmpDir, "missing-default.json"),
      credsPath: (acct) => join(accountsRoot, "claude", acct, ".credentials.json"),
      configFile: null,
      logFile: join(tmpDir, "daemon.log"),
      disableUpstreamProxy: true,
      upstreamHostMap: {
        "api.anthropic.com": { host: "127.0.0.1", port: anthropicPort, servername: "api.anthropic.com" },
        "mcp-proxy.anthropic.com": { host: "127.0.0.1", port: anthropicPort, servername: "mcp-proxy.anthropic.com" },
        "kimi.harness.test": { host: "127.0.0.1", port: kimiPort, servername: "kimi.harness.test" },
        "agy.harness.test": { host: "127.0.0.1", port: agyPort, servername: "agy.harness.test" },
      },
    },
  );
  t.after(() => server.close());

  // 1. kimi prefix routing with in-harness quota failover: dev 429 -> prod 200, prefix stripped.
  const beforeKimi = kimiReqs.length;
  const kimiResp = await proxyHttpsRequest(server.port, pki.caPem, {
    method: "POST",
    path: "/v1/messages",
    headers: {
      Authorization: "Bearer session-tok",
      "X-Organization-Uuid": "org-session",
      Cookie: "session=secret",
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ model: "kimi/kimi-k2-thinking", messages: [{ role: "user", content: "hello kimi" }] }),
  });
  assert.equal(kimiResp.statusCode, 200);
  const kimiRouted = kimiReqs.slice(beforeKimi);
  assert.equal(kimiRouted.length, 2, `expected dev+prod attempts, got ${JSON.stringify(kimiRouted)}`);
  assert.equal(kimiRouted[0].authorization, "Bearer kimi-dev-token");
  assert.equal(kimiRouted[1].authorization, "Bearer kimi-prod-token");
  assert.equal(kimiRouted[0].url, "/coding/v1/messages");
  assert.equal(JSON.parse(kimiRouted[1].body).model, "kimi-k2-thinking");
  assert.equal(JSON.parse(kimiResp.body).content[0].text, "kimi answer");
  const snap1 = server.healthSnapshot();
  assert.equal(snap1.multiHarness.byHarness.kimi, 1);
  assert.equal(snap1.multiHarness.byHarness.agy, 0);
  assert.equal(snap1.quotaFailover.lastHarness, "kimi");
  assert.equal(snap1.quotaFailover.lastTo, "prod");
  assert.equal(snap1.quotaFailover.harnesses.kimi.activeAccount, "prod");
  // No OAuth/session material leaked to the harness backend.
  for (const r of kimiRouted) {
    assert.equal(r.authorization.startsWith("Bearer kimi-"), true);
  }
  const daemonLog1 = readFileSync(join(tmpDir, "daemon.log"), "utf8");
  assert.equal(daemonLog1.includes("kimi-dev-token"), false, "daemon log must never contain harness tokens");
  assert.equal(daemonLog1.includes("agy-main-token"), false);

  // 2. STRICT INVARIANT: while inference routes to other harnesses, RC and Artifacts stay
  //    pinned to the configured Claude account ("personal").
  const rcResp = await proxyHttpsRequest(server.port, pki.caPem, {
    method: "POST",
    path: "/v1/environments/bridge",
    headers: { Authorization: "Bearer session-tok", "Content-Type": "application/json" },
    body: "{}",
  });
  assert.equal(rcResp.statusCode, 200);
  assert.equal(JSON.parse(rcResp.body).authSeen, "Bearer claude-pin-token");
  const artResp = await proxyHttpsRequest(server.port, pki.caPem, {
    method: "POST",
    path: "/api/frame/deploy/direct",
    headers: { Authorization: "Bearer session-tok", "Content-Type": "application/json" },
    body: "{}",
  });
  assert.equal(artResp.statusCode, 200);
  assert.equal(JSON.parse(artResp.body).authSeen, "Bearer claude-pin-token");
  const artReadResp = await proxyHttpsRequest(server.port, pki.caPem, {
    method: "GET",
    path: "/api/frame/some-artifact",
    headers: { Authorization: "Bearer session-tok" },
  });
  assert.equal(JSON.parse(artReadResp.body).authSeen, "Bearer claude-pin-token");

  // 3. agy alias -> OpenAI protocol: full translation of tools/tool_result/tool_choice + JSON response.
  const beforeAgy = agyReqs.length;
  const agyResp = await proxyHttpsRequest(server.port, pki.caPem, {
    method: "POST",
    path: "/v1/messages",
    headers: { Authorization: "Bearer session-tok", "Content-Type": "application/json" },
    body: JSON.stringify({
      model: "agy-pro",
      max_tokens: 64,
      temperature: 0.2,
      system: "Be helpful.",
      messages: [
        { role: "user", content: "weather in Porto?" },
        {
          role: "assistant",
          content: [
            { type: "tool_use", id: "call_1", name: "get_weather", input: { city: "Lisbon" } },
            { type: "text", text: "Checking." },
          ],
        },
        {
          role: "user",
          content: [
            { type: "tool_result", tool_use_id: "call_1", content: "sunny" },
            { type: "text", text: "and Porto?" },
          ],
        },
      ],
      tools: [{ name: "get_weather", description: "Get weather", input_schema: { type: "object", properties: { city: { type: "string" } } } }],
      tool_choice: { type: "auto" },
    }),
  });
  assert.equal(agyResp.statusCode, 200);
  const agyRouted = agyReqs.slice(beforeAgy);
  assert.equal(agyRouted.length, 1);
  assert.equal(agyRouted[0].url, "/v1/chat/completions");
  assert.equal(agyRouted[0].authorization, "Bearer agy-main-token");
  const agyBody = JSON.parse(agyRouted[0].body);
  assert.equal(agyBody.model, "gemini-3-pro");
  assert.equal(agyBody.max_tokens, 64);
  assert.equal(agyBody.temperature, 0.2);
  assert.equal(agyBody.tool_choice, "auto");
  assert.deepEqual(
    agyBody.messages.map((m) => m.role),
    ["system", "user", "assistant", "tool", "user"],
  );
  assert.equal(agyBody.messages[2].tool_calls[0].function.name, "get_weather");
  assert.equal(agyBody.messages[2].tool_calls[0].function.arguments, '{"city":"Lisbon"}');
  assert.equal(agyBody.messages[3].tool_call_id, "call_1");
  assert.equal(agyBody.messages[3].content, "sunny");
  assert.equal(agyBody.tools[0].type, "function");
  assert.equal(agyBody.tools[0].function.parameters.properties.city.type, "string");
  // Anthropic-shaped client response with tool_use + usage.
  const agyClientBody = JSON.parse(agyResp.body);
  assert.equal(agyClientBody.type, "message");
  assert.equal(agyClientBody.stop_reason, "tool_use");
  assert.deepEqual(agyClientBody.usage, { input_tokens: 9, output_tokens: 6 });
  assert.deepEqual(agyClientBody.content, [{ type: "tool_use", id: "call_1", name: "get_weather", input: { city: "Porto" } }]);

  // 4. agy SSE streaming: OpenAI chunks -> Anthropic SSE events end to end.
  const sseResp = await proxyHttpsRequest(server.port, pki.caPem, {
    method: "POST",
    path: "/v1/messages",
    headers: { Authorization: "Bearer session-tok", "Content-Type": "application/json", Accept: "text/event-stream" },
    body: JSON.stringify({ model: "agy/gemini-3-pro", stream: true, messages: [{ role: "user", content: "stream please" }] }),
  });
  assert.equal(sseResp.statusCode, 200);
  assert.match(sseResp.headers["content-type"], /text\/event-stream/);
  assert.match(sseResp.body, /event: message_start\ndata: \{"type":"message_start"/);
  assert.match(sseResp.body, /"type":"text_delta","text":"streamed "/);
  assert.match(sseResp.body, /"type":"text_delta","text":"answer"/);
  assert.match(sseResp.body, /event: message_delta\ndata: \{"type":"message_delta","delta":\{"stop_reason":"end_turn"/);
  assert.match(sseResp.body, /event: message_stop/);

  // 5. /v1/models intercepted locally with the unified catalog (Anthropic shape).
  const modelsResp = await proxyHttpsRequest(server.port, pki.caPem, {
    method: "GET",
    path: "/v1/models",
    headers: { Authorization: "Bearer session-tok" },
  });
  assert.equal(modelsResp.statusCode, 200);
  const modelsData = JSON.parse(modelsResp.body).data;
  assert.deepEqual(
    modelsData.map((m) => m.id).sort(),
    ["agy/gemini-3-pro", "codex/gpt-5-codex", "kimi/kimi-k2-thinking"],
  );
  assert.equal(anthropicReqs.filter((r) => r.url.startsWith("/v1/models")).length, 0, "unified catalog must be served locally");

  // 6. Authenticated control plane exposes the same catalog with harness metadata.
  const ctrlModels = await localHttpJson(server.port, "GET", "/__personal_pin_models", null, {}, server.controlToken);
  assert.equal(ctrlModels.statusCode, 200);
  assert.equal(ctrlModels.json.ok, true);
  assert.deepEqual(
    ctrlModels.json.models.map((m) => m.id).sort(),
    ["agy/gemini-3-pro", "codex/gpt-5-codex", "kimi/kimi-k2-thinking"],
  );
  assert.equal(ctrlModels.json.harnesses.find((h) => h.harness === "agy").protocol, "openai");
  assert.equal(ctrlModels.json.harnesses.find((h) => h.harness === "codex").endpointConfigured, false);
  assert.equal((await localHttpJson(server.port, "GET", "/__personal_pin_models")).statusCode, 401);
  const snapStr = JSON.stringify(ctrlModels.json);
  assert.equal(snapStr.includes("agy-main-token"), false);
  assert.equal(snapStr.includes("kimi-dev-token"), false);

  // 7. claude/<model> prefix strips the prefix and keeps normal Anthropic routing (failover pool).
  const claudePrefixed = await proxyHttpsRequest(server.port, pki.caPem, {
    method: "POST",
    path: "/v1/messages",
    headers: { Authorization: "Bearer session-tok", "Content-Type": "application/json" },
    body: JSON.stringify({ model: "claude/claude-sonnet-4-6", messages: [] }),
  });
  assert.equal(claudePrefixed.statusCode, 200);
  assert.equal(JSON.parse(claudePrefixed.body).authSeen, "Bearer claude-pin-token");

  // 8. count_tokens on an OpenAI-protocol harness fails cleanly (HTTP 400, Anthropic error shape).
  const countTok = await proxyHttpsRequest(server.port, pki.caPem, {
    method: "POST",
    path: "/v1/messages/count_tokens",
    headers: { Authorization: "Bearer session-tok", "Content-Type": "application/json" },
    body: JSON.stringify({ model: "agy/gemini-3-pro", messages: [] }),
  });
  assert.equal(countTok.statusCode, 400);
  assert.equal(JSON.parse(countTok.body).error.type, "request_not_supported");

  // 9. Harness with a model catalog but no endpoint -> clean 503 configuration_error (no crash).
  const noEndpoint = await proxyHttpsRequest(server.port, pki.caPem, {
    method: "POST",
    path: "/v1/messages",
    headers: { Authorization: "Bearer session-tok", "Content-Type": "application/json" },
    body: JSON.stringify({ model: "codex/gpt-5-codex", messages: [] }),
  });
  assert.equal(noEndpoint.statusCode, 503);
  assert.equal(JSON.parse(noEndpoint.body).error.type, "configuration_error");

  // 10. Non-prefixed inference still works (claude harness session routing via failover pool).
  const plainResp = await proxyHttpsRequest(server.port, pki.caPem, {
    method: "POST",
    path: "/v1/messages",
    headers: { Authorization: "Bearer session-tok", "Content-Type": "application/json" },
    body: JSON.stringify({ model: "claude-haiku-4-5", messages: [] }),
  });
  assert.equal(plainResp.statusCode, 200);

  // 11. All kimi accounts exhausted -> last quota error replayed unchanged, each tried once.
  kimiMode = "all_429";
  const beforeAll = kimiReqs.length;
  const all429 = await proxyHttpsRequest(server.port, pki.caPem, {
    method: "POST",
    path: "/v1/messages",
    headers: { Authorization: "Bearer session-tok", "Content-Type": "application/json" },
    body: JSON.stringify({ model: "kimi/kimi-k2-thinking", messages: [] }),
  });
  assert.equal(all429.statusCode, 429);
  assert.deepEqual(JSON.parse(all429.body), { error: { type: "rate_limit", message: "kimi quota exhausted" } });
  const allReqs = kimiReqs.slice(beforeAll);
  assert.equal(allReqs.length, 1, "dev is still cooling down from step 1; only active prod is tried once");
  assert.equal(allReqs[0].authorization, "Bearer kimi-prod-token");
});

test("multi-harness routing without --quota-failover: single candidate, quota error returned unchanged", async (t) => {
  const tmpDir = mkdtempSync(join(tmpdir(), "personal-pin-mh-nofailover-"));
  t.after(() => rmSync(tmpDir, { recursive: true, force: true }));

  const pkiDir = join(tmpDir, "pki");
  mkdirSync(pkiDir, { recursive: true });
  const pki = createHarnessPki(pkiDir, ["api.anthropic.com", "mcp-proxy.anthropic.com", "kimi.harness.test"]);

  const accountsRoot = join(tmpDir, "ai-harness-accounts");
  mkdirSync(join(accountsRoot, "kimi", "dev", "credentials"), { recursive: true });
  writeFileSync(join(accountsRoot, "kimi", "dev", "credentials", "kimi-code.json"), JSON.stringify({ access_token: "kimi-dev-token" }), { mode: 0o600 });
  mkdirSync(join(accountsRoot, "kimi", "prod", "credentials"), { recursive: true });
  writeFileSync(join(accountsRoot, "kimi", "prod", "credentials", "kimi-code.json"), JSON.stringify({ access_token: "kimi-prod-token" }), { mode: 0o600 });

  const kimiReqs = [];
  const kimiServer = https.createServer({ key: pki.serverKey, cert: pki.serverCert }, (req, res) => {
    req.resume();
    req.on("end", () => {
      kimiReqs.push({ authorization: req.headers.authorization });
      res.writeHead(429, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: { type: "rate_limit", message: "no failover allowed" } }));
    });
  });
  await new Promise((resolve) => kimiServer.listen(0, "127.0.0.1", resolve));
  const kimiPort = kimiServer.address().port;
  t.after(() => {
    kimiServer.closeAllConnections?.();
    return new Promise((resolve) => kimiServer.close(resolve));
  });

  const server = await createPinServer(
    { account: "default", email: "", port: 0, pinArtifacts: true, pinRc: true, upstreamDirect: true, quotaFailover: false },
    {
      certDir: join(tmpDir, "certs"),
      caCertPath: pki.caCertPath,
      caKeyPath: pki.caKeyPath,
      upstreamCaCert: pki.caPem,
      localConfig: {
        harnesses: {
          kimi: { endpoint: "https://kimi.harness.test/coding", protocol: "anthropic", accounts: ["dev", "prod"], models: [{ id: "k2" }] },
        },
      },
      accountsRoot,
      defaultCredsPath: join(tmpDir, "missing.json"),
      configFile: null,
      logFile: join(tmpDir, "daemon.log"),
      disableUpstreamProxy: true,
      upstreamHostMap: {
        "api.anthropic.com": { host: "127.0.0.1", port: kimiPort, servername: "api.anthropic.com" },
        "kimi.harness.test": { host: "127.0.0.1", port: kimiPort, servername: "kimi.harness.test" },
      },
    },
  );
  t.after(() => server.close());

  const resp = await proxyHttpsRequest(server.port, pki.caPem, {
    method: "POST",
    path: "/v1/messages",
    headers: { Authorization: "Bearer session-tok", "Content-Type": "application/json" },
    body: JSON.stringify({ model: "kimi/k2", messages: [] }),
  });
  assert.equal(resp.statusCode, 429);
  assert.deepEqual(JSON.parse(resp.body), { error: { type: "rate_limit", message: "no failover allowed" } });
  assert.equal(kimiReqs.length, 1, "without --quota-failover only one candidate is attempted");
  assert.equal(server.healthSnapshot().multiHarness.byHarness.kimi, 1);
});

test("hooks/register.ts: /personal-pin sync-ai-harness validates and forwards flags, help/usage updated", async () => {
  const h = createHookHarness({ targetAccount: "work", targetEmail: "work@example.com", proxyPort: 44118 });
  await h.handlers.get("session.start")(h.$, {}, async () => ({}));
  assert.match(h.registeredCommands[0]?.argumentHint || "", /\bsync-ai-harness\b/);

  const okOut = await h.handlers.get("command.run")(h.$, {
    args: "sync-ai-harness --accounts-root /tmp/demo-accounts --dry-run",
  });
  assert.deepEqual(h.runCalls.at(-1), [
    "node",
    "/plugin-root/bin/pin-daemon.mjs",
    "sync-ai-harness",
    "--accounts-root",
    "/tmp/demo-accounts",
    "--dry-run",
  ]);
  const bareOut = await h.handlers.get("command.run")(h.$, { args: "sync-ai-harness" });
  assert.deepEqual(h.runCalls.at(-1), ["node", "/plugin-root/bin/pin-daemon.mjs", "sync-ai-harness"]);
  assert.equal(bareOut.text, "[personal-pin] No response from daemon.");

  const badOut = await h.handlers.get("command.run")(h.$, { args: "sync-ai-harness --bogus" });
  assert.match(badOut.text, /Unsupported argument/);
  const missingVal = await h.handlers.get("command.run")(h.$, { args: "sync-ai-harness --accounts-root" });
  assert.match(missingVal.text, /Missing or invalid value for --accounts-root/);
  const ctrlChars = await h.handlers.get("command.run")(h.$, { args: "sync-ai-harness --accounts-root /tmp/x\x7fy" });
  assert.match(ctrlChars.text, /Missing or invalid value for --accounts-root/);

  const runsBefore = h.runCalls.length;
  const helpOut = await h.handlers.get("command.run")(h.$, { args: "help" });
  assert.match(helpOut.text, /sync-ai-harness \[--accounts-root <dir>\]/);
  assert.equal(h.runCalls.length, runsBefore);
  assert.match(helpOut.text, /unified multi-harness model catalog/);
});

test("repo hygiene audit: zero PII, personal paths, or secret material in tracked sources", () => {
  const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");
  const FORBIDDEN_PATTERNS = [
    { re: /\/home\/martil/i, label: "Omarchy home path" },
    { re: /\/Users\/(?:user|flavio|martil)/i, label: "personal macOS path" },
    { re: /martil@[a-z0-9.-]+\.[a-z]{2,}/i, label: "personal email" },
    { re: /[a-z0-9._%+-]+@(gmail|hotmail|outlook|yahoo|proton(me)?|icloud|uol|terra)\.[a-z]{2,}/i, label: "consumer email provider" },
    { re: /sk-(?:ant|proj|live)-[A-Za-z0-9_-]{8,}/, label: "API key prefix" },
    { re: /gh[pousr]_[A-Za-z0-9]{20,}/, label: "GitHub token" },
    { re: /xox[baprs]-[A-Za-z0-9-]{10,}/, label: "Slack token" },
    { re: /AKIA[0-9A-Z]{16}/, label: "AWS access key" },
    { re: /-----BEGIN (?:RSA |EC |OPENSSH |)PRIVATE KEY-----/, label: "private key block" },
  ];
  const SKIP_DIRS = new Set([".git", "node_modules", "docs"]);
  const offenders = [];
  const walk = (dir) => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      if (SKIP_DIRS.has(entry.name)) continue;
      const full = join(dir, entry.name);
      if (entry.isDirectory()) {
        walk(full);
        continue;
      }
      if (entry.isSymbolicLink()) continue;
      const st = lstatSync(full);
      if (!st.isFile() || st.size > 2 * 1024 * 1024) continue;
      const rel = relative(repoRoot, full);
      let text;
      try {
        text = readFileSync(full, "utf8");
      } catch {
        continue; // binary or unreadable: skip
      }
      for (const { re, label } of FORBIDDEN_PATTERNS) {
        const m = re.exec(text);
        if (m) offenders.push(`${rel}: ${label} (${m[0].slice(0, 60)})`);
      }
    }
  };
  walk(repoRoot);
  assert.deepEqual(offenders, []);
  // The generic example config must exist and stay placeholder-only.
  const example = readFileSync(join(repoRoot, "config.example.yaml"), "utf8");
  assert.match(example, /account-a/);
  assert.equal(example.includes("martil"), false);
});
