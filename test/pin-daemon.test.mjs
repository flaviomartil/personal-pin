import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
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
import { dirname, join } from "node:path";
import tls from "node:tls";
import { fileURLToPath } from "node:url";
import {
  appendLog,
  ARTIFACT_MODES,
  canonicalizeRequestPath,
  classifyRoute,
  claudeJsonPathForAccount,
  createAuthStore,
  createPinServer,
  credsPathForAccount,
  discoverClaudeAccounts,
  ensureLeafCertForHost,
  ensureLocalCa,
  ensureRunning,
  formatSetupPrintOutput,
  formatStatus,
  isAllowedInReadOnlyArtifactRpcBody,
  isArtifactsMcpRpcPath,
  isBlockedConnectTarget,
  isCaTrustedInEnv,
  isCaTrustedInOs,
  isFilesApiPath,
  isJwtBearer,
  isRcWorkerPath,
  isReadOnlyArtifactRpcBody,
  loadPersistedConfig,
  mergeCallerCaTrust,
  normalizeArtifactMode,
  parseArgs,
  parseHostPort,
  postConfigUpdate,
  probeDaemonHealth,
  resolveEffectiveArtifactMode,
  resolveSetupCliCommand,
  resolveShellRcPath,
  resolveStateDir,
  rewritePinnedHeaders,
  runSetup,
  sanitizeText,
  savePersistedConfig,
  shellQuote,
  updateShellRcFile,
} from "../bin/pin-daemon.mjs";
import { register as registerPluginHooks } from "../hooks/register.ts";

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
  assert.equal(hUntrusted.statuses.at(-1), "personal-pin: setup needed (/personal-pin setup)");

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
    assert.equal(hTrusted.statuses.at(-1), "personal-pin: default · all-to-one");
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
  assert.equal(hHealthMode.statuses.at(-1), "personal-pin: personal@example.com · one-to-one");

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
    assert.equal(hFail.statuses.at(-1), "personal-pin: inactive (/personal-pin status)");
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
    assert.equal(hBad.statuses.at(-1), "personal-pin: inactive (/personal-pin status)");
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
  assert.equal(hLiveModes.statuses.at(-1), "personal-pin: work@example.com · all-to-one");

  await hLiveModes.handlers.get("command.run")(hLiveModes.$, { args: "all-to-all" });
  assert.equal(hLiveModes.statuses.at(-1), "personal-pin: work@example.com · all-to-all");

  await hLiveModes.handlers.get("command.run")(hLiveModes.$, { args: "mode strict" });
  assert.equal(hLiveModes.statuses.at(-1), "personal-pin: work@example.com · one-to-one");

  await hLiveModes.handlers.get("command.run")(hLiveModes.$, { args: "off" });
  assert.equal(hLiveModes.statuses.at(-1), "personal-pin: work@example.com · off (rc pinned)");

  const statusCountBeforeNoOp = hLiveModes.statuses.length;
  await hLiveModes.handlers.get("command.run")(hLiveModes.$, { args: "mode" });
  assert.equal(hLiveModes.statuses.length, statusCountBeforeNoOp);

  liveModeFail = true;
  await hLiveModes.handlers.get("command.run")(hLiveModes.$, { args: "all-to-one" });
  assert.equal(hLiveModes.statuses.length, statusCountBeforeNoOp);

  // When pinRemoteControl is false, off mode displays concise "personal-pin: off"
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
  assert.equal(hNoRcOff.statuses.at(-1), "personal-pin: off");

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
  assert.equal(hSetupPreserve.statuses.at(-1), "personal-pin: setup needed (/personal-pin setup)");
  const statusesAfterUntrusted = hSetupPreserve.statuses.length;
  await hSetupPreserve.handlers.get("command.run")(hSetupPreserve.$, { args: "all-to-all" });
  assert.equal(hSetupPreserve.statuses.length, statusesAfterUntrusted);
  assert.equal(hSetupPreserve.statuses.at(-1), "personal-pin: setup needed (/personal-pin setup)");

  // Once CA is trusted, /personal-pin restart activates the proxy and keeps the updated activeMode
  caTrustedAfterSetup = true;
  await hSetupPreserve.handlers.get("command.run")(hSetupPreserve.$, { args: "restart" });
  assert.equal(hSetupPreserve.statuses.at(-1), "personal-pin: work@example.com · all-to-all");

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
  assert.equal(hRestartTrusted.statuses.at(-1), "personal-pin: work@example.com · one-to-one");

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
  assert.equal(hRestartUntrusted.statuses.at(-1), "personal-pin: setup needed (/personal-pin setup)");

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
    assert.equal(hRestartFail.statuses.at(-1), "personal-pin: inactive (/personal-pin status)");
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
  assert.equal(hRestartDrop.statuses.at(-1), "personal-pin: work@example.com · all-to-one");
  failRestartNow = true;
  await hRestartDrop.handlers.get("command.run")(hRestartDrop.$, { args: "restart" });
  assert.equal(hRestartDrop.statuses.at(-1), "personal-pin: inactive (/personal-pin status)");
  const countAtInactive = hRestartDrop.statuses.length;
  await hRestartDrop.handlers.get("command.run")(hRestartDrop.$, { args: "all-to-all" });
  assert.equal(hRestartDrop.statuses.length, countAtInactive);
  assert.equal(hRestartDrop.statuses.at(-1), "personal-pin: inactive (/personal-pin status)");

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
      mode === "read-only" ? "personal-pin: work@example.com · read-only" : "personal-pin: block (rc pinned)";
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
    assert.equal(hLive.statuses.at(-1), "personal-pin: work@example.com · read-only");
  }
  for (const cmdArgs of ["block", "mode deny", "bloqueado", "none"]) {
    await hLive.handlers.get("command.run")(hLive.$, { args: cmdArgs });
    assert.equal(hLive.statuses.at(-1), "personal-pin: block (rc pinned)");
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
  assert.equal(hNoRcBlock.statuses.at(-1), "personal-pin: block");

  const helpOut = await hLive.handlers.get("command.run")(hLive.$, { args: "help" });
  assert.match(helpOut.text, /read-only \| block/);
  const invalidModeOut = await hLive.handlers.get("command.run")(hLive.$, { args: "mode bogus" });
  assert.match(invalidModeOut.text, /read-only, block, off/);
});
