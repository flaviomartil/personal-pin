import test from "node:test";
import assert from "node:assert/strict";
import { parseHostPort } from "../bin/pin-daemon.mjs";

test("parseHostPort parses hostnames and custom default ports", () => {
  assert.deepEqual(parseHostPort("example.com"), { host: "example.com", port: 443 });
  assert.deepEqual(parseHostPort("EXAMPLE.com"), { host: "example.com", port: 443 });
  assert.deepEqual(parseHostPort("example.com", 8443), { host: "example.com", port: 8443 });
  assert.deepEqual(parseHostPort("  EXAMPLE.com:8443  "), { host: "example.com", port: 8443 });
  assert.deepEqual(parseHostPort("127.0.0.1:8080"), { host: "127.0.0.1", port: 8080 });
});

test("parseHostPort parses bracketless and unbracketed IPv6 literals", () => {
  assert.deepEqual(parseHostPort("[::1]"), { host: "::1", port: 443 });
  assert.deepEqual(parseHostPort("[::1]:80"), { host: "::1", port: 80 });
  assert.deepEqual(parseHostPort("[2001:DB8::1]:8443"), { host: "2001:db8::1", port: 8443 });
  assert.deepEqual(parseHostPort("::1"), { host: "::1", port: 443 });
  assert.deepEqual(parseHostPort("2001:db8::1"), { host: "2001:db8::1", port: 443 });
});

test("parseHostPort rejects invalid ports", () => {
  for (const raw of ["example.com:0", "example.com:70000", "example.com:abc", "example.com:", "example.com:-1"]) {
    assert.equal(parseHostPort(raw), null, raw);
  }
  assert.equal(parseHostPort("[::1]:0"), null);
  assert.equal(parseHostPort("[::1]:70000"), null);
  assert.equal(parseHostPort("example.com", 0), null);
});

test("parseHostPort rejects malformed hosts and bracketed IPv6", () => {
  for (const raw of ["[::1]x", "[bad]", "a:b:c", "[::1", "[]", "[::1]:abc"]) {
    assert.equal(parseHostPort(raw), null, raw);
  }
});

test("parseHostPort rejects empty, non-string, path, whitespace, and control-character inputs", () => {
  const invalidInputs = [
    "",
    "   ",
    null,
    undefined,
    123,
    {},
    [],
    "example.com/path",
    "example.com\\path",
    "[::1]/path",
    "exa mple.com",
    "example.com\n:443",
    "\x00example.com",
    "example.com\x7f",
  ];
  for (const raw of invalidInputs) {
    assert.equal(parseHostPort(raw), null, String(raw));
  }
  assert.equal(parseHostPort("example.com", 70000), null);
});
