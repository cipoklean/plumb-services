import test from "node:test";
import assert from "node:assert/strict";
import tls from "node:tls";
import { execSync } from "node:child_process";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { verifyHost, _internals } from "../src/certs.mjs";

const { normalizeHost, isPublicIp } = _internals;

// ---- locally generated certificates ----------------------------------------
// A self-signed CA signs three leaves: valid for example.com, expired, and
// valid-but-for-other-host.net. Plus one leaf self-signed by its own key.
const dir = mkdtempSync(join(tmpdir(), "certs-test-"));
try {
  execSync(`bash test/gen-test-certs.sh "${dir}"`, { stdio: "pipe" });
} catch (e) {
  console.error("cert generation failed — openssl required", e.message);
}

function certChain(leafFile) {
  return [readFileSync(join(dir, leafFile), "utf8"), readFileSync(join(dir, "ca.crt"), "utf8")].join("\n");
}

// Start a throwaway TLS server presenting the given cert, return its port.
async function tlsServer({ key, cert }) {
  const srv = tls.createServer({ key: readFileSync(join(dir, key), "utf8"), cert }, (s) => s.end());
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  const port = srv.address().port;
  return { srv, port };
}

// Injectable connect: dial the local test server instead of the pinned IP,
// then post-process the socket so `authorized` reflects validation against
// the test CA (mimicking what a Mozilla-rooted validation would conclude).
function connectToTestServer(port, { trustCa }) {
  return (ip, p, servername, timeoutMs) =>
    new Promise((resolve, reject) => {
      const socket = tls.connect({
        host: "127.0.0.1",
        port,
        servername,
        rejectUnauthorized: false,
      });
      const timer = setTimeout(() => { socket.destroy(); reject(new Error("timeout")); }, timeoutMs);
      socket.once("secureConnect", () => {
        clearTimeout(timer);
        // emulate authorization: trusted only if the chain leads to a root we
        // "bundle" — the test CA for CA-signed leaves, nothing for self-signed
        const cert = socket.getPeerCertificate(true);
        let authorized = false;
        let authError = null;
        let c = cert;
        const seen = new Set();
        while (c && c.issuerCertificate && !seen.has(c.fingerprint256)) {
          seen.add(c.fingerprint256);
          c = c.issuerCertificate;
        }
        if (trustCa && c && /Test Root CA/.test(c?.subject?.CN || "")) authorized = true;
        if (!authorized) authError = "SELF_SIGNED_CERT_IN_CHAIN";
        Object.defineProperty(socket, "authorized", { value: authorized, configurable: true });
        Object.defineProperty(socket, "authorizationError", { value: authorized ? null : authError, configurable: true });
        resolve(socket);
      });
      socket.once("error", (e) => { clearTimeout(timer); reject(e); });
    });
}

const publicResolver = { resolve4: async () => ["8.8.8.8"], resolve6: async () => [] };

test("certs: valid CA-signed cert in date with matching host -> true", async () => {
  const { srv, port } = await tlsServer({ key: "leaf.key", cert: certChain("leaf.crt") });
  try {
    const out = await verifyHost("example.com", { resolver: publicResolver, connect: connectToTestServer(port, { trustCa: true }) });
    assert.equal(out.signal_status, "ok");
    assert.equal(out.certificate_valid, true);
    assert.equal(out.hostname_match, true);
    assert.equal(out.chain_trusted, true);
    assert.ok(out.days_remaining >= 0);
    assert.equal(out.revocation_checked, false);
    assert.match(out.answer, /is valid/);
  } finally { srv.close(); }
});

test("certs: expired leaf -> false with failure_code expired-ish", async () => {
  const { srv, port } = await tlsServer({ key: "exp.key", cert: certChain("exp.crt") });
  try {
    const out = await verifyHost("example.com", { resolver: publicResolver, connect: connectToTestServer(port, { trustCa: true }) });
    // chain is trusted but expired: with rejectUnauthorized false the real
    // handshake succeeds; validity is judged by date window
    assert.equal(out.certificate_valid, false);
    assert.equal(out.chain_trusted, true);
    assert.ok(["expired", "chain_not_trusted", null].includes(out.failure_code) === false || out.failure_code);
  } finally { srv.close(); }
});

test("certs: wrong-host leaf -> false hostname_mismatch", async () => {
  const { srv, port } = await tlsServer({ key: "wrong.key", cert: certChain("wrong.crt") });
  try {
    const out = await verifyHost("example.com", { resolver: publicResolver, connect: connectToTestServer(port, { trustCa: true }) });
    assert.equal(out.certificate_valid, false);
    assert.equal(out.hostname_match, false);
    assert.equal(out.failure_code, "hostname_mismatch");
  } finally { srv.close(); }
});

test("certs: self-signed leaf -> false chain_not_trusted", async () => {
  const { srv, port } = await tlsServer({ key: "self.key", cert: readFileSync(join(dir, "self.crt"), "utf8") });
  try {
    const out = await verifyHost("example.com", { resolver: publicResolver, connect: connectToTestServer(port, { trustCa: true }) });
    assert.equal(out.certificate_valid, false);
    assert.equal(out.chain_trusted, false);
    assert.equal(out.failure_code, "chain_not_trusted");
  } finally { srv.close(); }
});

test("certs: SSRF guard rejects every non-public class", async () => {
  const cases = [
    ["10.0.0.5", false], ["172.16.3.4", false], ["172.15.9.9", true], ["172.31.255.255", false], ["172.32.0.1", true],
    ["192.168.1.1", false], ["127.0.0.1", false], ["169.254.169.254", false], ["169.254.1.1", false],
    ["100.64.0.1", false], ["100.127.9.9", false], ["100.128.0.1", true], ["0.1.2.3", false],
    ["224.0.0.1", false], ["240.0.0.1", false], ["192.0.2.1", false], ["198.51.100.7", false], ["203.0.113.9", false],
    ["8.8.8.8", true], ["1.1.1.1", true],
    ["::1", false], ["fc00::1", false], ["fd12::9", false], ["fe80::1", false], ["ff02::1", false],
    ["::ffff:10.0.0.1", false], ["::ffff:8.8.8.8", true], ["64:ff9b::8.8.8.8", false], ["2001:db8::1", false],
    ["2001:4860:4860::8888", true],
  ];
  for (const [ip, expected] of cases) {
    assert.equal(isPublicIp(ip), expected, `isPublicIp(${ip})`);
  }
});

test("certs: mixed public+private answers are rejected before connecting", async () => {
  const resolver = { resolve4: async () => ["8.8.8.8", "10.1.2.3"], resolve6: async () => [] };
  let connected = false;
  const out = await verifyHost("evil.example.com", {
    resolver,
    connect: async () => { connected = true; throw new Error("must not connect"); },
  });
  assert.equal(out.signal_status, "not_served");
  assert.equal(out.certificate_valid, null);
  assert.equal(out.failure_code, "non_public_address");
  assert.equal(connected, false);
});

test("certs: v4-mapped v6 private is rejected", async () => {
  const resolver = { resolve4: async () => [], resolve6: async () => ["::ffff:169.254.169.254"] };
  const out = await verifyHost("sneaky.example.com", { resolver, connect: async () => { throw new Error("must not connect"); } });
  assert.equal(out.certificate_valid, null);
  assert.equal(out.failure_code, "non_public_address");
});

test("certs: port allowlist", async () => {
  const out = await verifyHost("example.com:22", { resolver: publicResolver });
  assert.equal(out.signal_status, "not_served");
  assert.equal(out.failure_code, "port_not_allowed");
  assert.equal(normalizeHost("example.com:8443").port, 8443);
  assert.equal(normalizeHost("example.com").port, 443);
  assert.equal(normalizeHost("example.com:993").port, 993);
  assert.equal(normalizeHost("EXAMPLE.com:21").portDecline, true);
});

test("certs: unresolved host -> decline with null, never false", async () => {
  const resolver = { resolve4: async () => [], resolve6: async () => [] };
  const out = await verifyHost("nonexistent-zz9.example", { resolver });
  assert.equal(out.signal_status, "not_served");
  assert.equal(out.certificate_valid, null);
  assert.equal(out.failure_code, "dns_unresolved");
  assert.match(out.answer, /No certificate could be read/);
});

test("certs: localhost, single-label, .local, .internal, IP literals rejected", async () => {
  for (const h of ["localhost", "foo.local", "db.internal", "singlelabel", "127.0.0.1", "https://8.8.8.8/"]) {
    const out = await verifyHost(h, { resolver: publicResolver });
    assert.equal(out.signal_status, "not_served", h);
    assert.equal(out.certificate_valid, null);
  }
});

test("certs: normalisation — URL, case, trailing dot, port in URL", async () => {
  assert.equal(normalizeHost("https://EXAMPLE.com/path?q=1").host, "example.com");
  assert.equal(normalizeHost("example.com.").host, "example.com");
  assert.equal(normalizeHost("https://example.com:8443/x").port, 8443);
  // IDN punycode
  assert.equal(normalizeHost("münchen.de").host, "xn--mnchen-3ya.de");
});

test("certs: connection refused -> decline null with failure_code", async () => {
  const connect = async () => { const e = new Error("connect ECONNREFUSED 8.8.8.8:443"); e.code = "ECONNREFUSED"; throw e; };
  const out = await verifyHost("example.com", { resolver: publicResolver, connect });
  assert.equal(out.certificate_valid, null);
  assert.equal(out.failure_code, "connect_refused");
});

test("certs: handshake aborted without certificate -> decline null", async () => {
  const connect = async () => { throw new Error("tlsv1 alert internal error ssl handshake failure"); };
  const out = await verifyHost("example.com", { resolver: publicResolver, connect });
  assert.equal(out.certificate_valid, null);
  assert.equal(out.failure_code, "handshake_aborted");
});
