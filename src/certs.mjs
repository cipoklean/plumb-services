// certs.mjs — TLS certificate verification with real handshakes against
// Node's bundled Mozilla roots, hardened against SSRF: explicit DNS on
// 1.1.1.1/8.8.8.8, every resolved address must be public, connection pinned
// to the validated IP with SNI for the original host.

import tls from "node:tls";
import net from "node:net";
import dns from "node:dns";
import { isIP } from "node:net";
import { answered, decline, badInput, evidenceHash } from "./common.mjs";

const ALLOWED_PORTS = new Set([443, 8443, 465, 993, 995, 636, 853]);
const HANDSHAKE_TIMEOUT_MS = 8000;
const MAX_CONCURRENT = 10;

let active = 0;
const waiters = [];
async function withHandshakeSlot(fn) {
  if (active >= MAX_CONCURRENT) {
    await new Promise((resolve) => waiters.push(resolve));
  }
  active++;
  try {
    return await fn();
  } finally {
    active--;
    const next = waiters.shift();
    if (next) next();
  }
}

// ---- input normalisation ---------------------------------------------------

export function normalizeHost(input) {
  if (input == null || typeof input !== "string" || !input.trim()) {
    throw badInput("missing required parameter: host");
  }
  let s = input.trim();
  // strip URL form
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(s)) {
    try {
      const u = new URL(s);
      s = u.host; // keeps host:port
    } catch {
      throw badInput(`cannot parse "${input}" as a URL or hostname`);
    }
  }
  s = s.replace(/\/.*$/, ""); // trailing path if scheme was omitted
  // strip userinfo just in case
  if (s.includes("@")) s = s.slice(s.lastIndexOf("@") + 1);
  // IPv6 literal in brackets: not supported — hostnames only
  if (s.startsWith("[")) {
    return { error: "IP literals are not served — pass a hostname that resolves publicly" };
  }
  let host = s;
  let port = 443;
  const m = s.match(/^(.+):(\d+)$/);
  if (m && !s.includes(" ")) {
    host = m[1];
    port = Number(m[2]);
  }
  host = host.replace(/\.+$/, "").toLowerCase();
  if (!host) throw badInput("host is empty after normalisation");
  // IDN to punycode
  try {
    host = new URL(`http://${host}`).hostname;
  } catch {
    throw badInput(`cannot normalise host "${host}"`);
  }
  if (!ALLOWED_PORTS.has(port)) {
    return { error: `port ${port} is not in the allowed set (443, 8443, 465, 993, 995, 636, 853)`, portDecline: true };
  }
  // plain-IP hosts are rejected: pinning is for hostnames
  if (isIP(host)) {
    return { error: "IP literals are not served — pass a hostname that resolves publicly" };
  }
  if (host === "localhost" || host.endsWith(".localhost") || !host.includes(".") || host.endsWith(".local") || host.endsWith(".internal")) {
    return { error: `host "${host}" is a local or single-label name and cannot be verified`, ssrfDecline: true };
  }
  if (!/^[a-z0-9.-]+$/.test(host)) {
    throw badInput(`host "${host}" contains invalid characters`);
  }
  return { host, port };
}

// ---- address classification ------------------------------------------------

// Exact non-public ranges per net.BlockList. Everything else is public.
const v4Block = new net.BlockList();
for (const [netw, prefix] of [
  ["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10], ["127.0.0.0", 8],
  ["169.254.0.0", 16], ["172.16.0.0", 12], ["192.0.0.0", 24], ["192.0.2.0", 24],
  ["192.88.99.0", 24], ["192.168.0.0", 16], ["198.18.0.0", 15], ["198.51.100.0", 24],
  ["203.0.113.0", 24], ["224.0.0.0", 4], ["240.0.0.0", 4],
]) v4Block.addSubnet(netw, prefix, "ipv4");

// IPv6: public space is 2000::/3 minus the non-public or transition blocks.
const v6Allow = new net.BlockList();
v6Allow.addSubnet("2000::", 3, "ipv6");
const v6Deny = new net.BlockList();
for (const [netw, prefix] of [["2001::", 23], ["2001:db8::", 32], ["2002::", 16], ["3fff::", 20]]) {
  v6Deny.addSubnet(netw, prefix, "ipv6");
}

// expand an IPv6 address into its 8 hextets (handles :: compression and
// embedded dotted-quad tails), or null when unparseable
export function expandV6(ip) {
  let s = ip.toLowerCase();
  if (s.includes("%")) s = s.split("%")[0]; // zone id
  let v4tail = null;
  const dq = s.match(/(\d+\.\d+\.\d+\.\d+)$/);
  if (dq) {
    v4tail = dq[1];
    s = s.slice(0, s.length - dq[1].length) + "0:0";
  }
  const halves = s.split("::");
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(":") : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  if (halves.length === 1 && left.length !== 8) return null;
  const missing = 8 - left.length - right.length;
  if (missing < 0) return null;
  const full = [...left, ...Array(missing).fill("0"), ...right];
  if (full.length !== 8) return null;
  if (!full.every((h) => /^[0-9a-f]{1,4}$/.test(h))) return null;
  return { hex: full.map((h) => h.padStart(4, "0")), v4tail };
}

export function isPublicIp(ip) {
  if (isIP(ip) === 4) {
    return !v4Block.check(ip, "ipv4");
  }
  if (isIP(ip) === 6) {
    const ex = expandV6(ip);
    if (!ex) return false;
    // any v4-embedding form (dotted tail, or ::ffff: hex-mapped) is judged by
    // the v4 rules — and hex-mapped forms are canonicalised first
    if (ex.v4tail) {
      const tailIp = isIP(ex.v4tail) === 4 ? ex.v4tail : null;
      if (!tailIp) return false;
      const prefixHex = ex.hex.slice(0, 6).join("");
      if (prefixHex === "00000000000000000000ffff" || prefixHex === "000000000000000000000000") {
        return isPublicIp(tailIp);
      }
      // 6to4/Teredo styles or tunnelled literals: refuse what we cannot classify
      return false;
    }
    // hex-encoded v4-mapped: ::ffff:XXXX:XXXX with the v4 in the last two hextets
    const head = ex.hex.slice(0, 5).join("");
    if (head === "00000000000000000000" && ex.hex[5] === "ffff") {
      const a = parseInt(ex.hex[6].slice(0, 2), 16), b = parseInt(ex.hex[6].slice(2), 16);
      const cc = parseInt(ex.hex[7].slice(0, 2), 16), d = parseInt(ex.hex[7].slice(2), 16);
      return isPublicIp(`${a}.${b}.${cc}.${d}`);
    }
    // well-known non-public spells that BlockList ranges cover by construction:
    if (v6Deny.check(ip, "ipv6")) return false;
    if (!v6Allow.check(ip, "ipv6")) return false;
    // 6to4 (2002::/16) and Teredo (2001::/32) are already denied above.
    return true;
  }
  return false;
}

// ---- DNS resolution (injectable) -------------------------------------------

export function makeResolver() {
  let resolver;
  try {
    resolver = new dns.promises.Resolver({ timeout: 2500, tries: 2 });
  } catch {
    resolver = new dns.promises.Resolver();
  }
  try {
    resolver.setServers(["1.1.1.1", "8.8.8.8"]);
  } catch { /* keep defaults if unavailable */ }
  return resolver;
}

export async function resolvePublicAddresses(host, resolver) {
  const r4 = await resolver.resolve4(host).then((a) => ({ ok: true, a })).catch((e) => ({ ok: false, e }));
  // IPv6 is only consulted when there is no IPv4 answer at all
  let v6 = [];
  if (!(r4.ok && r4.a.length)) {
    v6 = await resolver.resolve6(host).catch(() => []);
  }
  const nxdomain = !r4.ok && (r4.e?.code === "ENOTFOUND" || r4.e?.code === "ENODATA");
  if (!r4.ok && !nxdomain) {
    return { addresses: [], bad: [], lookupFailed: String(r4.e?.code || r4.e?.message || "dns error") };
  }
  const all = [...(r4.ok ? r4.a : []), ...v6];
  if (!all.length) return { addresses: [], bad: [] };
  const bad = all.filter((ip) => !isPublicIp(ip));
  return { addresses: all, bad };
}

// ---- TLS handshake ----------------------------------------------------------

// connectToPinned is injectable for tests: (ip, port, host, timeoutMs) ->
// tls.TLSSocket-like. Production implementation below.
export function connectToPinned(ip, port, servername, timeoutMs) {
  return new Promise((resolve, reject) => {
    const socket = tls.connect({
      host: ip,
      port,
      servername,
      rejectUnauthorized: false,
      minVersion: "TLSv1.2",
    });
    // a permanent no-op error listener: post-handshake errors after settle
    // must never become uncaught exceptions
    socket.on("error", () => {});
    let settled = false;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      socket.destroy();
      reject(Object.assign(new Error("handshake timed out"), { code: "ETIMEDOUT" }));
    }, timeoutMs);
    socket.once("secureConnect", () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(socket);
    });
    socket.once("error", (e) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(e);
    });
  });
}

function describeCert(cert) {
  const issuerParts = cert?.issuer ? Object.entries(cert.issuer).map(([k, v]) => `${k}=${v}`) : [];
  const subjectParts = cert?.subject ? Object.entries(cert.subject).map(([k, v]) => `${k}=${v}`) : [];
  let sans = [];
  if (cert?.subjectaltname) {
    sans = cert.subjectaltname.split(", ").filter((x) => x.startsWith("DNS:")).map((x) => x.slice(4));
  }
  return {
    issuer: issuerParts.join(", ") || null,
    subject: subjectParts.join(", ") || null,
    sans: sans.slice(0, 20),
    valid_from: cert?.valid_from || null,
    valid_to: cert?.valid_to || null,
  };
}

// verifyHost: the main entry. Injectable deps for tests:
//   resolver — object with resolve4/resolve6
//   connect — (ip, port, servername, timeoutMs) -> socket-like with
//     authorized, authorizationError, getPeerCertificate(), getProtocol(), end()
export async function verifyHost(rawInput, { resolver = makeResolver(), connect = connectToPinned } = {}) {
  const n = normalizeHost(rawInput);
  if (n.error) {
    return decline({
      answer: `The certificate of ${String(rawInput).slice(0, 80)} cannot be verified: ${n.error}.`,
      reason: n.error,
      certificate_valid: null,
      failure_code: n.ssrfDecline ? "host_not_allowed" : n.portDecline ? "port_not_allowed" : "host_not_allowed",
      confidence: 0,
      revocation_checked: false,
    });
  }
  const { host, port } = n;
  const { addresses, bad, lookupFailed } = await resolvePublicAddresses(host, resolver);
  if (lookupFailed) {
    return decline({
      answer: `No certificate could be read for ${host}: the DNS lookup failed (${lookupFailed}) — the name may exist but could not be resolved right now.`,
      reason: `dns lookup failed: ${lookupFailed}`,
      certificate_valid: null,
      failure_code: "dns_lookup_failed",
      confidence: 0,
      revocation_checked: false,
    });
  }
  if (!addresses.length) {
    return decline({
      answer: `No certificate could be read for ${host}: the name does not resolve to any public address.`,
      reason: "host does not resolve",
      certificate_valid: null,
      failure_code: "dns_unresolved",
      confidence: 0,
      revocation_checked: false,
    });
  }
  if (bad.length) {
    return decline({
      answer: `No certificate could be read for ${host}: it resolves to a non-public (private, loopback or reserved) address, which this service refuses to connect to.`,
      reason: "SSRF guard: resolved address is not public",
      certificate_valid: null,
      failure_code: "non_public_address",
      confidence: 0,
      revocation_checked: false,
    });
  }
  // try addresses in order with one retry on the first, inside an overall
  // 16-second budget (not per-attempt)
  const overallDeadline = Date.now() + 16_000;
  const tried = [];
  let lastErr = null;
  const plan = [];
  for (const ip of addresses.slice(0, 3)) plan.push(ip);
  plan.push(addresses[0]); // one retry
  let socket = null;
  for (const ip of plan) {
    if (tried.includes(ip) && ip !== addresses[0]) continue;
    const remaining = overallDeadline - Date.now();
    if (remaining < 500) break;
    tried.push(ip);
    try {
      socket = await withHandshakeSlot(() => connect(ip, port, host, Math.min(HANDSHAKE_TIMEOUT_MS, remaining)));
      lastErr = null;
      break;
    } catch (e) {
      lastErr = e;
    }
  }
  if (!socket) {
    const msg = lastErr?.message || "connection failed";
    const code = lastErr?.code === "ETIMEDOUT" ? "connect_timeout"
      : /refused/i.test(msg) || lastErr?.code === "ECONNREFUSED" ? "connect_refused"
      : /certificate|tls|ssl|handshake|alert/i.test(msg) ? "handshake_aborted"
      : "connect_failed";
    return decline({
      answer: `No certificate could be read for ${host}: ${/handshake|certificate|tls|ssl|alert/i.test(msg) ? "the server aborted the TLS handshake without presenting a certificate" : `the connection could not be established (${code.replaceAll("_", " ")})`}.`,
      reason: msg.slice(0, 200),
      certificate_valid: null,
      failure_code: code,
      confidence: 0,
      revocation_checked: false,
    });
  }
  try {
    const cert = socket.getPeerCertificate(true);
    const leaf = socket.getPeerCertificate(false);
    const protocol = typeof socket.getProtocol === "function" ? socket.getProtocol() : null;
    const authorized = Boolean(socket.authorized);
    const authError = socket.authorizationError || null;
    const info = describeCert(Object.keys(leaf || {}).length ? leaf : cert);
    let hostnameMatch = false;
    let hostnameError = null;
    try {
      const checkErr = tls.checkServerIdentity(host, leaf && Object.keys(leaf).length ? leaf : cert);
      hostnameMatch = !checkErr;
      if (checkErr) hostnameError = checkErr.message;
    } catch (e) {
      hostnameError = e.message;
    }
    const now = Date.now();
    const validFrom = info.valid_from ? Date.parse(info.valid_from) : null;
    const validTo = info.valid_to ? Date.parse(info.valid_to) : null;
    const inDate = validFrom != null && validTo != null && now >= validFrom && now <= validTo;
    const daysRemaining = validTo != null ? Math.floor((validTo - now) / 86400000) : null;
    // chain_trusted has three states: true (chain verified to a root), false
    // (chain verification failed), null (not established — e.g. the handshake
    // aborted on expiry before chain evaluation, or expiry itself). An ALTNAME
    // failure means the chain DID verify: trust is true and only the hostname
    // mismatches.
    const ae = String(authError || "");
    const altnameOnly = /ALTNAME_INVALID/.test(ae);
    const expiryErr = /CERT_HAS_EXPIRED|CERT_NOT_YET_VALID/.test(ae);
    const chainTrusted = authorized ? true : altnameOnly ? true : expiryErr ? null : false;
    let failureCode = null;
    if (altnameOnly) failureCode = "hostname_mismatch";
    else if (!chainTrusted && chainTrusted !== null) {
      failureCode = "chain_not_trusted";
    } else if (expiryErr || !inDate) failureCode = /NOT_YET_VALID/.test(ae) || (validFrom != null && now < validFrom) ? "not_yet_valid" : "expired";
    else if (!chainTrusted) failureCode = "chain_not_trusted";
    else if (!hostnameMatch) failureCode = "hostname_mismatch";
    if (!info.valid_to) failureCode = failureCode || "no_certificate";
    const valid = chainTrusted === true && inDate && hostnameMatch && Boolean(info.valid_to);
    const when = new Date().toISOString().slice(0, 10);
    const answer = valid
      ? `As of ${when}, the TLS certificate of ${host} is valid: trusted chain to ${info.issuer || "a public CA"}, in date until ${info.valid_to}, and matching the hostname (${protocol || "TLS"}).`
      : !info.valid_to
        ? `No certificate could be read for ${host}: the handshake completed without a certificate.`
        : `As of ${when}, the TLS certificate of ${host} is NOT valid (${(failureCode || "unknown").replaceAll("_", " ")}${authError && failureCode === "chain_not_trusted" ? `: ${authError}` : ""}), checked by a live handshake on port ${port}.`;
    if (!info.valid_to) {
      return decline({
        answer,
        reason: "handshake completed without a peer certificate",
        certificate_valid: null,
        failure_code: "handshake_no_certificate",
        confidence: 0,
        revocation_checked: false,
        protocol,
      });
    }
    const out = {
      answer,
      confidence: 0.95,
      certificate_valid: valid,
      host,
      port,
      issuer: info.issuer,
      subject: info.subject,
      sans: info.sans,
      valid_from: info.valid_from,
      valid_to: info.valid_to,
      days_remaining: daysRemaining,
      protocol,
      hostname_match: hostnameMatch,
      chain_trusted: chainTrusted,
      failure_code: valid ? null : failureCode,
      revocation_checked: false,
      reason: valid
        ? `Live TLS handshake against Node's bundled Mozilla roots on ${host}:${port}; revocation was not checked.`
        : `Live TLS handshake on ${host}:${port}; chain trusted: ${chainTrusted}, in date: ${inDate}, hostname match: ${hostnameMatch}; revocation was not checked.`,
      as_of: new Date().toISOString(),
    };
    out.evidence_sha256 = evidenceHash({ host, port, valid, issuer: info.issuer, valid_to: info.valid_to, days_remaining: daysRemaining });
    return answered(out);
  } finally {
    try { socket.end(); } catch { /* ignore */ }
    try { socket.destroy?.(); } catch { /* ignore */ }
  }
}

export function certsHealth() {
  return { handshake_timeout_ms: HANDSHAKE_TIMEOUT_MS, allowed_ports: [...ALLOWED_PORTS], max_concurrent: MAX_CONCURRENT };
}

export const _internals = { normalizeHost, isPublicIp, resolvePublicAddresses, describeCert };
