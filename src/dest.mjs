// dest.mjs — PAYMENT_DESTINATION_VERIFY_GENERAL. Confirms a payment address in
// three ways: a real EVM address with a valid EIP-55 checksum, an ENS name
// resolved directly against the ENS registry on Ethereum, or a listed token.
// eth_getCode decides whether the destination is a contract; a token sent to
// its own contract, a burn address or a mismatched recipient is never verified.

import { answered, decline, badInput, fetchWithRetry, ttlCache, evidenceHash } from "./common.mjs";
import { CHAINS, normalizeChain, stablecoinSymbol, contractFor, symbolForContract, isAddress } from "./tokens.mjs";

const CACHE = ttlCache();
const CACHE_TTL_MS = 60_000;
let cacheEpoch = 0;

// ---------------------------------------------------------------------------
// Keccak-256 (original Keccak padding 0x01, rate 136 — NOT NIST SHA3-256).
// ---------------------------------------------------------------------------
const KECCAK_RC = [
  0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an,
  0x8000000080008000n, 0x000000000000808bn, 0x0000000080000001n,
  0x8000000080008081n, 0x8000000000008009n, 0x000000000000008an,
  0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
  0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n,
  0x8000000000008003n, 0x8000000000008002n, 0x8000000000000080n,
  0x000000000000800an, 0x800000008000000an, 0x8000000080008081n,
  0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n,
];
const KECCAK_ROT = [
  0, 1, 62, 28, 27,
  36, 44, 6, 55, 20,
  3, 10, 43, 25, 39,
  41, 45, 15, 21, 8,
  18, 2, 61, 56, 14,
];
const MASK64 = (1n << 64n) - 1n;
const rotl64 = (x, n) => (n === 0 ? x & MASK64 : ((x << BigInt(n)) | (x >> BigInt(64 - n))) & MASK64);

function keccakF1600(s) {
  for (const rc of KECCAK_RC) {
    const c = new Array(5);
    for (let x = 0; x < 5; x++) c[x] = s[x] ^ s[x + 5] ^ s[x + 10] ^ s[x + 15] ^ s[x + 20];
    for (let x = 0; x < 5; x++) {
      const d = c[(x + 4) % 5] ^ rotl64(c[(x + 1) % 5], 1);
      for (let y = 0; y < 5; y++) s[x + 5 * y] ^= d;
    }
    const b = new Array(25);
    for (let x = 0; x < 5; x++) {
      for (let y = 0; y < 5; y++) b[y + 5 * ((2 * x + 3 * y) % 5)] = rotl64(s[x + 5 * y], KECCAK_ROT[x + 5 * y]);
    }
    for (let x = 0; x < 5; x++) {
      for (let y = 0; y < 5; y++) {
        s[x + 5 * y] = b[x + 5 * y] ^ ((~b[((x + 1) % 5) + 5 * y] & MASK64) & b[((x + 2) % 5) + 5 * y]);
      }
    }
    s[0] ^= rc;
  }
}

function keccak256Bytes(data) {
  const bytes = typeof data === "string" ? Buffer.from(data, "utf8") : Buffer.from(data);
  const rate = 136;
  const padded = Buffer.alloc(Math.ceil((bytes.length + 1) / rate) * rate);
  bytes.copy(padded);
  padded[bytes.length] = 0x01;
  padded[padded.length - 1] |= 0x80;
  const s = new Array(25).fill(0n);
  for (let off = 0; off < padded.length; off += rate) {
    for (let i = 0; i < rate / 8; i++) {
      let lane = 0n;
      for (let j = 7; j >= 0; j--) lane = (lane << 8n) | BigInt(padded[off + i * 8 + j]);
      s[i] ^= lane;
    }
    keccakF1600(s);
  }
  const out = Buffer.alloc(32);
  for (let i = 0; i < 4; i++) {
    let lane = s[i];
    for (let j = 0; j < 8; j++) {
      out[i * 8 + j] = Number(lane & 0xffn);
      lane >>= 8n;
    }
  }
  return out;
}

export function keccak256Hex(data) {
  return "0x" + keccak256Bytes(data).toString("hex");
}

/** EIP-137 namehash: keccak over labels from the root down. */
export function ensNamehash(name) {
  const labels = String(name ?? "").trim().toLowerCase().split(".").filter(Boolean);
  let node = Buffer.alloc(32);
  for (let i = labels.length - 1; i >= 0; i--) {
    node = keccak256Bytes(Buffer.concat([node, keccak256Bytes(labels[i])]));
  }
  return "0x" + node.toString("hex");
}

/** EIP-55 checksum rendering. */
export function toChecksumAddress(address) {
  const lower = address.toLowerCase().replace(/^0x/, "");
  const hash = keccak256Bytes(lower).toString("hex");
  let out = "0x";
  for (let i = 0; i < lower.length; i++) out += parseInt(hash[i], 16) >= 8 ? lower[i].toUpperCase() : lower[i];
  return out;
}

/** 'mixed' addresses must match EIP-55; all-lower and all-upper skip it. */
export function checksumStatus(address) {
  const body = address.replace(/^0x/, "");
  const mixed = body !== body.toLowerCase() && body !== body.toUpperCase();
  if (!mixed) return { checked: false, valid: true };
  return { checked: true, valid: toChecksumAddress(address) === address };
}

const ZERO_ADDRESS = "0x0000000000000000000000000000000000000000";
const BURN_ADDRESSES = new Set([ZERO_ADDRESS, "0x000000000000000000000000000000000000dead"]);
const ENS_REGISTRY = "0x00000000000C2E074eC69A0dFb2997BA6C7d2e1e";
const ENS_RPC = CHAINS.ethereum.rpc;

async function rpc(url, method, params, fetcher) {
  let res;
  try {
    res = await fetcher(url, {
      method: "POST",
      headers: { "content-type": "application/json", accept: "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
    });
  } catch (e) {
    throw new Error(`${method} transport failed: ${String(e?.message || e).slice(0, 120)}`);
  }
  if (!res.ok) throw new Error(`${method} returned HTTP ${res.status}`);
  const body = await res.json();
  if (body?.error) throw new Error(`${method} RPC error: ${String(body.error.message || "").slice(0, 140)}`);
  return body?.result ?? null;
}

async function resolveEns(name, fetcher) {
  const namehash = ensNamehash(name);
  const resolver = await rpc(ENS_RPC, "eth_call", [{ to: ENS_REGISTRY, data: `0x0178b8bf${namehash.slice(2)}` }, "latest"], fetcher);
  if (!resolver || /^0x0{64}$/.test(resolver)) return { address: null, reason: "no resolver is registered for the name" };
  const resolverAddress = "0x" + resolver.slice(-40);
  const addr = await rpc(ENS_RPC, "eth_call", [{ to: resolverAddress, data: `0x3b3b57de${namehash.slice(2)}` }, "latest"], fetcher);
  if (!addr || /^0x0{64}$/.test(addr)) return { address: null, resolver: resolverAddress, reason: "the name has no address record" };
  return { address: "0x" + addr.slice(-40).toLowerCase(), resolver: resolverAddress };
}

export async function destHandler(params, { fetcher = fetchWithRetry } = {}) {
  const rawAddress = typeof params.address === "string" ? params.address.trim() : "";
  if (!ADDRESS_LIKE.test(rawAddress)) throw badInput("address must be exactly 0x followed by 40 hex characters");
  if (params.chain == null || String(params.chain).trim() === "") throw badInput("chain is required, for example ethereum or base");
  const chain = normalizeChain(String(params.chain));
  if (!chain) {
    return decline({
      answer: `Chain "${String(params.chain).trim()}" is not supported, so the destination was not verified.`,
      reason: `unsupported chain "${String(params.chain).trim()}"`,
      verified: null,
      is_contract: null,
      resolved_address: null,
      summary: "No chain RPC was read because the chain is not recognised.",
      address: rawAddress,
      recipient: params.recipient ?? null,
      chain: String(params.chain).trim(),
      confidence: 0,
      source: null,
      as_of: new Date().toISOString(),
    });
  }
  const recipient = typeof params.recipient === "string" ? params.recipient.trim() : "";
  if (!recipient) throw badInput("recipient is required: an ENS name, a 0x address or a listed token");

  // The address case carries the checksum, so it must stay in the key.
  const cacheKey = `${cacheEpoch}:${chain}:${rawAddress}:${recipient.toLowerCase()}:${String(params.asset || "").toLowerCase()}`;
  const hit = CACHE.get(cacheKey);
  if (hit) return hit;

  const checksum = checksumStatus(rawAddress);
  let resolution = null;
  let resolved = null;
  let resolutionError = null;

  if (ADDRESS_LIKE.test(recipient)) {
    resolution = "address";
    resolved = recipient.toLowerCase();
  } else if (recipient.toLowerCase().endsWith(".eth")) {
    resolution = "ens";
    if (!/^[a-z0-9-]+(\.[a-z0-9-]+)*\.eth$/i.test(recipient)) {
      resolutionError = "the name contains characters this service does not resolve";
    } else {
      try {
        const ens = await resolveEns(recipient, fetcher);
        resolved = ens.address;
        if (!resolved) resolutionError = ens.reason || "the name did not resolve";
      } catch (e) {
        resolutionError = String(e?.message || e).slice(0, 200);
      }
    }
  } else {
    const symbol = stablecoinSymbol(recipient);
    const tokenAddress = symbol ? contractFor(chain, symbol) : null;
    if (tokenAddress) {
      resolution = "token";
      resolved = tokenAddress;
    } else {
      resolution = "name";
      resolutionError = "a plain name cannot be confirmed on chain";
    }
  }

  let code = null;
  let codeError = null;
  try {
    code = await rpc(CHAINS[chain].rpc, "eth_getCode", [rawAddress, "latest"], fetcher);
  } catch (e) {
    codeError = String(e?.message || e).slice(0, 180);
  }
  if (codeError) {
    const out = decline({
      answer: `The ${chain} RPC did not answer eth_getCode for ${rawAddress}, so the destination could not be verified.`,
      reason: codeError,
      verified: null,
      is_contract: null,
      checksum_valid: checksum.valid,
      resolved_address: resolved,
      resolution,
      summary: `No verification was possible because the chain read failed: ${codeError}`,
      address: rawAddress,
      recipient,
      chain,
      confidence: 0,
      source: CHAINS[chain].rpc,
      as_of: new Date().toISOString(),
    });
    CACHE.set(cacheKey, out, CACHE_TTL_MS);
    return out;
  }

  const hasCode = typeof code === "string" && code !== "0x" && code !== "";
  const delegation = hasCode && /^0xef0100[0-9a-f]{40}$/i.test(code) ? "0x" + code.slice(-40) : null;
  const is_contract = hasCode && !delegation;

  const assetInput = params.asset != null && String(params.asset).trim() !== "" ? String(params.asset).trim() : null;
  let assetSymbol = null;
  let assetContract = null;
  if (assetInput) {
    assetSymbol = stablecoinSymbol(assetInput);
    if (!assetSymbol && isAddress(assetInput)) {
      assetSymbol = symbolForContract(chain, assetInput);
      assetContract = assetSymbol ? contractFor(chain, assetSymbol) : assetInput.toLowerCase();
    } else if (assetSymbol) {
      assetContract = contractFor(chain, assetSymbol);
    }
  }
  const tokenSelf = Boolean(assetContract && rawAddress.toLowerCase() === assetContract.toLowerCase())
    || (resolution === "token" && resolved && rawAddress.toLowerCase() === resolved.toLowerCase());
  const burn = BURN_ADDRESSES.has(rawAddress.toLowerCase());
  const matches = Boolean(resolved && rawAddress.toLowerCase() === resolved.toLowerCase());
  const verified = matches && checksum.valid && !burn && !tokenSelf;

  let summary;
  if (resolution === "name") summary = `"${recipient}" is a plain name, which cannot be confirmed on chain, so the destination is not verified.`;
  else if (resolutionError) summary = `The recipient "${recipient}" did not resolve (${resolutionError}), so the destination is not verified.`;
  else if (burn) summary = `${rawAddress} is a burn address, so it is never a valid payment destination.`;
  else if (!checksum.valid) summary = `${rawAddress} is not a valid EIP-55 checksum for its own hex, so the destination is not verified.`;
  else if (tokenSelf) summary = `${rawAddress} is the ${assetSymbol || "token"} contract itself, so sending the token to it would not reach a recipient; the destination is not verified.`;
  else if (!matches) summary = `${rawAddress} does not match what "${recipient}" resolves to (${resolved || "unresolved"}), so the destination is not verified.`;
  else summary = `${rawAddress} matches ${recipient}${resolution === "ens" ? ` (${resolved})` : ""} on ${chain}, with a valid checksum; verified.`;

  const out = answered({
    answer: summary,
    reason: `Recipient resolved by ${resolution}; checksum ${checksum.checked ? (checksum.valid ? "valid" : "invalid") : "not present (all lower or all upper case)"}; eth_getCode on ${chain} returned ${hasCode ? (delegation ? `an EIP-7702 delegation to ${delegation}` : "contract code") : "no code"}.`,
    confidence: resolutionError ? 0.85 : 0.99,
    verified,
    is_contract,
    checksum_valid: checksum.valid,
    checksum_checked: checksum.checked,
    resolved_address: resolved,
    resolution,
    delegated_to: delegation,
    token_contract: tokenSelf ? assetContract || resolved : null,
    address: rawAddress,
    checksummed_address: toChecksumAddress(rawAddress),
    recipient,
    chain,
    asset: assetInput,
    summary,
    source: resolution === "ens" ? "ENS registry on Ethereum + " + CHAINS[chain].rpc : CHAINS[chain].rpc,
    as_of: new Date().toISOString(),
    evidence_sha256: evidenceHash({ address: rawAddress, recipient, chain, resolved, is_contract, verified }),
  });
  CACHE.set(cacheKey, out, CACHE_TTL_MS);
  return out;
}

const ADDRESS_LIKE = /^0x[0-9a-fA-F]{40}$/;

export function destHealth() {
  return { upstreams: ["ENS registry on Ethereum", "public EVM JSON-RPC per chain"], cache_ttl_sec: CACHE_TTL_MS / 1000 };
}

export function _resetDestCachesForTests() {
  cacheEpoch++;
}
