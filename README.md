# Plumbline Services

**Four checkable answers for agents: exchange rates, TLS certificates, CVE scores and sanctions screening.**

> An agent that asks "is this supplier sanctioned?" or "is this certificate valid?" needs the source and the time, not just a yes or no. Each service here reads the public source directly, says what it read and when, and declines with a reason when it cannot answer.

- **Track:** Telegraph Hackathon Season II Part 2, Track 01 (Miners / Providers)
- **Services:** `plumbline-fx`, `plumbline-certs`, `plumbline-cve`, `plumbline-sanctions`
- **Descriptors:** [`miners/`](miners)
- **Network:** Telegraph testnet, Ethereum Sepolia

## Why This Matters

- OFAC's SDN file held [19,635 entries](https://sanctionslistservice.ofac.treas.gov/api/PublicationPreview/exports/SDN.CSV) and 1,065 distinct digital-currency addresses when read on 23 December 2026. Some of those addresses only appear in a separate overflow file, so a reader that skips it misses them.
- The UK list held [6,478 designations](https://sanctionslist.fcdo.gov.uk/docs/UK-Sanctions-List.csv) the same day. 1,347 of them have at least one row with no OFSI Group ID, the column that is easiest to group by.
- A missed row becomes a false "no match". The checks below exist because of cases like these.

## How It Works

```text
request  GET /sanctions/v1/screen?name=...
   |
   v
src/server.mjs      route by prefix, validate input, 25 s deadline
   |
   +-- /fx         Coinbase + Kraken (live), ECB + ExchangeRate-API (daily) -> median
   +-- /certs      public DNS -> address check -> TLS handshake on that address
   +-- /cve        NVD + CVE.org together -> fixed order of preference
   +-- /sanctions  OFAC SDN, OFAC non-SDN, UN, EU, UK, refreshed every 6 h
   |
   v
one of three outcomes
   ok          the value, one plain sentence, sources, time, SHA-256 of the evidence
   not_served  HTTP 200, a null value and the reason
   error       400 bad input, 503 source unavailable, 504 deadline
```

## Architecture & Capability Mapping

| Service | Telegraph intents | Scored field | Module |
|---|---|---|---|
| `plumbline-fx` | `FX_NOW_EUR`, `FX_NOW_CAD`, `FX_NOW_SEK`, `CURRENCY_EXCHANGE_CONVERT` | `rate`, `converted_amount` | `src/fx.mjs` |
| `plumbline-certs` | `SSL_VERIFICATION_CERT` | `certificate_valid` | `src/certs.mjs` |
| `plumbline-cve` | `CVE_LOOKUP_CVSS` | `cvss_score` | `src/cve.mjs` |
| `plumbline-sanctions` | `SANCTIONS_SCREENING_MATCH_GENERAL` | `matched` | `src/sanctions.mjs`, `src/sanctions-core.mjs` |

**FX.** The median of the sources that answered. Confidence is 0.97 when two or more sources are within 0.5% of the median, 0.85 within 1%, and 0.6 otherwise. Each source's own value and time are returned.

**Certificates.** `certificate_valid` is true only when the chain is trusted, the dates are current and the hostname matches. A host that cannot be reached gives `null`, never `false`. Revocation is not checked, and the answer says so.

**CVE.** Order of preference: NVD primary v3.1, NVD primary v3.0, the CNA's v3 score, CISA-ADP v3, any other v3. A v4 or v2 score is used only when no v3 score exists, and the answer says that.

**Sanctions.** A name matches when it equals a listed name or alias in any word order, when every word of a query with two or more words appears in a listed person's name and the listed name has at most one extra word, when it is the start of a listed organisation's name and is not just generic words such as "First Bank", or when it is a very close spelling. Weaker similarities are returned as `possible_matches` with `matched: false`. Wallet addresses are compared exactly, against OFAC only.

## Try It in 5 Minutes

```bash
B=https://plumbline.158.180.57.167.sslip.io
curl -s "$B/fx/v1/rate?currency=EUR"
curl -s "$B/fx/v1/convert?from_currency=USD&to_currency=JPY&amount=100"
curl -s "$B/certs/v1/verify?host=expired.badssl.com"        # certificate_valid: false
curl -s "$B/certs/v1/verify?host=127.0.0.1.nip.io"          # refused: private address
curl -s "$B/cve/v1/score?cve_id=CVE-2021-44228"             # 10.0
curl -s "$B/sanctions/v1/screen?name=Bank%20Rossiya"        # matched: true
curl -s "$B/sanctions/v1/screen?name=First%20Bank"          # matched: false, near matches listed
```

Every route also accepts a JSON `POST` with the same fields. Each service has its own `/health`.

## Safety, Privacy & Guardrails

1. **No stale screening.** If OFAC SDN has not loaded, or is older than 48 hours, screening returns 503. Any other missing or old list is named in the answer, and a no-match then gets confidence 0.6.
2. **No shrunken lists.** A refresh is rejected if it falls below a minimum size, or is more than 20% smaller than the last one.
3. **A match is not an identity.** It is a hit for a person to review, and every matched name says so. This is not legal advice.
4. **No access to private networks.** The certificate check resolves names itself, refuses every non-public address, and connects only to the address it checked.
5. **Queries are not logged.** Logs hold the path, the result class and the latency.
6. **No keys.** All sources are public, and the process needs no secrets.

## Engineering Highlights

- 100 offline tests, with no network access. The certificate tests use locally generated expired, self-signed and wrong-host certificates.
- All 1,065 addresses in OFAC's SDN XML are found, including those split between the main file and its overflow file.
- A sanctions query took between 59 and 209 ms uncached on a 2-core VM (21 names, 23 December 2026).
- Memory with all five lists loaded: about 267 MB.
- No runtime dependencies.

## Repository Structure

```text
src/server.mjs           routes, input checks, deadlines, health
src/common.mjs           fetch with timeout and one retry, cache, outcomes
src/fx.mjs               exchange rates
src/certs.mjs            TLS checks and the address guard
src/cve.mjs              CVE scores
src/sanctions.mjs        list loading, refresh and screening
src/sanctions-core.mjs   parsing, normalisation and matching
miners/                  one Telegraph descriptor per service
test/                    offline tests
scripts/canary.sh        checks the public endpoints from outside the host
plumb-services.service   systemd user unit
```

## Local Development & Verification

```bash
node src/server.mjs      # Node 20+, 127.0.0.1:8716
npm test
bash scripts/canary.sh   # checks the public endpoints
```

The first start downloads about 95 MB of sanctions lists. Screening returns 503 until OFAC SDN is loaded.

## Disclaimer / Attribution

- This product uses the NVD API but is not endorsed or certified by the NVD.
- Exchange rates: European Central Bank reference rates; [Rates By Exchange Rate API](https://www.exchangerate-api.com); Coinbase and Kraken public APIs. Not trading quotes.
- CVE data: CVE Program, NVD, CISA KEV and FIRST EPSS.
- Sanctions data: US Treasury OFAC, UN Security Council, European Commission and UK FCDO publications. Check each publisher's terms before you redistribute the data.
