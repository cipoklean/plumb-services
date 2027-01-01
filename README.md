# Plumbline Services

**Eleven checkable answers for agents: exchange rates, TLS certificates, CVE scores, sanctions screening, ASX prices, DNS records, current temperatures, corporate-registry status, stablecoin pegs, address-poisoning look-alikes and payment destinations.**

> An agent that asks "is this supplier sanctioned?", "what is BHP trading at?" or "is this company still active?" needs the source and the time, not just a yes or no. Each service here reads the public source directly, says what it read and when, and declines with a reason when it cannot answer.

- **Track:** Telegraph Hackathon Season II Part 2, Track 01 (Miners / Providers)
- **Services:** `plumbline-fx`, `plumbline-certs`, `plumbline-cve`, `plumbline-sanctions`, `plumbline-asx`, `plumbline-dns`, `plumbline-weather`, `plumbline-registry`, `plumbline-peg`, `plumbline-poison`, `plumbline-dest`
- **Descriptors:** [`miners/`](miners)
- **Network:** Telegraph testnet, Ethereum Sepolia

## Part I and Part II

Season II ran in two parts. This repository is Part II work; nothing here is a
re-submission of a Part I reward.

### Part I — the work Part II builds on (frozen 16 Dec 2026)

- The `plumbline-chain` miner (`#6355`) in [plumb](https://github.com/cipoklean/plumb):
  deterministic validator, gas and token-supply answers with SHA-256 evidence
  hashes, a 4-hourly cross-source audit and a paid comparative scoreboard.
- Evaluation material and adapters in
  [telegraph-evaluator](https://github.com/cipoklean/telegraph-evaluator): three
  DNS-over-HTTPS truth sources, a zero-import `CRYPTO_PRICE` comparator that
  passed the node's correctness gate and held the canonical slot on 14 Nov 2026,
  and 149 evaluation-pool rows.
- The three Part I MiniCheck evaluator adapters were rejected at the scoring gate
  (`#1057` 8/15, `#1143` 14/21, `#1278` 10/21 against the 13/21 foundation) and
  are deregistered on-chain.
- The capped USDC purse for agents in
  [telegraph-purse](https://github.com/cipoklean/telegraph-purse): caps checked
  before signing, a receipt per purchase, and a second-miner check on every
  answer that matters.

### Part II — what this repository adds (from 23 Dec 2026)

- Eight independent miner services, each with its own descriptor, intent set,
  health route and evidence hash. FX, certificates, CVE scores and sanctions
  screening registered as `#7058`–`#7061`; ASX quotes, DNS records, current
  temperatures and corporate-registry status as `#7304`–`#7307`.
- One zero-dependency Node process on one port, 150 offline tests, a public HTTPS
  host and an off-host canary that checks all eleven services.
- Related Part II work in the sibling `plumb` repository: the `v0.3.0`–`v0.3.11`
  chain-miner upgrade (wallet balance and TVL intents), the EDGAR filings
  companion `#6392`, and the 26 Dec TVL chain-alias fix.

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
   +-- /asx        Yahoo Finance chart -> AUD quote, ASX exchange only
   +-- /dns        Google DoH -> Cloudflare DoH fallback
   +-- /weather    Open-Meteo geocoding -> current temperature_2m
   +-- /registry   GLEIF LEI records by legal name + country, or by LEI
   +-- /peg        Coinbase + Kraken spot -> median price and peg status
   +-- /poison     first-4 / last-4 look-alike compare + optional wallet scan
   +-- /dest       EIP-55 checksum, ENS resolve, eth_getCode + token-contract guard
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
| `plumbline-asx` | `STOCK_PRICE_ASX_EQUITY` | `price_aud` | `src/asx.mjs` |
| `plumbline-dns` | `DNS_RECORD_LOOKUP_GENERAL`, `EMAIL_SECURITY_GENERAL` | `has_record`, `lookup_ok` | `src/dns.mjs` |
| `plumbline-weather` | `WEATHER_CHECK_TEMPERATURE` | `temperature_c` | `src/weather.mjs` |
| `plumbline-registry` | `CORPORATE_REGISTRY_LOOKUP_GENERAL` | `active` | `src/registry.mjs` |
| `plumbline-peg` | `STABLECOIN_PEG_VERIFY_GENERAL` | `price_usd`, `deviation_bps`, `peg_status` | `src/peg.mjs` |
| `plumbline-poison` | `ADDRESS_POISONING_DETECTION_GENERAL` | `poisoned` | `src/poison.mjs` |
| `plumbline-dest` | `PAYMENT_DESTINATION_VERIFY_GENERAL` | `verified`, `is_contract` | `src/dest.mjs` |

**FX.** The median of the sources that answered. Confidence is 0.97 when two or more sources are within 0.5% of the median, 0.85 within 1%, and 0.6 otherwise. Each source's own value and time are returned.

**Certificates.** `certificate_valid` is true only when the chain is trusted, the dates are current and the hostname matches. A host that cannot be reached gives `null`, never `false`. Revocation is not checked, and the answer says so.

**CVE.** Order of preference: NVD primary v3.1, NVD primary v3.0, the CNA's v3 score, CISA-ADP v3, any other v3. A v4 or v2 score is used only when no v3 score exists, and the answer says that.

**Sanctions.** A name matches when it equals a listed name or alias in any word order, when every word of a query with two or more words appears in a listed person's name and the listed name has at most one extra word, when it is the start of a listed organisation's name and is not just generic words such as "First Bank", or when it is a very close spelling. Weaker similarities are returned as `possible_matches` with `matched: false`. Wallet addresses are compared exactly, against OFAC only.

**ASX.** Accepts `BHP`, `BHP.AX` and `ASX:BHP` as the same ticker. A quote is served only when Yahoo Finance reports currency AUD and exchange ASX. Unknown tickers, and symbols that resolve outside the ASX, return `price_aud: null` with the source's reason.

**DNS.** Google Public DNS is tried first and Cloudflare is the fallback. `has_record` is true only for DNS Status 0 with at least one answer record. `lookup_ok` on `/v1/email-security` is true only for Status 0 (NOERROR), even when the answer is empty; NXDOMAIN returns false. `SPF` and `DMARC` are accepted as email aliases and mapped to the correct TXT name.

**Weather.** A city name is geocoded first, so the answer names the resolved place and coordinates. `latitude,longitude` bypasses geocoding. The temperature is Open-Meteo's current `temperature_2m` in Celsius; an unknown place returns `temperature_c: null`.

**Registry.** GLEIF records are filtered by full legal name and country, or fetched directly by a 20-character LEI. Common legal forms such as `AG`, `Ltd` and `Inc` are expanded for matching. A partial or ambiguous name is declined rather than guessed. `active` is true only when the GLEIF entity status is `ACTIVE`.

**Peg.** Coinbase and Kraken public spot prices are read in parallel and the median is compared with $1. Under 50 basis points is `on_peg`, 50 to 200 is `minor_deviation`, over 200 is `depegged`. If one market fails the other answers at lower confidence; if both fail the price is `null` and the status is `unknown`.

**Poison.** The scored field is a case-insensitive comparison: the address is a look-alike when it shares the first four and last four hex characters of the intended address but is a different address. Without an intended address the answer is false and says why. With a wallet, recent transfers are read from a free public explorer and look-alike counterparties, zero-value transfers and dust are listed in `signals`.

**Dest.** The address must be 20 bytes with a valid EIP-55 checksum. An ENS name is resolved directly against the ENS registry on Ethereum and must match; `eth_getCode` decides `is_contract`, and an EIP-7702 delegation is reported but is not a contract. A burn address, a token sent to its own contract, an unresolvable name and a mismatch are never verified.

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
curl -s "$B/asx/v1/price?ticker=BHP"                        # price_aud
curl -s "$B/dns/v1/lookup?name=example.com&record_type=A"   # has_record: true
curl -s "$B/dns/v1/email-security?domain=gmail.com&record_type=MX"  # lookup_ok: true
curl -s "$B/weather/v1/temperature?location=London"         # temperature_c
curl -s "$B/registry/v1/company?company=Apple%20Inc.&jurisdiction=US"  # active: true
curl -s "$B/peg/v1/price?stablecoin=USDC"                   # price_usd, peg_status
curl -s "$B/poison/v1/check?address=0xD8DA6Bf200000000000000000000000000A96045&intended_address=0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045&chain=ethereum"  # poisoned: true
curl -s "$B/dest/v1/verify?address=0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045&recipient=vitalik.eth&chain=ethereum"  # verified: true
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

- 150 offline tests, with no network access. The certificate tests use locally generated expired, self-signed and wrong-host certificates; the peg, poison and dest tests replay recorded Coinbase, Kraken, explorer, ENS and JSON-RPC responses.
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
src/asx.mjs              ASX equity quotes
src/dns.mjs              DNS and email-security lookups
src/weather.mjs          current temperature
src/registry.mjs         GLEIF company registration status
src/peg.mjs              stablecoin price and peg status
src/poison.mjs           address look-alike check and wallet scan
src/dest.mjs             payment destination verification
src/tokens.mjs           chain, stablecoin symbol and contract tables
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
- ASX prices: Yahoo Finance public chart API. Quotes may be delayed; not investment advice.
- DNS data: Google Public DNS and Cloudflare DNS-over-HTTPS.
- Weather data: Open-Meteo. Geocoding by Open-Meteo.
- Company data: GLEIF LEI records. Registration status is not legal advice.
