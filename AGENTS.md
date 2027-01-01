# plumb-services

## Verification

```sh
node --test test/*.test.mjs
curl -s http://127.0.0.1:8716/health
```

## Flow and constraints

src/server.mjs routes by prefix to src/fx.mjs, src/certs.mjs, src/cve.mjs, src/sanctions.mjs, src/asx.mjs, src/dns.mjs, src/weather.mjs, src/registry.mjs, src/peg.mjs, src/poison.mjs and src/dest.mjs. Three outcomes only: ok, explained decline (200/not_served/null), error (400/503); never a fabricated value or a fabricated clear/valid. Sanctions fails closed when OFAC SDN is missing or older than 48h. Tests are offline with injected fetch/resolver/connect — never hit the network in tests. Do not read .env or key files; there are no secrets. See README.md.
