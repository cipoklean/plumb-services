#!/usr/bin/env bash
# Checks each public service against facts that do not change, from outside the host.
set -uo pipefail
B="${BASE_URL:-https://plumbline.158.180.57.167.sslip.io}"; fail=0
check() {
  local name="$1" path="$2" expr="$3" body
  body="$(curl -sS --max-time 25 "$B$path" 2>&1)" || { echo "FAIL $name (transport): ${body:0:160}"; fail=$((fail+1)); return; }
  if jq -e "$expr" >/dev/null 2>&1 <<<"$body"; then echo "PASS $name"; else echo "FAIL $name: ${body:0:240}"; fail=$((fail+1)); fi
}
check "fx rate EUR"               "/fx/v1/rate?currency=EUR"                                    '.signal_status=="ok" and .rate>0.5 and .rate<1.5 and (.sources|length)>=2'
check "fx convert 100 USD to JPY" "/fx/v1/convert?from_currency=USD&to_currency=JPY&amount=100" '.signal_status=="ok" and .converted_amount>5000 and .converted_amount<40000'
check "fx declines BTC"           "/fx/v1/rate?currency=BTC"                                    '.signal_status=="not_served" and .rate==null'
check "certs valid"               "/certs/v1/verify?host=github.com"                            '.certificate_valid==true'
check "certs expired"             "/certs/v1/verify?host=expired.badssl.com"                    '.certificate_valid==false and .failure_code=="expired"'
check "certs refuses private"     "/certs/v1/verify?host=127.0.0.1.nip.io"                      '.certificate_valid==null and .failure_code=="non_public_address"'
check "cve score"                 "/cve/v1/score?cve_id=CVE-2021-44228"                         '.cvss_score==10'
check "sanctions match"           "/sanctions/v1/screen?name=Bank%20Rossiya"                    '.matched==true and .match_score==1'
check "sanctions no match"        "/sanctions/v1/screen?name=Angela%20Merkel"                   '.matched==false and (.lists|length)==5 and (.lists_unavailable|length)==0'
check "asx BHP price"            "/asx/v1/price?ticker=BHP"                                    '.signal_status=="ok" and .price_aud>1 and .currency=="AUD"'
check "asx unknown decline"      "/asx/v1/price?ticker=NOTREAL"                              '.signal_status=="not_served" and .price_aud==null'
check "dns A record"             "/dns/v1/lookup?name=example.com&record_type=A"             '.signal_status=="ok" and .has_record==true'
check "dns NXDOMAIN"             "/dns/v1/lookup?name=does-not-exist-plumbline-2026.example&record_type=A" '.signal_status=="ok" and .has_record==false'
check "email security MX"        "/dns/v1/email-security?domain=gmail.com&record_type=MX"    '.lookup_ok==true'
check "weather London"           "/weather/v1/temperature?location=London"                    '.signal_status=="ok" and .temperature_c>-30 and .temperature_c<50'
check "registry Apple"           "/registry/v1/company?company=Apple%20Inc.&jurisdiction=US"  '.active==true and (.legal_name|test("Apple"))'
check "peg USDC"                 "/peg/v1/price?stablecoin=USDC"                              '.signal_status=="ok" and .peg_status=="on_peg" and .price_usd>0.95 and .price_usd<1.05'
check "poison look-alike"        "/poison/v1/check?address=0xD8DA6Bf200000000000000000000000000A96045&intended_address=0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045&chain=ethereum" '.poisoned==true and (.signals|index("different_address")!=null)'
check "dest vitalik.eth"         "/dest/v1/verify?address=0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045&recipient=vitalik.eth&chain=ethereum" '.verified==true and (.resolved_address|test("^0xd8da6bf26964af9d7eed9e03e53415d37aa96045$"))'
echo "canary: $fail failed"; [ "$fail" -eq 0 ]
