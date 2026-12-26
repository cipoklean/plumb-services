// weather.mjs — current air temperature from Open-Meteo. A city is geocoded
// first so the answer names the place it actually measured, not just the text
// the caller sent. Coordinates are accepted directly.

import { answered, decline, badInput, fetchWithRetry, ttlCache, evidenceHash, upstreamError } from "./common.mjs";

const CACHE = ttlCache();
const CACHE_TTL_MS = 300_000;
let cacheEpoch = 0;

const LATLON_RE = /^\s*(-?\d{1,2}(?:\.\d+)?)\s*,\s*(-?\d{1,3}(?:\.\d+)?)\s*$/;

function parseLatLon(raw) {
  const m = LATLON_RE.exec(raw);
  if (!m) return null;
  const latitude = Number(m[1]);
  const longitude = Number(m[2]);
  if (!Number.isFinite(latitude) || latitude < -90 || latitude > 90) throw badInput("latitude must be between -90 and 90");
  if (!Number.isFinite(longitude) || longitude < -180 || longitude > 180) throw badInput("longitude must be between -180 and 180");
  return { latitude, longitude };
}

export function parseLocation(raw) {
  if (typeof raw !== "string" || !raw.trim()) {
    throw badInput("location is required: a city name such as London, or latitude,longitude such as 51.5074,-0.1278");
  }
  const s = raw.trim();
  if (s.length > 120) throw badInput("location must be at most 120 characters");
  if (/[\u0000-\u001f\u007f]/.test(s)) throw badInput("location contains control characters");
  const coords = parseLatLon(s);
  if (coords) return { kind: "coordinates", ...coords };
  return { kind: "city", city: s };
}

async function getJson(url, fetcher, label) {
  let res;
  try {
    res = await fetcher(url, { headers: { accept: "application/json" } });
  } catch (e) {
    throw upstreamError(`${label} is unavailable: ${String(e?.message || e).slice(0, 120)}`);
  }
  if (!res || !res.ok) throw upstreamError(`${label} returned HTTP ${res?.status ?? "no response"}`);
  try {
    return await res.json();
  } catch {
    throw upstreamError(`${label} returned a non-JSON response`);
  }
}

async function geocode(city, fetcher) {
  const url = `https://geocoding-api.open-meteo.com/v1/search?${new URLSearchParams({ name: city, count: "1", language: "en", format: "json" })}`;
  const body = await getJson(url, fetcher, "Open-Meteo geocoding");
  const hit = Array.isArray(body?.results) ? body.results[0] : null;
  if (!hit) return null;
  const latitude = Number(hit.latitude);
  const longitude = Number(hit.longitude);
  if (!Number.isFinite(latitude) || !Number.isFinite(longitude)) return null;
  const parts = [hit.name, hit.admin1, hit.country].filter(Boolean);
  return {
    resolved_place: parts.join(", "),
    name: hit.name || city,
    admin1: hit.admin1 || null,
    country: hit.country || null,
    country_code: hit.country_code || null,
    latitude,
    longitude,
  };
}

async function currentTemperature(latitude, longitude, fetcher) {
  const url = `https://api.open-meteo.com/v1/forecast?${new URLSearchParams({
    latitude: String(latitude), longitude: String(longitude), current: "temperature_2m", temperature_unit: "celsius", timezone: "auto",
  })}`;
  const body = await getJson(url, fetcher, "Open-Meteo forecast");
  const value = Number(body?.current?.temperature_2m);
  const unit = body?.current_units?.temperature_2m;
  if (!Number.isFinite(value)) throw upstreamError("Open-Meteo returned no current temperature_2m value");
  if (unit && unit !== "°C") throw upstreamError(`Open-Meteo returned ${unit}, not degrees Celsius`);
  if (value < -90 || value > 60) throw upstreamError(`Open-Meteo returned an out-of-range temperature (${value} °C)`);
  return {
    temperature_c: value,
    observed_at: body?.current?.time || null,
    timezone: body?.timezone || null,
    utc_offset_seconds: Number.isFinite(Number(body?.utc_offset_seconds)) ? Number(body.utc_offset_seconds) : null,
    source: "Open-Meteo",
  };
}

export async function temperatureHandler(params, { fetcher = fetchWithRetry } = {}) {
  const loc = parseLocation(params.location);
  const cacheKey = `${cacheEpoch}:${loc.kind}:${loc.kind === "city" ? loc.city.toLowerCase() : `${loc.latitude},${loc.longitude}`}`;
  const hit = CACHE.get(cacheKey);
  if (hit) return hit;

  let place;
  if (loc.kind === "coordinates") {
    place = {
      resolved_place: `${loc.latitude}, ${loc.longitude}`,
      name: null,
      admin1: null,
      country: null,
      country_code: null,
      latitude: loc.latitude,
      longitude: loc.longitude,
    };
  } else {
    place = await geocode(loc.city, fetcher);
  }
  if (!place) {
    const out = decline({
      answer: `No place matched "${loc.city}" in the Open-Meteo geocoding database, so no temperature was measured.`,
      reason: `Open-Meteo geocoding returned no result for "${loc.city}".`,
      temperature_c: null,
      resolved_place: null,
      requested_location: loc.city,
      latitude: null,
      longitude: null,
      confidence: 0,
      source: "Open-Meteo",
      as_of: new Date().toISOString(),
    });
    CACHE.set(cacheKey, out, CACHE_TTL_MS);
    return out;
  }

  const temp = await currentTemperature(place.latitude, place.longitude, fetcher);
  const value = Number(temp.temperature_c.toFixed(2));
  const out = answered({
    answer: `The current air temperature at ${place.resolved_place} (${place.latitude}, ${place.longitude}) is ${value} °C${temp.observed_at ? ` at ${temp.observed_at} ${temp.timezone || "local time"}` : ""}, read from Open-Meteo.`,
    reason: "Open-Meteo current temperature_2m for the resolved coordinates, requested in degrees Celsius.",
    confidence: 0.93,
    temperature_c: value,
    resolved_place: place.resolved_place,
    requested_location: loc.kind === "city" ? loc.city : `${loc.latitude},${loc.longitude}`,
    name: place.name,
    admin1: place.admin1,
    country: place.country,
    country_code: place.country_code,
    latitude: place.latitude,
    longitude: place.longitude,
    observed_at: temp.observed_at,
    timezone: temp.timezone,
    utc_offset_seconds: temp.utc_offset_seconds,
    source: temp.source,
    as_of: new Date().toISOString(),
    evidence_sha256: evidenceHash({ latitude: place.latitude, longitude: place.longitude, temperature_c: value, observed_at: temp.observed_at }),
  });
  CACHE.set(cacheKey, out, CACHE_TTL_MS);
  return out;
}

export function weatherHealth() {
  return { upstreams: ["Open-Meteo geocoding", "Open-Meteo forecast"], cache_ttl_sec: CACHE_TTL_MS / 1000 };
}

export function _resetWeatherCachesForTests() {
  cacheEpoch++;
}
