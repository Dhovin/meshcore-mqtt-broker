/**
 * Optional IATA region allowlist (`ALLOWED_REGIONS`).
 *
 * Allows broker operators to restrict which IATA region codes may publish at
 * ingestion (direct publishers and inbound Role 4 / peer-forwarded traffic).
 * When unset or empty, all valid IATA codes (and `test`) are permitted.
 *
 * Adapted from (MIT License):
 * - https://github.com/michaelhart/meshcore-mqtt-broker/pull/3 (@emuehlstein)
 * - https://github.com/michaelhart/meshcore-mqtt-broker/pull/7 (@nwithan8)
 * - https://github.com/EU-Meshcore-Analyzer/meshcore-mqtt-broker (commit 7e93d7d)
 */

/**
 * Parse the ALLOWED_REGIONS env value into a normalized allowlist Set.
 *
 * Comma-separated, trimmed, uppercased, empty entries dropped. Returns `null`
 * when unset or effectively empty, meaning "no allowlist — allow all regions".
 */
export function parseAllowedRegions(raw: string | undefined): ReadonlySet<string> | null {
  if (raw === undefined) return null;
  const list = raw
    .split(',')
    .map(r => r.trim().toUpperCase())
    .filter(r => r.length > 0);
  return list.length > 0 ? new Set(list) : null;
}

/**
 * Decide whether a publish location is permitted by the allowlist.
 *
 * - No allowlist configured (`null`) -> always allowed.
 * - Otherwise the (case-insensitive) location must be present in `allowedRegions`.
 *   Note: `test` is intentionally filterable so operators can test `ALLOWED_REGIONS`
 *   using the `test` region; include `test` (or `TEST`) in `ALLOWED_REGIONS` if desired.
 */
export function isRegionAllowed(
  locationCode: string,
  allowedRegions: ReadonlySet<string> | null
): boolean {
  if (allowedRegions === null) return true;
  return allowedRegions.has(locationCode.trim().toUpperCase());
}
