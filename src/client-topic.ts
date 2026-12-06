/**
 * CoreDrive / CoreScope Client Topic Support (`meshcore/client/{PUBLIC_KEY}/{subtopic}`)
 *
 * Self-contained module with zero dependencies on fork-specific modules so it can
 * be ported cleanly to upstream `michaelhart/meshcore-mqtt-broker`.
 */

export const ALLOWED_CLIENT_SUBTOPICS: ReadonlySet<string> = new Set([
  'packets',
  'rf',
  'regions',
  'names',
  'uplink',
]);

export const MAX_CLIENT_PAYLOAD_BYTES = 8192;
export const MAX_CLIENT_ECHOES = 64;

export interface ClientTopicConfig {
  enabled: boolean;
  allowedPubkeys: Set<string> | null;
  rateLimitBurst: number;
  rateLimitPerSec: number;
  maxConnectionsDefault: number;
  maxConnectionsPerIp: number;
  allowLimitedSubscribers: boolean;
  peerForwardEnabled: boolean;
}

export interface ClientTopicValidationResult {
  valid: boolean;
  action: 'allow' | 'drop_silently' | 'disconnect';
  error?: string;
  normalizedTopic?: string;
  normalizedPubkey?: string;
  subtopic?: string;
}

export interface ClientPayloadValidationResult {
  valid: boolean;
  error?: string;
  parsedMessage?: any;
}

export interface ClientRateLimiterStats {
  trackedPubkeys: number;
  trackedIPs: number;
  totalDropped: number;
  saturatedDrops: number;
  burst: number;
  refillPerSec: number;
}

interface TokenBucketEntry {
  tokens: number;
  lastRefill: number;
  lastSeen: number;
}

const CLIENT_PUBKEY_REGEX = /^[0-9a-fA-F]{64}$/;
const HEX_STRING_REGEX = /^[0-9a-fA-F]+$/;
// eslint-disable-next-line no-control-regex
const CONTROL_CHAR_REGEX = /[\u0000-\u001F\u007F-\u009F]/;

/**
 * Validate a 64-character hexadecimal MeshCore companion public key.
 */
export function isValidClientPubkey(value: string): boolean {
  return typeof value === 'string' && CLIENT_PUBKEY_REGEX.test(value);
}

/**
 * Determine whether an MQTT topic targets the `meshcore/client/...` namespace
 * (case-insensitive on the second segment so mixed-case variants never fall
 * through to IATA observer validation).
 */
export function isClientTopic(topic: string): boolean {
  if (typeof topic !== 'string') return false;
  const parts = topic.split('/');
  return parts.length >= 2 && parts[0] === 'meshcore' && parts[1].trim().toLowerCase() === 'client';
}

/**
 * Parse `CLIENT_ALLOWED_PUBKEYS` into a lowercased Set, or null if unset/empty.
 */
export function parseAllowedClientPubkeys(raw?: string): Set<string> | null {
  if (raw === undefined || raw === null) {
    return null;
  }
  const trimmed = raw.trim();
  if (trimmed.length === 0) {
    return null;
  }

  const allowed = new Set<string>();
  const tokens = trimmed.split(',').map((t) => t.trim()).filter((t) => t.length > 0);
  for (const token of tokens) {
    if (isValidClientPubkey(token)) {
      allowed.add(token.toLowerCase());
    } else {
      console.warn(
        `[CONFIG] Warning: Ignoring invalid pubkey in CLIENT_ALLOWED_PUBKEYS (expected 64 hex chars)`
      );
    }
  }

  return allowed.size > 0 ? allowed : null;
}

/**
 * Validate and canonicalize a `meshcore/client/{PUBLIC_KEY}/{subtopic}` topic.
 * Returns `disconnect` for structural/ACL violations and `drop_silently` for
 * disallowed/unknown subtopics under the client's own pubkey (avoiding QoS 1
 * reconnect storms).
 */
export function validateClientTopic(
  topic: string,
  authenticatedPubkey?: string
): ClientTopicValidationResult {
  if (!topic || topic.includes('\0') || topic.includes('+') || topic.includes('#')) {
    return {
      valid: false,
      action: 'disconnect',
      error: 'Invalid characters or wildcards in client topic',
    };
  }

  const parts = topic.split('/');
  if (parts.length !== 4 || parts.some((p) => p.length === 0 || p !== p.trim())) {
    return {
      valid: false,
      action: 'disconnect',
      error: 'Client topic must be meshcore/client/{PUBLIC_KEY}/{subtopic} format (4 non-empty segments)',
    };
  }

  if (parts[0] !== 'meshcore' || parts[1].toLowerCase() !== 'client') {
    return {
      valid: false,
      action: 'disconnect',
      error: 'Client publish must target meshcore/client/{PUBLIC_KEY}/{subtopic}',
    };
  }

  if (!isValidClientPubkey(parts[2])) {
    return {
      valid: false,
      action: 'disconnect',
      error: 'Public key in client topic must be 64 hex characters',
    };
  }

  const lowerPubkey = parts[2].toLowerCase();
  if (authenticatedPubkey !== undefined && lowerPubkey !== authenticatedPubkey.toLowerCase()) {
    return {
      valid: false,
      action: 'disconnect',
      error: 'Public key in client topic must match authenticated public key',
    };
  }

  const subtopic = parts[3];
  if (subtopic === 'internal') {
    return {
      valid: false,
      action: 'drop_silently',
      error: 'Clients cannot publish to /internal directly',
    };
  }

  if (!ALLOWED_CLIENT_SUBTOPICS.has(subtopic)) {
    return {
      valid: false,
      action: 'drop_silently',
      error: `Disallowed client subtopic: ${subtopic}`,
    };
  }

  return {
    valid: true,
    action: 'allow',
    normalizedTopic: `meshcore/client/${lowerPubkey}/${subtopic}`,
    normalizedPubkey: lowerPubkey,
    subtopic,
  };
}

function isPlainObject(value: any): value is Record<string, any> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

const FORBIDDEN_KEYS: ReadonlySet<string> = new Set(['__proto__', 'constructor', 'prototype']);
const GPS_ALLOWED_KEYS: ReadonlySet<string> = new Set(['lat', 'lon', 'acc_m']);
const COMMON_CLIENT_KEYS = ['origin_id', 'origin', 'timestamp', 'type'] as const;

const PACKETS_ALLOWED_KEYS: ReadonlySet<string> = new Set([
  ...COMMON_CLIENT_KEYS,
  'direction',
  'Direction',
  'raw',
  'SNR',
  'snr',
  'RSSI',
  'rssi',
  'gps',
]);

const RF_ALLOWED_KEYS: ReadonlySet<string> = new Set([
  ...COMMON_CLIENT_KEYS,
  'gps',
  'stationary',
  'uptime_secs',
  'battery_mv',
  'queue_len',
  'errors',
  'noise_floor',
  'last_rssi',
  'last_snr',
  'tx_air_secs',
  'rx_air_secs',
  'recv',
  'sent',
  'flood_rx',
  'direct_rx',
  'flood_tx',
  'direct_tx',
  'recv_errors',
]);

const REGIONS_ALLOWED_KEYS: ReadonlySet<string> = new Set([
  ...COMMON_CLIENT_KEYS,
  'target',
  'regions',
  'truncated',
  'repeater_clock',
  'gps',
]);

const NAMES_ALLOWED_KEYS: ReadonlySet<string> = new Set([
  ...COMMON_CLIENT_KEYS,
  'target',
  'name',
  'repeater_clock',
  'gps',
]);

const UPLINK_ALLOWED_KEYS: ReadonlySet<string> = new Set([
  ...COMMON_CLIENT_KEYS,
  'tag',
  'channel',
  'scope',
  'pkt_hash',
  'echoes',
  'gps',
]);

const UPLINK_ECHO_ALLOWED_KEYS: ReadonlySet<string> = new Set([
  'first_hop',
  'last_hop',
  'hops',
  'snr',
  'rssi',
]);

const RF_SIGNED_NUMBER_FIELDS = ['noise_floor', 'last_rssi', 'last_snr'] as const;
const RF_NON_NEGATIVE_NUMBER_FIELDS = [
  'battery_mv',
  'queue_len',
  'errors',
  'tx_air_secs',
  'rx_air_secs',
  'recv',
  'sent',
  'flood_rx',
  'direct_rx',
  'flood_tx',
  'direct_tx',
  'recv_errors',
] as const;

function validateAllowedKeys(
  obj: Record<string, any>,
  allowed: ReadonlySet<string>,
  context: string
): string | null {
  for (const key of Object.getOwnPropertyNames(obj)) {
    if (FORBIDDEN_KEYS.has(key) || !allowed.has(key)) {
      return `Unexpected field "${key}" in ${context} payload`;
    }
  }
  return null;
}

function validateGpsObject(gps: any, allowEmpty: boolean = false): string | null {
  if (!isPlainObject(gps)) {
    return 'gps must be a JSON object';
  }
  const keyErr = validateAllowedKeys(gps, GPS_ALLOWED_KEYS, 'gps');
  if (keyErr) {
    return keyErr;
  }

  if (
    allowEmpty &&
    (gps.lat === undefined || gps.lat === null) &&
    (gps.lon === undefined || gps.lon === null)
  ) {
    if (
      gps.acc_m !== undefined &&
      gps.acc_m !== null &&
      (typeof gps.acc_m !== 'number' || !Number.isFinite(gps.acc_m) || gps.acc_m < 0)
    ) {
      return 'gps.acc_m must be a non-negative finite number';
    }
    return null;
  }

  if (typeof gps.lat !== 'number' || !Number.isFinite(gps.lat) || gps.lat < -90 || gps.lat > 90) {
    return 'gps.lat must be a finite number between -90 and 90';
  }
  if (typeof gps.lon !== 'number' || !Number.isFinite(gps.lon) || gps.lon < -180 || gps.lon > 180) {
    return 'gps.lon must be a finite number between -180 and 180';
  }
  if (
    gps.acc_m !== undefined &&
    gps.acc_m !== null &&
    (typeof gps.acc_m !== 'number' || !Number.isFinite(gps.acc_m) || gps.acc_m < 0)
  ) {
    return 'gps.acc_m must be a non-negative finite number';
  }
  return null;
}

function validateOptionalFiniteNumber(
  value: any,
  fieldName: string,
  nonNegative: boolean = false
): string | null {
  if (value !== undefined && value !== null) {
    if (typeof value !== 'number' || !Number.isFinite(value)) {
      return `${fieldName} must be a finite number`;
    }
    if (nonNegative && value < 0) {
      return `${fieldName} must be a non-negative finite number`;
    }
  }
  return null;
}

function validateOptionalBoundedString(
  value: any,
  fieldName: string,
  maxLength: number
): string | null {
  if (value === undefined || value === null) {
    return null;
  }
  if (typeof value !== 'string' || value.length > maxLength || CONTROL_CHAR_REGEX.test(value)) {
    return `${fieldName} must be a string of at most ${maxLength} non-control characters`;
  }
  return null;
}

function validateUplinkEcho(entry: any): string | null {
  if (!isPlainObject(entry)) {
    return 'uplink.echoes entries must be JSON objects';
  }
  const keyErr = validateAllowedKeys(entry, UPLINK_ECHO_ALLOWED_KEYS, 'uplink.echoes[]');
  if (keyErr) {
    return keyErr;
  }
  for (const hopKey of ['first_hop', 'last_hop'] as const) {
    const hopVal = entry[hopKey];
    if (
      typeof hopVal !== 'string' ||
      hopVal.length < 2 ||
      hopVal.length > 8 ||
      hopVal.length % 2 !== 0 ||
      !HEX_STRING_REGEX.test(hopVal)
    ) {
      return `uplink.echoes[].${hopKey} must be a 2-8 char even-length hex string`;
    }
  }
  if (
    typeof entry.hops !== 'number' ||
    !Number.isInteger(entry.hops) ||
    entry.hops < 1 ||
    entry.hops > 63
  ) {
    return 'uplink.echoes[].hops must be an integer between 1 and 63';
  }
  for (const sigKey of ['snr', 'rssi'] as const) {
    const sigErr = validateOptionalFiniteNumber(entry[sigKey], `uplink.echoes[].${sigKey}`);
    if (sigErr) {
      return sigErr;
    }
  }
  return null;
}

/**
 * Validate strict per-subtopic JSON schema for `meshcore/client/*` payloads so
 * malformed or unexpected fields are dropped before reaching subscribers.
 */
export function validateClientPayload(
  subtopic: string,
  payload: Buffer | string,
  expectedPubkey: string,
  maxRawPacketBytes: number = 255,
  preParsedJson?: any,
  maxClientPayloadBytes: number = MAX_CLIENT_PAYLOAD_BYTES
): ClientPayloadValidationResult {
  const byteLength = Buffer.isBuffer(payload)
    ? payload.length
    : Buffer.byteLength(payload, 'utf-8');
  if (byteLength > maxClientPayloadBytes) {
    return {
      valid: false,
      error: `Client payload exceeds maximum allowed size of ${maxClientPayloadBytes} bytes`,
    };
  }

  let msg: any = preParsedJson;
  if (msg === undefined) {
    try {
      const payloadStr = Buffer.isBuffer(payload) ? payload.toString('utf-8') : payload;
      msg = JSON.parse(payloadStr);
    } catch {
      return { valid: false, error: 'Invalid JSON payload' };
    }
  }

  if (!isPlainObject(msg)) {
    return { valid: false, error: 'Client payload must be a JSON object' };
  }

  const allowedKeysBySubtopic: Record<string, ReadonlySet<string>> = {
    packets: PACKETS_ALLOWED_KEYS,
    rf: RF_ALLOWED_KEYS,
    regions: REGIONS_ALLOWED_KEYS,
    names: NAMES_ALLOWED_KEYS,
    uplink: UPLINK_ALLOWED_KEYS,
  };
  const allowedKeys = allowedKeysBySubtopic[subtopic];
  if (!allowedKeys) {
    return { valid: false, error: `Unsupported client subtopic: ${subtopic}` };
  }

  const keyErr = validateAllowedKeys(msg, allowedKeys, subtopic);
  if (keyErr) {
    return { valid: false, error: keyErr };
  }

  if (Object.prototype.hasOwnProperty.call(msg, 'origin_id') && msg.origin_id !== undefined) {
    if (typeof msg.origin_id !== 'string' || msg.origin_id.trim().length === 0) {
      return { valid: false, error: 'origin_id must be a non-empty string when present' };
    }
    if (msg.origin_id.trim().toLowerCase() !== expectedPubkey.toLowerCase()) {
      return { valid: false, error: 'origin_id must match authenticated public key' };
    }
  }

  const originErr = validateOptionalBoundedString(msg.origin, 'origin', 64);
  if (originErr) {
    return { valid: false, error: originErr };
  }

  if (msg.timestamp !== undefined && msg.timestamp !== null) {
    if (typeof msg.timestamp === 'number') {
      if (!Number.isFinite(msg.timestamp) || msg.timestamp < 0) {
        return { valid: false, error: 'timestamp number must be non-negative and finite' };
      }
    } else if (
      typeof msg.timestamp !== 'string' ||
      msg.timestamp.trim().length === 0 ||
      msg.timestamp.length > 64 ||
      CONTROL_CHAR_REGEX.test(msg.timestamp)
    ) {
      return { valid: false, error: 'timestamp must be a valid timestamp string or finite number' };
    }
  }

  switch (subtopic) {
    case 'packets': {
      if (msg.type !== undefined && msg.type !== null && msg.type !== 'PACKET') {
        return { valid: false, error: 'packets payload type must be "PACKET"' };
      }
      if (
        typeof msg.raw !== 'string' ||
        msg.raw.length < 4 ||
        msg.raw.length % 2 !== 0 ||
        !HEX_STRING_REGEX.test(msg.raw)
      ) {
        return { valid: false, error: 'packets payload requires valid even-length hex raw field' };
      }
      if (msg.raw.length / 2 > maxRawPacketBytes) {
        return {
          valid: false,
          error: `packets raw payload exceeds ${maxRawPacketBytes} bytes`,
        };
      }
      const gpsErr = validateGpsObject(msg.gps, false);
      if (gpsErr) {
        return { valid: false, error: gpsErr };
      }
      for (const dirKey of ['direction', 'Direction'] as const) {
        if (msg[dirKey] !== undefined) {
          if (
            typeof msg[dirKey] !== 'string' ||
            (msg[dirKey].toLowerCase() !== 'rx' && msg[dirKey].toLowerCase() !== 'tx')
          ) {
            return { valid: false, error: `${dirKey} must be "rx" or "tx"` };
          }
        }
      }
      for (const numKey of ['SNR', 'snr', 'RSSI', 'rssi'] as const) {
        const numErr = validateOptionalFiniteNumber(msg[numKey], numKey);
        if (numErr) {
          return { valid: false, error: numErr };
        }
      }
      break;
    }

    case 'rf': {
      if (msg.type !== undefined && msg.type !== null && msg.type !== 'RF_SAMPLE') {
        return { valid: false, error: 'rf payload type must be "RF_SAMPLE"' };
      }
      const gpsErr = validateGpsObject(msg.gps, false);
      if (gpsErr) {
        return { valid: false, error: gpsErr };
      }
      if (
        typeof msg.uptime_secs !== 'number' ||
        !Number.isFinite(msg.uptime_secs) ||
        msg.uptime_secs < 0
      ) {
        return { valid: false, error: 'rf payload requires non-negative finite uptime_secs' };
      }
      if (msg.stationary !== undefined && msg.stationary !== null && typeof msg.stationary !== 'boolean') {
        return { valid: false, error: 'rf stationary must be a boolean' };
      }
      for (const field of RF_SIGNED_NUMBER_FIELDS) {
        const err = validateOptionalFiniteNumber(msg[field], field, false);
        if (err) return { valid: false, error: err };
      }
      for (const field of RF_NON_NEGATIVE_NUMBER_FIELDS) {
        const err = validateOptionalFiniteNumber(msg[field], field, true);
        if (err) return { valid: false, error: err };
      }
      break;
    }

    case 'regions': {
      if (msg.type !== undefined && msg.type !== null && msg.type !== 'REGIONS') {
        return { valid: false, error: 'regions payload type must be "REGIONS"' };
      }
      if (typeof msg.target !== 'string' || !isValidClientPubkey(msg.target.trim())) {
        return { valid: false, error: 'regions payload requires 64-hex target pubkey' };
      }
      if (!Array.isArray(msg.regions) || msg.regions.length > 64) {
        return { valid: false, error: 'regions payload requires regions array (max 64 entries)' };
      }
      for (const entry of msg.regions) {
        if (typeof entry !== 'string') {
          return { valid: false, error: 'regions entries must be strings of at most 64 chars' };
        }
        const cleaned = entry.replace(/\0+$/, '');
        if (cleaned.length > 64 || CONTROL_CHAR_REGEX.test(cleaned)) {
          return { valid: false, error: 'regions entries must be non-control strings of at most 64 chars' };
        }
      }
      if (msg.truncated !== undefined && msg.truncated !== null && typeof msg.truncated !== 'boolean') {
        return { valid: false, error: 'regions truncated must be a boolean' };
      }
      const clockErr = validateOptionalFiniteNumber(msg.repeater_clock, 'repeater_clock', true);
      if (clockErr) {
        return { valid: false, error: clockErr };
      }
      if (msg.gps !== undefined && msg.gps !== null) {
        const gpsErr = validateGpsObject(msg.gps, true);
        if (gpsErr) {
          return { valid: false, error: gpsErr };
        }
      }
      break;
    }

    case 'names': {
      if (msg.type !== undefined && msg.type !== null && msg.type !== 'NODE_NAME') {
        return { valid: false, error: 'names payload type must be "NODE_NAME"' };
      }
      if (typeof msg.target !== 'string' || !isValidClientPubkey(msg.target.trim())) {
        return { valid: false, error: 'names payload requires 64-hex target pubkey' };
      }
      if (typeof msg.name !== 'string') {
        return { valid: false, error: 'names payload requires string name' };
      }
      const cleaned = msg.name.replace(/\0+$/, '').trim();
      if (
        cleaned.length === 0 ||
        Array.from(cleaned).length > 31 ||
        CONTROL_CHAR_REGEX.test(cleaned)
      ) {
        return {
          valid: false,
          error: 'names payload name must be 1-31 non-control characters',
        };
      }
      const clockErr = validateOptionalFiniteNumber(msg.repeater_clock, 'repeater_clock', true);
      if (clockErr) {
        return { valid: false, error: clockErr };
      }
      if (msg.gps !== undefined && msg.gps !== null) {
        const gpsErr = validateGpsObject(msg.gps, true);
        if (gpsErr) {
          return { valid: false, error: gpsErr };
        }
      }
      break;
    }

    case 'uplink': {
      if (msg.type !== undefined && msg.type !== null && msg.type !== 'UPLINK_PING') {
        return { valid: false, error: 'uplink payload type must be "UPLINK_PING"' };
      }
      if (
        typeof msg.tag !== 'string' ||
        msg.tag.trim().length === 0 ||
        msg.tag.length > 128 ||
        CONTROL_CHAR_REGEX.test(msg.tag)
      ) {
        return { valid: false, error: 'uplink payload requires non-empty non-control tag (max 128 chars)' };
      }
      if (
        typeof msg.channel !== 'string' ||
        msg.channel.trim().length === 0 ||
        msg.channel.length > 64 ||
        CONTROL_CHAR_REGEX.test(msg.channel)
      ) {
        return { valid: false, error: 'uplink payload requires non-empty non-control channel (max 64 chars)' };
      }
      const scopeErr = validateOptionalBoundedString(msg.scope, 'scope', 64);
      if (scopeErr) {
        return { valid: false, error: scopeErr };
      }
      if (msg.pkt_hash !== undefined && msg.pkt_hash !== null) {
        if (
          typeof msg.pkt_hash !== 'string' ||
          msg.pkt_hash.length < 2 ||
          msg.pkt_hash.length > 64 ||
          msg.pkt_hash.length % 2 !== 0 ||
          !HEX_STRING_REGEX.test(msg.pkt_hash)
        ) {
          return { valid: false, error: 'uplink pkt_hash must be a 2-64 char even-length hex string' };
        }
      }
      if (msg.echoes !== undefined && msg.echoes !== null) {
        if (!Array.isArray(msg.echoes) || msg.echoes.length > MAX_CLIENT_ECHOES) {
          return { valid: false, error: `uplink echoes must be an array of at most ${MAX_CLIENT_ECHOES} entries` };
        }
        for (const echo of msg.echoes) {
          const echoErr = validateUplinkEcho(echo);
          if (echoErr) {
            return { valid: false, error: echoErr };
          }
        }
      }
      if (msg.gps !== undefined && msg.gps !== null) {
        const gpsErr = validateGpsObject(msg.gps, true);
        if (gpsErr) {
          return { valid: false, error: gpsErr };
        }
      }
      break;
    }

    default:
      return { valid: false, error: `Unsupported client subtopic: ${subtopic}` };
  }

  return { valid: true, parsedMessage: msg };
}

/**
 * Burst-tolerant, memory-bounded dual token-bucket rate limiter for mobile
 * `meshcore/client/*` publishers (per companion pubkey + per client IP).
 * Excess packets are soft-dropped without triggering a 4-hour mute or
 * disconnecting the client.
 */
export class ClientRateLimiter {
  private readonly pubkeyBuckets = new Map<string, TokenBucketEntry>();
  private readonly ipBuckets = new Map<string, TokenBucketEntry>();
  private readonly burst: number;
  private readonly refillPerSec: number;
  private readonly ipBurst: number;
  private readonly ipRefillPerSec: number;
  private readonly maxEntries: number;
  private readonly idleEvictMs: number;
  private cleanupInterval?: NodeJS.Timeout;
  private totalDropped = 0;
  private saturatedDrops = 0;

  constructor(
    burst: number = 150,
    refillPerSec: number = 5,
    maxEntries: number = 10_000,
    cleanupIntervalMs: number = 300_000,
    idleEvictMs: number = 600_000
  ) {
    this.burst = Math.max(1, burst);
    this.refillPerSec = Math.max(0.1, refillPerSec);
    this.ipBurst = this.burst * 3;
    this.ipRefillPerSec = this.refillPerSec * 3;
    this.maxEntries = Math.max(1, maxEntries);
    this.idleEvictMs = Math.max(1000, idleEvictMs);

    if (cleanupIntervalMs > 0) {
      this.cleanupInterval = setInterval(() => {
        this.cleanupExpired();
      }, cleanupIntervalMs);
      if (this.cleanupInterval.unref) {
        this.cleanupInterval.unref();
      }
    }
  }

  private computeTokens(
    entry: TokenBucketEntry,
    capacity: number,
    refillPerSec: number,
    now: number
  ): number {
    const elapsedSec = Math.max(0, (now - entry.lastRefill) / 1000);
    return elapsedSec > 0
      ? Math.min(capacity, entry.tokens + elapsedSec * refillPerSec)
      : entry.tokens;
  }

  private pruneIdleOrFull(
    map: Map<string, TokenBucketEntry>,
    capacity: number,
    refillPerSec: number,
    now: number
  ): void {
    for (const [key, entry] of map.entries()) {
      if (
        now - entry.lastSeen >= this.idleEvictMs ||
        this.computeTokens(entry, capacity, refillPerSec, now) >= capacity
      ) {
        map.delete(key);
      }
    }
  }

  private getOrCreateBucket(
    map: Map<string, TokenBucketEntry>,
    key: string,
    capacity: number,
    refillPerSec: number,
    now: number
  ): TokenBucketEntry | null {
    let entry = map.get(key);
    if (!entry) {
      if (map.size >= this.maxEntries) {
        this.pruneIdleOrFull(map, capacity, refillPerSec, now);
        if (map.size >= this.maxEntries) {
          // Fail closed: never evict actively depleted buckets to make room for new keys
          this.saturatedDrops++;
          return null;
        }
      }
      entry = { tokens: capacity, lastRefill: now, lastSeen: now };
      map.set(key, entry);
      return entry;
    }

    entry.tokens = this.computeTokens(entry, capacity, refillPerSec, now);
    entry.lastRefill = now;
    entry.lastSeen = now;
    // Refresh insertion order
    map.delete(key);
    map.set(key, entry);
    return entry;
  }

  /**
   * Attempt to consume 1 token for the given pubkey and optional client IP.
   * Checks IP bucket first so a single IP cannot pollute pubkeyBuckets, and
   * fails closed on saturation instead of evicting depleted buckets.
   * Returns true if allowed, false if rate-limited (soft-drop).
   */
  public consume(pubkey: string, ip?: string, now: number = Date.now()): boolean {
    const normalizedIp = ip && ip.trim().length > 0 ? ip.trim() : undefined;
    const ipBucket = normalizedIp
      ? this.getOrCreateBucket(
          this.ipBuckets,
          normalizedIp,
          this.ipBurst,
          this.ipRefillPerSec,
          now
        )
      : undefined;

    if (normalizedIp && (!ipBucket || ipBucket.tokens < 1)) {
      this.totalDropped++;
      return false;
    }

    const normalizedKey = pubkey.toLowerCase();
    const pubkeyBucket = this.getOrCreateBucket(
      this.pubkeyBuckets,
      normalizedKey,
      this.burst,
      this.refillPerSec,
      now
    );

    if (!pubkeyBucket || pubkeyBucket.tokens < 1) {
      this.totalDropped++;
      return false;
    }

    pubkeyBucket.tokens -= 1;
    if (ipBucket) {
      ipBucket.tokens -= 1;
    }
    return true;
  }

  public cleanupExpired(now: number = Date.now()): void {
    this.pruneIdleOrFull(this.pubkeyBuckets, this.burst, this.refillPerSec, now);
    this.pruneIdleOrFull(this.ipBuckets, this.ipBurst, this.ipRefillPerSec, now);
  }

  public getStats(): ClientRateLimiterStats {
    return {
      trackedPubkeys: this.pubkeyBuckets.size,
      trackedIPs: this.ipBuckets.size,
      totalDropped: this.totalDropped,
      saturatedDrops: this.saturatedDrops,
      burst: this.burst,
      refillPerSec: this.refillPerSec,
    };
  }

  public destroy(): void {
    if (this.cleanupInterval) {
      clearInterval(this.cleanupInterval);
      this.cleanupInterval = undefined;
    }
    this.pubkeyBuckets.clear();
    this.ipBuckets.clear();
    this.totalDropped = 0;
    this.saturatedDrops = 0;
  }
}
