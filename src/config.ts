import { config as dotenvConfig } from 'dotenv';
import { AbuseConfig } from './abuse-detector.js';
import { ClientTopicConfig, parseAllowedClientPubkeys } from './client-topic.js';
import { parseAllowedRegions } from './region-filter.js';
import { IataLimiterConfig } from './region-limiter.js';
import { BrokerFileConfig, getActiveConfigFile } from './config-file.js';

// Load environment variables
dotenvConfig();

// Validate required environment variables (only enforced when no JSON config file is loaded)
function validateRequiredEnvVars(vars: string[]): void {
  for (const envVar of vars) {
    if (process.env[envVar] === undefined) {
      console.error(`FATAL: Missing required environment variable: ${envVar}`);
      console.error(`Please check your .env file and ensure all variables from .env.example are set.`);
      process.exit(1);
    }
  }
}

export type LogLevel = 'debug' | 'info' | 'warn' | 'error';

function parsePositiveIntEnv(name: string, defaultValue: number): number {
  const raw = process.env[name];
  if (raw === undefined || raw.trim() === '') return defaultValue;
  const parsed = parseInt(raw, 10);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : defaultValue;
}

function parseNonNegativeIntEnv(name: string, defaultValue: number): number {
  const raw = process.env[name];
  if (raw === undefined || raw.trim() === '') return defaultValue;
  const parsed = parseInt(raw, 10);
  return Number.isFinite(parsed) && parsed >= 0 ? parsed : defaultValue;
}

function parsePositiveFloatEnv(name: string, defaultValue: number): number {
  const raw = process.env[name];
  if (raw === undefined || raw.trim() === '') return defaultValue;
  const parsed = parseFloat(raw);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : defaultValue;
}

function resolveInt(
  fileVal: number | undefined,
  envName: string,
  defaultValue: number,
  options?: { allowZero?: boolean }
): number {
  if (fileVal !== undefined) {
    const parsed = typeof fileVal === 'number' ? Math.trunc(fileVal) : parseInt(String(fileVal), 10);
    if (Number.isFinite(parsed) && (options?.allowZero ? parsed >= 0 : parsed > 0)) {
      return parsed;
    }
  }
  return options?.allowZero ? parseNonNegativeIntEnv(envName, defaultValue) : parsePositiveIntEnv(envName, defaultValue);
}

function resolveFloat(fileVal: number | undefined, envName: string, defaultValue: number): number {
  if (fileVal !== undefined) {
    const parsed = typeof fileVal === 'number' ? fileVal : parseFloat(String(fileVal));
    if (Number.isFinite(parsed) && parsed > 0) {
      return parsed;
    }
  }
  return parsePositiveFloatEnv(envName, defaultValue);
}

function resolveBool(fileVal: boolean | undefined, envName: string, defaultValue: boolean): boolean {
  if (typeof fileVal === 'boolean') return fileVal;
  const raw = process.env[envName];
  if (raw === undefined || raw.trim() === '') return defaultValue;
  return raw === 'true';
}

function resolveString(fileVal: string | undefined, envName: string, defaultValue: string): string {
  if (typeof fileVal === 'string') return fileVal.trim();
  const raw = process.env[envName];
  if (raw === undefined) return defaultValue;
  return raw.trim();
}

function getFileConfig(): BrokerFileConfig | null {
  return getActiveConfigFile()?.config ?? null;
}

// Validate and load MQTT configuration
export function loadMqttConfig() {
  const fileConfig = getFileConfig();
  if (!fileConfig) {
    validateRequiredEnvVars(['MQTT_WS_PORT', 'MQTT_HOST']);
  }

  const rawLogLevel = resolveString(fileConfig?.logLevel, 'LOG_LEVEL', 'info').toLowerCase();
  const logLevel: LogLevel =
    rawLogLevel === 'debug' || rawLogLevel === 'info' || rawLogLevel === 'warn' || rawLogLevel === 'error'
      ? rawLogLevel
      : 'info';

  const allowedRegionsRaw =
    fileConfig?.allowedRegions !== undefined
      ? fileConfig.allowedRegions === null
        ? undefined
        : Array.isArray(fileConfig.allowedRegions)
          ? fileConfig.allowedRegions.join(',')
          : String(fileConfig.allowedRegions)
      : process.env.ALLOWED_REGIONS;

  return {
    wsPort: resolveInt(fileConfig?.mqtt?.wsPort, 'MQTT_WS_PORT', 8883),
    tcpPort: resolveInt(fileConfig?.mqtt?.tcpPort, 'MQTT_TCP_PORT', 1883),
    enableTcp: resolveBool(fileConfig?.mqtt?.enableTcp, 'ENABLE_TCP_MQTT', false),
    host: resolveString(fileConfig?.mqtt?.host, 'MQTT_HOST', '0.0.0.0') || '0.0.0.0',
    // Optional: when empty/unset, JWT audience validation is skipped (michaelhart/meshcore-mqtt-broker#2, EU-Meshcore-Analyzer)
    expectedAudience: resolveString(fileConfig?.auth?.expectedAudience, 'AUTH_EXPECTED_AUDIENCE', ''),
    // Optional: when null, all valid IATA regions (and "test") are permitted (PR #3/#7, EU-Meshcore-Analyzer)
    allowedRegions: parseAllowedRegions(allowedRegionsRaw),
    httpRedirectUrl: resolveString(fileConfig?.mqtt?.httpRedirectUrl, 'HTTP_REDIRECT_URL', ''),
    maxPacketBytes: resolveInt(fileConfig?.mqtt?.maxPacketBytes, 'MQTT_MAX_PACKET_BYTES', 65536),
    sysIntervalMs: resolveInt(fileConfig?.mqtt?.sysIntervalMs, 'MQTT_SYS_INTERVAL_MS', 10000),
    logLevel,
  };
}

// Validate and load subscriber configuration
export function loadSubscriberConfig() {
  const fileConfig = getFileConfig();
  if (!fileConfig) {
    validateRequiredEnvVars(['SUBSCRIBER_MAX_CONNECTIONS_DEFAULT']);
  }

  const fileDefault =
    fileConfig?.subscribers && !Array.isArray(fileConfig.subscribers)
      ? fileConfig.subscribers.defaultMaxConnections
      : undefined;

  return {
    defaultMaxConnections: resolveInt(fileDefault, 'SUBSCRIBER_MAX_CONNECTIONS_DEFAULT', 2),
  };
}

export type SubscriberRoleNumber = 1 | 2 | 3 | 4 | 5;

export interface LoadedSubscriberAccount {
  username: string;
  password: string;
  role: SubscriberRoleNumber;
  maxConnections: number;
}

function parseSubscriberRole(rawRole: number | string | undefined): SubscriberRoleNumber {
  if (typeof rawRole === 'number') {
    if (rawRole === 1 || rawRole === 2 || rawRole === 3 || rawRole === 4 || rawRole === 5) {
      return rawRole;
    }
    return 3;
  }
  if (typeof rawRole === 'string') {
    const clean = rawRole.trim().toLowerCase();
    if (clean === '1' || clean === 'admin') return 1;
    if (clean === '2' || clean === 'full_access' || clean === 'full') return 2;
    if (clean === '3' || clean === 'limited') return 3;
    if (clean === '4' || clean === 'peer') return 4;
    if (clean === '5' || clean === 'client_publisher' || clean === 'client') return 5;
  }
  return 3;
}

function parseSubscriberMaxConns(
  rawMax: number | string | undefined,
  role: SubscriberRoleNumber,
  defaultMaxConnections: number,
  clientMaxConnectionsDefault: number
): number {
  const fallback = role === 5 ? clientMaxConnectionsDefault : defaultMaxConnections;
  if (typeof rawMax === 'number') {
    const parsed = Math.trunc(rawMax);
    return Number.isFinite(parsed) && parsed > 0 ? parsed : fallback;
  }
  if (typeof rawMax === 'string') {
    const trimmed = rawMax.trim();
    if (trimmed.length > 0 && trimmed.toUpperCase() !== 'D') {
      const parsed = parseInt(trimmed, 10);
      if (!isNaN(parsed) && parsed > 0) {
        return parsed;
      }
    }
  }
  return fallback;
}

// Load subscriber/peer/client_publisher accounts from JSON config file or sequential SUBSCRIBER_N env vars
export function loadSubscriberAccounts(
  defaultMaxConnections: number,
  clientMaxConnectionsDefault: number
): LoadedSubscriberAccount[] {
  const fileConfig = getFileConfig();
  const fileAccounts = Array.isArray(fileConfig?.subscribers)
    ? fileConfig.subscribers
    : fileConfig?.subscribers?.accounts;

  const accounts: LoadedSubscriberAccount[] = [];

  if (fileAccounts !== undefined) {
    if (!Array.isArray(fileAccounts)) {
      console.warn('[CONFIG] Invalid subscribers.accounts in config file (expected array)');
      return accounts;
    }

    for (let i = 0; i < fileAccounts.length; i++) {
      const entry = fileAccounts[i];
      const username = typeof entry?.username === 'string' ? entry.username.trim() : '';
      const password = typeof entry?.password === 'string' ? entry.password : '';
      if (!username || !password) {
        console.warn(`[CONFIG] Invalid subscriber entry at subscribers[${i}] in config file (value redacted)`);
        continue;
      }
      const role = parseSubscriberRole(entry.role);
      const maxConnections = parseSubscriberMaxConns(
        entry.maxConnections,
        role,
        defaultMaxConnections,
        clientMaxConnectionsDefault
      );
      accounts.push({ username, password, role, maxConnections });
    }
    return accounts;
  }

  let subscriberIndex = 1;
  while (true) {
    const subscriberEnvVar = process.env[`SUBSCRIBER_${subscriberIndex}`];
    if (!subscriberEnvVar) {
      break;
    }

    const parts = subscriberEnvVar.split(':').map((s) => s.trim());
    const username = parts[0];
    const password = parts[1];
    const roleStr = parts[2];
    const maxConnStr = parts[3];

    if (username && password) {
      const role = parseSubscriberRole(roleStr);
      const maxConnections = parseSubscriberMaxConns(
        maxConnStr,
        role,
        defaultMaxConnections,
        clientMaxConnectionsDefault
      );
      accounts.push({ username, password, role, maxConnections });
    } else {
      console.warn(`[CONFIG] Invalid format for SUBSCRIBER_${subscriberIndex} (value redacted)`);
    }

    subscriberIndex++;
  }

  return accounts;
}

// Validate and load abuse detection configuration
export function loadAbuseConfig(): AbuseConfig {
  const fileConfig = getFileConfig();
  if (!fileConfig) {
    validateRequiredEnvVars([
      'ABUSE_DUPLICATE_WINDOW_SIZE',
      'ABUSE_DUPLICATE_WINDOW_MS',
      'ABUSE_DUPLICATE_THRESHOLD',
      'ABUSE_BUCKET_CAPACITY',
      'ABUSE_BUCKET_REFILL_RATE',
      'ABUSE_MAX_PACKET_SIZE',
      'ABUSE_MAX_TOPICS_PER_DAY',
      'ABUSE_ANOMALY_THRESHOLD',
      'ABUSE_MAX_IATA_CHANGES_24H',
      'ABUSE_TOPIC_HISTORY_SIZE',
      'ABUSE_TOPIC_HISTORY_WINDOW_MS',
      'ABUSE_PERSISTENCE_PATH',
      'ABUSE_PERSISTENCE_INTERVAL_MS',
      'ABUSE_ENFORCEMENT_ENABLED',
    ]);
  }

  const a = fileConfig?.abuse;
  return {
    duplicateWindowSize: resolveInt(a?.duplicateWindowSize, 'ABUSE_DUPLICATE_WINDOW_SIZE', 100),
    duplicateWindowMs: resolveInt(a?.duplicateWindowMs, 'ABUSE_DUPLICATE_WINDOW_MS', 300000),
    duplicateThreshold: resolveInt(a?.duplicateThreshold, 'ABUSE_DUPLICATE_THRESHOLD', 10),
    maxDuplicatesPerPacket: resolveInt(a?.maxDuplicatesPerPacket, 'ABUSE_MAX_DUPLICATES_PER_PACKET', 5),
    duplicateRateThreshold: resolveFloat(a?.duplicateRateThreshold, 'ABUSE_DUPLICATE_RATE_THRESHOLD', 0.3),
    duplicateRateWindowMs: resolveInt(a?.duplicateRateWindowMs, 'ABUSE_DUPLICATE_RATE_WINDOW_MS', 300000),
    bucketCapacity: resolveInt(a?.bucketCapacity, 'ABUSE_BUCKET_CAPACITY', 20),
    bucketRefillRate: resolveFloat(a?.bucketRefillRate, 'ABUSE_BUCKET_REFILL_RATE', 3),
    maxPacketSize: resolveInt(a?.maxPacketSize, 'ABUSE_MAX_PACKET_SIZE', 255),
    maxTopicsPerDay: resolveInt(a?.maxTopicsPerDay, 'ABUSE_MAX_TOPICS_PER_DAY', 3),
    anomalyThreshold: resolveInt(a?.anomalyThreshold, 'ABUSE_ANOMALY_THRESHOLD', 10),
    maxIataChanges24h: resolveInt(a?.maxIataChanges24h, 'ABUSE_MAX_IATA_CHANGES_24H', 3),
    topicHistorySize: resolveInt(a?.topicHistorySize, 'ABUSE_TOPIC_HISTORY_SIZE', 50),
    topicHistoryWindowMs: resolveInt(a?.topicHistoryWindowMs, 'ABUSE_TOPIC_HISTORY_WINDOW_MS', 86400000),
    persistencePath:
      resolveString(a?.persistencePath, 'ABUSE_PERSISTENCE_PATH', '/data/abuse-detection.db') ||
      '/data/abuse-detection.db',
    persistenceIntervalMs: resolveInt(a?.persistenceIntervalMs, 'ABUSE_PERSISTENCE_INTERVAL_MS', 300000),
    // Optional; defaults to 7 days. Clients with no activity within this window are evicted.
    stateRetentionMs: resolveInt(a?.stateRetentionMs, 'ABUSE_STATE_RETENTION_MS', 604800000),
    enforcementEnabled: resolveBool(a?.enforcementEnabled, 'ABUSE_ENFORCEMENT_ENABLED', false),
    // Temporary timeout duration for muted clients (default: 4 hours = 14400000 ms)
    muteDurationMs: resolveInt(a?.muteDurationMs, 'ABUSE_MUTE_DURATION_MS', 14400000, { allowZero: true }),
  };
}

export interface PeerTarget {
  id: string;
  url: string;
  targetAudience?: string;
  username?: string;
  password?: string;
}

export interface PeerConfig {
  peerPrivateKey?: string;
  authorizedPeerKeys?: Set<string>;
  peers: PeerTarget[];
  maxQueueSize: number;
  maxQueueBytes?: number;
  queueTtlMs?: number;
  peerRateLimitPerSec?: number;
  forwardClientTopics?: boolean;
}

// Optional per-IATA concurrent publisher connection limiter (PR #4, EU-Meshcore-Analyzer)
export function loadRegionConfig(): IataLimiterConfig {
  const fileConfig = getFileConfig();
  return {
    enabled: resolveBool(fileConfig?.regionLimiter?.enabled, 'REGION_ENFORCEMENT_ENABLED', false),
    maxClientsPerIata: resolveInt(fileConfig?.regionLimiter?.maxClientsPerIata, 'REGION_MAX_CLIENTS_PER_IATA', 3),
  };
}

export interface ScaleConfig {
  enableScale: boolean;
  redisHost: string;
  redisPort: number;
  redisPassword?: string;
  redisDb: number;
  instanceId: string;
}

// Optional multi-instance Redis clustering configuration (PR #8, EU-Meshcore-Analyzer)
export function loadScaleConfig(): ScaleConfig {
  const fileConfig = getFileConfig();
  const s = fileConfig?.scale;
  const rawInstanceId =
    s?.instanceId !== undefined ? String(s.instanceId).trim() : (process.env.SCALE_INSTANCE_ID || '0').trim();
  const rawRedisPass =
    s?.redisPassword !== undefined ? s.redisPassword : process.env.SCALE_REDIS_PASSWORD;

  return {
    enableScale: resolveBool(s?.enabled, 'ENABLE_SCALE', false),
    redisHost: resolveString(s?.redisHost, 'SCALE_REDIS_HOST', '127.0.0.1') || '127.0.0.1',
    redisPort: resolveInt(s?.redisPort, 'SCALE_REDIS_PORT', 6379),
    redisPassword: rawRedisPass && rawRedisPass.length > 0 ? rawRedisPass : undefined,
    redisDb: resolveInt(s?.redisDb, 'SCALE_REDIS_DB', 0, { allowZero: true }),
    instanceId: rawInstanceId || '0',
  };
}

// Load optional CoreDrive / CoreScope client topic configuration (fail-closed by default)
export function loadClientTopicConfig(): ClientTopicConfig {
  const fileConfig = getFileConfig();
  const ct = fileConfig?.clientTopics;

  const enabled = resolveBool(ct?.enabled, 'ENABLE_CLIENT_TOPICS', false);
  const allowedPubkeysRaw =
    ct?.allowedPubkeys !== undefined
      ? ct.allowedPubkeys === null
        ? undefined
        : Array.isArray(ct.allowedPubkeys)
          ? ct.allowedPubkeys.join(',')
          : String(ct.allowedPubkeys)
      : process.env.CLIENT_ALLOWED_PUBKEYS;
  const allowedPubkeys = parseAllowedClientPubkeys(allowedPubkeysRaw);
  const rateLimitBurst = resolveInt(ct?.rateLimitBurst, 'CLIENT_RATE_LIMIT_BURST', 150);
  const rateLimitPerSec = resolveFloat(ct?.rateLimitPerSec, 'CLIENT_RATE_LIMIT_PER_SEC', 5);
  const maxConnectionsDefault = resolveInt(ct?.maxConnectionsDefault, 'CLIENT_MAX_CONNECTIONS_DEFAULT', 50);
  const maxConnectionsPerIp = resolveInt(ct?.maxConnectionsPerIp, 'CLIENT_MAX_CONNECTIONS_PER_IP', 5);
  const allowLimitedSubscribers = resolveBool(ct?.allowLimitedSubscribers, 'CLIENT_ALLOW_LIMITED_SUBSCRIBERS', false);
  const peerForwardEnabled = resolveBool(ct?.peerForwardEnabled, 'PEER_FORWARD_CLIENT_TOPICS', false);

  if (enabled) {
    console.log(
      `[CONFIG] Client topics (meshcore/client/*) enabled ` +
      `(burst=${rateLimitBurst}, rate=${rateLimitPerSec}/s, maxConn=${maxConnectionsDefault}, ` +
      `maxPerIP=${maxConnectionsPerIp}, allowLimited=${allowLimitedSubscribers}, ` +
      `peerForward=${peerForwardEnabled}` +
      `${allowedPubkeys ? `, allowedPubkeys=${allowedPubkeys.size}` : ''})`
    );
  }

  return {
    enabled,
    allowedPubkeys,
    rateLimitBurst,
    rateLimitPerSec,
    maxConnectionsDefault,
    maxConnectionsPerIp,
    allowLimitedSubscribers,
    peerForwardEnabled,
  };
}

// Parse a single PEER_N config string:
// Supports both pipe-delimited ('|') and colon-delimited (':') formats:
// 1. JWT Interconnect: URL|targetAudience or URL:targetAudience
// 2. Role-4 Credentials: URL|username|password or URL:username:password
export function parsePeerString(peerStr: string, id: string = 'peer_1'): PeerTarget | null {
  const trimmed = peerStr.trim();
  if (!trimmed) return null;

  // Handle pipe-delimited format first: ws(s)://host[:port][/path]|targetAudience OR ws(s)://host[:port][/path]|username|password
  if (trimmed.includes('|')) {
    const pipeParts = trimmed.split('|').map(p => p.trim());
    if (pipeParts.some(p => p.length === 0)) {
      return null;
    }
    const rawUrl = pipeParts[0];
    if (!/^wss?:\/\//i.test(rawUrl)) {
      return null;
    }
    if (pipeParts.length === 2) {
      return { id, url: rawUrl, targetAudience: pipeParts[1] };
    } else if (pipeParts.length >= 3) {
      const username = pipeParts[1];
      const password = pipeParts.slice(2).join('|');
      return { id, url: rawUrl, targetAudience: username, username, password };
    }
    return null;
  }

  let scheme = '';
  let rest = trimmed;
  const schemeMatch = trimmed.match(/^([a-zA-Z]+:\/\/)(.*)$/);
  if (schemeMatch) {
    scheme = schemeMatch[1].toLowerCase();
    rest = schemeMatch[2];
    if (scheme !== 'ws://' && scheme !== 'wss://') {
      return null;
    }
  }

  const parts = rest.split(':').map(p => p.trim());
  if (parts.some(p => p.length === 0)) {
    return null; // Reject strings like '::' or empty segments
  }

  if (scheme) {
    // Has explicit ws:// or wss://
    if (parts.length === 1) {
      return null; // Missing audience or credentials
    } else if (parts.length === 2) {
      // ws://host/path:audience
      return { id, url: `${scheme}${parts[0]}`, targetAudience: parts[1] };
    } else if (parts.length === 3) {
      // Could be:
      // ws://host:port:audience
      // or ws://host/path:username:password
      const isPort = /^\d+$/.test(parts[1]) || /^\d+\//.test(parts[1]);
      if (isPort) {
        return { id, url: `${scheme}${parts[0]}:${parts[1]}`, targetAudience: parts[2] };
      } else {
        return { id, url: `${scheme}${parts[0]}`, targetAudience: parts[1], username: parts[1], password: parts[2] };
      }
    } else if (parts.length >= 4) {
      // ws://host:port:username:password
      const url = `${scheme}${parts[0]}:${parts[1]}`;
      const username = parts[2];
      const password = parts.slice(3).join(':');
      return { id, url, targetAudience: username, username, password };
    }
  } else {
    // No explicit scheme: prepends ws://
    if (parts.length <= 2) {
      return null; // e.g. 'one:colon' or 'nocolons'
    } else if (parts.length === 3) {
      // host:port:audience
      const isPort = /^\d+$/.test(parts[1]) || /^\d+\//.test(parts[1]);
      if (isPort) {
        return { id, url: `ws://${parts[0]}:${parts[1]}`, targetAudience: parts[2] };
      } else {
        return { id, url: `ws://${parts[0]}`, targetAudience: parts[1], username: parts[1], password: parts[2] };
      }
    } else if (parts.length >= 4) {
      // host:port:username:password
      const url = `ws://${parts[0]}:${parts[1]}`;
      const username = parts[2];
      const password = parts.slice(3).join(':');
      return { id, url, targetAudience: username, username, password };
    }
  }

  return null;
}

// Load authorized remote peer public keys (JSON config or comma-separated/indexed env vars)
export function loadAuthorizedPeerKeys(): Set<string> {
  const authorized = new Set<string>();
  const fileConfig = getFileConfig();

  if (fileConfig?.peers?.authorizedKeys !== undefined) {
    const raw = fileConfig.peers.authorizedKeys;
    const list =
      raw === null
        ? []
        : Array.isArray(raw)
          ? raw.map((k) => String(k))
          : String(raw).split(',');
    for (const key of list) {
      const clean = key.trim().toUpperCase();
      if (/^[0-9A-F]{64}$/i.test(clean)) {
        authorized.add(clean);
      }
    }
    return authorized;
  }

  // 1. AUTHORIZED_PEERS=PUBKEY1,PUBKEY2
  if (process.env.AUTHORIZED_PEERS) {
    const keys = process.env.AUTHORIZED_PEERS.split(',')
      .map(k => k.trim().toUpperCase())
      .filter(k => /^[0-9A-F]{64}$/i.test(k));
    for (const key of keys) {
      authorized.add(key);
    }
  }

  // 2. PEER_1_KEY, PEER_2_KEY...
  let i = 1;
  while (true) {
    const key = process.env[`PEER_${i}_KEY`];
    if (!key) break;
    const clean = key.trim().toUpperCase();
    if (/^[0-9A-F]{64}$/i.test(clean)) {
      authorized.add(clean);
    }
    i++;
  }

  return authorized;
}

// Load peer configuration
export function loadPeerConfig(): PeerConfig {
  const fileConfig = getFileConfig();
  const p = fileConfig?.peers;
  const peers: PeerTarget[] = [];

  if (p?.targets !== undefined) {
    if (Array.isArray(p.targets)) {
      for (let idx = 0; idx < p.targets.length; idx++) {
        const entry = p.targets[idx];
        const fallbackId = `peer_${idx + 1}`;
        let peer: PeerTarget | null = null;

        if (typeof entry === 'string') {
          peer = parsePeerString(entry, fallbackId);
        } else if (entry && typeof entry === 'object') {
          const url = typeof entry.url === 'string' ? entry.url.trim() : '';
          if (/^wss?:\/\//i.test(url)) {
            const id = typeof entry.id === 'string' && entry.id.trim() ? entry.id.trim() : fallbackId;
            const username = typeof entry.username === 'string' && entry.username.trim() ? entry.username.trim() : undefined;
            const password = typeof entry.password === 'string' && entry.password.length > 0 ? entry.password : undefined;
            const targetAudience =
              typeof entry.targetAudience === 'string' && entry.targetAudience.trim()
                ? entry.targetAudience.trim()
                : username;
            if (targetAudience || (username && password)) {
              peer = { id, url, targetAudience, username, password };
            }
          }
        }

        if (peer) {
          peers.push(peer);
          console.log(`[CONFIG] Loaded outbound peer: ${peer.id} -> ${peer.url} (audience: ${peer.targetAudience || 'username-auth'})`);
        } else {
          console.warn(`[CONFIG] Invalid peer entry at peers.targets[${idx}] in config file (value redacted)`);
        }
      }
    }
  } else {
    let peerIndex = 1;
    while (true) {
      const peerEnvVar = process.env[`PEER_${peerIndex}`];
      if (!peerEnvVar) {
        break;
      }

      const peer = parsePeerString(peerEnvVar, `peer_${peerIndex}`);
      if (peer) {
        peers.push(peer);
        console.log(`[CONFIG] Loaded outbound peer: ${peer.id} -> ${peer.url} (audience: ${peer.targetAudience || 'username-auth'})`);
      } else {
        console.warn(
          `[CONFIG] Invalid format for PEER_${peerIndex} (value redacted). Expected URL|targetAudience or URL|username|password`
        );
      }

      peerIndex++;
    }
  }

  const authorizedPeerKeys = loadAuthorizedPeerKeys();
  if (authorizedPeerKeys.size > 0) {
    console.log(`[CONFIG] Loaded ${authorizedPeerKeys.size} authorized peer public key(s)`);
  }

  const maxQueueSize = resolveInt(p?.maxQueueSize, 'PEER_QUEUE_MAX_SIZE', 5000);
  const maxQueueBytes = resolveInt(p?.maxQueueBytes, 'PEER_QUEUE_MAX_BYTES', 8388608);
  const queueTtlMs = resolveInt(p?.queueTtlMs, 'PEER_QUEUE_TTL_MS', 600000);
  const peerRateLimitPerSec = resolveInt(p?.rateLimitPerSec, 'PEER_RATE_LIMIT_PER_SEC', 500);
  const privateKeyRaw = resolveString(p?.privateKey, 'PEER_PRIVATE_KEY', '');

  return {
    peerPrivateKey: privateKeyRaw || undefined,
    authorizedPeerKeys,
    peers,
    maxQueueSize,
    maxQueueBytes,
    queueTtlMs,
    peerRateLimitPerSec,
    forwardClientTopics: resolveBool(fileConfig?.clientTopics?.peerForwardEnabled, 'PEER_FORWARD_CLIENT_TOPICS', false),
  };
}
