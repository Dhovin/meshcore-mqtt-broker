import Aedes from 'aedes';
import { createServer } from 'http';
import { createServer as createTcpServer } from 'net';
import { WebSocketServer } from 'ws';
import { Duplex } from 'stream';
import { readFileSync } from 'fs';
import { dirname } from 'path';
import { createHash } from 'crypto';
import { verifyAuthToken, decodeAuthTokenPayload } from '@michaelhart/meshcore-decoder';
import { getAirportInfo } from 'airport-utils';
import { RateLimiter } from './rate-limiter.js';
import { getClientIP } from './ip-utils.js';
import { AbuseDetector } from './abuse-detector.js';
import { loadMqttConfig, loadAbuseConfig, loadSubscriberConfig, loadPeerConfig, loadClientTopicConfig } from './config.js';
import { timingSafeCompare } from './crypto-utils.js';
import { MqttStreamValidator } from './mqtt-packet-validator.js';
import { SysMetricsCollector, SubscriberAccountMeta } from './sys-metrics.js';
import { PeerBridgeManager, validatePeerPacket } from './peer-bridge.js';
import { loadOrCreatePeerIdentity, PeerKeyPair } from './peer-crypto.js';
import {
  ClientRateLimiter,
  isClientTopic,
  isValidClientPubkey,
  validateClientTopic,
  validateClientPayload,
} from './client-topic.js';
import { ObserverRegionBlocklist, isRegionAllowed } from './region-filter.js';

// Read broker version from package.json
let brokerVersion = '1.1.1';
try {
  const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf-8'));
  if (pkg.version) brokerVersion = pkg.version;
} catch {
  // Fallback to 1.1.1 if package.json cannot be read
}

// Load and validate configuration
const mqttConfig = loadMqttConfig();
const abuseConfig = loadAbuseConfig();
const subscriberConfig = loadSubscriberConfig();
const peerConfig = loadPeerConfig();
const clientTopicConfig = loadClientTopicConfig();
const isDebug = mqttConfig.logLevel === 'debug';

const WS_PORT = mqttConfig.wsPort;
const TCP_PORT = mqttConfig.tcpPort;
const ENABLE_TCP = mqttConfig.enableTcp;
const HOST = mqttConfig.host;
const EXPECTED_AUDIENCE = mqttConfig.expectedAudience;
const HTTP_REDIRECT_URL = mqttConfig.httpRedirectUrl;
const ALLOWED_REGIONS = mqttConfig.allowedRegions;
const LWT_GRACE_MS = mqttConfig.lwtGraceMs;

// Always initialize the broker's Ed25519 peer identity on startup (persisted in /data/peer-identity.json)
// so its public key is immediately visible in the startup banner and $SYS telemetry.
let peerIdentity: PeerKeyPair | undefined;
let peerBridgeManager: PeerBridgeManager | undefined;

try {
  const dataDir = dirname(abuseConfig.persistencePath);
  peerIdentity = await loadOrCreatePeerIdentity(peerConfig.peerPrivateKey, dataDir);
  console.log(`[PEER] Broker peer identity initialized - Public Key: ${peerIdentity.publicKeyHex}`);
} catch (err: any) {
  console.error(`[PEER] Failed to initialize peer identity: ${err?.message || err}`);
}

if (peerConfig.peers.length > 0) {
  peerBridgeManager = new PeerBridgeManager(
    {
      ...peerConfig,
      forwardClientTopics: clientTopicConfig.enabled && clientTopicConfig.peerForwardEnabled,
    },
    peerIdentity,
    isDebug
  );
}

// Helper function to validate IATA airport codes
function isValidIATACode(code: string): boolean {
  try {
    getAirportInfo(code);
    return true;
  } catch {
    return false;
  }
}

// Allowed publisher subtopics
const ALLOWED_PUBLISHER_SUBTOPICS = new Set([
  'packets',
  'status',
  'neighbors',
  'raw',
  'serial/responses',
]);

// Client types
enum ClientType {
  SUBSCRIBER = 'subscriber',
  PUBLISHER = 'publisher',
  PEER = 'peer',
  CLIENT_PUBLISHER = 'client_publisher',
}

// Subscriber roles
enum SubscriberRole {
  ADMIN = 1,            // Full access + can delete retained messages
  FULL_ACCESS = 2,      // Full access, no hidden data
  LIMITED = 3,          // All access but with hidden/sensitive data filtered
  PEER = 4,             // Inbound peer broker connection (publish-only)
  CLIENT_PUBLISHER = 5, // Mobile CoreDrive client publisher (publish-only to meshcore/client/{clientId}/*)
}

// Load subscriber users from environment variables
// Format: SUBSCRIBER_1=username:password:role:maxConnections[:boundPubkey]
// Role: 1=admin (full+delete), 2=full_access (no hidden data), 3=limited (filtered data), 4=peer (inbound peer broker), 5=client_publisher (CoreDrive, pubkey-bound)
// maxConnections: number for override, D or omit to use default
const subscriberUsers = new Map<string, string>();
const subscriberRoles = new Map<string, SubscriberRole>();
const subscriberMaxConnections = new Map<string, number>();
const clientPublisherBoundPubkeys = new Map<string, string>();

// Track active connections per subscriber username using unique per-connection tokens
const subscriberActiveConnections = new Map<string, Set<string>>();
const subscriberAccountsMeta = new Map<string, SubscriberAccountMeta>();
const clientPublisherConnsByIP = new Map<string, Set<string>>();
let connectionSeq = 0;

let subscriberIndex = 1;
while (true) {
  const subscriberEnvVar = process.env[`SUBSCRIBER_${subscriberIndex}`];
  if (!subscriberEnvVar) {
    break;
  }
  
  const parts = subscriberEnvVar.split(':').map(s => s.trim());
  const username = parts[0];
  const password = parts[1];
  const roleStr = parts[2];
  const maxConnStr = parts[3];
  const boundPubkeyStr = parts[4];
  
  if (username && password) {
    // Parse role first so unbound Role 5 accounts can be rejected fail-closed
    let role = SubscriberRole.LIMITED;
    if (roleStr) {
      const roleNum = parseInt(roleStr);
      if (roleNum === 1 || roleNum === 2 || roleNum === 3 || roleNum === 4 || roleNum === 5) {
        role = roleNum as SubscriberRole;
      }
    }

    if (role === SubscriberRole.CLIENT_PUBLISHER) {
      let boundPubkey: string | null = null;
      if (boundPubkeyStr && boundPubkeyStr.length > 0) {
        if (!isValidClientPubkey(boundPubkeyStr)) {
          console.warn(`[CONFIG] Warning: Skipping Role 5 account "${username}" — invalid 64-hex bound pubkey in 5th field`);
          subscriberIndex++;
          continue;
        }
        if (isValidClientPubkey(username) && username.toLowerCase() !== boundPubkeyStr.toLowerCase()) {
          console.warn(`[CONFIG] Warning: Skipping Role 5 account "${username}" — username pubkey disagrees with 5th-field bound pubkey`);
          subscriberIndex++;
          continue;
        }
        boundPubkey = boundPubkeyStr.toLowerCase();
      } else if (isValidClientPubkey(username)) {
        boundPubkey = username.toLowerCase();
      } else {
        console.warn(
          `[CONFIG] Warning: Skipping unbound Role 5 account "${username}" — Role 5 requires a per-device 64-hex pubkey binding ` +
          `(username:password:5:maxConn:PUBKEY or PUBKEY:password:5:maxConn). Use Ed25519 JWT (v1_{PUBKEY}) for zero-config auth.`
        );
        subscriberIndex++;
        continue;
      }
      clientPublisherBoundPubkeys.set(username, boundPubkey);
    }

    subscriberUsers.set(username, password);
    subscriberRoles.set(username, role);
    
    // Parse and store max connections (D or empty = default, number = override)
    let maxConn =
      role === SubscriberRole.CLIENT_PUBLISHER
        ? clientTopicConfig.maxConnectionsDefault
        : subscriberConfig.defaultMaxConnections;
    if (maxConnStr && maxConnStr.toUpperCase() !== 'D') {
      const parsedMax = parseInt(maxConnStr);
      if (!isNaN(parsedMax) && parsedMax > 0) {
        maxConn = parsedMax;
      }
    }
    subscriberMaxConnections.set(username, maxConn);
    
    // Initialize active connections set for this user
    const activeSet = new Set<string>();
    subscriberActiveConnections.set(username, activeSet);
    
    const roleNames: Record<SubscriberRole, string> = {
      [SubscriberRole.ADMIN]: 'admin',
      [SubscriberRole.FULL_ACCESS]: 'full_access', 
      [SubscriberRole.LIMITED]: 'limited',
      [SubscriberRole.PEER]: 'peer',
      [SubscriberRole.CLIENT_PUBLISHER]: 'client_publisher',
    };
    subscriberAccountsMeta.set(username, {
      roleName: roleNames[role],
      maxConnections: maxConn,
      activeConnections: activeSet,
    });
    const boundInfo = role === SubscriberRole.CLIENT_PUBLISHER
      ? `, pubkey: ${clientPublisherBoundPubkeys.get(username)!.substring(0, 8)}...`
      : '';
    console.log(`[CONFIG] Loaded subscriber user: ${username} (role: ${roleNames[role]}, maxConnections: ${maxConn}${boundInfo})`);
    if (role === SubscriberRole.CLIENT_PUBLISHER && !clientTopicConfig.enabled) {
      console.warn(`[CONFIG] Warning: Role 5 client_publisher account "${username}" configured while ENABLE_CLIENT_TOPICS=false (logins will be rejected until enabled)`);
    }
  } else {
    console.warn(`[CONFIG] Invalid format for SUBSCRIBER_${subscriberIndex} (value redacted)`);
  }
  
  subscriberIndex++;
}

if (subscriberUsers.size === 0) {
  console.log('[CONFIG] No subscriber users configured');
} else {
  console.log(`[CONFIG] Default max connections per subscriber: ${subscriberConfig.defaultMaxConnections}`);
}

// Create Aedes MQTT broker with fixed 'broker' ID so built-in $SYS topics group cleanly under $SYS/broker/...
const aedes = new Aedes({ id: 'broker' });

// Rate limiting for failed connections
const rateLimiter = new RateLimiter(60000, 10, 300000);

// Burst-tolerant rate limiting for mobile CoreDrive (meshcore/client/*) publishers
const clientRateLimiter = new ClientRateLimiter(
  clientTopicConfig.rateLimitBurst,
  clientTopicConfig.rateLimitPerSec
);

// 1-minute temporary blocklist for Observers publishing unapproved IATA codes
const observerRegionBlocklist = new ObserverRegionBlocklist(60000);

// Abuse detection
const abuseDetector = new AbuseDetector(abuseConfig);

// $SYS telemetry collector (publishes retained metrics every sysIntervalMs for Role 1 ADMIN subscribers)
const sysMetrics = new SysMetricsCollector({
  aedes,
  rateLimiter,
  abuseDetector,
  observerRegionBlocklist,
  allowedRegions: ALLOWED_REGIONS,
  subscriberAccounts: subscriberAccountsMeta,
  brokerVersion,
  brokerPublicKey: peerIdentity?.publicKeyHex,
  authorizedPeerKeysCount: peerConfig.authorizedPeerKeys?.size || 0,
  wsPort: WS_PORT,
  tcpEnabled: ENABLE_TCP,
  tcpPort: TCP_PORT,
  intervalMs: mqttConfig.sysIntervalMs,
  getPeerStats: () => (peerBridgeManager ? peerBridgeManager.getPeerStats() : {}),
});

// WeakMap caches keyed by packet.payload Buffer (survives Aedes `new Packet(packet)` cloning)
const parsedPayloadCache = new WeakMap<Buffer, any>();
const limitedPayloadCache = new WeakMap<Buffer, Buffer>();

function ensureBuffer(payload: string | Buffer): Buffer {
  return typeof payload === 'string' ? Buffer.from(payload, 'utf-8') : payload;
}

function getParsedJson(payload: string | Buffer): any {
  const buf = ensureBuffer(payload);
  let parsed = parsedPayloadCache.get(buf);
  if (parsed !== undefined) {
    return parsed;
  }
  parsed = JSON.parse(buf.toString('utf-8'));
  parsedPayloadCache.set(buf, parsed);
  return parsed;
}

// Silently drop a packet without disconnecting the publishing client or peer bridge.
function dropPacketSilently(packet: any, callback: (err?: Error | null) => void): void {
  packet.topic = '$drop';
  packet.retain = false;
  callback(null);
}

// Suppress a client's LWT before closing it. Aedes only deletes the persisted will on close
// while client.will is still set, so clearing the field alone would leave it in persistence.
function suppressWill(client: any): void {
  if (client.will) {
    (aedes as any).persistence.delWill({ id: client.id, brokerId: aedes.id }, () => {});
  }
  client.will = null;
  client._will = null;
}

// Clear a displaced same-key publisher's in-memory will at exact registration time (after storeWill
// has already persisted the replacement client's will, and only when the replacement is not closed).
// Do NOT call persistence.delWill here, or it would erase the replacement client's newly persisted will.
const originalRegisterClient = (aedes as any).registerClient.bind(aedes);
(aedes as any).registerClient = (client: any) => {
  if (
    client &&
    !client.closed &&
    client.clientType === ClientType.PUBLISHER &&
    client.publicKey
  ) {
    const existingClient = (aedes as any).clients?.[client.id];
    if (
      existingClient &&
      existingClient !== client &&
      existingClient.clientType === ClientType.PUBLISHER &&
      existingClient.publicKey === client.publicKey
    ) {
      if (isDebug) {
        console.log(
          `${getClientLogPrefix(client)} [LWT] Suppressing will on displaced session takeover (clientId: ${client.id})`
        );
      }
      existingClient.will = null;
      existingClient._will = null;
    }
  }
  return originalRegisterClient(client);
};

// Track active Publisher clients per uppercase publicKey (for LWT reconnect suppression)
const activePublishersByKey = new Map<string, Set<any>>();

interface PendingPublisherWill {
  timer: NodeJS.Timeout;
  topic: string;
  qos: 0 | 1;
  message: any;
  payloadBuf: Buffer;
  client: any;
  scheduledAt: number;
}
const pendingPublisherWills = new Map<string, PendingPublisherWill>();

// Track last seen status timestamp per origin_id to prevent race conditions (bounded to 10,000 origins)
const lastStatusTimestamps = new Map<string, number>();
const MAX_STATUS_ORIGINS = 10_000;
const MAX_FUTURE_STATUS_SKEW_MS = 60_000;
const MAX_TOPIC_LENGTH = 256;
const ZONELESS_ISO_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?$/;
const FIFTEEN_MINUTES_MS = 15 * 60 * 1000;

function formatTopicForLog(topic: string): string {
  return topic.length > 128 ? `${topic.slice(0, 128)}... (${topic.length}B)` : topic;
}

function recordLastStatusTimestamp(originId: string, effectiveTimestamp: number): void {
  if (!originId || !effectiveTimestamp || isNaN(effectiveTimestamp)) return;
  const existing = lastStatusTimestamps.get(originId) || 0;
  if (effectiveTimestamp <= existing) return;
  if (!lastStatusTimestamps.has(originId) && lastStatusTimestamps.size >= MAX_STATUS_ORIGINS) {
    const oldestKey = lastStatusTimestamps.keys().next().value;
    if (oldestKey) lastStatusTimestamps.delete(oldestKey);
  }
  lastStatusTimestamps.set(originId, effectiveTimestamp);
}

function parseStatusTimestampMs(rawTs: unknown, nowMs: number = Date.now()): number {
  if (typeof rawTs === 'number') {
    return Number.isFinite(rawTs) ? rawTs : 0;
  }
  if (typeof rawTs !== 'string') {
    return 0;
  }
  const trimmed = rawTs.trim();
  if (!trimmed) {
    return 0;
  }
  if (ZONELESS_ISO_RE.test(trimmed)) {
    const utcMs = Date.parse(`${trimmed}Z`);
    if (isNaN(utcMs)) return 0;
    const diffMs = utcMs - nowMs;
    // Infer non-UTC localtime_r offsets (e.g., OffbandMesh TZ=Asia/Tokyo +9h or PST -8h):
    // Only adjust offsets >= 1h (|quarters| >= 4) within IANA range [-12h, +14h]
    // whose residual from a 15-minute timezone boundary is within MAX_FUTURE_STATUS_SKEW_MS.
    const offsetQuarters = Math.round(diffMs / FIFTEEN_MINUTES_MS);
    if (
      Math.abs(offsetQuarters) >= 4 &&
      offsetQuarters >= -48 &&
      offsetQuarters <= 56 &&
      Math.abs(diffMs - offsetQuarters * FIFTEEN_MINUTES_MS) <= MAX_FUTURE_STATUS_SKEW_MS
    ) {
      return utcMs - offsetQuarters * FIFTEEN_MINUTES_MS;
    }
    return utcMs;
  }
  const parsed = new Date(trimmed).getTime();
  return isNaN(parsed) ? 0 : parsed;
}

function refreshLwtPayloadIfStale(
  message: any,
  originKey: string,
  originalPayload: Buffer,
  client: any
): Buffer | null {
  const globalLastTs = lastStatusTimestamps.get(originKey) || 0;
  const ownLastTs = (client as any)?.lastOwnStatusTs || 0;
  const now = Date.now();
  const rawWillTs =
    message && typeof message === 'object' && message.timestamp !== undefined
      ? parseStatusTimestampMs(message.timestamp, now)
      : 0;
  const clampedWillTs = rawWillTs > 0 ? Math.min(rawWillTs, now + MAX_FUTURE_STATUS_SKEW_MS) : 0;
  const effectiveOwnTs = Math.max(ownLastTs, clampedWillTs);

  // If a newer status arrived from another session or peered broker, drop this stale will
  if (globalLastTs > effectiveOwnTs) {
    return null;
  }

  // Advance CONNECT-time LWT only up to this dying session's own last status timestamp
  if (ownLastTs > 0 && rawWillTs > 0 && rawWillTs < ownLastTs) {
    const updatedMessage = { ...message, timestamp: new Date(ownLastTs).toISOString() };
    const updatedBuf = Buffer.from(JSON.stringify(updatedMessage), 'utf-8');
    parsedPayloadCache.set(updatedBuf, updatedMessage);
    return updatedBuf;
  }
  return originalPayload;
}

function denyAndClosePublisher(
  client: any,
  packet: any,
  isWillPacket: boolean,
  logPrefix: string,
  reasonTag: string,
  disconnectReason: string,
  errMessage: string,
  callback: (err?: Error | null) => void,
  blockIata?: string
): void {
  const safeTopic = formatTopicForLog(packet.topic);
  if (isWillPacket) {
    console.log(`${logPrefix} [AUTHZ] ✗ Will denied -> ${safeTopic} (${reasonTag})`);
    sysMetrics.recordUnauthorizedPublish();
    callback(new Error(errMessage));
    return;
  }
  console.log(`${logPrefix} [AUTHZ] ✗ Publish denied -> ${safeTopic} (${reasonTag})`);
  console.log(`${logPrefix} [DISCONNECT] Closing client - ${disconnectReason}`);
  if (blockIata && client.publicKey) {
    observerRegionBlocklist.block(client.publicKey.toUpperCase(), blockIata);
  }
  suppressWill(client);
  packet.topic = '$drop';
  packet.retain = false;
  sysMetrics.recordUnauthorizedPublish();
  callback(new Error(errMessage));
  client.close();
}

// Inbound peer rate limiting (token bucket per authenticated peer identity)
const peerRateBuckets = new Map<string, { tokens: number; lastRefill: number }>();

function checkPeerRateLimit(peerKey: string): boolean {
  const rate = peerConfig.peerRateLimitPerSec || 500;
  // Set burst capacity at or above PEER_QUEUE_MAX_SIZE so a full recovery backlog drain
  // is accepted without dropping packets, while sustained floods beyond `rate` are capped.
  const capacity = Math.max(peerConfig.maxQueueSize || 5000, rate * 2, 100);
  const now = Date.now();
  let bucket = peerRateBuckets.get(peerKey);
  if (!bucket) {
    if (peerRateBuckets.size >= 1000) {
      const oldest = peerRateBuckets.keys().next().value;
      if (oldest) peerRateBuckets.delete(oldest);
    }
    bucket = { tokens: capacity, lastRefill: now };
    peerRateBuckets.set(peerKey, bucket);
  } else {
    const elapsedSec = Math.max(0, (now - bucket.lastRefill) / 1000);
    bucket.tokens = Math.min(capacity, bucket.tokens + elapsedSec * rate);
    bucket.lastRefill = now;
  }
  if (bucket.tokens < 1) {
    return false;
  }
  bucket.tokens -= 1;
  return true;
}

// Bounded cross-path deduplication cache for non-status telemetry (packets, neighbors, raw)
// Sized to at least PEER_QUEUE_TTL_MS (default 10m) so queued packets drained after an outage
// are still deduplicated for dual-connected observers.
const DEDUP_TTL_MS = Math.max(120_000, peerConfig.queueTtlMs || 600_000);
const DEDUP_MAX_ENTRIES = 100_000;
const seenPacketHashes = new Map<
  string,
  { timestamp: number; sourceId: string; forwardedByLocal: boolean }
>();

function checkCrossPathDuplicate(
  normalizedTopic: string,
  subtopic: string,
  payload: Buffer,
  sourceId: string,
  isPeerClient: boolean
): { duplicate: boolean; shouldForwardToPeers: boolean } {
  if (
    subtopic !== 'packets' &&
    subtopic !== 'neighbors' &&
    subtopic !== 'raw' &&
    !subtopic.startsWith('client:')
  ) {
    return { duplicate: false, shouldForwardToPeers: false };
  }
  const now = Date.now();
  const hash = createHash('sha256').update(normalizedTopic).update(':').update(payload).digest('hex');
  const existing = seenPacketHashes.get(hash);
  if (existing !== undefined && now - existing.timestamp < DEDUP_TTL_MS) {
    // If the duplicate arrived from a DIFFERENT client connection (e.g., dual-connected observer
    // or multi-peer path) or over a peer link, drop it for local subscribers.
    // However, if a peer copy arrived first (!existing.forwardedByLocal) and the direct local
    // observer copy arrives second (!isPeerClient), still forward the local observer copy to
    // outbound peers so backup paths (e.g., C -> B when A -> B is down) remain intact.
    if (isPeerClient || existing.sourceId !== sourceId) {
      let shouldForwardToPeers = false;
      if (!isPeerClient && !existing.forwardedByLocal) {
        existing.forwardedByLocal = true;
        shouldForwardToPeers = true;
      }
      return { duplicate: true, shouldForwardToPeers };
    }
  }

  if (!seenPacketHashes.has(hash) && seenPacketHashes.size >= DEDUP_MAX_ENTRIES) {
    let evicted = 0;
    for (const [k, entry] of seenPacketHashes) {
      if (now - entry.timestamp >= DEDUP_TTL_MS || evicted < 1000) {
        seenPacketHashes.delete(k);
        evicted++;
        if (seenPacketHashes.size < DEDUP_MAX_ENTRIES && now - entry.timestamp < DEDUP_TTL_MS) {
          break;
        }
      }
    }
  }

  seenPacketHashes.set(hash, {
    timestamp: now,
    sourceId,
    forwardedByLocal: !isPeerClient,
  });
  return { duplicate: false, shouldForwardToPeers: false };
}

// Throttle retained /internal publishes to once per 30s per observer (or immediately on status change)
const INTERNAL_PUBLISH_INTERVAL_MS = 30_000;
const lastInternalPublishMap = new Map<string, { timestamp: number; status: string }>();

function maybePublishInternalState(
  normalizedLocation: string,
  clientPublicKey: string,
  tokenPayload: any,
  trustState: any,
  logPrefix: string,
  forceImmediate = false
): void {
  if (!tokenPayload) return;

  const now = Date.now();
  const currentStatus = trustState?.status || 'allowed';
  const prev = lastInternalPublishMap.get(clientPublicKey);

  if (
    !forceImmediate &&
    prev &&
    prev.status === currentStatus &&
    now - prev.timestamp < INTERNAL_PUBLISH_INTERVAL_MS
  ) {
    return;
  }

  if (!lastInternalPublishMap.has(clientPublicKey) && lastInternalPublishMap.size >= 10_000) {
    const oldestKey = lastInternalPublishMap.keys().next().value;
    if (oldestKey) lastInternalPublishMap.delete(oldestKey);
  }
  lastInternalPublishMap.set(clientPublicKey, { timestamp: now, status: currentStatus });

  const internalTopic = `meshcore/${normalizedLocation}/${clientPublicKey}/internal`;
  let trustMetrics: any = null;

  if (trustState) {
    const clockQuality =
      trustState.clockTracking.erraticJumps.length === 0
        ? 'stable'
        : trustState.clockTracking.erraticJumps.length < 3
          ? 'syncing'
          : 'erratic';

    trustMetrics = {
      status: trustState.status,
      mutedUntil: trustState.mutedUntil ?? null,
      enforcement_enabled: abuseConfig.enforcementEnabled,
      totalPacketsReceived: trustState.totalPacketsReceived,
      totalPacketsSilenced: trustState.totalPacketsSilenced,
      duplicateCount: trustState.duplicateCount,
      anomalyCount: trustState.anomalyCount,
      anomalies: trustState.anomalies.slice(0, 20).map((a: any) => ({
        type: a.type,
        details: a.details,
        timestamp: a.timestamp,
      })),
      peakRateObserved: Math.round(trustState.peakRateObserved * 100) / 100,
      tokenBucket: {
        tokens: Math.round(trustState.tokenBucket.tokens * 10) / 10,
        capacity: trustState.tokenBucket.capacity,
      },
      iataTracking: {
        currentIata: trustState.currentIata,
        iataChangeCount24h: trustState.iataChangeCount24h,
        iataHistory: trustState.iataHistory.map((h: any) => h.iata),
      },
      clockTracking: {
        estimatedOffset: trustState.clockTracking.estimatedOffset
          ? Math.round(trustState.clockTracking.estimatedOffset / 1000)
          : undefined,
        erraticJumpCount: trustState.clockTracking.erraticJumps.length,
        lastDeviceTimestamp: trustState.clockTracking.lastDeviceTimestamp,
        clockQuality,
      },
      recentIPs: trustState.recentIPs.slice(0, 10).map((ip: any) => ({
        ip: ip.ip,
        connectionCount: ip.connectionCount,
        lastSeen: ip.lastSeen,
      })),
    };
  }

  const internalMessage = {
    origin_id: clientPublicKey,
    timestamp: now,
    jwt_payload: tokenPayload,
    trust_state: trustMetrics,
  };

  aedes.publish(
    {
      cmd: 'publish',
      topic: internalTopic,
      payload: Buffer.from(JSON.stringify(internalMessage)),
      qos: 0,
      dup: false,
      retain: true,
    },
    (err) => {
      if (err) {
        console.error(`${logPrefix} [INTERNAL] Failed to publish JWT payload:`, err);
      } else if (isDebug) {
        console.log(`${logPrefix} [INTERNAL] Published JWT payload -> ${internalTopic}`);
      }
    }
  );
}

// Helper to get client identifier for logging
function getClientLogPrefix(client: any): string {
  if (!client) return '[UNKNOWN]';
  
  const clientType = client.clientType;
  if (clientType === ClientType.PUBLISHER && client.publicKey) {
    return `[O:${client.publicKey.substring(0, 8)}]`;
  } else if (clientType === ClientType.CLIENT_PUBLISHER && client.publicKey) {
    return `[D:${client.publicKey.substring(0, 8)}]`;
  } else if (clientType === ClientType.PEER) {
    if (client.publicKey) {
      return `[P:${client.publicKey.substring(0, 8)}]`;
    }
    return `[P:${client.username || client.id}]`;
  } else if (clientType === ClientType.SUBSCRIBER && client.username) {
    return `[S:${client.username}]`;
  }
  return `[C:${client.id}]`;
}

// Clear any pending LWT (in-memory and persisted) before forcefully closing a client on ACL violation
function closeUnauthorizedClient(client: any): void {
  suppressWill(client);
  client.close();
}

function denyAndCloseClientTopic(
  client: any,
  packet: any,
  isWillPacket: boolean,
  logPrefix: string,
  reasonTag: string,
  errMessage: string,
  callback: (err?: Error | null) => void
): void {
  const safeTopic = formatTopicForLog(packet.topic);
  if (isWillPacket) {
    console.log(`${logPrefix} [AUTHZ] ✗ Client will denied -> ${safeTopic} (${reasonTag})`);
    sysMetrics.recordUnauthorizedPublish();
    callback(new Error(errMessage));
    return;
  }
  console.log(`${logPrefix} [AUTHZ] ✗ Client publish denied -> ${safeTopic} (${reasonTag})`);
  packet.topic = '$drop';
  packet.retain = false;
  sysMetrics.recordUnauthorizedPublish();
  closeUnauthorizedClient(client);
  callback(new Error(errMessage));
}

// Shared authorization & validation handler for `meshcore/client/{PUBLIC_KEY}/{subtopic}`
// Used by both Role 5 (ClientType.CLIENT_PUBLISHER) and JWT (ClientType.PUBLISHER) clients.
function authorizeClientTopicPublish(
  client: any,
  packet: any,
  isWillPacket: boolean,
  authenticatedPubkey: string,
  logPrefix: string,
  callback: (err?: Error | null) => void
): void {
  if (!clientTopicConfig.enabled) {
    denyAndCloseClientTopic(
      client,
      packet,
      isWillPacket,
      logPrefix,
      'client topics disabled',
      'Client topics are disabled on this broker',
      callback
    );
    return;
  }

  const lowerAuthPubkey = (authenticatedPubkey || '').toLowerCase();
  if (clientTopicConfig.allowedPubkeys && !clientTopicConfig.allowedPubkeys.has(lowerAuthPubkey)) {
    denyAndCloseClientTopic(
      client,
      packet,
      isWillPacket,
      logPrefix,
      'pubkey not in CLIENT_ALLOWED_PUBKEYS',
      'Client public key is not authorized',
      callback
    );
    return;
  }

  // Enforce existing AbuseDetector mutes so muted observers cannot bypass via meshcore/client/*
  if (abuseDetector.shouldSilencePacket(lowerAuthPubkey)) {
    if (isDebug) {
      console.log(`${logPrefix} [ABUSE] Silenced client publish from muted publisher -> ${formatTopicForLog(packet.topic)}`);
    }
    dropPacketSilently(packet, callback);
    return;
  }

  // Client telemetry is time-series observations; never retain (including LWT)
  if (packet.retain) {
    if (isDebug) {
      console.log(`${logPrefix} [AUTHZ] Stripping retain flag from client message -> ${formatTopicForLog(packet.topic)}`);
    }
    packet.retain = false;
  }

  const topicRes = validateClientTopic(packet.topic, lowerAuthPubkey);
  if (!topicRes.valid) {
    if (topicRes.action === 'drop_silently') {
      if (isDebug) {
        console.log(`${logPrefix} [AUTHZ] ✗ Client publish dropped -> ${formatTopicForLog(packet.topic)} (${topicRes.error})`);
      }
      sysMetrics.recordUnauthorizedPublish();
      dropPacketSilently(packet, callback);
      return;
    }

    denyAndCloseClientTopic(
      client,
      packet,
      isWillPacket,
      logPrefix,
      topicRes.error || 'Invalid client topic',
      topicRes.error || 'Invalid client topic',
      callback
    );
    return;
  }

  const normalizedTopic = topicRes.normalizedTopic!;
  if (packet.topic !== normalizedTopic) {
    if (isDebug) {
      console.log(`${logPrefix} [AUTHZ] Normalized client topic: ${packet.topic} -> ${normalizedTopic}`);
    }
    packet.topic = normalizedTopic;
  }

  let parsed: any;
  try {
    parsed = getParsedJson(packet.payload);
  } catch {
    if (isDebug) {
      console.log(`${logPrefix} [AUTHZ] ✗ Client payload dropped -> ${packet.topic} (invalid JSON)`);
    }
    sysMetrics.recordUnauthorizedPublish();
    sysMetrics.recordClientPayloadRejected();
    dropPacketSilently(packet, callback);
    return;
  }

  const payloadRes = validateClientPayload(
    topicRes.subtopic!,
    packet.payload,
    lowerAuthPubkey,
    abuseConfig.maxPacketSize,
    parsed
  );
  if (!payloadRes.valid) {
    if (isDebug) {
      console.log(`${logPrefix} [AUTHZ] ✗ Client payload dropped -> ${packet.topic} (${payloadRes.error})`);
    }
    sysMetrics.recordUnauthorizedPublish();
    sysMetrics.recordClientPayloadRejected();
    dropPacketSilently(packet, callback);
    return;
  }
  (packet as any)._parsedJson = payloadRes.parsedMessage;

  const clientIP: string | undefined = (client as any).conn?.clientIP;
  if (!clientRateLimiter.consume(topicRes.normalizedPubkey!, clientIP)) {
    if (isDebug) {
      console.log(`${logPrefix} [RATE_LIMIT] Dropped client publish exceeding client rate limit -> ${packet.topic}`);
    }
    sysMetrics.recordClientRateLimited();
    dropPacketSilently(packet, callback);
    return;
  }

  if (peerBridgeManager && clientTopicConfig.peerForwardEnabled) {
    const payloadBuf = ensureBuffer(packet.payload);
    const dedup = checkCrossPathDuplicate(
      packet.topic,
      `client:${topicRes.subtopic}`,
      payloadBuf,
      client.id,
      false
    );
    if (dedup.duplicate) {
      if (dedup.shouldForwardToPeers) {
        peerBridgeManager.forwardLocalPacket({
          topic: packet.topic,
          payload: payloadBuf,
          qos: packet.qos,
          retain: packet.retain,
        });
      }
      if (isDebug) {
        console.log(`${logPrefix} [DEDUP] Dropped cross-path duplicate client packet -> ${packet.topic}`);
      }
      sysMetrics.recordDuplicateFiltered();
      dropPacketSilently(packet, callback);
      return;
    }
  }

  if (isDebug) {
    console.log(`${logPrefix} [AUTHZ] ✓ Client publish authorized -> ${packet.topic}`);
  }
  callback(null);
}

// Prevent a different authenticated identity from hijacking or kicking a live client via duplicate clientId
function canReplaceExistingClient(
  existing: any,
  incoming: { clientType: ClientType; username?: string; publicKey?: string }
): boolean {
  if (!existing || existing.closed) {
    return true;
  }
  if (existing.clientType !== incoming.clientType) {
    return false;
  }
  if (incoming.clientType === ClientType.CLIENT_PUBLISHER) {
    return (
      existing.username === incoming.username &&
      String(existing.clientPubkey || '').toLowerCase() === String(incoming.publicKey || '').toLowerCase()
    );
  }
  if (incoming.clientType === ClientType.PUBLISHER) {
    return String(existing.publicKey || '').toUpperCase() === String(incoming.publicKey || '').toUpperCase();
  }
  if (incoming.clientType === ClientType.SUBSCRIBER) {
    return existing.username === incoming.username;
  }
  if (incoming.clientType === ClientType.PEER) {
    if (incoming.publicKey) {
      return String(existing.publicKey || '').toUpperCase() === incoming.publicKey.toUpperCase();
    }
    return existing.username === incoming.username;
  }
  return false;
}

// Idempotent release of connection-limit tokens (safe when called from clientDisconnect, connectionError, or stream close)
function releaseClientConnectionSlot(client: any): void {
  if (!client || client._connReleased || !client._connToken) {
    return;
  }
  client._connReleased = true;

  const clientType = client.clientType;
  const username = client.username;
  const connToken = client._connToken;
  const logPrefix = getClientLogPrefix(client);

  if (
    (clientType === ClientType.SUBSCRIBER ||
      clientType === ClientType.PEER ||
      clientType === ClientType.CLIENT_PUBLISHER) &&
    username
  ) {
    const activeConns = subscriberActiveConnections.get(username);
    if (activeConns && activeConns.delete(connToken)) {
      const defaultMax =
        clientType === ClientType.CLIENT_PUBLISHER
          ? clientTopicConfig.maxConnectionsDefault
          : subscriberConfig.defaultMaxConnections;
      const maxConn = subscriberMaxConnections.get(username) || defaultMax;
      console.log(`${logPrefix} [CLIENT] Connection removed (${username}, connections: ${activeConns.size}/${maxConn})`);
    }
  }

  const clientIp = client._clientPublisherIp;
  if (clientType === ClientType.CLIENT_PUBLISHER && clientIp) {
    const ipConns = clientPublisherConnsByIP.get(clientIp);
    if (ipConns) {
      ipConns.delete(connToken);
      if (ipConns.size === 0) {
        clientPublisherConnsByIP.delete(clientIp);
      }
    }
  }
}

function attachConnectionSlotCleanup(client: any, stream: any): void {
  if (stream && typeof stream.once === 'function') {
    stream.once('close', () => {
      releaseClientConnectionSlot(client);
    });
  }
  if (client.closed || stream?.destroyed || stream?.readableEnded) {
    releaseClientConnectionSlot(client);
  }
}

// Authentication handler
aedes.authenticate = async (client, username, password, callback) => {
  const logPrefix = `[C:${client.id}]`;
  if (isDebug) {
    console.log(`${logPrefix} [AUTH] Authentication attempt - Username: ${username}`);
  }

  try {
    const usernameStr = username?.toString() || '';
    const passwordStr = password?.toString() || '';

    // Check if this is a subscriber, role-4 peer, or role-5 client_publisher login
    if (subscriberUsers.has(usernameStr)) {
      const expectedPassword = subscriberUsers.get(usernameStr) || '';
      const role = subscriberRoles.get(usernameStr) || SubscriberRole.LIMITED;

      if (role === SubscriberRole.CLIENT_PUBLISHER && !clientTopicConfig.enabled) {
        console.log(`${logPrefix} [AUTH] ✗ Client publisher login rejected (${usernameStr}: ENABLE_CLIENT_TOPICS=false)`);
        sysMetrics.recordAuthFailure();
        callback(null, false);
        return;
      }

      if (timingSafeCompare(passwordStr, expectedPassword)) {
        const stream = (client as any).conn;

        if (role === SubscriberRole.CLIENT_PUBLISHER) {
          const boundPubkey = clientPublisherBoundPubkeys.get(usernameStr);
          if (!boundPubkey || !isValidClientPubkey(client.id) || client.id.toLowerCase() !== boundPubkey) {
            console.log(`${logPrefix} [AUTH] ✗ Client publisher rejected - clientId must match bound 64-hex pubkey for ${usernameStr}`);
            sysMetrics.recordAuthFailure();
            callback(null, false);
            return;
          }

          const lowerPubkey = boundPubkey;
          if (clientTopicConfig.allowedPubkeys && !clientTopicConfig.allowedPubkeys.has(lowerPubkey)) {
            console.log(`${logPrefix} [AUTH] ✗ Client publisher rejected - pubkey ${lowerPubkey.substring(0, 8)}... not in CLIENT_ALLOWED_PUBKEYS`);
            sysMetrics.recordAuthFailure();
            callback(null, false);
            return;
          }

          const existingClient = (aedes as any).clients?.[client.id];
          if (
            existingClient &&
            existingClient !== client &&
            !canReplaceExistingClient(existingClient, {
              clientType: ClientType.CLIENT_PUBLISHER,
              username: usernameStr,
              publicKey: lowerPubkey,
            })
          ) {
            console.log(`${logPrefix} [AUTH] ✗ Client publisher rejected - clientId collision with active session`);
            sysMetrics.recordAuthFailure();
            callback(null, false);
            return;
          }

          const replacingOwnSession = Boolean(
            existingClient &&
            existingClient !== client &&
            !existingClient.closed &&
            (existingClient as any).clientType === ClientType.CLIENT_PUBLISHER &&
            (existingClient as any).username === usernameStr
          );

          const maxConn = subscriberMaxConnections.get(usernameStr) || clientTopicConfig.maxConnectionsDefault;
          const activeConns = subscriberActiveConnections.get(usernameStr) || new Set();
          if (activeConns.size >= maxConn && !replacingOwnSession) {
            console.log(`${logPrefix} [AUTH] ✗ Client publisher connection limit exceeded (${usernameStr}, ${activeConns.size}/${maxConn})`);
            sysMetrics.recordAuthFailure();
            callback(null, false);
            return;
          }

          const clientIP: string | undefined = stream?.clientIP;
          const ipConns = clientIP ? clientPublisherConnsByIP.get(clientIP) : undefined;
          const replacingSameIpSession = Boolean(
            replacingOwnSession &&
            clientIP &&
            (existingClient as any)._clientPublisherIp === clientIP
          );
          if (
            clientIP &&
            ipConns &&
            ipConns.size >= clientTopicConfig.maxConnectionsPerIp &&
            !replacingSameIpSession
          ) {
            console.log(`${logPrefix} [AUTH] ✗ Client publisher per-IP connection limit exceeded (${clientIP}, ${ipConns.size}/${clientTopicConfig.maxConnectionsPerIp})`);
            sysMetrics.recordAuthFailure();
            callback(null, false);
            return;
          }

          if ((client as any).closed || stream?.destroyed || stream?.readableEnded) {
            callback(null, false);
            return;
          }

          const connToken = `${client.id}#${++connectionSeq}`;
          activeConns.add(connToken);
          subscriberActiveConnections.set(usernameStr, activeConns);
          if (clientIP) {
            let ipSet = clientPublisherConnsByIP.get(clientIP);
            if (!ipSet) {
              ipSet = new Set<string>();
              clientPublisherConnsByIP.set(clientIP, ipSet);
            }
            ipSet.add(connToken);
            (client as any)._clientPublisherIp = clientIP;
          }

          (client as any)._connToken = connToken;
          (client as any).clientType = ClientType.CLIENT_PUBLISHER;
          (client as any).username = usernameStr;
          (client as any).role = role;
          (client as any).publicKey = lowerPubkey.toUpperCase();
          (client as any).clientPubkey = lowerPubkey;

          if (stream && stream.clientIP) {
            stream.authenticated = true;
            stream.trustedPeer = false;
            stream.client = client;
          }

          attachConnectionSlotCleanup(client, stream);
          console.log(`[D:${lowerPubkey.substring(0, 8)}] [AUTH] ✓ Client publisher authenticated (${usernameStr}, connections: ${activeConns.size}/${maxConn})`);
          callback(null, true);
          return;
        }

        const targetClientType = role === SubscriberRole.PEER ? ClientType.PEER : ClientType.SUBSCRIBER;
        const existingClient = (aedes as any).clients?.[client.id];
        if (
          existingClient &&
          existingClient !== client &&
          !canReplaceExistingClient(existingClient, {
            clientType: targetClientType,
            username: usernameStr,
          })
        ) {
          console.log(`${logPrefix} [AUTH] ✗ Subscriber login rejected - clientId collision with active session`);
          sysMetrics.recordAuthFailure();
          callback(null, false);
          return;
        }

        // Check connection limit before allowing Roles 1-4
        const maxConn = subscriberMaxConnections.get(usernameStr) || subscriberConfig.defaultMaxConnections;
        const activeConns = subscriberActiveConnections.get(usernameStr) || new Set();
        
        if (activeConns.size >= maxConn) {
          console.log(`${logPrefix} [AUTH] ✗ Subscriber connection limit exceeded (${usernameStr}, ${activeConns.size}/${maxConn})`);
          sysMetrics.recordAuthFailure();
          callback(null, false);
          return;
        }

        if ((client as any).closed || stream?.destroyed || stream?.readableEnded) {
          callback(null, false);
          return;
        }
        
        // Track this connection using a unique token so duplicate-clientId reconnects never corrupt counts
        const connToken = `${client.id}#${++connectionSeq}`;
        activeConns.add(connToken);
        subscriberActiveConnections.set(usernameStr, activeConns);
        (client as any)._connToken = connToken;
        
        if (role === SubscriberRole.PEER) {
          console.log(`${logPrefix} [AUTH] ✓ Peer broker authenticated (${usernameStr}, connections: ${activeConns.size}/${maxConn})`);
          (client as any).clientType = ClientType.PEER;
          (client as any).username = usernameStr;
          (client as any).role = role;
        } else {
          console.log(`${logPrefix} [AUTH] ✓ Subscriber authenticated (${usernameStr}, role: ${role}, connections: ${activeConns.size}/${maxConn})`);
          (client as any).clientType = ClientType.SUBSCRIBER;
          (client as any).username = usernameStr;
          (client as any).role = role;
        }
        
        // Mark stream as authenticated
        if (stream && stream.clientIP) {
          stream.authenticated = true;
          stream.trustedPeer = role === SubscriberRole.PEER;
          stream.client = client;
        }

        attachConnectionSlotCleanup(client, stream);
        callback(null, true);
      } else {
        console.log(`${logPrefix} [AUTH] ✗ Subscriber authentication failed - Invalid password`);
        sysMetrics.recordAuthFailure();
        callback(null, false);
      }
      return;
    }

    // Otherwise, check for JWT-based publisher or peer authentication
    // Username format: v1_{UPPERCASE_PUBLIC_KEY}
    if (!usernameStr.startsWith('v1_')) {
      console.log(`${logPrefix} [AUTH] ✗ Invalid username format: ${usernameStr}`);
      sysMetrics.recordAuthFailure();
      callback(null, false);
      return;
    }

    const publicKey = usernameStr.substring(3).toUpperCase().trim();
    
    // Validate public key format (should be 64 hex characters)
    if (!/^[0-9A-F]{64}$/i.test(publicKey)) {
      console.log(`${logPrefix} [AUTH] ✗ Invalid public key format: ${publicKey}`);
      sysMetrics.recordAuthFailure();
      callback(null, false);
      return;
    }

    if (!passwordStr || passwordStr.length === 0) {
      console.log(`${logPrefix} [AUTH] ✗ No password provided`);
      sysMetrics.recordAuthFailure();
      callback(null, false);
      return;
    }

    // Verify the auth token using meshcore-decoder (never log raw passwordStr)
    const tokenPayload = await verifyAuthToken(passwordStr, publicKey);

    if (!tokenPayload) {
      const unverifiedPayload = decodeAuthTokenPayload(passwordStr);
      const shortKey = publicKey.substring(0, 8);
      if (!unverifiedPayload) {
        console.log(`${logPrefix} [AUTH] ✗ Malformed auth token for public key: ${shortKey}...`);
      } else if (
        typeof unverifiedPayload.publicKey === 'string' &&
        unverifiedPayload.publicKey.toUpperCase() !== publicKey
      ) {
        console.log(`${logPrefix} [AUTH] ✗ Token public key mismatch for ${shortKey}...`);
      } else if (
        typeof unverifiedPayload.exp === 'number' &&
        Math.floor(Date.now() / 1000) > unverifiedPayload.exp
      ) {
        const expiredAgoSec = Math.floor(Date.now() / 1000) - unverifiedPayload.exp;
        console.log(
          `${logPrefix} [AUTH] ✗ Expired auth token for public key: ${shortKey}... (expired ${expiredAgoSec}s ago, exp: ${new Date(unverifiedPayload.exp * 1000).toISOString()})`
        );
      } else {
        console.log(`${logPrefix} [AUTH] ✗ Invalid token signature for public key: ${shortKey}...`);
      }
      sysMetrics.recordAuthFailure();
      callback(null, false);
      return;
    }
    
    // Validate audience claim if configured
    if (EXPECTED_AUDIENCE && tokenPayload.aud !== EXPECTED_AUDIENCE) {
      console.log(`${logPrefix} [AUTH] ✗ Invalid audience: ${tokenPayload.aud} (expected: ${EXPECTED_AUDIENCE})`);
      sysMetrics.recordAuthFailure();
      callback(null, false);
      return;
    }

    const shortKey = publicKey.substring(0, 8);
    const stream = (client as any).conn;

    // Check if this public key is an authorized peer broker (AUTHORIZED_PEERS)
    if (peerConfig.authorizedPeerKeys && peerConfig.authorizedPeerKeys.has(publicKey)) {
      const existingPeer = (aedes as any).clients?.[client.id];
      if (
        existingPeer &&
        existingPeer !== client &&
        !canReplaceExistingClient(existingPeer, { clientType: ClientType.PEER, publicKey })
      ) {
        console.log(`[P:${shortKey}] [AUTH] ✗ Peer login rejected - clientId collision with active session`);
        sysMetrics.recordAuthFailure();
        callback(null, false);
        return;
      }

      console.log(`[P:${shortKey}] [AUTH] ✓ Peer broker authenticated via Ed25519 JWT${tokenPayload.aud ? ` [aud: ${tokenPayload.aud}]` : ''}`);
      (client as any).publicKey = publicKey;
      (client as any).tokenPayload = tokenPayload;
      (client as any).clientType = ClientType.PEER;

      if (stream && stream.clientIP) {
        stream.authenticated = true;
        stream.trustedPeer = true;
        stream.client = client;
      }

      callback(null, true);
      return;
    }

    const existingPub = (aedes as any).clients?.[client.id];
    if (
      existingPub &&
      existingPub !== client &&
      !canReplaceExistingClient(existingPub, { clientType: ClientType.PUBLISHER, publicKey })
    ) {
      console.log(`[O:${shortKey}] [AUTH] ✗ Publisher login rejected - clientId collision with active session`);
      sysMetrics.recordAuthFailure();
      callback(null, false);
      return;
    }

    // Reject reconnection attempts from authenticated Observers on the 1-minute unapproved-IATA blocklist
    const blockStatus = observerRegionBlocklist.checkBlock(publicKey);
    if (blockStatus.blocked) {
      console.log(
        `[O:${shortKey}] [AUTH] ✗ Connection rejected - Observer temporarily blocked for unapproved IATA "${blockStatus.unapprovedIata}" (${blockStatus.remainingSeconds}s remaining)`
      );
      if (stream) {
        stream.regionBlocked = true;
      }
      sysMetrics.recordAuthFailure();
      callback(null, false);
      return;
    }
    
    console.log(`[O:${shortKey}] [AUTH] ✓ Publisher authenticated${tokenPayload.aud ? ` [aud: ${tokenPayload.aud}]` : ''}`);
    // Store the public key and client type with the client for later use
    (client as any).publicKey = publicKey;
    (client as any).tokenPayload = tokenPayload;
    (client as any).clientType = ClientType.PUBLISHER;
    
    // Mark stream as authenticated
    if (stream && stream.clientIP) {
      stream.authenticated = true;
      stream.client = client;
    }

    // Initialize abuse detection tracking
    const clientIP = stream?.clientIP;
    abuseDetector.initializeClient(publicKey, `v1_${publicKey}`, clientIP);
    
    callback(null, true);
  } catch (error) {
    console.error(`${logPrefix} [AUTH] Error during authentication:`, error);
    sysMetrics.recordAuthFailure();
    callback(null, false);
  }
};

// Authorization handler (control topic access)
// Deferring rawCallback via process.nextTick ensures mqtt-packet's synchronous _newPacket()
// loop always finishes resetting parser state before Aedes invokes client._nextBatch(),
// even when zero subscribers are connected.
aedes.authorizePublish = (client, packet, rawCallback) => {
  const isWillPacket = Boolean(client && (client as any).will && packet === (client as any).will);
  const callback = (err?: Error | null) => {
    process.nextTick(rawCallback, err ?? null);
  };

  if (!client) {
    callback(new Error('No client'));
    return;
  }
  
  const logPrefix = getClientLogPrefix(client);
  const clientType = (client as any).clientType;

  // Enforce maximum packet payload size to prevent event loop freezes and memory exhaustion
  if (packet.payload && packet.payload.length > mqttConfig.maxPacketBytes) {
    console.log(`${logPrefix} [AUTHZ] ✗ Publish denied -> ${formatTopicForLog(packet.topic)} (payload size ${packet.payload.length}B exceeds limit ${mqttConfig.maxPacketBytes}B)`);
    sysMetrics.recordUnauthorizedPublish();
    callback(new Error(`Payload size exceeds maximum allowed size of ${mqttConfig.maxPacketBytes} bytes`));
    return;
  }

  // Enforce maximum topic length before parsing segments or storing/logging topic strings
  if (packet.topic && packet.topic.length > MAX_TOPIC_LENGTH) {
    const safeTopic = formatTopicForLog(packet.topic);
    if (clientType === ClientType.PEER) {
      if (isDebug) {
        console.log(`${logPrefix} [AUTHZ] ✗ Peer publish dropped -> ${safeTopic} (topic length ${packet.topic.length}B exceeds limit ${MAX_TOPIC_LENGTH}B)`);
      }
      sysMetrics.recordUnauthorizedPublish();
      sysMetrics.recordInboundPeerInvalid(client);
      dropPacketSilently(packet, callback);
      return;
    }
    if (clientType === ClientType.PUBLISHER) {
      denyAndClosePublisher(
        client,
        packet,
        isWillPacket,
        logPrefix,
        `topic length ${packet.topic.length}B exceeds limit ${MAX_TOPIC_LENGTH}B`,
        `Topic exceeds maximum length (${MAX_TOPIC_LENGTH}B)`,
        `Topic exceeds maximum allowed length of ${MAX_TOPIC_LENGTH} bytes`,
        callback,
        'INVALID'
      );
      return;
    }
    if (clientType === ClientType.CLIENT_PUBLISHER) {
      denyAndCloseClientTopic(
        client,
        packet,
        isWillPacket,
        logPrefix,
        `topic length ${packet.topic.length}B exceeds limit ${MAX_TOPIC_LENGTH}B`,
        `Topic exceeds maximum allowed length of ${MAX_TOPIC_LENGTH} bytes`,
        callback
      );
      return;
    }
    console.log(`${logPrefix} [AUTHZ] ✗ Publish denied -> ${safeTopic} (topic length ${packet.topic.length}B exceeds limit ${MAX_TOPIC_LENGTH}B)`);
    sysMetrics.recordUnauthorizedPublish();
    callback(new Error(`Topic exceeds maximum allowed length of ${MAX_TOPIC_LENGTH} bytes`));
    return;
  }
  
  // Strip retain flag from all publisher and peer telemetry subtopics so snapshots never
  // linger in Aedes persistence while keeping Admin (role 1) deletes and bridge state intact
  if (
    packet.retain &&
    (clientType === ClientType.PUBLISHER ||
      clientType === ClientType.PEER ||
      clientType === ClientType.CLIENT_PUBLISHER)
  ) {
    if (isDebug) {
      console.log(`${logPrefix} [AUTHZ] Stripping retain flag -> ${packet.topic}`);
    }
    packet.retain = false;
  }
  
  // Subscriber clients cannot publish (subscribe-only)
  if (clientType === ClientType.SUBSCRIBER) {
    const role = (client as any).role || SubscriberRole.LIMITED;
    
    // Admin subscribers (role 1) can publish empty retained messages to delete them
    if (role === SubscriberRole.ADMIN && packet.retain && packet.payload.length === 0) {
      console.log(`${logPrefix} [AUTHZ] ✓ Admin delete authorized -> ${packet.topic}`);
      callback(null);
      return;
    }
    
    // Admin subscribers (role 1) can publish to serial/commands topics for remote serial access
    // Topic format: meshcore/{IATA}/{PUBLIC_KEY}/serial/commands
    if (role === SubscriberRole.ADMIN && packet.topic.endsWith('/serial/commands')) {
      const parts = packet.topic.split('/');
      // Validate: meshcore / IATA / PUBLIC_KEY / serial / commands (5 parts)
      if (parts.length === 5 && parts[0] === 'meshcore' && parts[3] === 'serial') {
        const iata = parts[1];
        const publicKey = parts[2];
        // Basic format validation (real validation happens at meshcoretomqtt via JWT)
        const isValidIata = /^[A-Z]{3}$/i.test(iata) || iata.toLowerCase() === 'test';
        const isValidPubKey = /^[0-9A-Fa-f]{64}$/.test(publicKey);
        if (isValidIata && isValidPubKey) {
          console.log(`${logPrefix} [AUTHZ] ✓ Admin serial command authorized -> ${packet.topic}`);
          callback(null);
          return;
        }
      }
      console.log(`${logPrefix} [AUTHZ] ✗ Serial command denied (invalid topic format) -> ${packet.topic}`);
      sysMetrics.recordUnauthorizedPublish();
      callback(new Error('Invalid serial/commands topic format'));
      return;
    }

    // Allow Role 1 (Admin) and Role 2 (Full Access) subscribers (e.g., Mosquitto bridges)
    // to publish bridge connection state notifications ($SYS/broker/connection/<id>/state)
    if (
      (role === SubscriberRole.ADMIN || role === SubscriberRole.FULL_ACCESS) &&
      packet.topic.startsWith('$SYS/broker/connection/')
    ) {
      console.log(`${logPrefix} [AUTHZ] ✓ Bridge connection state authorized -> ${packet.topic}`);
      callback(null);
      return;
    }
    
    console.log(`${logPrefix} [AUTHZ] ✗ Publish denied (subscriber) -> ${packet.topic}`);
    sysMetrics.recordUnauthorizedPublish();
    callback(new Error('Subscriber clients are subscribe-only'));
    return;
  }

  // Role 5 CoreDrive client publishers (publish-only to meshcore/client/{own_pubkey}/*)
  if (clientType === ClientType.CLIENT_PUBLISHER) {
    authorizeClientTopicPublish(
      client,
      packet,
      isWillPacket,
      (client as any).clientPubkey || (client as any).publicKey || '',
      logPrefix,
      callback
    );
    return;
  }

  // Inbound Peer broker clients (ClientType.PEER)
  if (clientType === ClientType.PEER) {
    const peerKey = (client as any).publicKey || (client as any).username || client.id;
    if (!checkPeerRateLimit(peerKey)) {
      if (isDebug) {
        console.log(
          `${logPrefix} [RATE_LIMIT] Dropped peer packet exceeding PEER_RATE_LIMIT_PER_SEC (${peerConfig.peerRateLimitPerSec}/s)`
        );
      }
      sysMetrics.recordPeerRateLimited(client);
      dropPacketSilently(packet, callback);
      return;
    }

    const validation = validatePeerPacket(
      packet.topic,
      packet.payload,
      (code) => Boolean(ALLOWED_REGIONS?.has(code)) || isValidIATACode(code),
      {
        allowClientTopics: clientTopicConfig.enabled && clientTopicConfig.peerForwardEnabled,
        maxRawPacketBytes: abuseConfig.maxPacketSize,
      }
    );
    if (!validation.valid) {
      if (isDebug) {
        console.log(`${logPrefix} [AUTHZ] ✗ Peer publish dropped -> ${packet.topic} (${validation.error})`);
      }
      sysMetrics.recordUnauthorizedPublish();
      sysMetrics.recordInboundPeerInvalid(client);
      dropPacketSilently(packet, callback);
      return;
    }

    packet.topic = validation.normalizedTopic!;
    const subtopic = validation.subtopic!;

    // Handle peer-forwarded meshcore/client/* before ALLOWED_REGIONS check (client topics have no IATA)
    if (validation.isClientTopic) {
      if (packet.retain) {
        packet.retain = false;
      }

      const lowerPubkey = validation.originId!.toLowerCase();
      if (clientTopicConfig.allowedPubkeys && !clientTopicConfig.allowedPubkeys.has(lowerPubkey)) {
        if (isDebug) {
          console.log(`${logPrefix} [AUTHZ] ✗ Peer client publish dropped -> ${packet.topic} (pubkey not in CLIENT_ALLOWED_PUBKEYS)`);
        }
        sysMetrics.recordUnauthorizedPublish();
        sysMetrics.recordInboundPeerInvalid(client);
        dropPacketSilently(packet, callback);
        return;
      }

      if (abuseDetector.shouldSilencePacket(lowerPubkey)) {
        if (isDebug) {
          console.log(`${logPrefix} [ABUSE] Silenced peer client publish from muted publisher -> ${packet.topic}`);
        }
        dropPacketSilently(packet, callback);
        return;
      }

      const payloadBuf = ensureBuffer(packet.payload);
      const dedup = checkCrossPathDuplicate(packet.topic, `client:${subtopic}`, payloadBuf, client.id, true);
      if (dedup.duplicate) {
        if (isDebug) {
          console.log(`${logPrefix} [DEDUP] Dropped duplicate peer client packet -> ${packet.topic}`);
        }
        sysMetrics.recordDuplicateFiltered();
        sysMetrics.recordInboundPeerDuplicate(client);
        dropPacketSilently(packet, callback);
        return;
      }

      if (!clientRateLimiter.consume(lowerPubkey)) {
        if (isDebug) {
          console.log(`${logPrefix} [RATE_LIMIT] Dropped peer client publish exceeding client rate limit -> ${packet.topic}`);
        }
        sysMetrics.recordClientRateLimited();
        dropPacketSilently(packet, callback);
        return;
      }

      if (validation.parsedMessage) {
        parsedPayloadCache.set(payloadBuf, validation.parsedMessage);
        (packet as any)._parsedJson = validation.parsedMessage;
      }

      sysMetrics.recordInboundPeerPublish(client, 'client', payloadBuf.length);

      if (isDebug) {
        console.log(`${logPrefix} [AUTHZ] ✓ Peer client publish authorized -> ${packet.topic}`);
      }
      callback(null);
      return;
    }

    const locationCode = validation.normalizedLocation!;

    // Enforce ALLOWED_REGIONS for inbound Peer traffic:
    // Selectively drop unapproved IATA packets without disconnecting the Peer link.
    if (!isRegionAllowed(locationCode, ALLOWED_REGIONS)) {
      if (isDebug) {
        console.log(
          `${logPrefix} [REGION_FILTER] Dropped peer packet for unapproved region "${locationCode}" -> ${packet.topic}`
        );
      }
      sysMetrics.recordInboundPeerRegionFiltered(client);
      dropPacketSilently(packet, callback);
      return;
    }

    if (validation.enrichedPayload) {
      if (validation.enrichedPayload.length > mqttConfig.maxPacketBytes) {
        if (isDebug) {
          console.log(`${logPrefix} [AUTHZ] ✗ Peer publish dropped -> ${packet.topic} (enriched payload exceeds limit ${mqttConfig.maxPacketBytes}B)`);
        }
        sysMetrics.recordUnauthorizedPublish();
        sysMetrics.recordInboundPeerInvalid(client);
        dropPacketSilently(packet, callback);
        return;
      }
      packet.payload = validation.enrichedPayload;
    }
    const payloadBuf = ensureBuffer(packet.payload);

    // Deduplicate cross-path packets (e.g., dual-connected observers or multi-hop topologies)
    const dedup = checkCrossPathDuplicate(packet.topic, subtopic, payloadBuf, client.id, true);
    if (dedup.duplicate) {
      if (isDebug) {
        console.log(`${logPrefix} [DEDUP] Dropped duplicate peer packet -> ${packet.topic}`);
      }
      sysMetrics.recordDuplicateFiltered();
      sysMetrics.recordInboundPeerDuplicate(client);
      dropPacketSilently(packet, callback);
      return;
    }

    if (validation.parsedMessage && validation.originId) {
      parsedPayloadCache.set(payloadBuf, validation.parsedMessage);
      (packet as any)._parsedJson = validation.parsedMessage;

      const originKey = validation.originId;
      let trustState = abuseDetector.getClientStats(originKey);
      if (!trustState) {
        abuseDetector.initializeClient(originKey, `v1_${originKey}`);
        trustState = abuseDetector.getClientStats(originKey);
      }

      if (trustState) {
        trustState.currentIata = locationCode;
        const allowed = abuseDetector.recordPacket(
          { publicKey: originKey } as any,
          packet,
          validation.parsedMessage,
          { fromPeer: true }
        );
        if (!allowed) {
          if (isDebug) {
            console.log(`${logPrefix} [ABUSE] Silenced peer-forwarded packet from muted observer ${originKey.substring(0, 8)}`);
          }
          dropPacketSilently(packet, callback);
          return;
        }
      }

      // Advance lastStatusTimestamps immediately on authorized peer /status publishes so even
      // a broker with 0 local subscribers detects failover to another broker before firing stale LWTs
      if (subtopic === 'status' && validation.parsedMessage.timestamp !== undefined) {
        const peerStatusNow = Date.now();
        const peerRawTs = parseStatusTimestampMs(validation.parsedMessage.timestamp, peerStatusNow);
        if (peerRawTs > 0) {
          const peerEffectiveTs = Math.min(peerRawTs, peerStatusNow + MAX_FUTURE_STATUS_SKEW_MS);
          recordLastStatusTimestamp(originKey, peerEffectiveTs);
        }
      }
    }

    sysMetrics.recordInboundPeerPublish(client, subtopic, payloadBuf.length);

    if (isDebug) {
      console.log(`${logPrefix} [AUTHZ] ✓ Peer publish authorized -> ${packet.topic}`);
    }
    callback(null);
    return;
  }
  
  // Publisher clients can only publish to meshcore/* topics
  if (clientType === ClientType.PUBLISHER) {
    if (!packet.topic.startsWith('meshcore/')) {
      console.log(`${logPrefix} [AUTHZ] ✗ Publish denied -> ${packet.topic} (not meshcore/*)`);
      sysMetrics.recordUnauthorizedPublish();
      callback(new Error('Publishers can only publish to meshcore/* topics'));
      return;
    }

    // Intercept meshcore/client/* before observer IATA validation
    if (isClientTopic(packet.topic)) {
      authorizeClientTopicPublish(
        client,
        packet,
        isWillPacket,
        (client as any).publicKey || '',
        logPrefix,
        callback
      );
      return;
    }

    // Validate topic format
    // Required format: meshcore/{IATA}/{PUBLIC_KEY}/subtopic
    const topicParts = packet.topic.split('/').map(part => part.trim());
    if (topicParts.length < 4) {
      console.log(`${logPrefix} [AUTHZ] ✗ Publish denied -> ${packet.topic} (must be meshcore/IATA/PUBKEY/subtopic format)`);
      sysMetrics.recordUnauthorizedPublish();
      callback(new Error('Topic must be meshcore/IATA/PUBKEY/subtopic format (4 parts required)'));
      return;
    }
    
    const locationCode = topicParts[1].trim();
    const iataRegex = /^[A-Z]{3}$/;
    
    // Reject XXX explicitly (default placeholder value)
    if (locationCode === 'XXX') {
      denyAndClosePublisher(
        client,
        packet,
        isWillPacket,
        logPrefix,
        'XXX not valid, configure actual IATA',
        'Invalid location code: XXX',
        'XXX is a placeholder - please configure your actual IATA location code',
        callback,
        'XXX'
      );
      return;
    }
    
    // Check if this is the special "test" region and normalize it to lowercase
    const isTestRegion = locationCode.toLowerCase() === 'test';
    
    if (!isTestRegion) {
      // First check format (must be 3 uppercase letters, no normalization)
      if (!iataRegex.test(locationCode)) {
        const safeLoc = locationCode.length > 32 ? `${locationCode.slice(0, 32)}...` : locationCode;
        denyAndClosePublisher(
          client,
          packet,
          isWillPacket,
          logPrefix,
          'invalid format',
          `Invalid location format: "${safeLoc}"`,
          'Location must be exactly 3 uppercase letters (e.g., SEA, PDX, BOS) or "test"',
          callback,
          'INVALID'
        );
        return;
      }
      
      // Then check if it's a valid IATA code (or explicitly permitted in ALLOWED_REGIONS)
      if (!ALLOWED_REGIONS?.has(locationCode.toUpperCase()) && !isValidIATACode(locationCode)) {
        denyAndClosePublisher(
          client,
          packet,
          isWillPacket,
          logPrefix,
          'invalid IATA',
          `Invalid IATA code: "${locationCode}"`,
          'Location must be a valid IATA international airport code or "test"',
          callback,
          locationCode
        );
        return;
      }
    }
    
    // Validate public key in topic (required - topicParts[2])
    const topicPublicKey = topicParts[2].trim().toUpperCase();
    
    // Validate it looks like a public key (64 hex chars)
    if (!/^[0-9A-F]{64}$/i.test(topicPublicKey)) {
      denyAndClosePublisher(
        client,
        packet,
        isWillPacket,
        logPrefix,
        'invalid pubkey format',
        'Invalid public key format in topic',
        'Public key in topic must be 64 hex characters',
        callback
      );
      return;
    }
    
    // Validate topic public key matches authenticated client
    const clientPublicKey = (client as any).publicKey.toUpperCase();
    if (topicPublicKey !== clientPublicKey) {
      denyAndClosePublisher(
        client,
        packet,
        isWillPacket,
        logPrefix,
        'pubkey mismatch',
        'Public key mismatch',
        'Public key in topic must match authenticated public key',
        callback
      );
      return;
    }

    const normalizedLocation = isTestRegion ? 'test' : locationCode.toUpperCase();

    // Enforce ALLOWED_REGIONS for Observer connections:
    // Immediately drop the packet, block the Observer's public key for 1 minute, and terminate the session.
    if (!isRegionAllowed(normalizedLocation, ALLOWED_REGIONS)) {
      denyAndClosePublisher(
        client,
        packet,
        isWillPacket,
        logPrefix,
        `unapproved IATA region: "${normalizedLocation}"`,
        `Unapproved IATA region: "${normalizedLocation}" (blocking observer for 60s)`,
        `IATA region "${normalizedLocation}" is not permitted on this broker`,
        callback,
        normalizedLocation
      );
      return;
    }

    const subtopic = topicParts.slice(3).join('/');

    // Protect /internal subtopic: only the broker may publish to /internal; direct client publishing is dropped silently
    if (subtopic === 'internal' || subtopic.startsWith('internal/') || subtopic.includes('/internal')) {
      if (isDebug) {
        console.log(`${logPrefix} [AUTHZ] ✗ Publish dropped -> ${packet.topic} (clients cannot publish to /internal directly)`);
      }
      sysMetrics.recordUnauthorizedPublish();
      dropPacketSilently(packet, callback);
      return;
    }

    // Enforce subtopic allowlist without disconnecting the client
    if (!ALLOWED_PUBLISHER_SUBTOPICS.has(subtopic)) {
      if (isDebug) {
        console.log(`${logPrefix} [AUTHZ] ✗ Publish dropped -> ${packet.topic} (disallowed subtopic: ${subtopic})`);
      }
      sysMetrics.recordUnauthorizedPublish();
      dropPacketSilently(packet, callback);
      return;
    }

    // Normalize the topic to UPPERCASE for IATA codes and public key component
    const normalizedTopic = `meshcore/${normalizedLocation}/${clientPublicKey}/${subtopic}`;
    (client as any).currentIata = normalizedLocation;
    
    if (packet.topic !== normalizedTopic) {
      if (isDebug) {
        console.log(`${logPrefix} [AUTHZ] Normalized topic: ${packet.topic} -> ${normalizedTopic}`);
      }
      packet.topic = normalizedTopic;
    }

    // Special handling for serial/responses - payload is a JWT string, not JSON
    if (subtopic === 'serial/responses') {
      const payload = packet.payload.toString('utf-8');
      const jwtParts = payload.split('.');
      if (jwtParts.length !== 3) {
        console.log(`${logPrefix} [AUTHZ] ✗ Publish denied -> ${packet.topic} (invalid JWT format)`);
        sysMetrics.recordUnauthorizedPublish();
        callback(new Error('serial/responses payload must be a valid JWT'));
        return;
      }
      const base64urlRegex = /^[A-Za-z0-9_-]+$/;
      if (!jwtParts.every(part => base64urlRegex.test(part))) {
        console.log(`${logPrefix} [AUTHZ] ✗ Publish denied -> ${packet.topic} (invalid JWT encoding)`);
        sysMetrics.recordUnauthorizedPublish();
        callback(new Error('serial/responses payload must be a valid JWT'));
        return;
      }
      if (isDebug) {
        console.log(`${logPrefix} [AUTHZ] ✓ Publish authorized (serial response) -> ${packet.topic}`);
      }
      callback(null);
      return;
    }

    // Validate that the message is a JSON object and origin_id matches the authenticated public key
    try {
      let message = getParsedJson(packet.payload);
      if (!message || typeof message !== 'object' || Array.isArray(message)) {
        console.log(`${logPrefix} [AUTHZ] ✗ Publish denied -> ${packet.topic} (payload must be a JSON object)`);
        sysMetrics.recordUnauthorizedPublish();
        callback(new Error('Message must be a JSON object'));
        return;
      }

      if (subtopic === 'packets' && (message.origin_id === undefined || message.origin_id === '')) {
        // OffbandMesh #727 sec4 omits origin_id on /packets; bind from verified topic/session pubkey
        const enrichedMessage = { ...message, origin_id: clientPublicKey };
        const enrichedBuf = Buffer.from(JSON.stringify(enrichedMessage), 'utf-8');
        if (enrichedBuf.length > mqttConfig.maxPacketBytes) {
          console.log(`${logPrefix} [AUTHZ] ✗ Publish denied -> ${packet.topic} (enriched payload exceeds limit ${mqttConfig.maxPacketBytes}B)`);
          sysMetrics.recordUnauthorizedPublish();
          callback(new Error(`Payload size exceeds maximum allowed size of ${mqttConfig.maxPacketBytes} bytes`));
          return;
        }
        packet.payload = enrichedBuf;
        parsedPayloadCache.set(enrichedBuf, enrichedMessage);
        message = enrichedMessage;
        if (isDebug) {
          console.log(`${logPrefix} [AUTHZ] Populated missing origin_id on /packets from authenticated pubkey`);
        }
      } else {
        if (typeof message.origin_id !== 'string' || !message.origin_id.trim()) {
          console.log(`${logPrefix} [AUTHZ] ✗ Publish denied -> ${packet.topic} (missing origin_id)`);
          sysMetrics.recordUnauthorizedPublish();
          callback(new Error('Message must contain origin_id field'));
          return;
        }

        const messageOriginId = message.origin_id.trim().toUpperCase();
        const normalizedClientKey = clientPublicKey.toUpperCase();

        if (messageOriginId !== normalizedClientKey) {
          console.log(`${logPrefix} [AUTHZ] ✗ Publish denied -> ${packet.topic} (origin_id mismatch)`);
          sysMetrics.recordUnauthorizedPublish();
          callback(new Error('origin_id must match authenticated public key'));
          return;
        }
      }

      (packet as any)._parsedJson = message;

      // Track with abuse detector and enforce 4-hour temporary mute timeout if enabled
      const trustState = abuseDetector.getClientStats(clientPublicKey);
      let allowed = true;
      if (trustState) {
        const prevStatus = trustState.status;
        abuseDetector.checkIataChange(trustState, normalizedLocation);
        allowed = abuseDetector.recordPacket(client, packet, message);

        if (prevStatus !== trustState.status) {
          maybePublishInternalState(
            normalizedLocation,
            clientPublicKey,
            (client as any).tokenPayload,
            trustState,
            logPrefix,
            true
          );
        }
      }

      if (!allowed) {
        if (isDebug) {
          console.log(`${logPrefix} [ABUSE] Silenced packet from muted publisher -> ${packet.topic}`);
        }
        dropPacketSilently(packet, callback);
        return;
      }

      // Check cross-path deduplication (drops for local subscribers if already received from a peer or second connection,
      // while preserving outbound peer forwarding if the prior copy came from a peer)
      const payloadBuf = ensureBuffer(packet.payload);
      const dedup = checkCrossPathDuplicate(packet.topic, subtopic, payloadBuf, client.id, false);
      if (dedup.duplicate) {
        if (dedup.shouldForwardToPeers && peerBridgeManager) {
          peerBridgeManager.forwardLocalPacket({
            topic: packet.topic,
            payload: payloadBuf,
            qos: packet.qos,
            retain: packet.retain,
          });
        }
        if (isDebug) {
          console.log(`${logPrefix} [DEDUP] Dropped cross-path duplicate packet -> ${packet.topic}`);
        }
        sysMetrics.recordDuplicateFiltered();
        dropPacketSilently(packet, callback);
        return;
      }

      // Handle terminating LWT /status publishes: defer across grace window so rapid reconnects
      // cancel spurious "offline" flickers, and advance stale CONNECT-time timestamps to >= lastTs
      if (isWillPacket && subtopic === 'status') {
        const willTopic = packet.topic;
        const willQos: 0 | 1 = packet.qos === 1 ? 1 : 0;
        const originalPayloadBuf = ensureBuffer(packet.payload);

        if (LWT_GRACE_MS > 0) {
          const existingPending = pendingPublisherWills.get(clientPublicKey);
          if (existingPending) {
            clearTimeout(existingPending.timer);
          }

          const timer = setTimeout(() => {
            pendingPublisherWills.delete(clientPublicKey);
            if (isShuttingDown) {
              return;
            }
            const activeSet = activePublishersByKey.get(clientPublicKey);
            if (activeSet && activeSet.size > 0) {
              if (isDebug) {
                console.log(`${logPrefix} [LWT] Skipping deferred LWT (publisher already online)`);
              }
              return;
            }
            const refreshedBuf = refreshLwtPayloadIfStale(message, clientPublicKey, originalPayloadBuf, client);
            if (!refreshedBuf) {
              if (isDebug) {
                console.log(`${logPrefix} [LWT] Dropping stale deferred LWT (newer status received from another session or peer)`);
              }
              sysMetrics.recordStaleStatusFiltered();
              return;
            }
            (aedes as any).publish(
              {
                cmd: 'publish',
                topic: willTopic,
                payload: refreshedBuf,
                qos: willQos,
                dup: false,
                retain: false,
              },
              client,
              (err: any) => {
                if (err) {
                  console.error(`${logPrefix} [LWT] Failed to publish deferred LWT:`, err);
                }
              }
            );
          }, LWT_GRACE_MS);

          if (timer.unref) {
            timer.unref();
          }

          pendingPublisherWills.set(clientPublicKey, {
            timer,
            topic: willTopic,
            qos: willQos,
            message,
            payloadBuf: originalPayloadBuf,
            client,
            scheduledAt: Date.now(),
          });

          if (isDebug) {
            console.log(`${logPrefix} [LWT] Deferred LWT publish for ${LWT_GRACE_MS}ms -> ${willTopic}`);
          }
          dropPacketSilently(packet, callback);
          return;
        }

        // LWT_GRACE_MS === 0: suppress if another session for this observer is already active
        const activeSet = activePublishersByKey.get(clientPublicKey);
        if (activeSet) {
          for (const activeClient of activeSet) {
            if (activeClient !== client) {
              if (isDebug) {
                console.log(`${logPrefix} [LWT] Suppressing LWT (another session already active)`);
              }
              dropPacketSilently(packet, callback);
              return;
            }
          }
        }

        const refreshedBuf = refreshLwtPayloadIfStale(message, clientPublicKey, originalPayloadBuf, client);
        if (!refreshedBuf) {
          if (isDebug) {
            console.log(`${logPrefix} [LWT] Dropping stale LWT (newer status received from another session or peer)`);
          }
          sysMetrics.recordStaleStatusFiltered();
          dropPacketSilently(packet, callback);
          return;
        }
        if (refreshedBuf !== originalPayloadBuf) {
          packet.payload = refreshedBuf;
          (packet as any)._parsedJson = getParsedJson(refreshedBuf);
        }
        if (isDebug) {
          console.log(`${logPrefix} [AUTHZ] ✓ LWT publish authorized -> ${packet.topic}`);
        }
        callback(null);
        return;
      }

      if (subtopic === 'status' && message.timestamp !== undefined) {
        const nowMs = Date.now();
        const ownRawTs = parseStatusTimestampMs(message.timestamp, nowMs);
        if (ownRawTs > 0) {
          const ownEffectiveTs = Math.min(ownRawTs, nowMs + MAX_FUTURE_STATUS_SKEW_MS);
          (client as any).lastOwnStatusTs = Math.max((client as any).lastOwnStatusTs || 0, ownEffectiveTs);
        }
      }
      
      if (isDebug) {
        console.log(`${logPrefix} [AUTHZ] ✓ Publish authorized -> ${packet.topic}`);
      }
      
      // Publish JWT payload to /internal topic (throttled to once per 30s or status change)
      maybePublishInternalState(
        normalizedLocation,
        clientPublicKey,
        (client as any).tokenPayload,
        trustState,
        logPrefix,
        false
      );
      
      callback(null);
    } catch (error) {
      console.log(`${logPrefix} [AUTHZ] ✗ Publish denied -> ${packet.topic} (invalid JSON or validation error)`);
      sysMetrics.recordUnauthorizedPublish();
      callback(new Error('Invalid message format or origin_id validation failed'));
    }
    return;
  }
  
  // Unknown client type
  console.log(`${logPrefix} [AUTHZ] ✗ Publish denied -> ${packet.topic} (unknown client type)`);
  sysMetrics.recordUnauthorizedPublish();
  callback(new Error('Unknown client type'));
};

aedes.authorizeSubscribe = (client, subscription, callback) => {
  if (!client) {
    callback(new Error('No client'));
    return;
  }

  // Never allow subscriptions to internal silent-drop sink topic
  if (subscription.topic === '$drop' || subscription.topic.startsWith('$drop/')) {
    callback(new Error('Cannot subscribe to internal drop topic'));
    return;
  }
  
  const logPrefix = getClientLogPrefix(client);
  const clientType = (client as any).clientType;

  // Enforce maximum topic length before parsing segments or storing/logging topic strings
  if (subscription.topic && subscription.topic.length > MAX_TOPIC_LENGTH) {
    const safeTopic = formatTopicForLog(subscription.topic);
    console.log(`${logPrefix} [AUTHZ] ✗ Subscribe denied -> ${safeTopic} (topic length ${subscription.topic.length}B exceeds limit ${MAX_TOPIC_LENGTH}B)`);
    if (clientType === ClientType.PUBLISHER) {
      const clientPublicKey = ((client as any).publicKey || '').toUpperCase();
      if (clientPublicKey) {
        observerRegionBlocklist.block(clientPublicKey, 'INVALID');
      }
      suppressWill(client);
      callback(new Error(`Topic exceeds maximum allowed length of ${MAX_TOPIC_LENGTH} bytes`));
      client.close();
      return;
    }
    if (clientType === ClientType.CLIENT_PUBLISHER) {
      closeUnauthorizedClient(client);
    }
    callback(new Error(`Topic exceeds maximum allowed length of ${MAX_TOPIC_LENGTH} bytes`));
    return;
  }

  // Role 5 CoreDrive client publishers are strictly publish-only
  if (clientType === ClientType.CLIENT_PUBLISHER) {
    console.log(`${logPrefix} [AUTHZ] ✗ Subscribe denied (client_publisher) -> ${subscription.topic}`);
    closeUnauthorizedClient(client);
    callback(new Error('Client publisher accounts are publish-only'));
    return;
  }

  // Peer clients are publish-only
  if (clientType === ClientType.PEER) {
    console.log(`${logPrefix} [AUTHZ] ✗ Subscribe denied (peer) -> ${subscription.topic}`);
    callback(new Error('Peer clients are publish-only'));
    return;
  }
  
  // Publisher clients cannot subscribe (publish-only) - EXCEPT their own serial/commands topic
  if (clientType === ClientType.PUBLISHER) {
    if (subscription.topic.endsWith('/serial/commands')) {
      const parts = subscription.topic.split('/');
      if (parts.length === 5 && parts[0] === 'meshcore' && parts[3] === 'serial') {
        const iata = parts[1].trim();
        const topicPublicKey = parts[2].toUpperCase();
        const clientPublicKey = ((client as any).publicKey || '').toUpperCase();
        if (topicPublicKey === clientPublicKey && clientPublicKey.length === 64) {
          const isTestRegion = iata.toLowerCase() === 'test';
          const normalizedIata = isTestRegion ? 'test' : iata.toUpperCase();
          const safeIata = iata.length > 32 ? `${iata.slice(0, 32)}...` : iata;
          let badReason: string | null = null;
          let errMessage = '';
          let blockCode = normalizedIata;

          if (iata === 'XXX') {
            badReason = 'XXX is a placeholder location code';
            errMessage = 'XXX is a placeholder - please configure your actual IATA location code';
            blockCode = 'XXX';
          } else if (!isTestRegion && !/^[A-Z]{3}$/.test(iata)) {
            badReason = `Invalid location format: "${safeIata}"`;
            errMessage = 'Location must be exactly 3 uppercase letters (e.g., SEA, PDX, BOS) or "test"';
            blockCode = 'INVALID';
          } else if (!isTestRegion && !ALLOWED_REGIONS?.has(normalizedIata) && !isValidIATACode(iata)) {
            badReason = `Invalid IATA code: "${iata}"`;
            errMessage = 'Location must be a valid IATA international airport code or "test"';
          } else if (!isRegionAllowed(normalizedIata, ALLOWED_REGIONS)) {
            badReason = `Unapproved IATA region: "${normalizedIata}"`;
            errMessage = `IATA region "${normalizedIata}" is not permitted on this broker`;
          }

          if (badReason) {
            console.log(`${logPrefix} [AUTHZ] ✗ Subscribe denied -> ${formatTopicForLog(subscription.topic)} (${badReason})`);
            console.log(`${logPrefix} [DISCONNECT] Closing client and blocking observer for 60s - ${badReason}`);
            observerRegionBlocklist.block(clientPublicKey, blockCode);
            suppressWill(client);
            callback(new Error(errMessage));
            client.close();
            return;
          }
          console.log(`${logPrefix} [AUTHZ] ✓ Subscribe authorized (own serial/commands) -> ${subscription.topic}`);
          callback(null, subscription);
          return;
        }
      }
    }
    console.log(`${logPrefix} [AUTHZ] ✗ Subscribe denied (publisher) -> ${subscription.topic}`);
    console.log(`${logPrefix} [DISCONNECT] Closing client - Publishers cannot subscribe`);
    suppressWill(client);
    callback(new Error('Publisher clients are publish-only'));
    client.close();
    return;
  }
  
  // Subscriber clients can subscribe to any topic (they're listeners)
  if (clientType === ClientType.SUBSCRIBER) {
    console.log(`${logPrefix} [AUTHZ] ✓ Subscribe authorized -> ${subscription.topic}`);
    callback(null, subscription);
    return;
  }
  
  // Unknown client type
  console.log(`${logPrefix} [AUTHZ] ✗ Subscribe denied -> ${subscription.topic} (unknown client type)`);
  callback(new Error('Unknown client type'));
};

// Authorization handler for forwarding messages to subscribers (filter sensitive data)
aedes.authorizeForward = (client, packet) => {
  if (packet.topic === '$drop') {
    return null;
  }

  if (!client) {
    return packet;
  }
  
  const clientType = (client as any).clientType;
  const role = (client as any).role;
  
  // Block $SYS/* messages for non-admin subscribers (only role 1 can see system topics)
  if (clientType === ClientType.SUBSCRIBER && role !== SubscriberRole.ADMIN) {
    if (packet.topic.startsWith('$SYS/')) {
      return null;
    }
  }
  
  // Critical: Block /internal topics for non-admin subscribers (contains PII)
  if (clientType === ClientType.SUBSCRIBER && role !== SubscriberRole.ADMIN) {
    if (packet.topic.includes('/internal')) {
      return null;
    }
  }
  
  // Block /serial/* topics for non-admin subscribers (remote serial access is admin-only)
  if (clientType === ClientType.SUBSCRIBER && role !== SubscriberRole.ADMIN) {
    if (packet.topic.includes('/serial/')) {
      return null;
    }
  }

  // Block mobile CoreDrive GPS topics (meshcore/client/*) from LIMITED subscribers by default
  if (
    clientType === ClientType.SUBSCRIBER &&
    role === SubscriberRole.LIMITED &&
    !clientTopicConfig.allowLimitedSubscribers &&
    packet.topic.startsWith('meshcore/client/')
  ) {
    return null;
  }
  
  // Prevent stale status messages from overwriting newer ones (LWT race condition)
  if (packet.topic.endsWith('/status') && packet.payload && packet.payload.length > 0) {
    try {
      const message = getParsedJson(packet.payload);
      const originId = typeof message?.origin_id === 'string' ? message.origin_id.trim().toUpperCase() : '';
      const now = Date.now();
      const rawTimestamp = message?.timestamp !== undefined ? parseStatusTimestampMs(message.timestamp, now) : 0;
      
      if (originId && rawTimestamp && !isNaN(rawTimestamp)) {
        // Clamp future timestamps to prevent future-timestamp poisoning DoS
        const effectiveTimestamp = Math.min(rawTimestamp, now + MAX_FUTURE_STATUS_SKEW_MS);
        const lastTimestamp = lastStatusTimestamps.get(originId) || 0;
        
        if (effectiveTimestamp < lastTimestamp) {
          if (isDebug) {
            console.log(`[FILTER] Blocking stale status message for ${originId.substring(0, 8)} (${new Date(effectiveTimestamp).toISOString()} < ${new Date(lastTimestamp).toISOString()})`);
          }
          sysMetrics.recordStaleStatusFiltered();
          return null;
        }

        recordLastStatusTimestamp(originId, effectiveTimestamp);
      }
    } catch (error) {
      if (isDebug) {
        console.debug(`[FILTER] Failed to parse status message for timestamp check:`, error);
      }
    }
  }
  
  // Only filter for LIMITED role subscribers (role 3), caching the filtered Buffer in WeakMap
  if (clientType === ClientType.SUBSCRIBER && role === SubscriberRole.LIMITED) {
    const isStatus = packet.topic.endsWith('/status');
    const isPackets = !isStatus && packet.topic.endsWith('/packets');

    if ((isStatus || isPackets) && packet.payload && packet.payload.length > 0) {
      const payloadBuf = ensureBuffer(packet.payload);
      const cachedPayload = limitedPayloadCache.get(payloadBuf);
      if (cachedPayload !== undefined) {
        return cachedPayload === payloadBuf ? packet : { ...packet, payload: cachedPayload };
      }

      try {
        const message = getParsedJson(payloadBuf);
        if (message && typeof message === 'object') {
          if (isStatus) {
            if (
              message.stats !== undefined ||
              message.model !== undefined ||
              message.firmware_version !== undefined
            ) {
              const copy = { ...message };
              delete copy.stats;
              delete copy.model;
              delete copy.firmware_version;
              const filteredBuf = Buffer.from(JSON.stringify(copy));
              limitedPayloadCache.set(payloadBuf, filteredBuf);
              return { ...packet, payload: filteredBuf };
            }
          } else if (isPackets) {
            if (
              message.SNR !== undefined ||
              message.RSSI !== undefined ||
              message.score !== undefined
            ) {
              const copy = { ...message };
              delete copy.SNR;
              delete copy.RSSI;
              delete copy.score;
              const filteredBuf = Buffer.from(JSON.stringify(copy));
              limitedPayloadCache.set(payloadBuf, filteredBuf);
              return { ...packet, payload: filteredBuf };
            }
          }
        }
        // Cache original payload reference when no fields needed stripping
        limitedPayloadCache.set(payloadBuf, payloadBuf);
      } catch (error) {
        if (isDebug) {
          console.debug(`[FILTER] Failed to parse message for Role 3 filtering:`, error);
        }
      }
    }
  }
  
  return packet;
};

// Event handlers
aedes.on('client', (client) => {
  // Link stream to client if available
  (client as any).stream = (client as any).conn;
  if ((client as any).conn) {
    ((client as any).conn as any).client = client;
  }
  
  const logPrefix = getClientLogPrefix(client);
  console.log(`${logPrefix} [CLIENT] Connected (IP: ${(client as any).conn?.clientIP || 'unknown'})`);
  
  // Track when this client connected for disconnect timing and $SYS metrics
  (client as any).connectedAt = Date.now();
  sysMetrics.recordClientConnected((aedes as any).connectedClients || 1);

  if ((client as any).clientType === ClientType.PUBLISHER && (client as any).publicKey) {
    const pubKey = String((client as any).publicKey).toUpperCase();
    let activeSet = activePublishersByKey.get(pubKey);
    if (!activeSet) {
      activeSet = new Set();
      activePublishersByKey.set(pubKey, activeSet);
    }
    activeSet.add(client);

    // Cancel any deferred LWT waiting in the grace window once the replacement session is registered
    const pendingWill = pendingPublisherWills.get(pubKey);
    if (pendingWill) {
      clearTimeout(pendingWill.timer);
      pendingPublisherWills.delete(pubKey);
      if (isDebug) {
        console.log(
          `${logPrefix} [LWT] Cancelled pending LWT (reconnected within ${Date.now() - pendingWill.scheduledAt}ms)`
        );
      }
    }
  }
  
  // Hook into the client's stream close event when debug logging is enabled
  const stream = (client as any).stream;
  if (stream && isDebug) {
    const originalClose = stream.close?.bind(stream);
    const originalDestroy = stream.destroy?.bind(stream);
    
    (stream as any).close = function(...args: any[]) {
      console.log(`${logPrefix} [STREAM] close() called (server-initiated close)`);
      if (originalClose) originalClose(...args);
    };
    
    (stream as any).destroy = function(...args: any[]) {
      console.log(`${logPrefix} [STREAM] destroy() called - error: ${args[0]?.message || 'none'}`);
      if (originalDestroy) originalDestroy(...args);
    };
  }
});

aedes.on('clientDisconnect', (client) => {
  const logPrefix = getClientLogPrefix(client);
  const connectedAt = (client as any).connectedAt;
  const duration = connectedAt ? Math.round((Date.now() - connectedAt) / 1000) : 'unknown';
  
  console.log(`${logPrefix} [CLIENT] Disconnected (connected for ${duration}s)`);
  sysMetrics.recordClientDisconnected();
  
  if (client) {
    if (isDebug) {
      console.log(`${logPrefix} [CLIENT] Disconnect details - clientType: ${(client as any).clientType}, publicKey: ${(client as any).publicKey?.substring(0, 8)}`);
    }
    
    // Clean up publisher, subscriber, peer, and client_publisher tracking
    const clientType = (client as any).clientType;
    if (clientType === ClientType.PUBLISHER && (client as any).publicKey) {
      const pubKey = String((client as any).publicKey).toUpperCase();
      const activeSet = activePublishersByKey.get(pubKey);
      if (activeSet) {
        activeSet.delete(client);
        if (activeSet.size === 0) {
          activePublishersByKey.delete(pubKey);
        }
      }
    }
    releaseClientConnectionSlot(client);
  }
});

aedes.on('publish', (packet, client) => {
  // Ignore silently dropped packets
  if (packet.topic === '$drop') {
    return;
  }

  sysMetrics.recordPublish(packet.topic, packet.payload.length, Boolean(packet.retain), Boolean(client));

  // Strict Origin-Only Peer Forwarding:
  // ONLY forward packets published directly by local publishers (ClientType.PUBLISHER,
  // or ClientType.CLIENT_PUBLISHER when PEER_FORWARD_CLIENT_TOPICS=true).
  // NEVER forward packets received from another peer broker (ClientType.PEER).
  const senderType = (client as any)?.clientType;
  if (
    peerBridgeManager &&
    client &&
    (senderType === ClientType.PUBLISHER ||
      (senderType === ClientType.CLIENT_PUBLISHER && clientTopicConfig.peerForwardEnabled))
  ) {
    peerBridgeManager.forwardLocalPacket(packet);
  }

  if (isDebug) {
    if (client) {
      const logPrefix = getClientLogPrefix(client);
      console.log(`${logPrefix} [PUBLISH] ${packet.topic} (${packet.payload.length} bytes)`);
    } else if (!packet.topic.startsWith('$SYS/')) {
      console.log(`[PUBLISH] Internal -> ${packet.topic} (${packet.payload.length} bytes)`);
    }
  }
});

aedes.on('subscribe', (subscriptions, client) => {
  const logPrefix = getClientLogPrefix(client);
  console.log(`${logPrefix} [SUBSCRIBE] Attempting to subscribe to: ${subscriptions.map(s => s.topic).join(', ')}`);
});

aedes.on('clientError', (client, err) => {
  releaseClientConnectionSlot(client);
  const logPrefix = getClientLogPrefix(client);
  console.log(`${logPrefix} [ERROR] Client error: ${err.message}`);
});

aedes.on('connectionError', (client, err) => {
  releaseClientConnectionSlot(client);
  if (isDebug) {
    const logPrefix = client ? getClientLogPrefix(client) : '[C:unknown]';
    console.log(`${logPrefix} [ERROR] Connection error: ${err.message}`);
  }
});

// Create HTTP server for WebSocket
const httpServer = createServer((req, res) => {
  const clientIP = getClientIP(req, mqttConfig.trustedProxies);

  // Reject HTTP requests from blocked IPs
  if (rateLimiter.isBlocked(clientIP)) {
    console.log(`[RATE_LIMIT] Rejecting HTTP request from blocked IP: ${clientIP}`);
    req.socket.destroy();
    return;
  }

  // If this is not a WebSocket upgrade request, handle standard HTTP request
  if (!req.headers.upgrade || req.headers.upgrade.toLowerCase() !== 'websocket') {
    const reqPath = (req.url || '/').split('?')[0];
    if (reqPath === '/health' || reqPath === '/healthz') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ status: 'ok', service: 'MeshCore MQTT Broker' }));
      return;
    }

    if (HTTP_REDIRECT_URL) {
      if (isDebug) {
        console.log(`[HTTP] Non-WebSocket request from ${clientIP}, redirecting to ${HTTP_REDIRECT_URL}`);
      }
      res.writeHead(302, { 'Location': HTTP_REDIRECT_URL });
      res.end();
      return;
    }

    if (isDebug) {
      console.log(`[HTTP] Non-WebSocket status request from ${clientIP}`);
    }
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ status: 'ok', service: 'MeshCore MQTT Broker' }));
    return;
  }
});

// Create WebSocket server with bounded maxPayload to prevent unauthenticated memory exhaustion
const wsServer = new WebSocketServer({
  server: httpServer,
  maxPayload: 1024 * 1024 // 1MB max frame size
});

wsServer.on('connection', (ws, req) => {
  try {
    const clientIP = getClientIP(req, mqttConfig.trustedProxies);
    
    // Check if IP is blocked
    if (rateLimiter.isBlocked(clientIP)) {
      console.log(`[RATE_LIMIT] Rejecting connection from blocked IP: ${clientIP}`);
      ws.terminate();
      return;
    }
    
    if (isDebug) {
      console.log(`[WEBSOCKET] New WebSocket connection from ${clientIP}`);
    }
  
    // Enable WebSocket ping/pong logging (ws v8 autoPong: true already replies with PONG)
    ws.on('ping', () => {
      if (isDebug) {
        console.log(`[WEBSOCKET] Received WebSocket PING from ${clientIP} (autoPong enabled)`);
      }
    });
    
    ws.on('pong', () => {
      if (isDebug) {
        console.log(`[WEBSOCKET] Received WebSocket PONG from ${clientIP}`);
      }
    });
    
    // Handle WebSocket errors
    ws.on('error', (error) => {
      console.error('[WEBSOCKET] Error from %s: %s', clientIP, error.message);
    });
    
    // Create per-connection MQTT packet validator with headroom for topic and header bytes
    const packetValidator = new MqttStreamValidator(mqttConfig.maxPacketBytes + 4096);

    // Create a duplex stream from the WebSocket
    const stream = new Duplex({
      read() {
        if (ws.readyState === ws.OPEN) {
          ws.resume();
        }
      },
      write(chunk, encoding, callback) {
        if (ws.readyState === ws.OPEN) {
          if (isDebug && chunk instanceof Buffer && chunk.length >= 2 && chunk[0] === 0xD0) {
            const clientInfo = (stream as any).client;
            if (clientInfo) {
              const logPrefix = getClientLogPrefix(clientInfo);
              console.log(`${logPrefix} [MQTT] Sending PINGRESP (PONG) to client`);
            } else {
              console.log(`[MQTT] Sending PINGRESP (PONG) to unauthenticated client`);
            }
          }
          
          ws.send(chunk, (error) => {
            if (error && (error as any).code !== 'EPIPE') {
              const clientInfo = (stream as any).client;
              if (clientInfo) {
                const logPrefix = getClientLogPrefix(clientInfo);
                console.error(`${logPrefix} [WEBSOCKET] Send error:`, error);
              } else {
                console.error('[WEBSOCKET] Send error:', error);
              }
            }
            callback(error);
          });
        } else {
          callback(new Error('WebSocket not open'));
        }
      }
    });

    // Forward WebSocket messages to the stream with validation and backpressure handling
    ws.on('message', (data) => {
      const buf = Buffer.isBuffer(data)
        ? data
        : Array.isArray(data)
          ? Buffer.concat(data)
          : Buffer.from(data);

      const valErr = packetValidator.processChunk(buf);
      if (valErr) {
        const clientInfo = (stream as any).client;
        const logPrefix = clientInfo ? getClientLogPrefix(clientInfo) : '[C:unauth]';
        console.log(`${logPrefix} [MQTT] ✗ Connection dropped: ${valErr.message} from ${clientIP}`);
        ws.terminate();
        stream.destroy();
        return;
      }

      if (isDebug && buf.length >= 2 && buf[0] === 0xC0) {
        const clientInfo = (stream as any).client;
        if (clientInfo) {
          const logPrefix = getClientLogPrefix(clientInfo);
          console.log(`${logPrefix} [MQTT] Received PINGREQ (PING) from client`);
        } else {
          console.log('[MQTT] Received PINGREQ (PING) from unauthenticated client');
        }
      }
      const canAcceptMore = stream.push(buf);
      if (!canAcceptMore && ws.readyState === ws.OPEN) {
        ws.pause();
      }
    });

    // Store client IP and transport on stream for logging and $SYS metrics
    (stream as any).clientIP = clientIP;
    (stream as any).transport = 'websocket';
    (stream as any).authenticated = false;
    
    // Handle WebSocket close
    ws.on('close', (code, reason) => {
      const clientInfo = (stream as any).client;
      if (clientInfo) {
        releaseClientConnectionSlot(clientInfo);
      }
      const wasAuthenticated = (stream as any).authenticated;
      const isTrustedPeer = Boolean((stream as any).trustedPeer);
      const isRegionBlocked = Boolean((stream as any).regionBlocked);
      const hasValidAuth = clientInfo && (clientInfo as any).clientType;
      
      if (hasValidAuth) {
        if (isDebug) {
          const logPrefix = getClientLogPrefix(clientInfo);
          console.log(`${logPrefix} [WEBSOCKET] Connection closed from ${clientIP} - Code: ${code}, Reason: ${reason.toString() || 'none'}`);
        }
      } else {
        console.log(`[C:${clientInfo?.id || 'null'}] [WEBSOCKET] Connection closed (unauthenticated) from ${clientIP} - Code: ${code}, Reason: ${reason.toString() || 'none'}`);
        
        if (!wasAuthenticated && !isTrustedPeer && !isRegionBlocked) {
          const blocked = rateLimiter.recordFailure(clientIP);
          if (blocked) {
            console.log(`[RATE_LIMIT] IP ${clientIP} has been blocked`);
          }
        }
      }
      if (!stream.destroyed) {
        stream.push(null);
      }
    });

    // Handle stream end or destroy (e.g. when Aedes calls client.close() -> conn.destroy())
    stream.on('end', () => {
      if (isDebug) {
        const clientInfo = (stream as any).client;
        if (clientInfo) {
          const logPrefix = getClientLogPrefix(clientInfo);
          console.log(`${logPrefix} [STREAM] Stream ended, closing WebSocket`);
        } else {
          console.log('[STREAM] Stream ended (unauthenticated), closing WebSocket');
        }
      }
      ws.close();
    });

    stream.on('close', () => {
      if (ws.readyState === ws.OPEN || ws.readyState === ws.CONNECTING) {
        ws.close();
      }
    });

    // Pass the stream to Aedes
    aedes.handle(stream);
  } catch (error) {
    console.error('[WEBSOCKET] Error handling connection:', error);
    try {
      ws.terminate();
    } catch (e) {
      // Ignore errors when terminating
    }
  }
});

// Create optional TCP server for raw MQTT connections (e.g. Mosquitto bridge)
let tcpServer: any = null;
if (ENABLE_TCP) {
  tcpServer = createTcpServer((socket: any) => {
    const rawIP = socket.remoteAddress || 'unknown';
    const clientIP = rawIP.startsWith('::ffff:') ? rawIP.slice(7) : rawIP;

    if (rateLimiter.isBlocked(clientIP)) {
      console.log(`[RATE_LIMIT] Rejecting TCP connection from blocked IP: ${clientIP}`);
      socket.destroy();
      return;
    }

    if (isDebug) {
      console.log(`[TCP] New TCP MQTT connection from ${clientIP}`);
    }
    (socket as any).clientIP = clientIP;
    (socket as any).transport = 'tcp';
    (socket as any).authenticated = false;

    const packetValidator = new MqttStreamValidator(mqttConfig.maxPacketBytes + 4096);
    socket.on('data', (chunk: Buffer) => {
      const valErr = packetValidator.processChunk(chunk);
      if (valErr) {
        const clientInfo = (socket as any).client;
        const logPrefix = clientInfo ? getClientLogPrefix(clientInfo) : '[C:unauth]';
        console.log(`${logPrefix} [TCP] ✗ Connection dropped: ${valErr.message} from ${clientIP}`);
        socket.destroy();
      }
    });

    socket.on('error', (error: Error) => {
      console.error('[TCP] Error from %s: %s', clientIP, error.message);
    });

    socket.on('close', () => {
      const clientInfo = (socket as any).client;
      if (clientInfo) {
        releaseClientConnectionSlot(clientInfo);
      }
      const wasAuthenticated = (socket as any).authenticated;
      const isTrustedPeer = Boolean((socket as any).trustedPeer);
      const isRegionBlocked = Boolean((socket as any).regionBlocked);
      const hasValidAuth = clientInfo && (clientInfo as any).clientType;

      if (hasValidAuth) {
        if (isDebug) {
          const logPrefix = getClientLogPrefix(clientInfo);
          console.log(`${logPrefix} [TCP] Connection closed from ${clientIP}`);
        }
      } else {
        console.log(`[C:${clientInfo?.id || 'null'}] [TCP] Connection closed (unauthenticated) from ${clientIP}`);
        if (!wasAuthenticated && !isTrustedPeer && !isRegionBlocked) {
          const blocked = rateLimiter.recordFailure(clientIP);
          if (blocked) {
            console.log(`[RATE_LIMIT] IP ${clientIP} has been blocked`);
          }
        }
      }
    });

    aedes.handle(socket);
  });

  tcpServer.listen(TCP_PORT, HOST, () => {
    console.log(`TCP MQTT listening on:       mqtt://${HOST}:${TCP_PORT}`);
  });
}

// Start periodic $SYS telemetry publishing
sysMetrics.start();

httpServer.listen(WS_PORT, HOST, () => {
  const aedesVer = (aedes as any).version || '0.51.3';
  const bannerTitle = `MeshCore MQTT Broker v${brokerVersion}`.padEnd(51, ' ');
  console.log('╔════════════════════════════════════════════════════════════╗');
  console.log(`║         ${bannerTitle}║`);
  console.log('╚════════════════════════════════════════════════════════════╝');
  console.log(`Runtime Environment:        Node.js ${process.version} (${process.platform}/${process.arch}, aedes v${aedesVer})`);
  if (peerIdentity) {
    console.log(`Broker Peer Public Key:     ${peerIdentity.publicKeyHex}`);
  }
  console.log(`WebSocket MQTT listening on: ws://${HOST}:${WS_PORT}`);
  if (ENABLE_TCP) {
    console.log(`Standard TCP MQTT listening on: mqtt://${HOST}:${TCP_PORT}`);
  } else {
    console.log('Standard TCP MQTT:          Disabled (ENABLE_TCP_MQTT=false)');
  }
  if (HTTP_REDIRECT_URL) {
    console.log(`HTTP Browser Redirect:      ${HTTP_REDIRECT_URL}`);
  } else {
    console.log('HTTP Browser Redirect:      Disabled (serving 200 OK status)');
  }
  console.log(`$SYS Telemetry Interval:    ${mqttConfig.sysIntervalMs}ms (Admin-only, retained)`);
  console.log(`Log Level:                  ${mqttConfig.logLevel}`);
  console.log(
    `Allowed Regions:            ${
      ALLOWED_REGIONS ? `${Array.from(ALLOWED_REGIONS).join(', ')} (${ALLOWED_REGIONS.size})` : 'ALL (unrestricted)'
    }`
  );
  console.log(
    `Client Topics (CoreDrive):  ${
      clientTopicConfig.enabled ? 'Enabled (meshcore/client/*)' : 'Disabled (ENABLE_CLIENT_TOPICS=false)'
    }`
  );
  console.log('');
  console.log('Authentication Modes:');
  console.log(`  1. Subscribers (Subscribe-only): ${subscriberUsers.size} user(s) configured`);
  console.log('     Usernames:', Array.from(subscriberUsers.keys()).join(', '));
  console.log('');
  console.log('  2. Publishers (Publish-only):');
  console.log('     Username: v1_{PUBLIC_KEY}');
  console.log('     Password: JWT token signed with Ed25519 private key');
  console.log('     Validation:');
  console.log('       - origin_id must match authenticated public key');
  if (EXPECTED_AUDIENCE) {
    console.log(`       - Token audience must be: ${EXPECTED_AUDIENCE}`);
  }
  console.log('');
  console.log('  3. Peer Broker Interconnect (Origin-Only Forwarding):');
  if (peerIdentity) {
    console.log(`     Local Peer Public Key: ${peerIdentity.publicKeyHex}`);
  }
  console.log(`     Outbound Peers: ${peerConfig.peers.length}`);
  console.log(`     Authorized Inbound Peer Keys: ${peerConfig.authorizedPeerKeys?.size || 0}`);
  console.log('');
  console.log('Ready to accept connections...');
});

// Graceful shutdown
let isShuttingDown = false;
function shutdown(): void {
  if (isShuttingDown) return;
  isShuttingDown = true;
  console.log('\n[SHUTDOWN] Closing MQTT broker...');
  for (const pending of pendingPublisherWills.values()) {
    clearTimeout(pending.timer);
  }
  pendingPublisherWills.clear();
  sysMetrics.stop();
  if (peerBridgeManager) {
    peerBridgeManager.shutdown();
  }
  if (tcpServer) {
    tcpServer.close();
  }
  httpServer.close();
  rateLimiter.destroy();
  clientRateLimiter.destroy();
  observerRegionBlocklist.destroy();
  abuseDetector.shutdown();
  aedes.close(() => {
    console.log('[SHUTDOWN] Broker closed');
    process.exit(0);
  });
}

process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
