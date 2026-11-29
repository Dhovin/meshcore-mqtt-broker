import { readFileSync } from 'fs';
import { resolve } from 'path';

export interface SubscriberAccountConfig {
  username: string;
  password: string;
  role?: number | string;
  maxConnections?: number | 'D' | string;
}

export interface PeerTargetConfig {
  id?: string;
  url: string;
  targetAudience?: string;
  username?: string;
  password?: string;
}

export interface BrokerFileConfig {
  logLevel?: string;
  mqtt?: {
    host?: string;
    wsPort?: number;
    enableTcp?: boolean;
    tcpPort?: number;
    httpRedirectUrl?: string;
    maxPacketBytes?: number;
    sysIntervalMs?: number;
  };
  auth?: {
    expectedAudience?: string;
  };
  allowedRegions?: string[] | string | null;
  regionLimiter?: {
    enabled?: boolean;
    maxClientsPerIata?: number;
  };
  scale?: {
    enabled?: boolean;
    redisHost?: string;
    redisPort?: number;
    redisPassword?: string;
    redisDb?: number;
    instanceId?: string | number;
  };
  subscribers?:
    | {
        defaultMaxConnections?: number;
        accounts?: SubscriberAccountConfig[];
      }
    | SubscriberAccountConfig[];
  clientTopics?: {
    enabled?: boolean;
    allowedPubkeys?: string[] | string | null;
    rateLimitBurst?: number;
    rateLimitPerSec?: number;
    maxConnectionsDefault?: number;
    maxConnectionsPerIp?: number;
    allowLimitedSubscribers?: boolean;
    peerForwardEnabled?: boolean;
  };
  peers?: {
    privateKey?: string;
    authorizedKeys?: string[] | string | null;
    maxQueueSize?: number;
    maxQueueBytes?: number;
    queueTtlMs?: number;
    rateLimitPerSec?: number;
    targets?: Array<string | PeerTargetConfig>;
  };
  abuse?: {
    enforcementEnabled?: boolean;
    muteDurationMs?: number;
    duplicateWindowSize?: number;
    duplicateWindowMs?: number;
    duplicateThreshold?: number;
    maxDuplicatesPerPacket?: number;
    duplicateRateThreshold?: number;
    duplicateRateWindowMs?: number;
    bucketCapacity?: number;
    bucketRefillRate?: number;
    maxPacketSize?: number;
    maxTopicsPerDay?: number;
    anomalyThreshold?: number;
    maxIataChanges24h?: number;
    topicHistorySize?: number;
    topicHistoryWindowMs?: number;
    persistencePath?: string;
    persistenceIntervalMs?: number;
    stateRetentionMs?: number;
  };
}

export interface LoadedConfigFile {
  path: string;
  config: BrokerFileConfig;
}

let cachedConfigFile: LoadedConfigFile | null = null;
let cachedLookupKey: string | null = null;

/**
 * Resolve the optional JSON config file path from CLI arguments (`--config <path>`,
 * `--config=<path>`, or `-c <path>`) or `CONFIG_FILE` environment variable.
 */
export function resolveConfigFilePath(
  argv: string[] = process.argv.slice(2),
  env: NodeJS.ProcessEnv = process.env
): string | null {
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg.startsWith('--config=')) {
      const val = arg.slice('--config='.length).trim();
      if (val.length > 0) return val;
    } else if (arg === '--config' || arg === '-c') {
      const next = argv[i + 1];
      if (next && !next.startsWith('-') && next.trim().length > 0) {
        return next.trim();
      }
    }
  }

  const envPath = env.CONFIG_FILE?.trim();
  return envPath && envPath.length > 0 ? envPath : null;
}

/**
 * Read and parse a JSON broker configuration file synchronously.
 * Throws descriptive errors on missing/unreadable files, invalid JSON, or non-object roots.
 */
export function readBrokerConfigFile(filePath: string): BrokerFileConfig {
  const resolved = resolve(filePath);
  let raw: string;
  try {
    raw = readFileSync(resolved, 'utf-8');
  } catch (err: any) {
    throw new Error(`Unable to read config file "${resolved}": ${err?.message || err}`);
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (err: any) {
    throw new Error(`Invalid JSON in config file "${resolved}": ${err?.message || err}`);
  }

  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw new Error(`Config file "${resolved}" must contain a top-level JSON object`);
  }

  return parsed as BrokerFileConfig;
}

/**
 * Return the active parsed JSON config file if `--config` or `CONFIG_FILE` is set,
 * caching per resolved path and reloading automatically if the path changes.
 * Exits with status 1 on fatal read/parse failure.
 */
export function getActiveConfigFile(
  argv: string[] = process.argv.slice(2),
  env: NodeJS.ProcessEnv = process.env
): LoadedConfigFile | null {
  const rawPath = resolveConfigFilePath(argv, env);
  if (!rawPath) {
    cachedConfigFile = null;
    cachedLookupKey = null;
    return null;
  }

  const resolved = resolve(rawPath);
  if (cachedConfigFile && cachedLookupKey === resolved) {
    return cachedConfigFile;
  }

  try {
    const config = readBrokerConfigFile(resolved);
    cachedConfigFile = { path: resolved, config };
    cachedLookupKey = resolved;
    console.log(`[CONFIG] Loaded JSON configuration from ${resolved}`);
    return cachedConfigFile;
  } catch (err: any) {
    console.error(`FATAL: Failed to load config file: ${err?.message || err}`);
    process.exit(1);
  }
}

/**
 * Clear cached config file state (intended for unit tests).
 */
export function resetConfigFileCache(): void {
  cachedConfigFile = null;
  cachedLookupKey = null;
}
