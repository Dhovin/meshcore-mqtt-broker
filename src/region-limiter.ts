/**
 * Optional per-IATA concurrent publisher connection limiter.
 *
 * Caps the number of concurrent publisher clients per distinct IATA airport
 * code (`REGION_ENFORCEMENT_ENABLED` / `REGION_MAX_CLIENTS_PER_IATA`).
 * A publisher is registered under its IATA on first publish, moved if it
 * switches IATAs, and released on disconnect. Disabled by default.
 *
 * Adapted from (MIT License):
 * - https://github.com/michaelhart/meshcore-mqtt-broker/pull/4 (@sefator)
 * - https://github.com/EU-Meshcore-Analyzer/meshcore-mqtt-broker (commit e3fe128)
 */

export interface IataLimiterConfig {
  enabled: boolean;
  /** Max concurrent publisher clients per IATA code. */
  maxClientsPerIata: number;
}

export class IataLimiter {
  private readonly enabled: boolean;
  private readonly maxClientsPerIata: number;
  // UPPERCASE IATA -> (publisher public key -> active connection tokens for that key)
  private readonly iataClients = new Map<string, Map<string, Set<string>>>();
  private totalRejected = 0;

  constructor(config: IataLimiterConfig) {
    this.enabled = config.enabled;
    this.maxClientsPerIata = config.maxClientsPerIata;
  }

  /**
   * Register a publisher under an IATA, enforcing the per-IATA concurrent cap.
   *
   * Idempotent per publisher key and safe across overlapping reconnects via
   * `connToken`: if `publisherKey` is already tracked in this IATA, the token
   * is added without consuming another slot. Returns true if allowed (and
   * tracked when enabled), false if the IATA is already at capacity.
   */
  register(iataCode: string, publisherKey: string, connToken: string = publisherKey): boolean {
    if (!this.enabled) return true;

    const key = iataCode.trim().toUpperCase();
    let clients = this.iataClients.get(key);
    if (!clients) {
      clients = new Map();
      this.iataClients.set(key, clients);
    }

    const existingTokens = clients.get(publisherKey);
    if (existingTokens) {
      existingTokens.add(connToken);
      return true;
    }

    if (clients.size >= this.maxClientsPerIata) {
      this.totalRejected++;
      return false;
    }

    clients.set(publisherKey, new Set([connToken]));
    return true;
  }

  /**
   * Release a connection token from an IATA (on disconnect or IATA switch).
   * Empty sets and empty IATA buckets are pruned so counts remain accurate.
   */
  remove(iataCode: string | undefined, publisherKey: string, connToken: string = publisherKey): void {
    if (!iataCode) return;
    const key = iataCode.trim().toUpperCase();
    const clients = this.iataClients.get(key);
    if (!clients) return;

    const tokens = clients.get(publisherKey);
    if (!tokens) return;

    tokens.delete(connToken);
    if (tokens.size === 0) {
      clients.delete(publisherKey);
    }
    if (clients.size === 0) {
      this.iataClients.delete(key);
    }
  }

  /** Number of distinct publisher keys currently tracked for an IATA. */
  count(iataCode: string): number {
    return this.iataClients.get(iataCode.trim().toUpperCase())?.size ?? 0;
  }

  getStats(): { enabled: boolean; maxClientsPerIata: number; activeIatas: number; totalRejected: number } {
    return {
      enabled: this.enabled,
      maxClientsPerIata: this.maxClientsPerIata,
      activeIatas: this.iataClients.size,
      totalRejected: this.totalRejected,
    };
  }
}
