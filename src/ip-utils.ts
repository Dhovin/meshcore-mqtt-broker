import { IncomingMessage } from 'http';
import { BlockList, isIP } from 'node:net';

export interface TrustedProxyMatcher {
  isTrusted(ip: string): boolean;
  readonly count: number;
}

/**
 * Normalize an IP address string (trims whitespace, unwraps IPv4-mapped IPv6
 * `::ffff:` prefixes, and lowercases IPv6 hex digits).
 */
export function normalizeIP(raw?: string): string {
  if (!raw) return '';
  const trimmed = raw.trim();
  if (!trimmed) return '';
  if (trimmed.toLowerCase().startsWith('::ffff:')) {
    const v4 = trimmed.slice(7);
    if (isIP(v4) === 4) {
      return v4;
    }
  }
  return trimmed.toLowerCase();
}

/**
 * Parse comma-separated `TRUSTED_PROXIES` (IPv4/IPv6 addresses or CIDRs) into
 * a matcher backed by Node's `net.BlockList`. Returns `null` when unset/empty
 * or when no valid entries are present (fail-closed: proxy headers ignored).
 */
export function parseTrustedProxies(raw?: string): TrustedProxyMatcher | null {
  if (!raw || !raw.trim()) {
    return null;
  }

  const blockList = new BlockList();
  let count = 0;

  for (const token of raw.split(',')) {
    const entry = token.trim();
    if (!entry) continue;

    if (entry.includes('/')) {
      const slashParts = entry.split('/');
      if (slashParts.length !== 2 || !/^\d+$/.test(slashParts[1].trim())) {
        console.warn('[CONFIG] Warning: Ignoring invalid CIDR entry in TRUSTED_PROXIES (expected IPv4/prefix or IPv6/prefix)');
        continue;
      }
      const addr = normalizeIP(slashParts[0]);
      const family = isIP(addr);
      const prefix = parseInt(slashParts[1].trim(), 10);
      if (family === 4 && prefix >= 0 && prefix <= 32) {
        blockList.addSubnet(addr, prefix, 'ipv4');
        count++;
      } else if (family === 6 && prefix >= 0 && prefix <= 128) {
        blockList.addSubnet(addr, prefix, 'ipv6');
        count++;
      } else {
        console.warn('[CONFIG] Warning: Ignoring invalid CIDR entry in TRUSTED_PROXIES (invalid IP or prefix length)');
      }
      continue;
    }

    const addr = normalizeIP(entry);
    const family = isIP(addr);
    if (family === 4) {
      blockList.addAddress(addr, 'ipv4');
      count++;
    } else if (family === 6) {
      blockList.addAddress(addr, 'ipv6');
      count++;
    } else {
      console.warn('[CONFIG] Warning: Ignoring invalid IP entry in TRUSTED_PROXIES (expected valid IPv4/IPv6 address or CIDR)');
    }
  }

  if (count === 0) {
    return null;
  }

  return {
    count,
    isTrusted(ip: string): boolean {
      const normalized = normalizeIP(ip);
      const family = isIP(normalized);
      if (family === 0) return false;
      return blockList.check(normalized, family === 4 ? 'ipv4' : 'ipv6');
    },
  };
}

/**
 * Extract the real client IP from an HTTP request.
 *
 * SECURITY:
 * Proxy headers (`CF-Connecting-IP`, `X-Forwarded-For`, `X-Real-IP`) are only
 * honored when `trustedProxies` is configured AND the immediate TCP peer
 * (`req.socket.remoteAddress`) is in `trustedProxies`. Otherwise, proxy headers
 * are ignored (fail-closed) so direct clients cannot spoof them.
 */
export function getClientIP(
  req: IncomingMessage,
  trustedProxies?: TrustedProxyMatcher | null
): string {
  const remoteAddr = normalizeIP(req.socket?.remoteAddress);
  if (!trustedProxies || !remoteAddr || !trustedProxies.isTrusted(remoteAddr)) {
    return remoteAddr || 'unknown';
  }

  // Cloudflare provides the real IP in CF-Connecting-IP header
  const cfConnectingIP = req.headers['cf-connecting-ip'];
  if (cfConnectingIP) {
    const raw = Array.isArray(cfConnectingIP) ? cfConnectingIP[0] : cfConnectingIP;
    const cand = normalizeIP(raw);
    if (isIP(cand) !== 0) {
      return cand;
    }
  }

  // Fallback to X-Forwarded-For (walk right-to-left skipping trusted proxy hops)
  const xForwardedFor = req.headers['x-forwarded-for'];
  if (xForwardedFor) {
    const forwardedHeader = Array.isArray(xForwardedFor) ? xForwardedFor[0] : xForwardedFor;
    const validIps = forwardedHeader
      .split(',')
      .map((part) => normalizeIP(part))
      .filter((ip) => isIP(ip) !== 0);

    if (validIps.length > 0) {
      for (let i = validIps.length - 1; i >= 0; i--) {
        if (!trustedProxies.isTrusted(validIps[i])) {
          return validIps[i];
        }
      }
      return validIps[0];
    }
  }

  // Fallback to X-Real-IP
  const xRealIP = req.headers['x-real-ip'];
  if (xRealIP) {
    const raw = Array.isArray(xRealIP) ? xRealIP[0] : xRealIP;
    const cand = normalizeIP(raw);
    if (isIP(cand) !== 0) {
      return cand;
    }
  }

  // Last resort: socket remote address
  return remoteAddr || 'unknown';
}
