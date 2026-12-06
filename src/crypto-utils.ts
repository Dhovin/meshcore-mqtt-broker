import { timingSafeEqual } from 'crypto';

/**
 * Timing-safe string comparison to prevent side-channel timing attacks
 * Returns true if both strings match, false otherwise
 */
export function timingSafeCompare(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf-8');
  const bufB = Buffer.from(b, 'utf-8');
  if (bufA.length !== bufB.length) {
    // Perform dummy comparison to keep execution timing roughly constant
    timingSafeEqual(bufA, bufA);
    return false;
  }
  return timingSafeEqual(bufA, bufB);
}

export const JWT_MAX_FUTURE_SKEW_SECONDS = 300;

export interface JwtLifetimeValidationResult {
  valid: boolean;
  reason?: string;
}

/**
 * Validates publisher JWT lifetime (`iat` / `exp`) against an optional broker-side
 * maximum token age in seconds. When `maxTokenAgeSeconds <= 0`, lifetime bounds are
 * disabled so clockless or long-lived observer tokens remain accepted.
 */
export function validateJwtTokenLifetime(
  tokenPayload: any,
  maxTokenAgeSeconds: number,
  nowSec: number = Math.floor(Date.now() / 1000),
  maxFutureSkewSeconds: number = JWT_MAX_FUTURE_SKEW_SECONDS
): JwtLifetimeValidationResult {
  if (!Number.isFinite(maxTokenAgeSeconds) || maxTokenAgeSeconds <= 0) {
    return { valid: true };
  }

  if (!tokenPayload || typeof tokenPayload !== 'object') {
    return { valid: false, reason: 'missing token payload' };
  }

  const iat = tokenPayload.iat;
  const exp = tokenPayload.exp;

  if (typeof iat !== 'number' || !Number.isFinite(iat) || iat <= 0) {
    return { valid: false, reason: 'missing or invalid iat claim' };
  }

  if (typeof exp !== 'number' || !Number.isFinite(exp)) {
    return { valid: false, reason: 'missing or invalid exp claim required by AUTH_MAX_TOKEN_AGE_SECONDS' };
  }

  if (exp <= iat) {
    return { valid: false, reason: 'token exp must be greater than iat' };
  }

  if (iat > nowSec + maxFutureSkewSeconds) {
    return { valid: false, reason: `token iat exceeds ${maxFutureSkewSeconds}s future clock skew limit` };
  }

  if (nowSec > exp) {
    return { valid: false, reason: 'token is expired' };
  }

  const ttlSec = exp - iat;
  if (ttlSec > maxTokenAgeSeconds) {
    return {
      valid: false,
      reason: `token lifetime (${Math.round(ttlSec)}s) exceeds max (${maxTokenAgeSeconds}s)`,
    };
  }

  const ageSec = nowSec - iat;
  if (ageSec > maxTokenAgeSeconds) {
    return {
      valid: false,
      reason: `token age (${Math.round(ageSec)}s) exceeds max (${maxTokenAgeSeconds}s)`,
    };
  }

  return { valid: true };
}
