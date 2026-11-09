/**
 * OAuth2 client_credentials exchange against the region's fixed identity
 * host, with an in-memory token cache.
 *
 * The cache key is a SHA-256 of (region, client_id, client_secret), not just
 * (client_id, region): client_id is "organization.<org GUID>" and is not a
 * secret, so keying on it alone would hand a cached token to any caller who
 * knows another tenant's org ID. The secret itself is never stored as a key.
 */
import { createHash } from 'node:crypto';
import { REGIONS } from './auth.js';
import { BitwardenApiError, type ValidCredentials } from './types.js';
import { readBoundedText, upstreamFetch, USER_AGENT } from './upstream.js';

/** Refresh this long before the vendor's expiry so a token never dies mid-request. */
const EXPIRY_SKEW_SECONDS = 60;
const DEFAULT_EXPIRES_IN = 3600;
const MAX_CACHED_TOKENS = 1000;
const MAX_TOKEN_BYTES = 64 * 1024;
const LABEL = 'POST /connect/token';

const cache = new Map<string, { token: string; expiresAt: number }>();

function cacheKey(c: ValidCredentials): string {
  return createHash('sha256').update(`${c.region}\0${c.clientId}\0${c.clientSecret}`).digest('hex');
}

export async function getAccessToken(creds: ValidCredentials): Promise<string> {
  const key = cacheKey(creds);
  const hit = cache.get(key);
  if (hit && hit.expiresAt > Date.now()) return hit.token;
  cache.delete(key);

  const { token, expiresIn } = await requestToken(creds);
  if (cache.size >= MAX_CACHED_TOKENS) cache.delete(cache.keys().next().value as string);
  cache.set(key, { token, expiresAt: Date.now() + Math.max(0, expiresIn - EXPIRY_SKEW_SECONDS) * 1000 });
  return token;
}

/** Drops the cached token (after the API answered 401 with it). */
export function invalidateToken(creds: ValidCredentials): void {
  cache.delete(cacheKey(creds));
}

/** Test-only. */
export function resetTokenCache(): void {
  cache.clear();
}

async function requestToken(creds: ValidCredentials): Promise<{ token: string; expiresIn: number }> {
  const url = new URL('/connect/token', REGIONS[creds.region].identity);
  const body = new URLSearchParams({
    grant_type: 'client_credentials',
    scope: 'api.organization',
    client_id: creds.clientId,
    client_secret: creds.clientSecret,
  }).toString();
  const res = await upstreamFetch(
    url,
    { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded', accept: 'application/json', 'user-agent': USER_AGENT }, body },
    LABEL,
  );

  const text = await readBoundedText(res, MAX_TOKEN_BYTES);
  let parsed: Record<string, unknown> = {};
  try {
    const value = JSON.parse(text) as unknown;
    if (value && typeof value === 'object') parsed = value as Record<string, unknown>;
  } catch {
    // handled below
  }

  if (!res.ok) {
    const error = typeof parsed.error === 'string' ? parsed.error.slice(0, 100) : undefined;
    const description = typeof parsed.error_description === 'string' ? ` ${parsed.error_description.slice(0, 500)}` : '';
    const rejected = res.status === 400 || res.status === 401;
    throw new BitwardenApiError(
      rejected
        ? `Bitwarden rejected the organization API key (HTTP ${res.status}${error ? ` ${error}` : ''}).${description} Check the client_id and client_secret, and that the region (us or eu) matches where the organization is hosted.`
        : `Bitwarden token request failed (HTTP ${res.status}${error ? ` ${error}` : ''}).${description}`,
      res.status,
    );
  }

  const token = parsed.access_token;
  if (typeof token !== 'string' || token.length === 0 || token.length > 16_384 || !/^[\x21-\x7e]+$/.test(token)) {
    throw new BitwardenApiError('Bitwarden token response did not contain a usable access_token.', res.status);
  }
  if (typeof parsed.token_type !== 'string' || parsed.token_type.toLowerCase() !== 'bearer') {
    throw new BitwardenApiError('Bitwarden token response was not a Bearer token.', res.status);
  }
  const expiresIn = typeof parsed.expires_in === 'number' && Number.isFinite(parsed.expires_in) && parsed.expires_in > 0 ? parsed.expires_in : DEFAULT_EXPIRES_IN;
  return { token, expiresIn };
}
