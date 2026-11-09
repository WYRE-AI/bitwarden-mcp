/**
 * The only path to the Bitwarden Public API. Hosts are compile-time
 * constants selected by region (auth.ts), never tenant-supplied, so there is
 * no base-URL, host-allowlist, or DNS-pinning layer; what remains is the
 * request contract:
 * - GET only, fixed headers, redirect: "manual" and every 3xx is an error;
 * - the URL is built from an already-encoded path and checked to stay on the
 *   region's API origin at exactly that path;
 * - a 401 refreshes the bearer token and retries once;
 * - response bodies are bounded while streaming;
 * - vendor errors keep HTTP status, message, validation errors and request id.
 */
import { AsyncLocalStorage } from 'node:async_hooks';
import { REGIONS, validateCredentials } from './auth.js';
import { CLIENT_ID_ENV, CLIENT_SECRET_ENV, isGatewayMode, maxUpstreamBytes, REGION_ENV } from './config.js';
import { getAccessToken, invalidateToken } from './token.js';
import { ArgumentError, BitwardenApiError, CredentialError, type BitwardenCredentials, type Region } from './types.js';
import { readBoundedText, upstreamFetch, USER_AGENT } from './upstream.js';

const credentialStore = new AsyncLocalStorage<BitwardenCredentials>();

/** Runs fn with per-request credentials (gateway mode: from the X-Bitwarden-* headers). */
export function runWithCredentials<T>(creds: BitwardenCredentials, fn: () => T): T {
  return credentialStore.run(creds, fn);
}

/** The per-request (gateway) client secret in scope, if any. Used by the logger to redact it exactly. */
export function scopedClientSecret(): string | undefined {
  return credentialStore.getStore()?.clientSecret.trim() || undefined;
}

/** Per-request credentials if in scope; otherwise BITWARDEN_* env, except in gateway mode, which never reads env. */
export function resolveCredentials(): BitwardenCredentials {
  const scoped = credentialStore.getStore();
  if (scoped) return scoped;
  if (isGatewayMode()) {
    throw new CredentialError(
      'No Bitwarden credentials on this request. Gateway mode requires the X-Bitwarden-Client-Id and X-Bitwarden-Client-Secret headers.',
    );
  }
  const clientId = process.env[CLIENT_ID_ENV]?.trim();
  const clientSecret = process.env[CLIENT_SECRET_ENV]?.trim();
  if (!clientId || !clientSecret) {
    throw new CredentialError(`No Bitwarden credentials configured. Set ${CLIENT_ID_ENV} and ${CLIENT_SECRET_ENV} (organization API key).`);
  }
  const region = process.env[REGION_ENV]?.trim();
  return { clientId, clientSecret, ...(region ? { region } : {}) };
}

export interface BitwardenRequest {
  /** Path with every dynamic segment already validated and percent-encoded. */
  path: string;
  query?: Record<string, string | undefined>;
}

export function buildUrl(region: Region, path: string, query: BitwardenRequest['query'] = {}): URL {
  const base = REGIONS[region].api;
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(query)) if (value !== undefined) params.append(key, value);
  const qs = params.toString();
  const url = new URL(`${path}${qs ? `?${qs}` : ''}`, base);
  if (url.origin !== base || url.pathname !== path || !path.startsWith('/public/')) {
    throw new ArgumentError('Refusing to call a path outside the Bitwarden Public API.');
  }
  return url;
}

export async function bitwardenGet(raw: BitwardenCredentials, req: BitwardenRequest): Promise<unknown> {
  const creds = validateCredentials(raw);
  const url = buildUrl(creds.region, req.path, req.query);
  const label = `GET ${req.path}`;
  const send = async () =>
    upstreamFetch(
      url,
      { method: 'GET', headers: { authorization: `Bearer ${await getAccessToken(creds)}`, accept: 'application/json', 'user-agent': USER_AGENT } },
      label,
    );

  let res = await send();
  if (res.status === 401) {
    // The cached token may have been revoked or expired early: refresh once.
    await res.body?.cancel().catch(() => undefined);
    invalidateToken(creds);
    res = await send();
  }
  if (!res.ok) throw await vendorError(res, label);

  const text = await readBoundedText(res, maxUpstreamBytes());
  if (!text) return null;
  try {
    return JSON.parse(text) as unknown;
  } catch {
    throw new BitwardenApiError(`Bitwarden returned a non-JSON body for ${label}.`, res.status);
  }
}

const MAX_VENDOR_MESSAGE = 1000;

/** Bitwarden's public ErrorResponseModel: { object: "error", message, errors?: { field: [messages] } }. */
async function vendorError(res: Response, label: string): Promise<BitwardenApiError> {
  const body = await readBoundedText(res, 64 * 1024).catch(() => '');
  let message: string | undefined;
  let details: string | undefined;
  try {
    const parsed = JSON.parse(body) as { message?: unknown; Message?: unknown; errors?: unknown };
    const m = parsed.message ?? parsed.Message;
    if (typeof m === 'string') message = m;
    if (parsed.errors && typeof parsed.errors === 'object') {
      details = Object.entries(parsed.errors as Record<string, unknown>)
        .map(([field, msgs]) => `${field}: ${Array.isArray(msgs) ? msgs.filter((x) => typeof x === 'string').join(' ') : String(msgs)}`)
        .join('; ');
    }
  } catch {
    message = body.trim() || undefined;
  }
  const requestId = res.headers.get('x-request-id') ?? res.headers.get('request-id') ?? undefined;

  const status = res.status;
  const hint =
    status === 400
      ? ': invalid request'
      : status === 401
        ? ': the organization API key was rejected (check it was not rotated)'
        : status === 403
          ? ': the key lacks access (the Public API needs a Teams or Enterprise organization)'
          : status === 404
            ? ': resource not found'
            : status === 429
              ? ': rate limited'
              : '';
  const retryAfter = status === 429 ? Number.parseInt(res.headers.get('retry-after') ?? '', 10) : Number.NaN;
  const reset = status === 429 ? res.headers.get('x-rate-limit-reset') : null;
  const parts = [
    `Bitwarden API error (HTTP ${status})${hint} for ${label}.`,
    message ? message.slice(0, MAX_VENDOR_MESSAGE) : undefined,
    details ? details.slice(0, MAX_VENDOR_MESSAGE) : undefined,
    Number.isFinite(retryAfter) ? `Retry after ${retryAfter}s.` : undefined,
    reset ? `Rate limit resets at ${reset.slice(0, 64)}.` : undefined,
    requestId ? `(request_id: ${requestId.slice(0, 128)})` : undefined,
  ];
  return new BitwardenApiError(parts.filter(Boolean).join(' '), status, requestId);
}
