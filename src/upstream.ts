/**
 * The fetch contract shared by the token exchange and API reads: a timeout
 * plus the MCP caller's cancellation, redirect: "manual" with every 3xx
 * refused, and response bodies bounded while streaming.
 */
import { AsyncLocalStorage } from 'node:async_hooks';
import { requestTimeoutMs } from './config.js';
import { BitwardenApiError } from './types.js';
import { VERSION } from './version.js';

export const USER_AGENT = `bitwarden-mcp/${VERSION}`;

const callerSignal = new AsyncLocalStorage<AbortSignal>();

/** Runs fn with the MCP request's cancellation signal, so upstream calls abort when the client cancels or disconnects. */
export function runWithAbortSignal<T>(signal: AbortSignal | undefined, fn: () => T): T {
  return signal ? callerSignal.run(signal, fn) : fn();
}

function requestSignal(): AbortSignal {
  const timeout = AbortSignal.timeout(requestTimeoutMs());
  const caller = callerSignal.getStore();
  return caller ? AbortSignal.any([timeout, caller]) : timeout;
}

/** `label` (e.g. "GET /public/members") is used in error messages; it must never contain a credential. */
export async function upstreamFetch(url: URL, init: Omit<RequestInit, 'redirect' | 'signal'>, label: string): Promise<Response> {
  let res: Response;
  try {
    res = await fetch(url, { ...init, redirect: 'manual', signal: requestSignal() });
  } catch (err) {
    const aborted = err instanceof Error && (err.name === 'TimeoutError' || err.name === 'AbortError');
    throw new BitwardenApiError(aborted ? `Bitwarden ${label} timed out or was cancelled.` : `Could not reach Bitwarden for ${label} (network error).`);
  }
  if ((res.status >= 300 && res.status < 400) || res.type === 'opaqueredirect') {
    await res.body?.cancel().catch(() => undefined);
    throw new BitwardenApiError(`Bitwarden answered ${label} with a redirect (HTTP ${res.status}); refusing to follow it.`, res.status);
  }
  return res;
}

/** Reads a response body as text, cancelling the stream as soon as it exceeds maxBytes. */
export async function readBoundedText(res: Response, maxBytes: number): Promise<string> {
  const tooLarge = () =>
    new BitwardenApiError(
      `Bitwarden response exceeded ${maxBytes} bytes. For events, use a shorter start/end range; otherwise raise BITWARDEN_MAX_UPSTREAM_BYTES.`,
    );
  const declared = Number.parseInt(res.headers.get('content-length') ?? '', 10);
  if (Number.isFinite(declared) && declared > maxBytes) {
    await res.body?.cancel().catch(() => undefined);
    throw tooLarge();
  }
  if (!res.body) return '';
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > maxBytes) {
      await reader.cancel().catch(() => undefined);
      throw tooLarge();
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks).toString('utf8');
}
