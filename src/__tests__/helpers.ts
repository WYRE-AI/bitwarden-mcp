import { vi } from 'vitest';
import type { CallToolResult } from '../tools/types.js';

/**
 * Every fake credential used by the test suite lives here. .gitleaks.toml
 * allowlists these exact strings and nothing broader.
 */
export const FAKE_CLIENT_ID = 'organization.0f9e8d7c-6b5a-4f3e-9d2c-1b0a9f8e7d6c';
export const FAKE_CLIENT_SECRET = 'fakeBwSecretNotReal7Hq2Lw9Zr4Kx8Mv';
export const FAKE_OTHER_CLIENT_SECRET = 'otherBwSecretNotReal3Nb6Pc1Td5Fg0Yj';
export const FAKE_ENV_CLIENT_ID = 'organization.11111111-2222-4333-8444-555555555555';
export const FAKE_ENV_CLIENT_SECRET = 'envBwSecretMustNotBeUsed0000aaaaBB';
export const FAKE_PERSONAL_CLIENT_ID = 'user.0f9e8d7c-6b5a-4f3e-9d2c-1b0a9f8e7d6c';
export const FAKE_ACCESS_TOKEN = 'eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ0ZXN0LW5vdC1yZWFsIn0.c2lnbmF0dXJlLW5vdC1yZWFs';
export const FAKE_ACCESS_TOKEN_2 = 'eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ0ZXN0LW5vdC1yZWFsLTIifQ.c2lnbmF0dXJlLW5vdC1yZWFsMg';
export const FAKE_S2S_SECRET = 'test-s2s-7Hq2Lw9Zr4Kx8Mv3Nb6Pc1Td5Fg0Yj';

export const US_API = 'https://api.bitwarden.com';
export const US_IDENTITY = 'https://identity.bitwarden.com';
export const EU_API = 'https://api.bitwarden.eu';
export const EU_IDENTITY = 'https://identity.bitwarden.eu';

export const GUID_A = '3f2504e0-4f89-41d3-9a0c-0305e82c3301';
export const GUID_B = '7c9e6679-7425-40de-944b-e07fc1f90ae7';

export function textOf(result: CallToolResult): string {
  const block = result.content?.[0];
  if (!block || block.type !== 'text') throw new Error(`Expected text content, got ${JSON.stringify(block)}`);
  return block.text;
}

export function jsonResponse(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json', ...headers } });
}

/** Bitwarden Public API ErrorResponseModel shape. */
export function vendorError(status: number, message: string, headers: Record<string, string> = {}, errors?: Record<string, string[]>): Response {
  return jsonResponse({ object: 'error', message, ...(errors ? { errors } : {}) }, status, headers);
}

export function tokenResponse(accessToken = FAKE_ACCESS_TOKEN, expiresIn = 3600): Response {
  return jsonResponse({ access_token: accessToken, expires_in: expiresIn, token_type: 'Bearer', scope: 'api.organization' });
}

export interface RecordedCall {
  method: string;
  url: URL;
  headers: Record<string, string>;
  body: string | undefined;
  redirect: RequestRedirect | undefined;
}

export type Route = (call: RecordedCall) => Response | undefined | Promise<Response | undefined>;

export const isTokenCall = (c: RecordedCall) => c.url.pathname === '/connect/token';
export const isApiCall = (c: RecordedCall) => c.url.pathname.startsWith('/public/');

/** Answers POST /connect/token on either identity host with the given token. */
export function tokenRoute(accessToken = FAKE_ACCESS_TOKEN, expiresIn = 3600): Route {
  return (call) => (isTokenCall(call) && call.method === 'POST' ? tokenResponse(accessToken, expiresIn) : undefined);
}

/** Answers every API (non-token) request with the given response factory. */
export function api(respond: (call: RecordedCall) => Response): Route {
  return (call) => (isApiCall(call) ? respond(call) : undefined);
}

/**
 * Stubs globalThis.fetch as Bitwarden cloud. A token route is prepended
 * unless `token: false`. Unmatched requests answer 599 so a wrong path fails
 * the test loudly instead of looking like a vendor 404.
 */
export function mockBitwarden(routes: Route[] = [], opts: { token?: boolean } = {}) {
  const calls: RecordedCall[] = [];
  const all = opts.token === false ? routes : [tokenRoute(), ...routes];
  const fetchMock = vi.fn(async (input: string | URL | Request, init?: RequestInit) => {
    const url = new URL(String(input));
    const headers: Record<string, string> = {};
    new Headers(init?.headers).forEach((value, key) => {
      headers[key] = value;
    });
    const body = typeof init?.body === 'string' ? init.body : undefined;
    const call: RecordedCall = { method: init?.method ?? 'GET', url, headers, body, redirect: init?.redirect };
    calls.push(call);
    for (const route of all) {
      const response = await route(call);
      if (response) return response;
    }
    return new Response(`unmatched ${call.method} ${url.pathname}`, { status: 599 });
  });
  vi.stubGlobal('fetch', fetchMock);
  return {
    calls,
    fetchMock,
    apiCalls: () => calls.filter(isApiCall),
    tokenCalls: () => calls.filter(isTokenCall),
  };
}
