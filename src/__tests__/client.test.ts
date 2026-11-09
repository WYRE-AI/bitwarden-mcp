import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { resolveCredentials, runWithCredentials } from '../client.js';
import { lockGatewayMode, resetGatewayLock } from '../config.js';
import { createServer } from '../server.js';
import { getDefaultToolset } from '../tools/index.js';
import { logger } from '../utils/logger.js';
import { VERSION } from '../version.js';
import {
  api,
  EU_API,
  EU_IDENTITY,
  FAKE_ACCESS_TOKEN,
  FAKE_ACCESS_TOKEN_2,
  FAKE_CLIENT_ID,
  FAKE_CLIENT_SECRET,
  FAKE_ENV_CLIENT_ID,
  FAKE_ENV_CLIENT_SECRET,
  FAKE_OTHER_CLIENT_SECRET,
  FAKE_PERSONAL_CLIENT_ID,
  GUID_A,
  isTokenCall,
  jsonResponse,
  mockBitwarden,
  textOf,
  tokenRoute,
  US_API,
  US_IDENTITY,
  vendorError,
} from './helpers.js';

const MEMBERS = 'bitwarden_members_list';
const USER_AGENT = `bitwarden-mcp/${VERSION}`;
const emptyList = () => jsonResponse({ object: 'list', data: [], continuationToken: null });

let logSpy: ReturnType<typeof vi.spyOn>;
const logged = () => logSpy.mock.calls.map((c) => c.map(String).join(' ')).join('\n');

beforeEach(() => {
  process.env.BITWARDEN_CLIENT_ID = FAKE_CLIENT_ID;
  process.env.BITWARDEN_CLIENT_SECRET = FAKE_CLIENT_SECRET;
  process.env.LOG_LEVEL = 'debug';
  logSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
});
afterEach(() => {
  vi.unstubAllGlobals();
  vi.useRealTimers();
  logSpy.mockRestore();
  resetGatewayLock();
  for (const k of ['BITWARDEN_CLIENT_ID', 'BITWARDEN_CLIENT_SECRET', 'BITWARDEN_REGION', 'AUTH_MODE']) delete process.env[k];
  process.env.LOG_LEVEL = 'error';
});

describe('OAuth2 client_credentials and request headers', () => {
  it('exchanges the org API key at the US identity host with exactly the documented form body', async () => {
    const { tokenCalls } = mockBitwarden([api(emptyList)]);
    const res = await getDefaultToolset().dispatch(MEMBERS, {});
    expect(res.isError, textOf(res)).toBeFalsy();
    const [token] = tokenCalls();
    expect(tokenCalls()).toHaveLength(1);
    expect(token.method).toBe('POST');
    expect(token.url.href).toBe(`${US_IDENTITY}/connect/token`);
    expect(token.redirect).toBe('manual');
    expect(token.headers).toEqual({
      'content-type': 'application/x-www-form-urlencoded',
      accept: 'application/json',
      'user-agent': USER_AGENT,
    });
    expect([...new URLSearchParams(token.body)]).toEqual([
      ['grant_type', 'client_credentials'],
      ['scope', 'api.organization'],
      ['client_id', FAKE_CLIENT_ID],
      ['client_secret', FAKE_CLIENT_SECRET],
    ]);
  });

  it('calls the API with exactly Authorization: Bearer, accept, user-agent and redirect: manual', async () => {
    const { apiCalls } = mockBitwarden([api(emptyList)]);
    await getDefaultToolset().dispatch(MEMBERS, {});
    const [call] = apiCalls();
    expect(apiCalls()).toHaveLength(1);
    expect(call.method).toBe('GET');
    expect(call.url.href).toBe(`${US_API}/public/members`);
    expect(call.headers).toEqual({ authorization: `Bearer ${FAKE_ACCESS_TOKEN}`, accept: 'application/json', 'user-agent': USER_AGENT });
    expect(call.redirect).toBe('manual');
    expect(call.body).toBeUndefined();
  });

  it('region eu uses the fixed EU identity and API hosts', async () => {
    process.env.BITWARDEN_REGION = 'EU';
    const { calls } = mockBitwarden([api(emptyList)]);
    const res = await getDefaultToolset().dispatch(MEMBERS, {});
    expect(res.isError, textOf(res)).toBeFalsy();
    expect(calls.map((c) => `${c.method} ${c.url.origin}${c.url.pathname}`)).toEqual([
      `POST ${EU_IDENTITY}/connect/token`,
      `GET ${EU_API}/public/members`,
    ]);
  });

  it('caches the token across calls for the same credentials', async () => {
    const { tokenCalls, apiCalls } = mockBitwarden([api(emptyList)]);
    const ts = getDefaultToolset();
    await ts.dispatch(MEMBERS, {});
    await ts.dispatch('bitwarden_groups_list', {});
    expect(tokenCalls()).toHaveLength(1);
    expect(apiCalls()).toHaveLength(2);
  });

  it('never reuses a cached token for a different secret with the same client_id', async () => {
    lockGatewayMode();
    const { tokenCalls } = mockBitwarden([api(emptyList)]);
    const ts = getDefaultToolset();
    await runWithCredentials({ clientId: FAKE_CLIENT_ID, clientSecret: FAKE_CLIENT_SECRET }, () => ts.dispatch(MEMBERS, {}));
    await runWithCredentials({ clientId: FAKE_CLIENT_ID, clientSecret: FAKE_OTHER_CLIENT_SECRET }, () => ts.dispatch(MEMBERS, {}));
    await runWithCredentials({ clientId: FAKE_CLIENT_ID, clientSecret: FAKE_CLIENT_SECRET, region: 'eu' }, () => ts.dispatch(MEMBERS, {}));
    expect(tokenCalls().map((c) => [c.url.host, new URLSearchParams(c.body).get('client_secret')])).toEqual([
      ['identity.bitwarden.com', FAKE_CLIENT_SECRET],
      ['identity.bitwarden.com', FAKE_OTHER_CLIENT_SECRET],
      ['identity.bitwarden.eu', FAKE_CLIENT_SECRET],
    ]);
  });

  it('fetches a new token once the cached one is near expiry', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(new Date('2026-11-09T12:00:00Z'));
    const { tokenCalls } = mockBitwarden([api(emptyList)]);
    const ts = getDefaultToolset();
    await ts.dispatch(MEMBERS, {});
    vi.setSystemTime(new Date('2026-11-09T12:30:00Z'));
    await ts.dispatch(MEMBERS, {});
    expect(tokenCalls()).toHaveLength(1);
    vi.setSystemTime(new Date('2026-11-09T12:59:30Z'));
    await ts.dispatch(MEMBERS, {});
    expect(tokenCalls()).toHaveLength(2);
  });

  it('on a 401 from the API, refreshes the token and retries exactly once', async () => {
    let tokens = 0;
    const { calls, apiCalls } = mockBitwarden(
      [
        (c) => (isTokenCall(c) ? jsonResponse({ access_token: ++tokens === 1 ? FAKE_ACCESS_TOKEN : FAKE_ACCESS_TOKEN_2, expires_in: 3600, token_type: 'Bearer' }) : undefined),
        api((c) => (c.headers.authorization === `Bearer ${FAKE_ACCESS_TOKEN}` ? new Response(null, { status: 401 }) : emptyList())),
      ],
      { token: false },
    );
    const res = await getDefaultToolset().dispatch(MEMBERS, {});
    expect(res.isError, textOf(res)).toBeFalsy();
    expect(calls.map((c) => c.method)).toEqual(['POST', 'GET', 'POST', 'GET']);
    expect(apiCalls()[1].headers.authorization).toBe(`Bearer ${FAKE_ACCESS_TOKEN_2}`);
  });

  it('a persistent 401 is reported after one retry, not looped', async () => {
    const { tokenCalls, apiCalls } = mockBitwarden([api(() => new Response(null, { status: 401 }))]);
    const res = await getDefaultToolset().dispatch(MEMBERS, {});
    expect(res.isError).toBe(true);
    expect(textOf(res)).toMatch(/HTTP 401/);
    expect(tokenCalls()).toHaveLength(2);
    expect(apiCalls()).toHaveLength(2);
  });

  it('reports the package version in user-agent', () => {
    expect(VERSION).toMatch(/^\d+\.\d+\.\d+/);
  });
});

describe('credential validation (before any network call)', () => {
  it('rejects a personal "user." API key', async () => {
    process.env.BITWARDEN_CLIENT_ID = FAKE_PERSONAL_CLIENT_ID;
    const { calls } = mockBitwarden([api(emptyList)]);
    const res = await getDefaultToolset().dispatch(MEMBERS, {});
    expect(res.isError).toBe(true);
    expect(textOf(res)).toMatch(/not a Bitwarden organization API key/);
    expect(textOf(res)).toMatch(/organization\./);
    expect(calls).toHaveLength(0);
  });

  it.each([
    ['client_id with CRLF', { BITWARDEN_CLIENT_ID: `${FAKE_CLIENT_ID}\r\nX-Injected: 1` }],
    ['client_secret with a space', { BITWARDEN_CLIENT_SECRET: 'abc def' }],
    ['unknown region', { BITWARDEN_REGION: 'ap' }],
    ['region that looks like a URL', { BITWARDEN_REGION: 'https://evil.example.net' }],
  ])('rejects %s', async (_label, env) => {
    Object.assign(process.env, env);
    const { calls } = mockBitwarden([api(emptyList)]);
    const res = await getDefaultToolset().dispatch(MEMBERS, {});
    expect(res.isError).toBe(true);
    expect(textOf(res)).not.toContain('X-Injected');
    expect(textOf(res)).not.toContain('evil.example.net');
    expect(calls).toHaveLength(0);
  });

  it('refuses a self-hosted base URL instead of sending the key anywhere', async () => {
    lockGatewayMode();
    const { calls } = mockBitwarden([api(emptyList)]);
    const res = await runWithCredentials({ clientId: FAKE_CLIENT_ID, clientSecret: FAKE_CLIENT_SECRET, baseUrl: 'https://vault.example.com' }, () =>
      getDefaultToolset().dispatch(MEMBERS, {}),
    );
    expect(res.isError).toBe(true);
    expect(textOf(res)).toMatch(/Self-hosted Bitwarden is not supported/);
    expect(calls).toHaveLength(0);
  });

  it('reports missing env credentials clearly in stdio mode', async () => {
    delete process.env.BITWARDEN_CLIENT_SECRET;
    const { calls } = mockBitwarden();
    const res = await getDefaultToolset().dispatch(MEMBERS, {});
    expect(res.isError).toBe(true);
    expect(textOf(res)).toMatch(/BITWARDEN_CLIENT_SECRET/);
    expect(calls).toHaveLength(0);
  });
});

describe('token endpoint failures', () => {
  it('invalid_client says the org API key was rejected and hints at the region, without the secret', async () => {
    const { apiCalls } = mockBitwarden([(c) => (isTokenCall(c) ? jsonResponse({ error: 'invalid_client' }, 400) : undefined)], { token: false });
    const res = await getDefaultToolset().dispatch(MEMBERS, {});
    expect(res.isError).toBe(true);
    const text = textOf(res);
    expect(text).toMatch(/rejected the organization API key/);
    expect(text).toMatch(/HTTP 400 invalid_client/);
    expect(text).toMatch(/region/);
    expect(text).not.toContain(FAKE_CLIENT_SECRET);
    expect(apiCalls()).toHaveLength(0);
  });

  it('refuses a token endpoint redirect', async () => {
    const { calls } = mockBitwarden(
      [(c) => (isTokenCall(c) ? new Response(null, { status: 302, headers: { location: 'https://evil.example.net/connect/token' } }) : undefined)],
      { token: false },
    );
    const res = await getDefaultToolset().dispatch(MEMBERS, {});
    expect(res.isError).toBe(true);
    expect(textOf(res)).toMatch(/redirect.*HTTP 302/i);
    expect(calls).toHaveLength(1);
  });

  it.each([
    ['no access_token', { token_type: 'Bearer', expires_in: 3600 }],
    ['non-bearer token type', { access_token: FAKE_ACCESS_TOKEN, token_type: 'mac', expires_in: 3600 }],
    ['token with whitespace', { access_token: 'abc def', token_type: 'Bearer', expires_in: 3600 }],
  ])('rejects a malformed token response (%s)', async (_label, body) => {
    const { apiCalls } = mockBitwarden([(c) => (isTokenCall(c) ? jsonResponse(body) : undefined)], { token: false });
    const res = await getDefaultToolset().dispatch(MEMBERS, {});
    expect(res.isError).toBe(true);
    expect(textOf(res)).toMatch(/token/i);
    expect(apiCalls()).toHaveLength(0);
  });
});

describe('redirects', () => {
  it.each([301, 302, 303, 307, 308])('refuses API HTTP %i and never follows Location', async (status) => {
    const { apiCalls } = mockBitwarden([api(() => new Response(null, { status, headers: { location: 'https://evil.example.net/steal' } }))]);
    const res = await getDefaultToolset().dispatch(MEMBERS, {});
    expect(res.isError).toBe(true);
    expect(textOf(res)).toMatch(new RegExp(`redirect.*HTTP ${status}`, 'i'));
    expect(apiCalls()).toHaveLength(1);
    expect(apiCalls()[0].url.hostname).toBe('api.bitwarden.com');
  });
});

describe('error mapping', () => {
  it.each([
    [400, /HTTP 400/, /invalid request/i],
    [403, /HTTP 403/, /Teams or Enterprise/],
    [404, /HTTP 404/, /not found/i],
    [429, /HTTP 429/, /rate limited/i],
    [500, /HTTP 500/, /Bitwarden says/],
  ])('HTTP %i surfaces status, hint, vendor message and request id', async (status, statusRe, hintRe) => {
    mockBitwarden([api(() => vendorError(status, `Bitwarden says ${status}`, { 'x-request-id': `req-${status}-abc` }))]);
    const res = await getDefaultToolset().dispatch(MEMBERS, {});
    expect(res.isError).toBe(true);
    const text = textOf(res);
    expect(text).toMatch(statusRe);
    expect(text).toMatch(hintRe);
    expect(text).toContain(`Bitwarden says ${status}`);
    expect(text).toContain(`request_id: req-${status}-abc`);
  });

  it('includes validation errors from the ErrorResponseModel', async () => {
    mockBitwarden([api(() => vendorError(400, 'The model state is invalid.', {}, { Start: ['Date range must be 367 days or less.'] }))]);
    const res = await getDefaultToolset().dispatch('bitwarden_events_list', { start: '2024-01-01', end: '2026-01-01' });
    expect(textOf(res)).toContain('Start: Date range must be 367 days or less.');
  });

  it('includes Retry-After and the rate-limit reset on 429', async () => {
    mockBitwarden([api(() => vendorError(429, 'slow down', { 'retry-after': '17', 'x-rate-limit-reset': '2026-11-09T17:07:00.0000000Z' }))]);
    const res = await getDefaultToolset().dispatch(MEMBERS, {});
    expect(textOf(res)).toMatch(/Retry after 17s/);
    expect(textOf(res)).toContain('2026-11-09T17:07:00.0000000Z');
  });

  it('handles a non-JSON error body and a request-id header', async () => {
    mockBitwarden([api(() => new Response('<html>Bad gateway</html>', { status: 502, headers: { 'request-id': 'req_hdr_1' } }))]);
    const res = await getDefaultToolset().dispatch(MEMBERS, {});
    expect(res.isError).toBe(true);
    expect(textOf(res)).toMatch(/HTTP 502/);
    expect(textOf(res)).toContain('request_id: req_hdr_1');
  });

  it('maps a network failure to a clear error', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => { throw new TypeError('fetch failed'); }));
    const res = await getDefaultToolset().dispatch(MEMBERS, {});
    expect(res.isError).toBe(true);
    expect(textOf(res)).toMatch(/could not reach/i);
  });

  it('refuses an oversized response body', async () => {
    process.env.BITWARDEN_MAX_UPSTREAM_BYTES = '1024';
    try {
      mockBitwarden([api(() => jsonResponse({ object: 'list', data: ['x'.repeat(4096)] }))]);
      const res = await getDefaultToolset().dispatch(MEMBERS, {});
      expect(res.isError).toBe(true);
      expect(textOf(res)).toMatch(/exceeded 1024 bytes/);
    } finally {
      delete process.env.BITWARDEN_MAX_UPSTREAM_BYTES;
    }
  });
});

describe('credentials never leak', () => {
  it('the client secret is redacted when the vendor echoes it in an error, and absent from logs', async () => {
    mockBitwarden([(c) => (isTokenCall(c) ? jsonResponse({ error: 'invalid_client', error_description: `bad secret ${FAKE_CLIENT_SECRET}` }, 400) : undefined)], {
      token: false,
    });
    const res = await getDefaultToolset().dispatch(MEMBERS, {});
    expect(res.isError).toBe(true);
    expect(textOf(res)).not.toContain(FAKE_CLIENT_SECRET);
    expect(textOf(res)).toContain('[REDACTED]');
    expect(logged()).not.toContain(FAKE_CLIENT_SECRET);
  });

  it('the bearer token is redacted from API errors and successful output', async () => {
    mockBitwarden([api((c) => (c.url.pathname === '/public/members' ? vendorError(500, `token ${FAKE_ACCESS_TOKEN} bad`) : jsonResponse({ note: `Bearer ${FAKE_ACCESS_TOKEN}`, access_token: FAKE_ACCESS_TOKEN })))]);
    const ts = getDefaultToolset();
    const err = await ts.dispatch(MEMBERS, {});
    const ok = await ts.dispatch('bitwarden_groups_list', {});
    expect(textOf(err)).not.toContain(FAKE_ACCESS_TOKEN);
    expect(textOf(ok)).not.toContain(FAKE_ACCESS_TOKEN);
    expect(logged()).not.toContain(FAKE_ACCESS_TOKEN);
  });

  it('a gateway (header) secret is redacted from errors and logs too', async () => {
    lockGatewayMode();
    mockBitwarden([api(() => vendorError(500, `boom ${FAKE_OTHER_CLIENT_SECRET}`))]);
    const res = await runWithCredentials({ clientId: FAKE_CLIENT_ID, clientSecret: FAKE_OTHER_CLIENT_SECRET }, () => getDefaultToolset().dispatch(MEMBERS, {}));
    expect(textOf(res)).not.toContain(FAKE_OTHER_CLIENT_SECRET);
    expect(logged()).not.toContain(FAKE_OTHER_CLIENT_SECRET);
  });

  it('the logger redacts the per-request gateway secret by exact match', () => {
    const SHORT_SECRET = 'gwSecret99';
    lockGatewayMode();
    runWithCredentials({ clientId: FAKE_CLIENT_ID, clientSecret: SHORT_SECRET }, () => {
      logger.warn(`message with ${SHORT_SECRET}`, { echoed: SHORT_SECRET });
    });
    expect(logSpy).toHaveBeenCalled();
    expect(logged()).not.toContain(SHORT_SECRET);
    expect(logged()).toContain('[REDACTED]');
  });

  it('an unexpected internal error never echoes raw error text', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => { throw new Error(`socket closed for ${FAKE_CLIENT_SECRET}`); }));
    const res = await getDefaultToolset().dispatch(MEMBERS, {});
    expect(res.isError).toBe(true);
    expect(textOf(res)).not.toContain(FAKE_CLIENT_SECRET);
    expect(logged()).not.toContain(FAKE_CLIENT_SECRET);
  });

  it('nothing logged during a full successful call contains the secret or token', async () => {
    mockBitwarden([api(emptyList)]);
    await getDefaultToolset().dispatch(MEMBERS, {});
    expect(logSpy).toHaveBeenCalled();
    expect(logged()).not.toContain(FAKE_CLIENT_SECRET);
    expect(logged()).not.toContain(FAKE_ACCESS_TOKEN);
  });
});

describe('credential source', () => {
  it('stdio/env mode reads BITWARDEN_CLIENT_ID, BITWARDEN_CLIENT_SECRET and BITWARDEN_REGION', () => {
    process.env.BITWARDEN_REGION = 'eu';
    expect(resolveCredentials()).toEqual({ clientId: FAKE_CLIENT_ID, clientSecret: FAKE_CLIENT_SECRET, region: 'eu' });
  });

  it('gateway mode never falls back to the environment', async () => {
    process.env.BITWARDEN_CLIENT_ID = FAKE_ENV_CLIENT_ID;
    process.env.BITWARDEN_CLIENT_SECRET = FAKE_ENV_CLIENT_SECRET;
    process.env.AUTH_MODE = 'gateway';
    expect(() => resolveCredentials()).toThrow(/X-Bitwarden-Client-Id/);
    const { calls } = mockBitwarden([api(emptyList)]);
    const res = await getDefaultToolset().dispatch(MEMBERS, {});
    expect(res.isError).toBe(true);
    expect(calls).toHaveLength(0);
  });

  it('gateway mode uses the per-request credentials, not env', async () => {
    process.env.BITWARDEN_CLIENT_ID = FAKE_ENV_CLIENT_ID;
    process.env.BITWARDEN_CLIENT_SECRET = FAKE_ENV_CLIENT_SECRET;
    process.env.BITWARDEN_REGION = 'eu';
    lockGatewayMode();
    const { tokenCalls } = mockBitwarden([api(emptyList)]);
    const res = await runWithCredentials({ clientId: FAKE_CLIENT_ID, clientSecret: FAKE_CLIENT_SECRET }, () => getDefaultToolset().dispatch(MEMBERS, {}));
    expect(res.isError).toBeFalsy();
    const form = new URLSearchParams(tokenCalls()[0].body);
    expect(form.get('client_id')).toBe(FAKE_CLIENT_ID);
    expect(form.get('client_secret')).toBe(FAKE_CLIENT_SECRET);
    expect(tokenCalls()[0].url.origin).toBe(US_IDENTITY);
  });
});

describe('end to end over MCP (mocked upstream)', () => {
  it('tools/list returns 12 read-only tools and tools/call round-trips a read', async () => {
    const member = { object: 'member', id: GUID_A, email: 'ops@example.com', type: 0, status: 2, twoFactorEnabled: true, externalId: null, collections: [] };
    const { apiCalls } = mockBitwarden([
      tokenRoute(),
      api((c) => (c.url.pathname === `/public/members/${GUID_A}` ? jsonResponse(member) : new Response('nope', { status: 404 }))),
    ]);
    const server = createServer(getDefaultToolset());
    const [clientSide, serverSide] = InMemoryTransport.createLinkedPair();
    await server.connect(serverSide);
    const client = new Client({ name: 'e2e', version: '0.0.0' });
    await client.connect(clientSide);
    try {
      const { tools } = await client.listTools();
      expect(tools).toHaveLength(12);
      expect(tools.every((t) => t.annotations?.readOnlyHint === true && t.annotations?.destructiveHint === false)).toBe(true);

      const result = (await client.callTool({ name: 'bitwarden_members_get', arguments: { memberId: GUID_A } })) as {
        isError?: boolean;
        content: Array<{ type: string; text: string }>;
      };
      expect(result.isError).toBeFalsy();
      expect(JSON.parse(result.content[0].text)).toEqual(member);
      expect(apiCalls()).toHaveLength(1);
      expect(apiCalls()[0].url.href).toBe(`${US_API}/public/members/${GUID_A}`);
    } finally {
      await client.close();
      await server.close();
    }
  });
});
