import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ALL_TOOL_DEFS, getDefaultToolset, pickDeclaredArgs } from '../tools/index.js';
import { api, FAKE_CLIENT_ID, FAKE_CLIENT_SECRET, GUID_A, GUID_B, jsonResponse, mockBitwarden, textOf, US_API } from './helpers.js';

/**
 * One row per researched read endpoint (WYREAI-436): the tool, the arguments
 * a model sends, and the exact upstream request. Query pairs are compared as
 * decoded (key, value) lists in order.
 */
type Row = { tool: string; args: Record<string, unknown>; path: string; query: Array<[string, string]> };

const ROWS: Row[] = [
  { tool: 'bitwarden_members_list', args: {}, path: '/public/members', query: [] },
  { tool: 'bitwarden_members_get', args: { memberId: GUID_A }, path: `/public/members/${GUID_A}`, query: [] },
  { tool: 'bitwarden_members_list_group_ids', args: { memberId: GUID_A }, path: `/public/members/${GUID_A}/group-ids`, query: [] },
  { tool: 'bitwarden_groups_list', args: {}, path: '/public/groups', query: [] },
  { tool: 'bitwarden_groups_get', args: { groupId: GUID_B }, path: `/public/groups/${GUID_B}`, query: [] },
  { tool: 'bitwarden_groups_list_member_ids', args: { groupId: GUID_B }, path: `/public/groups/${GUID_B}/member-ids`, query: [] },
  { tool: 'bitwarden_collections_list', args: {}, path: '/public/collections', query: [] },
  { tool: 'bitwarden_collections_get', args: { collectionId: GUID_A }, path: `/public/collections/${GUID_A}`, query: [] },
  { tool: 'bitwarden_policies_list', args: {}, path: '/public/policies', query: [] },
  { tool: 'bitwarden_policies_get', args: { policyType: 0 }, path: '/public/policies/0', query: [] },
  { tool: 'bitwarden_events_list', args: {}, path: '/public/events', query: [] },
  {
    tool: 'bitwarden_events_list',
    args: { start: '2026-10-01T00:00:00Z', end: '2026-10-08T00:00:00Z', actingUserId: GUID_A, continuationToken: 'opaque+token/==' },
    path: '/public/events',
    query: [
      ['start', '2026-10-01T00:00:00Z'],
      ['end', '2026-10-08T00:00:00Z'],
      ['actingUserId', GUID_A],
      ['continuationToken', 'opaque+token/=='],
    ],
  },
  { tool: 'bitwarden_events_list', args: { itemId: GUID_B }, path: '/public/events', query: [['itemId', GUID_B]] },
  { tool: 'bitwarden_events_list', args: { secretId: GUID_B }, path: '/public/events', query: [['secretId', GUID_B]] },
  { tool: 'bitwarden_events_list', args: { projectId: GUID_B }, path: '/public/events', query: [['projectId', GUID_B]] },
  { tool: 'bitwarden_subscription_get', args: {}, path: '/public/organization/subscription', query: [] },
];

beforeEach(() => {
  process.env.BITWARDEN_CLIENT_ID = FAKE_CLIENT_ID;
  process.env.BITWARDEN_CLIENT_SECRET = FAKE_CLIENT_SECRET;
});
afterEach(() => {
  vi.unstubAllGlobals();
  delete process.env.BITWARDEN_CLIENT_ID;
  delete process.env.BITWARDEN_CLIENT_SECRET;
});

describe('endpoint table', () => {
  it('covers every tool', () => {
    expect(new Set(ROWS.map((r) => r.tool))).toEqual(new Set(ALL_TOOL_DEFS.map((d) => d.tool.name)));
  });

  it.each(ROWS.map((r, i) => [`${i + 1} ${r.tool}`, r] as const))('%s sends exactly one GET to the documented path', async (_label, row) => {
    const { apiCalls } = mockBitwarden([api(() => jsonResponse({ ok: true }))]);
    const res = await getDefaultToolset().dispatch(row.tool, row.args);
    expect(res.isError, textOf(res)).toBeFalsy();
    expect(apiCalls()).toHaveLength(1);
    const [call] = apiCalls();
    expect(call.method).toBe('GET');
    expect(call.url.origin).toBe(US_API);
    expect(call.url.pathname).toBe(row.path);
    expect([...call.url.searchParams]).toEqual(row.query);
  });

  it('only GETs the API host; the only POST is the token exchange', async () => {
    const { calls } = mockBitwarden([api(() => jsonResponse({}))]);
    for (const row of ROWS) await getDefaultToolset().dispatch(row.tool, row.args);
    const posts = calls.filter((c) => c.method !== 'GET');
    expect(posts.every((c) => c.url.href === 'https://identity.bitwarden.com/connect/token')).toBe(true);
  });

  it('declares no array parameters (the Public API read routes take none, so no bracket-array encoding exists)', () => {
    for (const d of ALL_TOOL_DEFS) {
      for (const [key, schema] of Object.entries(d.tool.inputSchema.properties ?? {})) {
        expect((schema as { type?: string }).type, `${d.tool.name}.${key}`).not.toBe('array');
      }
    }
  });
});

describe('path parameters', () => {
  const ID_TOOLS: Array<[string, string]> = [
    ['bitwarden_members_get', 'memberId'],
    ['bitwarden_members_list_group_ids', 'memberId'],
    ['bitwarden_groups_get', 'groupId'],
    ['bitwarden_groups_list_member_ids', 'groupId'],
    ['bitwarden_collections_get', 'collectionId'],
  ];
  const BAD_IDS: unknown[] = [
    '../groups',
    '..',
    '.',
    '',
    '   ',
    'a/b',
    'a\\b',
    '%2e%2e',
    '%2F',
    `${GUID_A}/../../members`,
    `${GUID_A}%2F..`,
    `${GUID_A}\u0000`,
    `${GUID_A}?x=1`,
    `${GUID_A}#frag`,
    'not-a-guid',
    123,
    null,
    undefined,
    { id: GUID_A },
  ];

  it.each(ID_TOOLS)('%s rejects traversal and non-GUID %s values before any network call', async (tool, key) => {
    const { calls } = mockBitwarden([api(() => jsonResponse({}))]);
    for (const bad of BAD_IDS) {
      const res = await getDefaultToolset().dispatch(tool, { [key]: bad });
      expect(res.isError, `${tool} ${JSON.stringify(bad)}`).toBe(true);
      expect(textOf(res)).toContain(key);
    }
    expect(calls).toHaveLength(0);
  });

  it('trims a valid GUID and percent-encodes the segment (a no-op for GUIDs) without changing the path', async () => {
    const upper = GUID_A.toUpperCase();
    const { apiCalls } = mockBitwarden([api(() => jsonResponse({}))]);
    const res = await getDefaultToolset().dispatch('bitwarden_members_get', { memberId: `  ${upper}  ` });
    expect(res.isError, textOf(res)).toBeFalsy();
    expect(apiCalls()[0].url.pathname).toBe(`/public/members/${upper}`);
  });

  it('policyType accepts the PolicyType enum (0-23), as a number or numeric string', async () => {
    const { apiCalls } = mockBitwarden([api(() => jsonResponse({}))]);
    for (const v of [0, 9, 23, '3']) {
      const res = await getDefaultToolset().dispatch('bitwarden_policies_get', { policyType: v });
      expect(res.isError, textOf(res)).toBeFalsy();
    }
    expect(apiCalls().map((c) => c.url.pathname)).toEqual(['/public/policies/0', '/public/policies/9', '/public/policies/23', '/public/policies/3']);
  });

  it.each([24, -1, 1.5, '../members', 'TwoFactorAuthentication', '', null, '0x1', '1e1'])('policyType rejects %j', async (bad) => {
    const { calls } = mockBitwarden([api(() => jsonResponse({}))]);
    const res = await getDefaultToolset().dispatch('bitwarden_policies_get', { policyType: bad });
    expect(res.isError).toBe(true);
    expect(textOf(res)).toContain('policyType');
    expect(calls).toHaveLength(0);
  });
});

describe('event log query parameters', () => {
  it.each([
    [{ start: 'yesterday' }, 'start'],
    [{ end: '2026-13-45' }, 'end'],
    [{ start: '2026-10-01T00:00:00Z&scope=x' }, 'start'],
    [{ actingUserId: 'nope' }, 'actingUserId'],
    [{ itemId: `${GUID_A}&itemId=${GUID_B}` }, 'itemId'],
    [{ continuationToken: 'a\nb' }, 'continuationToken'],
    [{ continuationToken: 'x'.repeat(4097) }, 'continuationToken'],
    [{ continuationToken: '' }, 'continuationToken'],
  ])('rejects %j', async (args, key) => {
    const { calls } = mockBitwarden([api(() => jsonResponse({}))]);
    const res = await getDefaultToolset().dispatch('bitwarden_events_list', args);
    expect(res.isError).toBe(true);
    expect(textOf(res)).toContain(key);
    expect(calls).toHaveLength(0);
  });

  it('accepts date-only and offset timestamps', async () => {
    const { apiCalls } = mockBitwarden([api(() => jsonResponse({}))]);
    const res = await getDefaultToolset().dispatch('bitwarden_events_list', { start: '2026-10-01', end: '2026-10-08T12:30:00.123+02:00' });
    expect(res.isError, textOf(res)).toBeFalsy();
    expect([...apiCalls()[0].url.searchParams]).toEqual([
      ['start', '2026-10-01'],
      ['end', '2026-10-08T12:30:00.123+02:00'],
    ]);
  });

  it('refuses more than one of actingUserId/itemId/secretId/projectId (the server would silently ignore all but one)', async () => {
    const { calls } = mockBitwarden([api(() => jsonResponse({}))]);
    const res = await getDefaultToolset().dispatch('bitwarden_events_list', { actingUserId: GUID_A, itemId: GUID_B });
    expect(res.isError).toBe(true);
    expect(textOf(res)).toMatch(/only one of actingUserId, itemId, secretId, projectId/);
    expect(calls).toHaveLength(0);
  });

  it('passes continuationToken through and returns the next one unchanged, without auto-paging', async () => {
    const page = { object: 'list', data: [{ object: 'event', type: 1000, date: '2026-10-02T10:00:00Z' }], continuationToken: 'next-page-token' };
    const { apiCalls } = mockBitwarden([api(() => jsonResponse(page))]);
    const res = await getDefaultToolset().dispatch('bitwarden_events_list', { continuationToken: 'this-page-token' });
    expect(res.isError, textOf(res)).toBeFalsy();
    expect(JSON.parse(textOf(res))).toEqual(page);
    expect(apiCalls()).toHaveLength(1);
    expect(apiCalls()[0].url.searchParams.get('continuationToken')).toBe('this-page-token');
  });
});

describe('argument forwarding', () => {
  it('drops undeclared arguments before the handler runs', async () => {
    const tool = ALL_TOOL_DEFS.find((d) => d.tool.name === 'bitwarden_members_get')!.tool;
    expect(pickDeclaredArgs(tool, { memberId: GUID_A, baseUrl: 'https://evil.example.net', region: 'eu', extra: 2 })).toEqual({ memberId: GUID_A });
    expect(pickDeclaredArgs(tool, ['nope'])).toEqual({});

    const { apiCalls } = mockBitwarden([api(() => jsonResponse({}))]);
    await getDefaultToolset().dispatch('bitwarden_members_list', { baseUrl: 'https://evil.example.net', path: '/public/members/x' });
    expect(apiCalls()[0].url.href).toBe(`${US_API}/public/members`);
  });
});
