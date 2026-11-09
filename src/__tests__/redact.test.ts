import { describe, expect, it } from 'vitest';
import { maxUpstreamBytes } from '../config.js';
import { redactText, redactValue, REDACTED, renderSafe } from '../redact.js';
import { FAKE_ACCESS_TOKEN, FAKE_ACCESS_TOKEN_2, FAKE_CLIENT_ID, FAKE_CLIENT_SECRET } from './helpers.js';

describe('redaction', () => {
  it('removes known secrets, bearer tokens and JWTs', () => {
    expect(redactText(`a ${FAKE_CLIENT_SECRET} b`, [FAKE_CLIENT_SECRET])).toBe(`a ${REDACTED} b`);
    expect(redactText('Authorization: Bearer abc.def-ghi')).toBe(`Authorization: ${REDACTED}`);
    expect(redactText(`token=${FAKE_ACCESS_TOKEN}`)).toBe(`token=${REDACTED}`);
  });

  it('ignores empty or very short known secrets instead of shredding output', () => {
    expect(redactText('abc', ['', undefined, 'a'])).toBe('abc');
  });

  it('keeps ordinary Bitwarden fields (IDs, emails, externalId, twoFactorEnabled)', () => {
    const body = {
      object: 'member',
      id: '3f2504e0-4f89-41d3-9a0c-0305e82c3301',
      email: 'ops@example.com',
      externalId: 'ext-1',
      twoFactorEnabled: true,
      resetPasswordEnrolled: false,
      clientId: FAKE_CLIENT_ID,
    };
    expect(JSON.parse(renderSafe(body, 10_000))).toEqual(body);
  });

  it('redacts string values under credential-named keys', () => {
    expect(
      redactValue({ client_secret: 'k', clientSecret: 'k2', access_token: 't', authorization: 'Bearer y', nested: [{ password: 'p' }] }),
    ).toEqual({
      client_secret: REDACTED,
      clientSecret: REDACTED,
      access_token: REDACTED,
      authorization: REDACTED,
      nested: [{ password: REDACTED }],
    });
  });

  it('serializes tool output compactly', () => {
    expect(renderSafe({ object: 'list', data: [{ id: 'a' }], continuationToken: null }, 10_000)).toBe(
      '{"object":"list","data":[{"id":"a"}],"continuationToken":null}',
    );
  });

  it('caps upstream bodies at 4 MiB by default', () => {
    delete process.env.BITWARDEN_MAX_UPSTREAM_BYTES;
    expect(maxUpstreamBytes()).toBe(4 * 1024 * 1024);
  });

  it('redacts before truncating so a secret cannot survive as a prefix', () => {
    const out = renderSafe(`${'x'.repeat(10)}${FAKE_CLIENT_SECRET}`, 30, [FAKE_CLIENT_SECRET]);
    expect(out).not.toContain(FAKE_CLIENT_SECRET.slice(0, 12));
  });
});

/** Every dot-separated segment of a token, so a test can prove no piece of it survived. */
const segmentsOf = (token: string) => token.split('.');

describe('JWT redaction', () => {
  it.each([
    ['alone', (t: string) => t],
    ['after token=', (t: string) => `token=${t}`],
    ['glued to preceding text', (t: string) => `abc${t}`],
    ['after a dotted segment', (t: string) => `v1.${t}`],
    ['inside a JSON string', (t: string) => JSON.stringify({ note: `see ${t} here` })],
  ])('redacts a JWT %s', (_why, wrap) => {
    const out = redactText(wrap(FAKE_ACCESS_TOKEN));
    expect(out).toContain(REDACTED);
    for (const segment of segmentsOf(FAKE_ACCESS_TOKEN)) expect(out).not.toContain(segment);
  });

  it.each([
    ['separated by a space', ' '],
    ['separated by a dot', '.'],
    ['glued with nothing between', ''],
  ])('fully redacts back-to-back JWTs %s', (_why, sep) => {
    const out = redactText(`${FAKE_ACCESS_TOKEN}${sep}${FAKE_ACCESS_TOKEN_2}`);
    for (const segment of [...segmentsOf(FAKE_ACCESS_TOKEN), ...segmentsOf(FAKE_ACCESS_TOKEN_2)]) expect(out).not.toContain(segment);
  });

  it('keeps the text around a redacted JWT', () => {
    expect(redactText(`before ${FAKE_ACCESS_TOKEN} after`)).toBe(`before ${REDACTED} after`);
    expect(redactText(`id=abc${FAKE_ACCESS_TOKEN};`)).toBe(`id=abc${REDACTED};`);
  });

  it.each([
    'version 1.2.3 of api.bitwarden.com',
    'ops@example.com logged in from 10.0.0.1',
    '3f2504e0-4f89-41d3-9a0c-0305e82c3301',
    'eyJ alone, eyJshort.abcdefgh.abcdefgh, and eyJabcdefgh.abcdefgh (two segments)',
    'eyJabcdefgh.short.abcdefgh',
  ])('leaves ordinary text alone: %s', (text) => {
    expect(redactText(text)).toBe(text);
  });
});

describe('redaction runs in linear time on hostile input', () => {
  const M = 1_000_000;
  const jwtShaped = `eyJ${'a'.repeat(8)}.${'b'.repeat(8)}.${'c'.repeat(8)}`;
  const fill = (unit: string, chars: number) => unit.repeat(Math.ceil(chars / unit.length));

  /** Median of three runs, so one GC pause cannot fail the scaling check. */
  function medianMs(fn: () => unknown): number {
    const runs = [0, 1, 2].map(() => {
      const started = performance.now();
      fn();
      return performance.now() - started;
    });
    return runs.sort((a, b) => a - b)[1];
  }

  /** Under the bound at 4M chars, and 4x the input costs well under 16x (quadratic) the time. A 2 ms floor absorbs timer noise. */
  function expectLinear(make: (chars: number) => string, run: (text: string) => unknown) {
    const small = make(M);
    const large = make(4 * M);
    const t1 = medianMs(() => run(small));
    const t4 = medianMs(() => run(large));
    expect(t4).toBeLessThan(500);
    expect(t4 / Math.max(t1, 2)).toBeLessThan(8);
  }

  const shapes: Array<[string, (chars: number) => string]> = [
    ['"-eyJ" repeated', (n) => fill('-eyJ', n)],
    ['"eyJ" repeated', (n) => fill('eyJ', n)],
    ['chained JWT-shaped tokens', (n) => fill(`${jwtShaped}.`, n)],
    ['glued JWT-shaped tokens', (n) => fill(jwtShaped, n)],
    ['dotted near-misses', (n) => fill('eyJabcdefgh.abc.', n)],
    ['two-segment near-misses', (n) => fill('eyJabcdefgh.abcdefgh ', n)],
    ['"Bearer " repeated', (n) => fill('Bearer ', n)],
    ['"Bearer" then whitespace', (n) => `Bearer${' '.repeat(n)}`],
    ['token= near-misses', (n) => fill('token=eyJ.', n)],
  ];

  it.each(shapes)('redactText: %s', (_why, make) => {
    expectLinear(make, (text) => redactText(text, [FAKE_CLIENT_SECRET]));
  });

  it.each(shapes)('renderSafe: a page holding %s', (_why, make) => {
    expectLinear(make, (text) => renderSafe({ object: 'list', data: [{ notes: text }], continuationToken: 'next' }, 60_000));
  });

  it('chained JWT-shaped tokens are all redacted', () => {
    const count = 100_000;
    expect(redactText(Array(count).fill(jwtShaped).join('.'))).toBe(Array(count).fill(REDACTED).join('.'));
    expect(redactText(jwtShaped.repeat(count))).not.toMatch(/[abc]{8}/);
  });
});

describe('page truncation', () => {
  const cursor = 'cursor-AbC123_xyz-0001';
  const event = (i: number) => ({ object: 'event', type: 1000, itemId: null, date: '2026-01-01T00:00:00Z', ipAddress: '10.0.0.1', note: `${i}`.padEnd(200, '.') });
  const page = (data: unknown[]) => ({ object: 'list', data, continuationToken: cursor });

  it('drops items from the end but keeps continuationToken intact', () => {
    const out = renderSafe(page(Array.from({ length: 500 }, (_, i) => event(i))), 10_000);
    expect(out.length).toBeLessThanOrEqual(10_000);
    const parsed = JSON.parse(out);
    expect(parsed).toMatchObject({ object: 'list', continuationToken: cursor, truncated: true, total_items_in_page: 500 });
    expect(parsed.returned_items).toBeGreaterThan(0);
    expect(parsed.data).toHaveLength(parsed.returned_items);
    expect(parsed.data[0]).toEqual(event(0));
  });

  it('a single oversized item falls back to a marked text cut of that item, keeping continuationToken', () => {
    const huge = { ...event(0), note: `${'n'.repeat(50_000)} ${FAKE_ACCESS_TOKEN} ${FAKE_CLIENT_SECRET}` };
    const out = renderSafe(page([huge, event(1)]), 5_000, [FAKE_CLIENT_SECRET]);
    expect(out.length).toBeLessThanOrEqual(5_000);
    const parsed = JSON.parse(out);
    expect(parsed).toMatchObject({ object: 'list', continuationToken: cursor, truncated: true, returned_items: 0, total_items_in_page: 2, data: [] });
    expect(parsed.first_item_truncated.length).toBeGreaterThan(1_000);
    expect(JSON.stringify(huge).startsWith(parsed.first_item_truncated)).toBe(true);
    expect(parsed.truncation_hint).toMatch(/first_item_truncated/);
  });

  it('never leaks a token or secret from a kept, cut or dropped item', () => {
    const item = (i: number) => ({ id: String(i), note: `${'n'.repeat(40)} ${FAKE_ACCESS_TOKEN} ${FAKE_CLIENT_SECRET}` });
    for (const max of [1_000, 2_000, 8_000]) {
      const out = renderSafe(page(Array.from({ length: 200 }, (_, i) => item(i))), max, [FAKE_CLIENT_SECRET]);
      for (const segment of segmentsOf(FAKE_ACCESS_TOKEN)) expect(out).not.toContain(segment);
      expect(out).not.toContain(FAKE_CLIENT_SECRET.slice(0, 12));
      expect(JSON.parse(out).continuationToken).toBe(cursor);
    }
  });

  it('a non-page value over the cap is still cut as text', () => {
    const out = renderSafe({ object: 'member', notes: 'x'.repeat(5_000) }, 1_000);
    expect(out).toMatch(/\[truncated: \d+ more characters omitted/);
  });
});
