import { describe, expect, it } from 'vitest';
import { maxUpstreamBytes } from '../config.js';
import { redactText, redactValue, REDACTED, renderSafe } from '../redact.js';
import { FAKE_ACCESS_TOKEN, FAKE_CLIENT_ID, FAKE_CLIENT_SECRET } from './helpers.js';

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
