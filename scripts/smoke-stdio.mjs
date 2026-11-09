#!/usr/bin/env node
// Spawns the built stdio server (dist/index.js) and checks the tool surface
// plus key handling. Makes no network call: the hosts are fixed, so the only
// tool calls made here are ones the server must refuse before any request (a
// personal "user." key, a path-traversal ID). Upstream round-trips are
// covered by the mocked tests in src/__tests__.
// Usage: npm run build && npm run smoke
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';

const PERSONAL_CLIENT_ID = 'user.00000000-0000-4000-8000-000000000000';
const SMOKE_SECRET = 'smokeBwSecretNotReal0000aaaaBBBBcc';

const EXPECTED = [
  'bitwarden_collections_get',
  'bitwarden_collections_list',
  'bitwarden_events_list',
  'bitwarden_groups_get',
  'bitwarden_groups_list',
  'bitwarden_groups_list_member_ids',
  'bitwarden_members_get',
  'bitwarden_members_list',
  'bitwarden_members_list_group_ids',
  'bitwarden_policies_get',
  'bitwarden_policies_list',
  'bitwarden_subscription_get',
];

function fail(message) {
  console.error(`smoke-stdio: FAIL - ${message}`);
  process.exitCode = 1;
}

const transport = new StdioClientTransport({
  command: process.execPath,
  args: ['dist/index.js'],
  env: { PATH: process.env.PATH ?? '', LOG_LEVEL: 'error', BITWARDEN_CLIENT_ID: PERSONAL_CLIENT_ID, BITWARDEN_CLIENT_SECRET: SMOKE_SECRET },
});
const client = new Client({ name: 'smoke', version: '0.0.0' });

try {
  await client.connect(transport);
  const { tools } = await client.listTools();
  const names = tools.map((t) => t.name).sort();
  if (tools.length !== EXPECTED.length) fail(`expected ${EXPECTED.length} tools, got ${tools.length}`);
  if (JSON.stringify(names) !== JSON.stringify(EXPECTED)) fail(`tool names differ: ${names.join(', ')}`);
  if (!tools.every((t) => t.annotations?.readOnlyHint === true && t.annotations?.destructiveHint === false)) fail('a tool is not annotated read-only');

  const refused = await client.callTool({ name: 'bitwarden_members_list', arguments: {} });
  const text = refused.content?.[0]?.text ?? '';
  if (!refused.isError || !/not a Bitwarden organization API key/.test(text)) fail(`personal key was not refused: ${text.slice(0, 200)}`);
  if (text.includes(SMOKE_SECRET)) fail('secret leaked into tool output');

  const traversal = await client.callTool({ name: 'bitwarden_members_get', arguments: { memberId: '../groups' } });
  if (!traversal.isError || !/memberId/.test(traversal.content?.[0]?.text ?? '')) fail('path traversal was not refused');

  const unknown = await client.callTool({ name: 'bitwarden_members_delete', arguments: {} });
  if (!unknown.isError) fail('unknown tool did not error');

  if (!process.exitCode) console.log(`smoke-stdio: OK (${tools.length} read-only tools; personal key and traversal refused without a network call)`);
} catch (err) {
  fail(err instanceof Error ? err.message : String(err));
} finally {
  await client.close().catch(() => {});
}
