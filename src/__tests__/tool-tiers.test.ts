import { describe, expect, it } from 'vitest';
import { DEFAULT_TIERS, narrowTiers, parseToolTiers } from '../config.js';
import { ALL_TOOL_DEFS, buildToolset } from '../tools/index.js';
import { textOf } from './helpers.js';

const EXPECTED_TOOLS = [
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

describe('tool tiers', () => {
  it('exposes exactly the 12 researched read tools, all read tier, all read-only annotated', () => {
    expect(ALL_TOOL_DEFS.map((d) => d.tool.name).sort()).toEqual(EXPECTED_TOOLS);
    for (const d of ALL_TOOL_DEFS) {
      expect(d.tier, d.tool.name).toBe('read');
      expect(d.tool.annotations, d.tool.name).toMatchObject({ readOnlyHint: true, destructiveHint: false, idempotentHint: true });
    }
  });

  it('names follow bitwarden_<area>_<action>', () => {
    for (const d of ALL_TOOL_DEFS) expect(d.tool.name).toMatch(/^bitwarden_[a-z]+_(get|list)(_[a-z_]+)?$/);
  });

  it('defaults to read', () => {
    expect([...DEFAULT_TIERS]).toEqual(['read']);
    expect([...parseToolTiers(undefined)]).toEqual(['read']);
    expect([...parseToolTiers('  ')]).toEqual(['read']);
    expect(buildToolset(parseToolTiers(undefined)).tools).toHaveLength(12);
  });

  it('rejects unknown tier names loudly', () => {
    expect(() => parseToolTiers('read,write')).toThrow(/Invalid BITWARDEN_TOOL_TIERS/);
  });

  it('the tier header can only narrow; empty narrows to nothing', () => {
    const configured = parseToolTiers('read');
    expect([...narrowTiers(configured, undefined)]).toEqual(['read']);
    expect([...narrowTiers(configured, 'read,admin')]).toEqual(['read']);
    expect([...narrowTiers(configured, '')]).toEqual([]);
    expect([...narrowTiers(configured, 'write')]).toEqual([]);
    expect(buildToolset(narrowTiers(configured, '')).tools).toEqual([]);
  });

  it('a tool outside the enabled tiers is indistinguishable from an unknown one', async () => {
    const res = await buildToolset(new Set()).dispatch('bitwarden_members_list', {});
    expect(res.isError).toBe(true);
    expect(textOf(res)).toBe('Error: Unknown tool: bitwarden_members_list');
  });

  it('no tool wraps a write route (members invite/update/remove/revoke/restore, groups, collections, policies, subscription, import)', () => {
    for (const d of ALL_TOOL_DEFS) {
      expect(d.tool.name).not.toMatch(/invite|update|delete|remove|revoke|restore|reinvite|import|create|put|post/);
    }
  });

  it('collections tools say they return metadata only, never vault secrets', () => {
    for (const name of ['bitwarden_collections_list', 'bitwarden_collections_get']) {
      const tool = ALL_TOOL_DEFS.find((d) => d.tool.name === name)!.tool;
      expect(tool.description, name).toMatch(/never/i);
      expect(tool.description, name).toMatch(/password|secret/i);
    }
  });

  it('the event log tool warns that events contain personal data', () => {
    const tool = ALL_TOOL_DEFS.find((d) => d.tool.name === 'bitwarden_events_list')!.tool;
    expect(tool.description).toMatch(/personal data/i);
    expect(tool.description).toMatch(/continuationToken/);
  });
});
