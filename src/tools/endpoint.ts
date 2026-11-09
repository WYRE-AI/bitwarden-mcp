/**
 * Builds a read-only tool from a declarative description of one Public API
 * GET endpoint, so every tool validates, encodes, and sends parameters the
 * same way:
 * - each `{name}` in the path is a required, validated, percent-encoded value;
 * - query params keep the vendor's wire names and are sent only when given;
 * - `exclusive` lists params of which at most one may be given.
 */
import type { Tool, ToolAnnotations } from '@modelcontextprotocol/sdk/types.js';
import { bitwardenGet } from '../client.js';
import { ArgumentError } from '../types.js';
import { cursor, guid, isoDate, MAX_CURSOR, POLICY_TYPES, policyType } from '../validate.js';
import type { ToolArgs, ToolDef } from './types.js';

export const READ_ONLY: ToolAnnotations = { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true };

export type ParamKind = 'guid' | 'datetime' | 'cursor' | 'policyType';

export interface Param {
  kind: ParamKind;
  description: string;
}

export interface Endpoint {
  name: string;
  description: string;
  /** e.g. `/public/members/{memberId}`. */
  path: string;
  /** One entry per `{placeholder}` in `path`, in order. */
  pathParams?: Record<string, Param>;
  query?: Record<string, Param>;
  /** At most one of these query params may be given. */
  exclusive?: readonly string[];
}

const VALIDATORS: Record<ParamKind, (value: unknown, key: string) => string> = { guid, datetime: isoDate, cursor, policyType };

function schemaFor(p: Param): Record<string, unknown> {
  switch (p.kind) {
    case 'guid':
      return { type: 'string', format: 'uuid', description: p.description };
    case 'datetime':
      return { type: 'string', maxLength: 40, description: p.description };
    case 'cursor':
      return { type: 'string', minLength: 1, maxLength: MAX_CURSOR, description: p.description };
    case 'policyType':
      return { type: 'integer', enum: Object.keys(POLICY_TYPES).map(Number), description: p.description };
  }
}

export function endpointTool(spec: Endpoint): ToolDef {
  const pathParams = spec.pathParams ?? {};
  const placeholders = [...spec.path.matchAll(/\{(\w+)\}/g)].map((m) => m[1]);
  if (placeholders.join() !== Object.keys(pathParams).join()) {
    throw new Error(`${spec.name}: pathParams must match the placeholders in ${spec.path}.`);
  }
  const query = spec.query ?? {};
  const exclusive = spec.exclusive ?? [];

  const properties: Record<string, object> = {};
  for (const [key, p] of [...Object.entries(pathParams), ...Object.entries(query)]) properties[key] = schemaFor(p);

  const tool: Tool = {
    name: spec.name,
    description: spec.description,
    inputSchema: { type: 'object', properties, ...(placeholders.length ? { required: placeholders } : {}), additionalProperties: false },
    annotations: READ_ONLY,
  };

  return {
    tier: 'read',
    tool,
    handler: (args: ToolArgs, creds) => {
      const path = spec.path.replace(/\{(\w+)\}/g, (_m, key: string) => encodeURIComponent(VALIDATORS[pathParams[key].kind](args[key], key)));
      const given = exclusive.filter((key) => args[key] !== undefined && args[key] !== null);
      if (given.length > 1) throw new ArgumentError(`Pass only one of ${exclusive.join(', ')} (got ${given.join(', ')}).`);
      const params: Record<string, string> = {};
      for (const [key, p] of Object.entries(query)) {
        const value = args[key];
        if (value === undefined || value === null) continue;
        params[key] = VALIDATORS[p.kind](value, key);
      }
      return bitwardenGet(creds, { path, query: params });
    },
  };
}
