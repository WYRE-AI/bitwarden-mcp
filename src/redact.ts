/**
 * Output hygiene for anything returned to the model or written to logs.
 * Order matters: redact first, then truncate, so a secret straddling the
 * truncation boundary can never survive as a partial prefix.
 *
 * The client secret has no recognizable shape, so it is removed by exact
 * match (the env secret and the per-request gateway secret). Bearer tokens
 * are JWTs and are caught by pattern. The client_id ("organization.<org id>")
 * is an identifier, not a secret, and is left alone.
 */

export const REDACTED = '[REDACTED]';

/** Normalized (lower-case, no `_`/`-`) key names whose string values are credentials. */
const SENSITIVE_KEYS = new Set([
  'authorization',
  'clientsecret',
  'xbitwardenclientsecret',
  'accesstoken',
  'refreshtoken',
  'apikey',
  'password',
  'secret',
]);

function isSensitiveKey(key: string): boolean {
  return SENSITIVE_KEYS.has(key.toLowerCase().replace(/[_-]/g, ''));
}

/** Recursively replaces string values under credential-named keys. Returns a new value; the input is not mutated. */
export function redactValue(value: unknown, depth = 0): unknown {
  if (depth > 64) return REDACTED;
  if (Array.isArray(value)) return value.map((v) => redactValue(v, depth + 1));
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [key, v] of Object.entries(value as Record<string, unknown>)) {
      out[key] = isSensitiveKey(key) && typeof v === 'string' && v.length > 0 ? REDACTED : redactValue(v, depth + 1);
    }
    return out;
  }
  return value;
}

const DOT = 0x2e;

/** Base64url characters plus ".": [A-Za-z0-9_.-]. */
function isTokenChar(c: number): boolean {
  return (c >= 0x61 && c <= 0x7a) || (c >= 0x41 && c <= 0x5a) || (c >= 0x30 && c <= 0x39) || c === 0x5f || c === 0x2d || c === DOT;
}

/** Index of the first "eyJ" inside text[from, to), or -1. Never looks past `to`. */
function findEyJ(text: string, from: number, to: number): number {
  for (let i = from; i + 3 <= to; i++) {
    if (text.charCodeAt(i) === 0x65 && text.charCodeAt(i + 1) === 0x79 && text.charCodeAt(i + 2) === 0x4a) return i;
  }
  return -1;
}

/**
 * Redacts JWT-shaped tokens (Bitwarden access tokens): three consecutive
 * dot-separated segments of [A-Za-z0-9_-], each at least 8 characters, the
 * first counted from an "eyJ". No word boundary is needed, so a token glued
 * to other text still matches; the text before its "eyJ" is kept.
 *
 * One forward pass, O(n): each maximal run of [A-Za-z0-9_.-] is scanned once
 * to record its segment bounds, then its segments are walked by index. After
 * a match, its signature segment is searched again for an "eyJ", so a JWT
 * glued straight onto the previous one's signature is redacted too; that is
 * the only re-scan, so each segment is searched at most twice. The regex this
 * replaces (eyJ[...]{8,}\.[...]{8,}\.[...]{8,}) retried from every "eyJ" of a
 * long run, which is quadratic on upstream-controlled text.
 */
function redactJwts(text: string): string {
  const out: string[] = [];
  let copied = 0; // text[0, copied) is already in `out`
  let i = 0;
  while (i < text.length) {
    if (!isTokenChar(text.charCodeAt(i))) {
      i++;
      continue;
    }
    const starts: number[] = [];
    const ends: number[] = [];
    let start = i;
    for (; i < text.length && isTokenChar(text.charCodeAt(i)); i++) {
      if (text.charCodeAt(i) === DOT) {
        starts.push(start);
        ends.push(i);
        start = i + 1;
      }
    }
    starts.push(start);
    ends.push(i);
    for (let k = 0; k + 2 < starts.length; ) {
      const at = findEyJ(text, starts[k], ends[k]);
      if (at >= 0 && ends[k] - at >= 11 && ends[k + 1] - starts[k + 1] >= 8 && ends[k + 2] - starts[k + 2] >= 8) {
        // A glued JWT starts inside the signature just redacted: copy nothing of it twice.
        out.push(text.slice(copied, Math.max(copied, at)), REDACTED);
        copied = ends[k + 2];
        k += 2;
      } else {
        k++;
      }
    }
  }
  out.push(text.slice(copied));
  return out.join('');
}

const TEXT_PATTERNS: RegExp[] = [
  // Linear: "Bearer" anchors each attempt, and \s+ and the token class are disjoint, so an attempt backtracks at most its own whitespace.
  /\bBearer\s+[A-Za-z0-9._~+/-]+=*/gi,
];

/** Pattern-based redaction plus exact removal of any secrets known for this request. Linear in the text length. */
export function redactText(text: string, knownSecrets: readonly (string | undefined)[] = []): string {
  let out = text;
  for (const secret of knownSecrets) {
    if (secret && secret.length >= 4) out = out.split(secret).join(REDACTED);
  }
  for (const pattern of TEXT_PATTERNS) out = out.replace(pattern, REDACTED);
  return redactJwts(out);
}

const TRUNCATION_HINT = 'Use a get tool for one record, or for events a shorter start/end range.';

export function truncate(text: string, maxChars: number): string {
  if (text.length <= maxChars) return text;
  const omitted = text.length - maxChars;
  return `${text.slice(0, maxChars)}\n\n[truncated: ${omitted} more characters omitted. ${TRUNCATION_HINT}]`;
}

type Page = Record<string, unknown> & { data: unknown[] };

function isPage(value: unknown): value is Page {
  return !!value && typeof value === 'object' && !Array.isArray(value) && Array.isArray((value as Page).data);
}

/** Longest prefix of `text` whose JSON string encoding (quotes excluded) is at most `budget` characters. */
function fitPrefix(text: string, budget: number): string {
  let lo = 0;
  let hi = Math.min(text.length, budget);
  while (lo < hi) {
    const mid = Math.ceil((lo + hi) / 2);
    if (JSON.stringify(text.slice(0, mid)).length - 2 <= budget) lo = mid;
    else hi = mid - 1;
  }
  return text.slice(0, lo);
}

/**
 * Fits a Bitwarden list page ({ object, data, continuationToken }) under the
 * cap by dropping `data` items from the end while keeping every other
 * top-level field (notably continuationToken) whole, so the model can still
 * page. When not even the first item fits, `data` is empty and the start of
 * that item is returned as marked text in `first_item_truncated`. Returns
 * undefined when the page fields alone do not fit.
 *
 * The other fields and each item are serialized and redacted once, up front;
 * the binary search only joins already-redacted slices. The pieces are joined
 * by JSON punctuation, which no redaction pattern crosses; the chosen output
 * still gets one final pass, so a known secret containing punctuation cannot
 * survive across a joint. `data` is written last.
 */
function shrinkPage(page: Page, maxChars: number, redact: (s: string) => string): string | undefined {
  const total = page.data.length;
  const fields = redact(JSON.stringify({ ...page, data: undefined })).slice(1, -1);
  const items = page.data.map((v) => redact(JSON.stringify(v) ?? 'null'));
  const build = (n: number, firstItemCut?: string) => {
    const hint =
      firstItemCut === undefined
        ? `Only the first ${n} of ${total} items in this page fit in the response; paging on with continuationToken skips the rest. ${TRUNCATION_HINT}`
        : `The first item alone exceeds the response limit, so data is empty and first_item_truncated holds the first ${firstItemCut.length} of its ${items[0].length} JSON characters, cut mid-record. Paging on with continuationToken skips this page's ${total} items. ${TRUNCATION_HINT}`;
    const meta = JSON.stringify({
      truncated: true,
      returned_items: n,
      total_items_in_page: total,
      truncation_hint: hint,
      ...(firstItemCut === undefined ? {} : { first_item_truncated: firstItemCut }),
    }).slice(1, -1);
    return `{${fields ? `${fields},` : ''}${meta},"data":[${items.slice(0, n).join(',')}]}`;
  };
  if (build(0).length > maxChars) return undefined;
  // Output length only grows with n, and the whole page did not fit, so binary-search the largest n that does.
  let lo = 0;
  let hi = total - 1;
  while (lo < hi) {
    const mid = Math.ceil((lo + hi) / 2);
    if (build(mid).length <= maxChars) lo = mid;
    else hi = mid - 1;
  }
  if (lo > 0 || total === 0) return redact(build(lo));
  // Not even one item fits: cut the first as text. Reserve room for the cut length's digits in the hint.
  const budget = maxChars - build(0, '').length - String(items[0].length).length;
  return redact(budget > 0 ? build(0, fitPrefix(items[0], budget)) : build(0));
}

/**
 * Serializes, redacts, then fits the cap. The single exit path for tool
 * output. Length is measured on the redacted text. An oversized list page is
 * shrunk structurally (continuationToken kept); anything else is cut as text.
 */
export function renderSafe(value: unknown, maxChars: number, knownSecrets: readonly (string | undefined)[] = []): string {
  const redact = (text: string) => redactText(text, knownSecrets);
  if (typeof value === 'string') return truncate(redact(value), maxChars);
  const redacted = redactValue(value);
  const text = redact(JSON.stringify(redacted) ?? 'null');
  if (text.length <= maxChars) return text;
  return (isPage(redacted) && shrinkPage(redacted, maxChars, redact)) || truncate(text, maxChars);
}
