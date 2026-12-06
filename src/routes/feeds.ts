import { Hono, type Context } from 'hono';
import { D1BindingStore } from '../ingest/d1-store';
import { CHECKS_SERVED_KEY, DATA_VERSION_KEY, getMeta } from '../ingest/meta';
import { addDays, describeHours } from '../lib/time';
import { changesFor, matchStack, type ChangeEvent, type MatchedVuln, type MatchResult, type SupportNotice, type TargetedNotice } from '../match/match';
import { supportText } from '../match/support';
import { targetedName, targetedText } from '../match/targeted';
import { getCookie } from 'hono/cookie';
import { clientKey } from '../lib/client';
import { isSpent, lockedStatus, PASS_COOKIE, passLimit, usePass } from '../lib/pass';
import { passLimited, readLock, withLock } from './pass';
import type { ComponentCache, ComponentData } from '../match/components';
import { createOsvClient } from '../match/osv';
import { PRIORITIES, type Priority } from '../match/priority';
import { isCveItem, parseStack, serializeStack, StackFormatError, type StackItem } from '../stack/format';
import type { AppEnv } from '../types';
import { openCache, putInBackground } from './cache';

/**
 * GET /api/feed, /feed.xml and /badge.svg for a stack in `s`.
 * Responses are cached in the Cache API, keyed on the canonical stack, the
 * window and the data version, so they invalidate whenever ingest writes.
 * Cache misses do the real work (D1 queries and OSV lookups), so they are
 * rate-limited per IP; hits are not, so each isolate reads the data version
 * and writes the checks count at most every 30 seconds, however many hits it
 * serves. Nothing here logs the stack.
 */

export const DEFAULT_DAYS = 30;
export const MAX_DAYS = 90;
const CHANGES_DAYS = 7;
/** How long browsers may keep a response. */
const CACHE_SECONDS = 300;
/**
 * How long the edge keeps one. The key carries the data version, so an entry
 * is never served after new data lands; this only bounds how long one lives
 * between hourly ingest runs.
 */
export const EDGE_CACHE_SECONDS = 3600;
/**
 * A stack whose catalog entries count this many vulns is heavy: a cache miss
 * reads about seven rows per vuln (the Linux kernel alone is 30,000), so heavy
 * misses get a tighter limit of their own (FEED_HEAVY_LIMITER).
 */
export const HEAVY_STACK_VULNS = 1000;
/** Vulns the catalog counts for these keys: an index lookup per item, before any expensive query. */
export const STACK_SIZE_SQL = `SELECT COALESCE(SUM(count), 0) AS n FROM catalog
  WHERE kind IN ('package', 'product') AND key IN (SELECT value FROM json_each(?))`;

export interface StackRequest {
  items: StackItem[];
  canonical: string;
  days: number;
}

export interface StackRequestError {
  error: string;
  invalid?: string[];
}

/** A stack and window from their raw values: the query string's, or an MCP tool call's. */
export function stackRequest(s: string | undefined, days: number | undefined): StackRequest | StackRequestError {
  if (!s) return { error: 'missing the s parameter; see docs/STACK_FORMAT.md' };
  let items: StackItem[];
  try {
    items = parseStack(s);
  } catch (err) {
    if (err instanceof StackFormatError) return { error: err.message, invalid: err.invalid };
    throw err;
  }
  const d = days ?? DEFAULT_DAYS;
  if (!Number.isInteger(d) || d < 1 || d > MAX_DAYS) return { error: `days must be a whole number from 1 to ${MAX_DAYS}` };
  return { items, canonical: serializeStack(items), days: d };
}

function readParams(c: Context<AppEnv>): StackRequest | Response {
  const daysParam = c.req.query('days');
  const req = stackRequest(c.req.query('s'), daysParam === undefined ? undefined : Number(daysParam));
  return 'error' in req ? c.json(req, 400) : req;
}

export function baseUrl(env: Env): string {
  return env.BASE_URL.replace(/\/+$/, '');
}

export function stackLinks(base: string, canonical: string, days: number) {
  const q = `s=${encodeURIComponent(canonical)}${days === DEFAULT_DAYS ? '' : `&days=${days}`}`;
  return {
    page: `${base}/?${q}`,
    json: `${base}/api/feed?${q}`,
    atom: `${base}/feed.xml?${q}`,
    badge: `${base}/badge.svg?${q}`,
  };
}

async function cached(
  c: Context<AppEnv>,
  route: string,
  req: StackRequest,
  build: (dataVersion: number) => Promise<Response>,
  /** Prefixed to the IP limit key, so one client's agent and browser have separate buckets. */
  limitPrefix = '',
): Promise<Response> {
  const now = new Date();
  // A locked browser is turned away before anything touches D1 or the cache.
  const locked = readLock(c, now);
  if (locked) return passLimited(c, lockedStatus(locked, passLimit(c.env.PASS_STACKS)), now);

  const store = new D1BindingStore(c.env.DB);
  // A browser's pass (src/lib/pass.ts) counts new stacks, whether cached or not,
  // and gives the browser limits of its own in place of its IP's, which a shared
  // office IP would hit. It still has limits: one pass can ask for each of its
  // stacks under three routes and 90 windows, all of them cache misses at once.
  let limitKey = `${limitPrefix}${clientKey(c.req.header('cf-connecting-ip'))}`;
  // Set once the pass is spent: this stack, if it took the last place, still
  // loads, and the browser is locked from the next request on.
  let lockUntil: string | null = null;
  const passId = getCookie(c, PASS_COOKIE);
  const secret = c.env.TURNSTILE_SECRET_KEY;
  if (passId && secret) {
    const use = await usePass(store, passId, req.canonical, secret, now, passLimit(c.env.PASS_STACKS));
    if (use && isSpent(use.status)) lockUntil = use.status.resetsAt;
    if (use?.ok) limitKey = `pass:${passId}`;
    if (use && !use.ok) {
      const refused = passLimited(c, use.status, now);
      return lockUntil ? withLock(refused, lockUntil, now) : refused;
    }
  }
  const res = await load(c, route, req, store, limitKey, build);
  return lockUntil ? withLock(res, lockUntil, now) : res;
}

/**
 * How long an isolate keeps the data version it read. Ingest bumps it at most
 * hourly, so new data shows up to this much late; in return a cache hit, which
 * skips the rate limits, reads nothing from D1.
 */
export const DATA_VERSION_TTL_MS = 30_000;
let dataVersionMemo: { value: number; at: number } | null = null;

async function currentDataVersion(store: D1BindingStore): Promise<number> {
  const now = Date.now();
  if (dataVersionMemo && now - dataVersionMemo.at < DATA_VERSION_TTL_MS) return dataVersionMemo.value;
  const value = Number((await getMeta<number>(store, DATA_VERSION_KEY)) ?? 0);
  dataVersionMemo = { value, at: now };
  return value;
}

/**
 * The response from the edge cache, or built and cached. The data version in
 * the key comes from this isolate's memo, so a hit costs no D1 reads.
 */
async function load(
  c: Context<AppEnv>,
  route: string,
  req: StackRequest,
  store: D1BindingStore,
  limitKey: string,
  build: (dataVersion: number) => Promise<Response>,
): Promise<Response> {
  const dataVersion = await currentDataVersion(store);
  const key = new Request(
    `${baseUrl(c.env)}/__cache/${route}?s=${encodeURIComponent(req.canonical)}&days=${req.days}&v=${dataVersion}`,
  );
  const cache = await openCache('vulnder-feeds');
  const hit = cache ? await cache.match(key) : undefined;
  const browserCache = `public, max-age=${CACHE_SECONDS}`;
  if (hit) {
    // Cached responses have immutable headers; copy so middleware can add to them.
    const out = new Response(hit.body, hit);
    out.headers.set('Cache-Control', browserCache);
    return out;
  }

  if (c.env.FEED_LIMITER) {
    const { success } = await c.env.FEED_LIMITER.limit({ key: limitKey });
    if (!success) return c.json({ error: 'too many new feed requests; try again in a minute' }, 429, { 'Retry-After': '60' });
  }
  if (c.env.FEED_HEAVY_LIMITER && (await stackSize(store, req.items)) >= HEAVY_STACK_VULNS) {
    const { success } = await c.env.FEED_HEAVY_LIMITER.limit({ key: limitKey });
    if (!success) return c.json({ error: 'too many new requests for large stacks; try again in a minute' }, 429, { 'Retry-After': '60' });
  }
  const res = await build(dataVersion);
  res.headers.set('Cache-Control', browserCache);
  if (cache && res.ok) await putInBackground(c, cache, key, res, `public, max-age=${EDGE_CACHE_SECONDS}`);
  return res;
}

/**
 * How many vulns a cache miss reads about: what the catalog counts for its
 * components (recounted daily, so an estimate), plus one per listed CVE.
 */
async function stackSize(store: D1BindingStore, items: StackItem[]): Promise<number> {
  const listed = items.filter(isCveItem).length;
  const keys = [...new Set(items.flatMap((i) => (i.kind === 'package' ? [`${i.ecosystem}:${i.name}`] : i.kind === 'product' ? [`${i.vendor}/${i.product}`] : [])))];
  if (keys.length === 0) return listed;
  const [row] = await store.all<{ n: number }>(STACK_SIZE_SQL, [JSON.stringify(keys)]);
  return (row?.n ?? 0) + listed;
}

async function runMatch(c: Context<AppEnv>, req: StackRequest, now: Date, dataVersion: number): Promise<MatchResult> {
  const osvCache = await openCache('vulnder-osv');
  return matchStack(new D1BindingStore(c.env.DB), req.items, {
    now,
    days: req.days,
    osv: createOsvClient((input, init) => fetch(input, init), osvCache),
    components: componentCache(c, dataVersion, await openCache(COMPONENT_CACHE)),
  });
}

/**
 * Adds ?1 checks to the count, kept as text like the other meta values. D1
 * binds a JS number as a real, so it's cast to an integer first: 1, not 1.0.
 */
export const COUNT_CHECK_SQL = `INSERT INTO meta (key, value, updated_at) VALUES ('${CHECKS_SERVED_KEY}', CAST(CAST(?1 AS INTEGER) AS TEXT), ?2)
  ON CONFLICT (key) DO UPDATE SET value = CAST(CAST(value AS INTEGER) + CAST(?1 AS INTEGER) AS TEXT), updated_at = excluded.updated_at`;

/** How often an isolate writes the checks it has counted. */
export const COUNT_FLUSH_MS = 30_000;
let pendingChecks = 0;
let lastCountFlush = 0;

/**
 * Counts one stack check served (shown in the footer via /api/health), cache
 * hits included. Each isolate adds its checks up and writes them in one row
 * write at most every COUNT_FLUSH_MS, the first straight away, after the
 * reply; a failed write is ignored. Checks still waiting when an isolate is
 * evicted are lost, which is fine for a footer count. Atom and badge requests
 * aren't counted: feed readers and READMEs poll them.
 */
async function countCheck(c: Context<AppEnv>): Promise<void> {
  pendingChecks += 1;
  const now = Date.now();
  if (now - lastCountFlush < COUNT_FLUSH_MS) return;
  const n = pendingChecks;
  pendingChecks = 0;
  lastCountFlush = now;
  const write = c.env.DB.prepare(COUNT_CHECK_SQL)
    .bind(n, new Date(now).toISOString())
    .run()
    .then(
      () => undefined,
      () => undefined,
    );
  try {
    c.executionCtx.waitUntil(write);
  } catch {
    await write; // no execution context (tests)
  }
}

/** Forgets the memoised data version and the pending checks (tests). */
export function resetFeedMemo(): void {
  dataVersionMemo = null;
  pendingChecks = 0;
  lastCountFlush = 0;
}

export const COMPONENT_CACHE = 'vulnder-components';

/**
 * Each component's data at the edge, keyed by the data version like the feeds,
 * so a heavy component (the Linux kernel) is read from D1 at most once per
 * location per ingest run, however many stacks and windows include it.
 */
export function componentCache(c: Context<AppEnv>, dataVersion: number, cache: Cache | null): ComponentCache | undefined {
  if (!cache) return undefined;
  const key = (k: string) => new Request(`${baseUrl(c.env)}/__cache/component/${encodeURIComponent(k)}?v=${dataVersion}`);
  return {
    async get(k) {
      const hit = await cache.match(key(k));
      return hit ? ((await hit.json()) as ComponentData) : null;
    },
    put(k, data) {
      // Stored as is, not cloned: a big component is several MB.
      const put = cache.put(key(k), Response.json(data, { headers: { 'Cache-Control': `public, max-age=${EDGE_CACHE_SECONDS}` } }));
      try {
        c.executionCtx.waitUntil(put);
      } catch {
        return put; // no execution context (tests)
      }
    },
  };
}

/**
 * The JSON feed for a stack: from the edge cache, or built and cached, under
 * the feed limits. A 200 counts as a stack check served. MCP tool calls use
 * this too, with their own limit-key prefix, so they answer exactly as
 * /api/feed does.
 */
export async function feedResponse(c: Context<AppEnv>, req: StackRequest, limitPrefix = ''): Promise<Response> {
  const res = await cached(
    c,
    'feed',
    req,
    async (dataVersion) => {
      const now = new Date();
      const match = await runMatch(c, req, now, dataVersion);
      const byId = new Map(match.results.map((r) => [r.id, r]));
      const changes = await changesFor(
        new D1BindingStore(c.env.DB),
        match.results.map((r) => r.id),
        addDays(now, -CHANGES_DAYS).toISOString(),
        CHANGES_DAYS,
      );
      return c.json({
        stack: req.canonical,
        days: req.days,
        generatedAt: now.toISOString(),
        dataVersion,
        links: stackLinks(baseUrl(c.env), req.canonical, req.days),
        versionCheckUnavailable: match.versionCheckUnavailable,
        summary: {
          exploited: match.results.filter((r) => r.tier === 'exploited').length,
          likely: match.results.filter((r) => r.tier === 'likely').length,
          backlog: match.results.filter((r) => r.tier === 'backlog').length,
        },
        priorities: Object.fromEntries(PRIORITIES.map((p) => [p, match.results.filter((r) => r.priority === p).length])),
        fixFirst: match.fixFirst,
        support: match.support,
        targeted: match.targeted,
        changes: changes.map((e) => ({ ...e, title: byId.get(e.vulnId)?.title ?? null, tier: byId.get(e.vulnId)?.tier })),
        results: match.results,
        watching: match.watching,
        ...(match.listed && { listed: match.listed }),
      });
    },
    limitPrefix,
  );
  if (res.status === 200) await countCheck(c);
  return res;
}

export const feeds = new Hono<AppEnv>()
  .get('/api/feed', async (c) => {
    const req = readParams(c);
    if (req instanceof Response) return req;
    return feedResponse(c, req);
  })
  .get('/feed.xml', async (c) => {
    const req = readParams(c);
    if (req instanceof Response) return req;
    return cached(c, 'atom', req, async (dataVersion) => {
      const now = new Date();
      const match = await runMatch(c, req, now, dataVersion);
      const events = await changesFor(
        new D1BindingStore(c.env.DB),
        match.results.map((r) => r.id),
        addDays(now, -req.days).toISOString(),
        req.days,
      );
      const xml = atomFeed({
        base: baseUrl(c.env),
        displayName: c.env.DISPLAY_NAME,
        canonical: req.canonical,
        days: req.days,
        now,
        events,
        vulns: new Map(match.results.map((r) => [r.id, r])),
        support: match.support,
        targeted: match.targeted,
      });
      return c.body(xml, 200, { 'Content-Type': 'application/atom+xml; charset=utf-8' });
    });
  })
  .get('/badge.svg', async (c) => {
    const req = readParams(c);
    if (req instanceof Response) return req;
    return cached(c, 'badge', req, async (dataVersion) => {
      const match = await runMatch(c, req, new Date(), dataVersion);
      const n = match.results.filter((r) => r.tier === 'exploited').length;
      return c.body(badgeSvg(n), 200, { 'Content-Type': 'image/svg+xml; charset=utf-8' });
    });
  });

// ---- Atom ----

export function eventTitle(e: ChangeEvent, v: MatchedVuln | undefined): string {
  const name = v?.title ? `${e.vulnId}: ${v.title}` : e.vulnId;
  switch (e.type) {
    case 'kev_added':
      return `Known exploited (added to CISA KEV): ${name}`;
    case 'exploitation_reported':
      return `CISA reports active exploitation: ${name}`;
    case 'epss_crossed': {
      const to = typeof e.detail.to === 'number' ? `${(e.detail.to * 100).toFixed(1)}%` : 'a higher value';
      return `EPSS rose to ${to}: ${name}`;
    }
    case 'fix_released': {
      const what = e.detail.package ?? e.detail.product ?? 'a component';
      return `Fix released (${String(what)} ${String(e.detail.fixedVersion ?? '')}): ${name}`.replace(' )', ')');
    }
    default:
      return `New: ${name}`;
  }
}

const PRIORITY_LABEL: Record<Priority, string> = { act: 'Act now', attend: 'Attend', watch: 'Watch', track: 'Track' };
const CONFIDENCE_LABEL: Record<MatchedVuln['confidence'], string> = { version_confirmed: 'version confirmed', product_match: 'product match', listed: 'from your list' };

function eventSummary(e: ChangeEvent, v: MatchedVuln | undefined): string {
  const lines: string[] = [];
  if (e.type === 'epss_crossed') {
    lines.push('EPSS is a predicted probability of exploitation in the next 30 days, not evidence of exploitation.');
  }
  if (e.type === 'exploitation_reported') {
    lines.push('CISA’s Vulnrichment assessment (SSVC) reports active exploitation. It wasn’t on CISA KEV when CISA reported it.');
  }
  if (v) {
    lines.push(`Priority: ${PRIORITY_LABEL[v.priority]}${v.respondWithinHours !== null ? `, respond within ${describeHours(v.respondWithinHours)}` : ''}. Why: ${v.reasons.join('; ') || 'nothing beyond affecting your stack'}.`);
    lines.push(`Tier: ${v.tier}. Confidence: ${CONFIDENCE_LABEL[v.confidence]}.`);
    if (v.replaces?.length) lines.push(`Replaces ${v.replaces.join(', ')}, rejected as duplicates of it.`);
    if (v.reports.length > 0) lines.push(`Open-source reports: ${v.reports.map((r) => (r.title ? `${r.source}, “${r.title}” (${r.url})` : `${r.source} (${r.url})`)).join('; ')}.`);
    lines.push(`Matched: ${v.matched.join(', ')}.`);
    if (v.fixedVersions.length > 0) lines.push(`Fixed in: ${v.fixedVersions.join(', ')}.`);
    else if (v.mitigation) lines.push(`No fixed version known yet: mitigate meanwhile.${v.mitigation.action ? ` CISA: ${v.mitigation.action}` : ''}`);
    if (v.summary) lines.push(v.summary);
  }
  return lines.join('\n\n');
}

export function atomFeed(opts: {
  base: string;
  displayName: string;
  canonical: string;
  days: number;
  now: Date;
  events: ChangeEvent[];
  vulns: Map<string, MatchedVuln>;
  /** Out-of-support findings: one entry each, dated when support ended (or ends). */
  support?: SupportNotice[];
  /** Products with CVEs CISA added to KEV in the last 90 days: one entry each, dated by the latest add. */
  targeted?: TargetedNotice[];
}): string {
  const links = stackLinks(opts.base, opts.canonical, opts.days);
  const updated = opts.events[0]?.occurredAt ?? opts.now.toISOString();
  const supportEntries = (opts.support ?? [])
    .filter((s) => s.state !== 'covered')
    .map((s) => {
      // Stable while the finding holds, so a reader shows it once; it changes when the state or date does.
      const id = `${opts.base}/support/${encodeURIComponent(s.items[0]!)}/${s.state}/${s.date ?? 'undated'}`;
      const at = s.date && s.date <= opts.now.toISOString().slice(0, 10) ? `${s.date}T00:00:00.000Z` : opts.now.toISOString();
      const title = s.state === 'eol' ? `Out of support: ${s.name}` : `Support ends ${s.date ?? 'soon'}: ${s.name}`;
      return `  <entry>
    <id>${xml(id)}</id>
    <title>${xml(title)}</title>
    <updated>${xml(at)}</updated>
    <link rel="alternate" href="${xml(links.page)}"/>
    <category term="${xml(s.state === 'eol' ? 'out_of_support' : 'support_ending')}"/>
    <summary type="text">${xml([...supportText(s), `Matched: ${s.items.join(', ')}.`].join('\n\n'))}</summary>
  </entry>`;
    });
  const targetedEntries = (opts.targeted ?? []).map((t) => {
    const latest = t.kev[0]!;
    // Stable until CISA adds another of its CVEs, so a reader shows it once per add.
    const id = `${opts.base}/targeted/${encodeURIComponent(t.items[0]!)}/${encodeURIComponent(latest.id)}`;
    return `  <entry>
    <id>${xml(id)}</id>
    <title>${xml(`Targeted: ${targetedName(t)}`)}</title>
    <updated>${xml(`${latest.addedAt}T00:00:00.000Z`)}</updated>
    <link rel="alternate" href="${xml(links.page)}"/>
    <category term="targeted"/>
    <summary type="text">${xml([...targetedText(t), `Matched: ${t.items.join(', ')}.`].join('\n\n'))}</summary>
  </entry>`;
  });
  const entries = opts.events.map((e) => {
    const v = opts.vulns.get(e.vulnId);
    const id = `${opts.base}/events/${encodeURIComponent(e.vulnId)}/${e.type}/${encodeURIComponent(e.occurredAt)}`;
    const href = v?.links.advisory ?? links.page;
    return `  <entry>
    <id>${xml(id)}</id>
    <title>${xml(eventTitle(e, v))}</title>
    <updated>${xml(e.occurredAt)}</updated>
    <link rel="alternate" href="${xml(href)}"/>
    <category term="${xml(e.type)}"/>
    <summary type="text">${xml(eventSummary(e, v))}</summary>
  </entry>`;
  });
  return `<?xml version="1.0" encoding="utf-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <id>${xml(links.atom)}</id>
  <title>${xml(`${opts.displayName}: changes for your stack`)}</title>
  <subtitle>${xml(`Vulnerability changes from the last ${opts.days} days for this stack, one entry per change.`)}</subtitle>
  <updated>${xml(updated)}</updated>
  <link rel="self" href="${xml(links.atom)}"/>
  <link rel="alternate" href="${xml(links.page)}"/>
  <generator>${xml(opts.displayName)}</generator>
${[...supportEntries, ...targetedEntries, ...entries].join('\n')}
</feed>
`;
}

function xml(s: string): string {
  return s
    // eslint-disable-next-line no-control-regex -- strip characters XML 1.0 cannot represent
    .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/g, '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

// ---- Badge ----

/** Approximate Verdana 11px widths, as shields.io-style badges use. */
function textWidth(s: string): number {
  let w = 0;
  for (const ch of s) w += /[ilj.,:;|!']/.test(ch) ? 3.5 : /[mwMW]/.test(ch) ? 9.5 : /[A-Z0-9]/.test(ch) ? 7.5 : 6.5;
  return Math.ceil(w);
}

export function badgeSvg(count: number): string {
  const label = 'known-exploited';
  const value = `${count} CVE${count === 1 ? '' : 's'}`;
  const color = count === 0 ? '#2e7d32' : '#c62828';
  const lw = textWidth(label) + 12;
  const vw = textWidth(value) + 12;
  const total = lw + vw;
  const aria = `${count} known-exploited CVE${count === 1 ? '' : 's'}`;
  return `<svg xmlns="http://www.w3.org/2000/svg" width="${total}" height="20" role="img" aria-label="${aria}">
  <title>${aria}</title>
  <linearGradient id="s" x2="0" y2="100%"><stop offset="0" stop-color="#bbb" stop-opacity=".1"/><stop offset="1" stop-opacity=".1"/></linearGradient>
  <clipPath id="r"><rect width="${total}" height="20" rx="3" fill="#fff"/></clipPath>
  <g clip-path="url(#r)">
    <rect width="${lw}" height="20" fill="#555"/>
    <rect x="${lw}" width="${vw}" height="20" fill="${color}"/>
    <rect width="${total}" height="20" fill="url(#s)"/>
  </g>
  <g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11">
    <text x="${lw / 2}" y="14">${label}</text>
    <text x="${lw + vw / 2}" y="14">${value}</text>
  </g>
</svg>
`;
}
