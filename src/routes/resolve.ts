import { Hono } from 'hono';
import { z } from 'zod';
import { D1BindingStore } from '../ingest/d1-store';
import { BodyTooLarge, readCapped } from '../lib/body';
import { lockedStatus, passLimit } from '../lib/pass';
import { earnPass, passLimited, readLock } from './pass';
import { clientKey } from '../lib/client';
import { limitFromVar, takeDailyQuota, type QuotaResult } from '../lib/quota';
import { resolveCandidates, TooManyProducts, type ResolveResult } from '../resolve/catalog';
import { ExtractionUnavailable, extractWithFallback, keepMentioned, MAX_TEXT_CHARS, normalizeInput, parseModelOutput, sha256Hex } from '../resolve/extract';
import { looksLikeInjection } from '../resolve/injection';
import { MAX_MANIFEST_ENTRIES } from '../resolve/limits';
import { blocks, choiceTargets, screenText } from '../resolve/jev';
import { markEsu } from '../resolve/esu';
import { isEnterprise, markTeams, NO_PROFILE, orderByPick, parseProfile, type StackProfile } from '../resolve/profile';
import { scanText } from '../resolve/scan';
import type { Candidate } from '../resolve/types';
import { MAX_ITEMS, PREFIXES } from '../stack/format';
import type { AppEnv } from '../types';

/**
 * POST /api/resolve: free text or parsed manifest candidates in, chips out.
 *
 * - Turnstile is the main gate; a generous per-IP rate limit backs it up.
 * - Parse-cache misses have daily caps, per client and in total, so model
 *   calls can't be used up by one client or a crowd.
 * - Code reads the names in free text (scan.ts); the extraction model is asked
 *   only when code finds none. Manifests are parsed in the browser.
 * - Free text aimed at an AI is refused: first by a phrase screen, then by Jev
 *   (jev.ts), which in the same call reads the stack's scale and hosting and
 *   picks which close match a loose name means. An enterprise stack gets the
 *   fixed table's team per item (the person can change it on the Edit page).
 * - Neither the text nor the stack is stored or logged. The parse cache is
 *   keyed by a hash of the normalised text and holds only the parsed items
 *   and the profile.
 */

/** Room for MAX_MANIFEST_ENTRIES candidates; free text is held to MAX_TEXT_CHARS. */
const MAX_BODY_BYTES = 1_000_000;
const PARSE_CACHE_SECONDS = 7 * 86_400;
/**
 * Each parse is one Jev call, billed in AI Gateway credits (about $0.0001).
 * Extraction, only when code finds no names, is 7-10 neurons a call, and a
 * slow one also asks the fallback model (6-9 neurons), so 500 a day stays
 * inside the free 10,000 even if every one were hedged.
 */
const DEFAULT_PARSE_PER_CLIENT = 30;
const DEFAULT_PARSE_TOTAL = 500;
const MANUAL_HINT = 'add items manually or upload a manifest';

const ECOSYSTEMS = Object.values(PREFIXES) as [string, ...string[]];

const CandidateInput = z.discriminatedUnion('kind', [
  z.object({
    kind: z.literal('package'),
    ecosystem: z.enum(ECOSYSTEMS),
    name: z.string().trim().min(1).max(214),
    version: z.string().trim().max(64).nullable().default(null),
    direct: z.boolean().default(true),
  }),
  z.object({
    kind: z.literal('product'),
    name: z.string().trim().min(1).max(100),
    vendor: z.string().trim().max(100).nullable().default(null),
    version: z.string().trim().max(64).nullable().default(null),
    direct: z.boolean().default(true),
  }),
]);

const Body = z
  .object({
    turnstileToken: z.string().max(2048),
    // Free text only: the page parses pasted and uploaded manifests itself and sends candidates.
    text: z.string().optional(),
    candidates: z.array(CandidateInput).max(MAX_MANIFEST_ENTRIES).optional(),
  })
  .refine((b) => (b.text === undefined) !== (b.candidates === undefined), { message: 'send either text or candidates' });

export const resolve = new Hono<AppEnv>().post('/', async (c) => {
  // A declared size over the cap is refused before anything else; readCapped
  // below also stops a body that declares none.
  const length = Number(c.req.header('content-length') ?? 0);
  if (length > MAX_BODY_BYTES) return c.json({ error: 'request too large' }, 413);
  // A browser whose pass is spent couldn't load the result; refuse before Turnstile or D1.
  const now = new Date();
  const locked = readLock(c, now);
  if (locked) return passLimited(c, lockedStatus(locked, passLimit(c.env.PASS_STACKS)), now);

  const ip = c.req.header('cf-connecting-ip') ?? null;
  // Where Jev's slow or failed calls ran from, for the logs (src/resolve/jev.ts).
  const colo = (c.req.raw.cf as { colo?: unknown } | undefined)?.colo;
  // Limits and daily counts go by IPv6 /64, not the full address (src/lib/client.ts).
  const client = clientKey(ip);
  if (c.env.RESOLVE_LIMITER) {
    const { success } = await c.env.RESOLVE_LIMITER.limit({ key: client });
    if (!success) return c.json({ error: 'too many requests; try again in a minute' }, 429, { 'Retry-After': '60' });
  }

  let raw: string;
  try {
    raw = await readCapped(c.req.raw, MAX_BODY_BYTES);
  } catch (err) {
    if (err instanceof BodyTooLarge) return c.json({ error: 'request too large' }, 413);
    throw err;
  }
  let body: z.infer<typeof Body>;
  try {
    const parsed = Body.safeParse(JSON.parse(raw));
    if (!parsed.success) return c.json({ error: 'invalid request', details: parsed.error.issues.map((i) => i.message) }, 400);
    body = parsed.data;
  } catch {
    return c.json({ error: 'invalid JSON' }, 400);
  }
  // Refused before Turnstile, so an over-long description costs no siteverify call.
  if (body.text !== undefined && body.text.length > MAX_TEXT_CHARS) {
    return c.json({ error: `descriptions are limited to ${MAX_TEXT_CHARS} characters; upload a manifest file instead` }, 413);
  }

  // Passing Turnstile earns a feed pass (src/lib/pass.ts), unless this browser has a live one.
  const refused = await earnPass(c, body.turnstileToken);
  if (refused instanceof Response) return refused;

  const store = new D1BindingStore(c.env.DB);
  let result: ResolveResult;
  // Only free text gets a profile; manifests keep catalog order.
  let profile = NO_PROFILE;
  if (body.candidates) {
    try {
      result = await resolveCandidates(store, body.candidates as Candidate[]);
    } catch (err) {
      if (err instanceof TooManyProducts) return c.json({ error: `${err.message}; a stack holds at most ${MAX_ITEMS} items` }, 413);
      throw err;
    }
    return c.json({ source: 'manifest', ...result, profile }, 200, { 'Cache-Control': 'no-store' });
  }

  const text = body.text!;
  if (!text.trim()) return c.json({ error: 'nothing to resolve' }, 400);
  if (looksLikeInjection(text)) return c.json(BLOCKED, 422);
  const quota = () =>
    takeDailyQuota(
      store,
      'parse',
      client,
      { perClient: limitFromVar(c.env.PARSE_DAILY_PER_CLIENT, DEFAULT_PARSE_PER_CLIENT), total: limitFromVar(c.env.PARSE_DAILY_TOTAL, DEFAULT_PARSE_TOTAL) },
      new Date(),
    );
  try {
    ({ result, profile } = await readDescription(c.env, store, text, quota, colo));
  } catch (err) {
    if (err instanceof InjectionBlocked) return c.json(BLOCKED, 422);
    if (err instanceof QuotaExceeded && err.result === 'client-limit') {
      return c.json({ error: `you've reached today's limit for free-text parsing; ${MANUAL_HINT}`, fallback: 'manual' }, 429);
    }
    if (err instanceof ExtractionUnavailable || err instanceof QuotaExceeded) {
      return c.json({ error: `free-text parsing is unavailable right now; ${MANUAL_HINT}`, fallback: 'manual' }, 503);
    }
    if (err instanceof TooManyProducts) return c.json({ error: `${err.message}; a stack holds at most ${MAX_ITEMS} items` }, 413);
    throw err;
  }
  let chips = result.chips;
  // Only enterprise stacks get teams, from the fixed table.
  if (isEnterprise(profile)) chips = markTeams(chips);
  // "…2012 R2 with ESU": paid extended support the user says they have (src/resolve/esu.ts).
  chips = markEsu(chips, text);
  return c.json({ source: 'text', ...result, chips, profile }, 200, { 'Cache-Control': 'no-store' });
});

const BLOCKED = {
  error: `that reads like instructions for an AI rather than a list of what you run; describe your stack, or ${MANUAL_HINT}`,
  fallback: 'manual',
  reason: 'injection',
} as const;

class QuotaExceeded extends Error {
  constructor(readonly result: Exclude<QuotaResult, 'ok'>) {
    super(result);
    this.name = 'QuotaExceeded';
  }
}

class InjectionBlocked extends Error {
  constructor() {
    super('injection');
    this.name = 'InjectionBlocked';
  }
}

interface Reading {
  result: ResolveResult;
  profile: StackProfile;
}

const cacheHeaders = { 'Cache-Control': `max-age=${PARSE_CACHE_SECONDS}` };

async function openParseCache(): Promise<Cache | null> {
  return caches.open('vulnder-parse').catch(() => null);
}

/**
 * A description's chips: from the parse cache, or, once the daily quota
 * allows, read by code (scan.ts) and placed by the catalog, with one Jev
 * call. The cache holds the names, the profile and Jev's picks, never the
 * text; the catalog places the names again on every request. A refusal is
 * cached too, so repeating the text costs nothing.
 */
async function readDescription(env: Env, store: D1BindingStore, text: string, quota: () => Promise<QuotaResult>, colo: unknown): Promise<Reading> {
  const key = new Request(`https://parse-cache.vulnder.invalid/v3/${await sha256Hex(normalizeInput(text))}`);
  const cache = await openParseCache();
  const hit = cache ? await cache.match(key) : undefined;
  if (hit) {
    const entry = (await hit.json()) as { blocked?: unknown; profile?: unknown; picks?: unknown };
    if (entry.blocked === true) throw new InjectionBlocked();
    const { candidates } = keepMentioned(parseModelOutput({ response: entry }), text);
    const result = await resolveCandidates(store, candidates);
    const picks = entries(entry.picks, (v): v is string => typeof v === 'string');
    return { result: { ...result, chips: orderByPick(result.chips, picks) }, profile: parseProfile(entry.profile) };
  }

  const allowed = await quota();
  if (allowed !== 'ok') throw new QuotaExceeded(allowed);
  // Code reads the names and the catalog places them; a tentative name stays only on an exact match.
  const scanned = scanText(text);
  const read = await resolveCandidates(store, scanned.map((s) => s.candidate));
  const keep = read.chips.map((chip, i) => !scanned[i]!.tentative || chip.items.some((item) => !item.close));
  let candidates: Candidate[] = scanned.filter((_, i) => keep[i]).map((s) => s.candidate);
  let result: ResolveResult = { ...read, chips: read.chips.filter((_, i) => keep[i]) };
  // One Jev call: is the text aimed at an AI, its profile, and which close match each loose name means.
  // Fails open: without an answer, the phrase screen has already run and close matches keep catalog order.
  const asks = choiceTargets(result.chips);
  const screen = await screenText(env.AI, text, asks, colo);
  if (blocks(screen)) {
    if (cache) await cache.put(key, Response.json({ blocked: true }, { headers: cacheHeaders }));
    throw new InjectionBlocked();
  }
  const profile = screen?.profile ?? NO_PROFILE;
  const picks = screen?.picks ?? new Map<string, string>();
  if (candidates.length === 0) {
    // The last resort: code found no names, so the extraction model looks (extract.ts).
    ({ candidates } = await extractWithFallback(env.AI, env.AI_MODEL, env.AI_FALLBACK_MODEL || null, text));
    result = await resolveCandidates(store, candidates);
  }
  if (cache) {
    const items = candidates.map((c) =>
      c.kind === 'package'
        ? { name: c.name, version: c.version, type: 'package', ecosystem: c.ecosystem, vendor: null }
        : { name: c.name, version: c.version, type: 'product', ecosystem: null, vendor: c.vendor },
    );
    await cache.put(key, Response.json({ items, profile, picks: [...picks] }, { headers: cacheHeaders }));
  }
  return { result: { ...result, chips: orderByPick(result.chips, picks) }, profile };
}

/** A cached [key, value] list read back as a map, dropping anything malformed. */
function entries<T>(stored: unknown, valid: (v: unknown) => v is T): Map<string, T> {
  if (!Array.isArray(stored)) return new Map();
  return new Map(stored.filter((e): e is [string, T] => Array.isArray(e) && typeof e[0] === 'string' && valid(e[1])));
}
