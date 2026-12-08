import { normalizeKey, ownValue } from '../lib/normalize';
import { isStackVersion } from '../stack/format';
import { ALIASES, CATEGORIES } from './aliases';
import { lineFor, PRODUCT_LINES } from './lines';
import { MAX_TEXT_CHARS } from './limits';
import type { Candidate } from './types';

/**
 * Reads a description without a model: code finds the names in it, and the
 * catalog (catalog.ts) decides what they are. A list ("Apache httpd 2.4,
 * nginx 1.25, PostgreSQL 16") is split at its separators; a sentence ("We run
 * FortiGate firewalls and Postgres 16") is split at common words as well, the
 * way keyword extraction does it, and what's left between them is a name.
 *
 * - A version is the number written straight after a name.
 * - A name the curated tables know (aliases.ts, lines.ts) is kept as it is,
 *   with descriptive words around it dropped ("FortiGate firewalls") and a
 *   vendor in front split off ("Fortinet FortiGate").
 * - In a sentence, lowercase words that don't look like a name are only
 *   tentative: the route keeps them only when the catalog matches them
 *   exactly, so "postgresql" stays and "web tier" goes.
 *
 * Nothing here can add a name that isn't in the text: every candidate is a
 * run of the person's own words.
 */

type ProductCandidate = Extract<Candidate, { kind: 'product' }>;

export interface Scanned {
  candidate: ProductCandidate;
  /** Lowercase words from a sentence: kept only if the catalog matches them exactly. */
  tentative: boolean;
}

/** Splits a description into entries, keeping each separator: line breaks, list punctuation, brackets and sentence ends. */
const ENTRY_BREAK = /(\r?\n|[,;|•·()[\]{}<>"“”:]|\s[&+-]\s|\/|[.!?](?=\s|$))/;

/** Phrases that read as names word by word but never are one; each becomes a stopword. */
const STOP_PHRASES = /\b(in front of|on[ -]prem(?:ise)?s?|home[ -]?labs?|a (?:lot|bunch|couple|mix|handful|few) of|as well as|such as|e\.g|i\.e)\b/gi;

const words = (s: string) => new Set(s.trim().split(/\s+/));

/** Words that can start a sentence and are never a name, whatever their case. */
const OPENERS = words(`a an the and but or so then also i we our us my you your it its they their this these those there here what which who how
  why when where is are do does can could should would will please some most all each every both many few several just only currently small medium
  large big`);

/**
 * Words that separate names in a sentence. Only a lowercase one counts (or an
 * opener starting a sentence), so a capitalised "Office", "Edge" or "Next"
 * mid-sentence is still a name.
 */
const STOPWORDS = new Set([
  ...OPENERS,
  ...words(`nor plus as at by for from in into of off on onto out over per to under up upon via with within without behind beside besides between
  across around through towards toward against along among after before during since until while whom whose than such any much more less least lot
  lots bunch couple handful mix kind kinds sort sorts type types other others another same even very really quite mostly mainly primarily partly
  largely now today soon yet already again etc me mine ours yours he him his she her them theirs one ones am was were be been being have has had
  having did doing done may might must need needs want wants run runs running ran use uses using used host hosts hosting hosted deploy deploys
  deployed deploying manage manages managed managing maintain maintains maintained operate operates operated support supports supported rely relies
  built build builds powered power powers powering serve serves served sit sits sitting live lives handle handles connect connects talk talks call
  calls store stores stored keep keeps got get gets patch patches patching patched update updates updating updated upgrade upgrades upgrading
  upgraded fix fixes fixing fixed check checking scan scanning secure securing worry worried care concerned exposed vulnerable vulnerabilities
  vulnerability cve cves risk risks priority prioritise prioritize first next last thanks thank help know tell show list find look looking watch
  watching affected affect affects old older new newer newest latest current legacy recent modern main primary secondary internal external public
  private little various multiple single different own self hosted self-hosted onprem office edge teams core front back end top bottom behind`),
]);

/**
 * What a name is used as, rather than part of it: dropped from either end of a
 * name when lowercase ("nginx reverse proxy", "Docker hosts"), and never a
 * name on its own in a sentence.
 */
const GENERIC = words(`servers box boxes host hosts appliance appliances device devices instance instances cluster clusters machine machines vm vms
  nodes fleet estate stack setup environment environments env infra infrastructure deployment deployments install installs installation
  installations app apps application applications site sites website websites service services tier tiers layer backend frontend database
  databases db dbs data stuff things tools tooling system systems workload workloads endpoint endpoints laptop laptops desktop desktops workstation
  workstations pc pcs phone phones user users storage network networks proxy proxies reverse cache caches queue queues api apis cloud clouds
  platform platforms version versions release releases edition editions cms erp crm business production staging everything`);

/** A version token: starts with a digit ("2.4", "22.04", "24H2", "v20"), or a service pack or update after one ("R2", "SP1", "CU14"). */
const VERSION_TOKEN = /^v?\d[\w.+~-]*$/i;
const VERSION_SUFFIX = /^(r|sp|cu|u)\d+$/i;

/** Quotes, brackets and punctuation around a word, keeping what names use ("@scope", ".NET", "C++", "C#"). */
const WRAPPING = /^[^\p{L}\p{N}@.#]+|[^\p{L}\p{N}+#]+$/gu;

/** Every name the product lines know, as normalizeKey() output. */
const LINE_NAMES = new Set(PRODUCT_LINES.flatMap((l) => l.names));

interface Token {
  text: string;
  lower: string;
  stop: boolean;
  version: boolean;
  /** Written like a name: a capital, a digit or a symbol. */
  namey: boolean;
}

type Add = (words: string[], vendor: string | null, version: string | null, tentative: boolean) => void;

/** The names a description gives, in order, each once. */
export function scanText(text: string): Scanned[] {
  const out: Scanned[] = [];
  const seen = new Set<string>();
  const add: Add = (ws, vendor, version, tentative) => {
    const name = ws.join(' ').slice(0, 100);
    const key = normalizeKey(name);
    const id = JSON.stringify([key, normalizeKey(vendor), version]);
    if (!key || seen.has(id)) return;
    seen.add(id);
    out.push({ candidate: { kind: 'product', name, vendor: vendor?.slice(0, 100) ?? null, version, direct: true }, tentative });
  };

  // Entries alternate with the separators that ended them.
  const parts = text.slice(0, MAX_TEXT_CHARS).normalize('NFKC').replace(STOP_PHRASES, ' and ').split(ENTRY_BREAK);
  for (let p = 0; p < parts.length; p += 2) {
    // The first entry, or one after a sentence end or line break, starts a sentence.
    const tokens = tokenize(parts[p]!, p === 0 || /[.!?\n]/.test(parts[p - 1]!));
    const prose = tokens.some((t) => t.stop);
    // Runs of non-stopwords, each split again after its versions ("Node 20 React 18").
    let run: Token[] = [];
    let versions: Token[] = [];
    const flush = () => {
      if (run.length > 0) placeRun(run, versions, prose, add);
      run = [];
      versions = [];
    };
    for (const t of tokens) {
      if (t.stop) flush();
      else if (t.version) {
        // A version with no name before it says nothing.
        if (run.length > 0) versions.push(t);
      } else {
        if (versions.length > 0) flush();
        run.push(t);
      }
    }
    flush();
  }
  return out;
}

function tokenize(entry: string, startsSentence: boolean): Token[] {
  const raw = entry
    .split(/\s+/)
    .map((w) => w.replace(WRAPPING, ''))
    .filter((w) => w.length > 0);
  return raw.map((text, i) => {
    const lower = text.toLowerCase();
    const opener = i === 0 && startsSentence && text === lower.charAt(0).toUpperCase() + lower.slice(1);
    const stop = (text === lower || text === 'I' || opener) && (opener ? OPENERS.has(lower) : STOPWORDS.has(lower));
    const version = VERSION_TOKEN.test(text) || (VERSION_SUFFIX.test(text) && i > 0 && VERSION_TOKEN.test(raw[i - 1]!));
    return { text, lower, stop, version, namey: /\p{Lu}|[\p{N}.+#_-]/u.test(text) };
  });
}

/** True when the curated tables know the name: an alias, or a product line (with a release in it, such as "RHEL 9"). */
function known(ws: string[]): boolean {
  const name = ws.join(' ');
  return !!ownValue(ALIASES, normalizeKey(name) ?? '') || lineFor(name, null) !== null;
}

/** True when the tables know these exact words as a name, not as a name followed by a version. */
function knownWhole(ws: string[]): boolean {
  const key = normalizeKey(ws.join(' ')) ?? '';
  return !!ownValue(ALIASES, key) || LINE_NAMES.has(key);
}

const isCategoryWord = (t: Token) => CATEGORIES.some((c) => c.words.test(t.lower));
const isGeneric = (t: Token) => GENERIC.has(t.lower);
/** A word that can be dropped from a name's end: lowercase and descriptive. */
const trimmable = (t: Token) => t.text === t.lower && (isGeneric(t) || isCategoryWord(t));

/**
 * One run of words, with the versions after it. Descriptive words at its ends
 * go: always a generic one ("Docker hosts"), and a category word ("FortiGate
 * firewalls") only when what's left is a name the tables know, since "Cisco
 * switches" means every Cisco switch. In a sentence, a run that mixes a name
 * with lowercase words ("Elasticsearch powers search") is split between them.
 */
function placeRun(run: Token[], versions: Token[], prose: boolean, add: Add): void {
  const ws = trim(run);
  if (!prose || known(ws.map((w) => w.text))) return placeGroup(ws, versions, prose, add);
  // Groups of name-like words and of plain lowercase ones; a category word stays with the name before it.
  const groups: Token[][] = [];
  for (const w of ws) {
    const last = groups.at(-1);
    const plain = !w.namey;
    if (last && (plain === !last.at(-1)!.namey || (plain && isCategoryWord(w)))) last.push(w);
    else groups.push([w]);
  }
  groups.forEach((g, i) => placeGroup(g, i === groups.length - 1 ? versions : [], prose, add));
}

/** The words without descriptive ones at either end; see placeRun. */
function trim(run: Token[]): Token[] {
  let ws = run;
  const drop = (t: Token, rest: Token[]) => trimmable(t) && (isGeneric(t) || known(rest.map((r) => r.text)));
  while (ws.length > 1 && drop(ws.at(-1)!, ws.slice(0, -1))) ws = ws.slice(0, -1);
  while (ws.length > 1 && drop(ws[0]!, ws.slice(1))) ws = ws.slice(1);
  return ws;
}

function placeGroup(group: Token[], versionTokens: Token[], prose: boolean, add: Add): void {
  const ws = trim(group);
  // A descriptive word alone isn't a name ("servers", "Data"), nor in a sentence a lone category word.
  if (ws.length === 1 && (isGeneric(ws[0]!) || (prose && trimmable(ws[0]!)))) return;
  const texts = ws.map((w) => w.text);
  const vs = versionTokens.map((v) => v.text);
  // One version token is the version ("v20" is 20), unless the tables know it as part of the name ("Microsoft 365").
  // Several ("2012 R2", "11 24H2") stay in the name as written, where the product lines read them.
  const lone = vs.length === 1 ? vs[0]!.replace(/^v(?=\d)/i, '') : null;
  const version = lone && isStackVersion(lone) && !knownWhole([...texts, vs[0]!]) ? lone : null;
  const name = version || vs.length === 0 ? texts : [...texts, ...vs];

  if (known(name)) return add(name, null, version, false);
  // A name the tables know at the end, with a vendor in front: "Fortinet FortiGate".
  for (let i = 1; i < name.length; i++) {
    if (known(name.slice(i))) return add(name.slice(i), name.slice(0, i).join(' '), version, false);
  }
  add(name, null, version, prose && version === null && !ws.some((w) => w.namey));
}
