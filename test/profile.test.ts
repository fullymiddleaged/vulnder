import { describe, expect, it } from 'vitest';
import type { Chip } from '../src/resolve/catalog';
import { isEnterprise, markTeams, MIN_RANK_CONFIDENCE, NO_PROFILE, orderByPick, parseProfile, rankableChips, type StackProfile } from '../src/resolve/profile';

const close = (item: string) => ({ item, label: item, close: true, known: true });
const exact = (item: string) => ({ item, label: item, close: false, known: true });

const SWITCHES: Chip = { input: 'Cisco switches', status: 'resolved', items: ['?p:cisco/ios_xe', '?p:cisco/nx_os', '?p:cisco/small_business_switches'].map(close) };
const NGINX: Chip = { input: 'nginx', status: 'resolved', items: ['?p:f5/nginx', '?p:nginx/nginx'].map(close) };
const POSTGRES: Chip = { input: 'Postgres', status: 'resolved', items: [exact('p:postgresql/postgresql')] };
const ONE_CLOSE: Chip = { input: 'Grafanna', status: 'resolved', items: [close('?p:grafana/grafana')] };

const home: StackProfile = { scale: { value: 'home', confidence: 0.9 }, hosting: { value: null, confidence: 0 } };

describe('rankableChips', () => {
  it('picks chips with several close matches and nothing exact', () => {
    expect(rankableChips([SWITCHES, POSTGRES, ONE_CLOSE, NGINX])).toEqual([SWITCHES, NGINX]);
  });
});

describe('orderByPick', () => {
  it('moves the picked item first, keeps the rest in catalog order and never drops one', () => {
    const picks = new Map([
      ['Cisco switches', '?p:cisco/small_business_switches'],
      ['Postgres', 'p:postgresql/postgresql'],
    ]);
    const [switches, postgres] = orderByPick([SWITCHES, POSTGRES], picks);
    expect(switches!.items.map((i) => i.item)).toEqual(['?p:cisco/small_business_switches', '?p:cisco/ios_xe', '?p:cisco/nx_os']);
    expect(postgres).toBe(POSTGRES);
    // The input is not mutated.
    expect(SWITCHES.items[0]!.item).toBe('?p:cisco/ios_xe');
  });

  it('ignores a pick that is already first or is not one of the items', () => {
    expect(orderByPick([SWITCHES], new Map([['Cisco switches', '?p:cisco/ios_xe']]))[0]).toBe(SWITCHES);
    expect(orderByPick([SWITCHES], new Map([['Cisco switches', '?p:evil/injected']]))[0]).toBe(SWITCHES);
    expect(orderByPick([SWITCHES], new Map())[0]).toBe(SWITCHES);
  });
});

describe('parseProfile', () => {
  it('reads a stored profile and rejects anything malformed', () => {
    expect(parseProfile(home)).toEqual(home);
    expect(parseProfile({ scale: { value: 'mars', confidence: 1 }, hosting: { value: null, confidence: 0 } })).toEqual(NO_PROFILE);
    expect(parseProfile({ scale: { value: 'home', confidence: 2 }, hosting: { value: null, confidence: 0 } })).toEqual(NO_PROFILE);
    expect(parseProfile(undefined)).toEqual(NO_PROFILE);
    expect(parseProfile('home')).toEqual(NO_PROFILE);
  });
});

describe('isEnterprise', () => {
  it('needs enterprise scale with enough confidence', () => {
    const at = (value: StackProfile['scale']['value'], confidence: number) => isEnterprise({ ...NO_PROFILE, scale: { value, confidence } });
    expect(at('enterprise', MIN_RANK_CONFIDENCE)).toBe(true);
    expect(at('enterprise', MIN_RANK_CONFIDENCE - 0.01)).toBe(false);
    expect(at('smb', 0.99)).toBe(false);
    expect(at('home', 0.99)).toBe(false);
    expect(isEnterprise(NO_PROFILE)).toBe(false);
  });
});

describe('markTeams', () => {
  const items = (chips: Chip[]) => chips.map((c) => c.items.map((i) => [i.item, i.team ?? null]));
  const OBSCURE: Chip = { input: 'Frobnicator', status: 'resolved', items: [exact('p:someone/frobnicator')] };

  it("gives each item the fixed table's team, and leaves an item it doesn't know without one", () => {
    const marked = markTeams([SWITCHES, POSTGRES, OBSCURE]);
    expect(marked[0]!.items.every((i) => i.team === 'network')).toBe(true);
    expect(items([marked[1]!])).toEqual([[['p:postgresql/postgresql;database', 'database']]]);
    expect(marked[2]).toBe(OBSCURE);
  });

  it('keeps other marks and never adds, drops or reorders items', () => {
    const marked = markTeams([SWITCHES, { input: 'pg', status: 'resolved', items: [close('?p:postgresql/postgresql@16')] }]);
    expect(marked[0]!.items.map((i) => i.label)).toEqual(SWITCHES.items.map((i) => i.label));
    expect(marked[1]!.items[0]!.item).toBe('?p:postgresql/postgresql@16;database');
  });
});
