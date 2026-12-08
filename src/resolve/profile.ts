import { z } from 'zod';
import type { Chip } from './catalog';
import { formatItem, parseStack, withMarks } from '../stack/format';
import { guessTeam } from '../stack/teams';

/**
 * What kind of stack a description is about, on two axes: scale (enterprise,
 * small business or home) and hosting (cloud or on-premises). Jev reads both
 * from the person's own words (jev.ts); manifests get no profile.
 *
 * The profile decides only whether a stack gets teams (an enterprise one
 * does). Separately, Jev may pick which close match an ambiguous name means,
 * and fixed logic moves that one first. Nothing is hidden or added, and
 * exact matches are left alone.
 */

export const SCALES = ['enterprise', 'smb', 'home'] as const;
export type Scale = (typeof SCALES)[number];
export const HOSTINGS = ['cloud', 'on_prem'] as const;
export type Hosting = (typeof HOSTINGS)[number];

export interface AxisGuess<T> {
  value: T | null;
  /** 0 to 1: Jev's confidence in the value. */
  confidence: number;
}

export interface StackProfile {
  scale: AxisGuess<Scale>;
  hosting: AxisGuess<Hosting>;
}

export const NO_PROFILE: StackProfile = { scale: { value: null, confidence: 0 }, hosting: { value: null, confidence: 0 } };

/** Below this, an axis doesn't count as known. */
export const MIN_RANK_CONFIDENCE = 0.5;

const confidence = z.number().min(0).max(1);
const StoredProfile = z.object({
  scale: z.object({ value: z.enum(SCALES).nullable(), confidence }),
  hosting: z.object({ value: z.enum(HOSTINGS).nullable(), confidence }),
});

/** A profile read back from the parse cache, or no profile if it doesn't validate. */
export function parseProfile(raw: unknown): StackProfile {
  const parsed = StoredProfile.safeParse(raw);
  return parsed.success ? parsed.data : NO_PROFILE;
}

/** Chips whose items are all close matches, with more than one to order. */
export function rankableChips(chips: Chip[]): Chip[] {
  return chips.filter((chip) => chip.items.length > 1 && chip.items.every((i) => i.close));
}

/**
 * Each rankable chip with the item Jev picked for its input moved first; the
 * rest keep catalog order. Nothing is added or removed, and a pick that isn't
 * one of the chip's items (the catalog changed since it was cached) is ignored.
 */
export function orderByPick(chips: Chip[], picks: ReadonlyMap<string, string>): Chip[] {
  const rankable = new Set(rankableChips(chips));
  return chips.map((chip) => {
    const pick = rankable.has(chip) ? picks.get(chip.input) : undefined;
    const n = pick === undefined ? -1 : chip.items.findIndex((i) => i.item === pick);
    if (n <= 0) return chip;
    return { ...chip, items: [chip.items[n]!, ...chip.items.slice(0, n), ...chip.items.slice(n + 1)] };
  });
}

/**
 * True when the description is about a large organisation, the only kind of
 * stack that gets teams: home labs, small businesses and lockfiles don't hand
 * work between teams.
 */
export function isEnterprise(profile: StackProfile): boolean {
  return profile.scale.value === 'enterprise' && profile.scale.confidence >= MIN_RANK_CONFIDENCE;
}

/**
 * Gives every item the fixed table's team (src/stack/teams.ts), so
 * Unassigned is only what it doesn't know. Nothing is added, removed or
 * reordered; the person can change a team on the Edit page.
 */
export function markTeams(chips: Chip[]): Chip[] {
  return chips.map((chip) => {
    const items = chip.items.map((i) => {
      const parsed = parseStack(i.item)[0]!;
      const team = guessTeam(parsed);
      if (!team) return i;
      return { ...i, item: formatItem(withMarks(parsed, { close: parsed.close, team })), team };
    });
    return items.some((item, n) => item !== chip.items[n]) ? { ...chip, items } : chip;
  });
}
