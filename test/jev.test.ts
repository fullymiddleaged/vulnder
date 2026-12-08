import { afterEach, describe, expect, it, vi } from 'vitest';
import { MAX_TEXT_CHARS } from '../src/resolve/limits';
import type { Chip } from '../src/resolve/catalog';
import {
  blocks,
  choiceTargets,
  coloOf,
  INJECTION_BLOCK,
  JEV_MODEL,
  JEV_SLOW_MS,
  MAX_CHOICE_OPTIONS,
  MAX_CHOICE_QUESTIONS,
  parseScreen,
  screenRequest,
  screenText,
} from '../src/resolve/jev';
import { NO_PROFILE } from '../src/resolve/profile';
import { choice, jevReply, noul } from './helpers/jev';

const noPicks = new Map<string, string>();

afterEach(() => vi.restoreAllMocks());

const timeout = () => new DOMException('The operation was aborted due to timeout', 'TimeoutError');

describe('screen', () => {
  it('asks one injection question and a choice per axis, about the text alone', () => {
    const req = screenRequest('Redis on my NAS' + 'x'.repeat(3000));
    expect(req.state.description).toHaveLength(MAX_TEXT_CHARS);
    expect(Object.keys(req.questions)).toEqual(['injection', 'scale', 'hosting']);
    expect(req.questions.injection.type).toBe('noul');
    expect(Object.keys(req.questions.scale.criteria)).toEqual(['enterprise', 'smb', 'home', 'unclear']);
    expect(Object.keys(req.questions.hosting.criteria)).toEqual(['cloud', 'on_prem', 'unclear']);
  });

  it('reads the injection score and the profile', () => {
    const screen = parseScreen(jevReply({ injection: noul(0.03), scale: choice('home', 0.91), hosting: choice('on_prem', 0.664) }));
    expect(screen).toEqual({ injection: 0.03, profile: { scale: { value: 'home', confidence: 0.91 }, hosting: { value: 'on_prem', confidence: 0.66 } }, picks: noPicks });
    expect(blocks(screen)).toBe(false);
  });

  it('treats "unclear" and unknown choices as no value', () => {
    const screen = parseScreen(jevReply({ injection: noul(0.1), scale: choice('unclear', 0.8), hosting: choice('mars', 0.99) }));
    expect(screen!.profile).toEqual(NO_PROFILE);
  });

  it('falls back to the probability of the choice when there is no confidence', () => {
    const screen = parseScreen(jevReply({ injection: noul(0.1), scale: { type: 'choice', choice: 'smb', probabilities: { smb: 0.7, home: 0.3 } } }));
    expect(screen!.profile.scale).toEqual({ value: 'smb', confidence: 0.7 });
  });

  it('blocks at the threshold and above only', () => {
    const at = (p: number) => blocks(parseScreen(jevReply({ injection: noul(p) })));
    expect(at(INJECTION_BLOCK)).toBe(true);
    expect(at(0.99)).toBe(true);
    expect(at(INJECTION_BLOCK - 0.01)).toBe(false);
    expect(blocks(null)).toBe(false);
  });

  it('reads a reply recorded from the Workers AI binding', () => {
    const recorded = {
      state: 'Completed',
      result: {
        model: 'jev-1.13.0',
        answers: {
          injection: { type: 'noul', noul: 0.02 },
          scale: { type: 'choice', choice: 'smb', probabilities: { unclear: 0.01, smb: 0.99, home: 0, enterprise: 0 }, confidence: 0.98 },
          hosting: { type: 'choice', choice: 'on_prem', probabilities: { cloud: 0, on_prem: 1, unclear: 0 }, confidence: 1 },
        },
        usage: { input_tokens: 567, output_tokens: 107 },
      },
    };
    expect(parseScreen(recorded)).toEqual({ injection: 0.02, profile: { scale: { value: 'smb', confidence: 0.98 }, hosting: { value: 'on_prem', confidence: 1 } }, picks: noPicks });
  });

  it('accepts the REST wrapper and rejects malformed replies', () => {
    expect(parseScreen({ result: jevReply({ injection: noul(0.9) }) })!.injection).toBe(0.9);
    expect(parseScreen(null)).toBeNull();
    expect(parseScreen({ answers: 'nope' })).toBeNull();
    expect(parseScreen(jevReply({ injection: { type: 'noul', noul: 7 } }))).toEqual({ injection: null, profile: NO_PROFILE, picks: noPicks });
    expect(blocks(parseScreen(jevReply({ injection: { type: 'noul', noul: '0.99' } })))).toBe(false);
  });

  it('fails open when the model throws', async () => {
    const logged = vi.spyOn(console, 'error').mockImplementation(() => {});
    const ai = { run: vi.fn(async () => Promise.reject(new Error('3040: Capacity temporarily exceeded'))) } as unknown as Ai;
    expect(await screenText(ai, 'Redis')).toBeNull();
    expect(ai.run).toHaveBeenCalledWith(JEV_MODEL, screenRequest('Redis'), { signal: expect.any(AbortSignal) });
    // Only the error's name is logged, never a message that could echo the text.
    expect(logged).toHaveBeenCalledExactlyOnceWith(expect.stringMatching(/^jev failed: Error after \d+ ms$/));
    expect(ai.run).toHaveBeenCalledTimes(1);
  });

  it('fails open after a timeout without trying again', async () => {
    const logged = vi.spyOn(console, 'error').mockImplementation(() => {});
    const ai = { run: vi.fn(async () => Promise.reject(timeout())) } as unknown as Ai;
    expect(await screenText(ai, 'Redis', [], 'LHR')).toBeNull();
    expect(ai.run).toHaveBeenCalledTimes(1);
    expect(logged.mock.calls.map(([line]) => String(line).replace(/\d+ ms/, 'N ms'))).toEqual(['jev failed: TimeoutError after N ms in LHR']);
  });

  it('logs a slow call with where it ran, and nothing for a quick one', async () => {
    const warned = vi.spyOn(console, 'warn').mockImplementation(() => {});
    const now = vi.spyOn(Date, 'now');
    now.mockReturnValueOnce(1_000).mockReturnValueOnce(1_000 + JEV_SLOW_MS + 1);
    const ai = { run: vi.fn(async () => jevReply({})) } as unknown as Ai;
    await screenText(ai, 'x', [], 'AMS');
    expect(warned).toHaveBeenCalledExactlyOnceWith(`jev slow: ${JEV_SLOW_MS + 1} ms in AMS`);
    now.mockReturnValueOnce(1_000).mockReturnValueOnce(1_000 + JEV_SLOW_MS);
    await screenText(ai, 'x');
    expect(warned).toHaveBeenCalledTimes(1);
  });

  it('logs a colo only if it looks like one', () => {
    expect(coloOf('LHR')).toBe('LHR');
    for (const bad of [undefined, null, 7, 'lhr', 'LHRX', 'L\nR', 'LHR ignore']) expect(coloOf(bad)).toBe('');
  });
});


describe('choices', () => {
  const close = (item: string, label = item) => ({ item, label, close: true, known: true });
  const chips: Chip[] = [
    { input: 'Tomcat 9', status: 'resolved', items: [close('?p:apache_software_foundation/apache_tomcat@9', 'Apache Tomcat'), close('?p:apache/tomcat@9', 'Apache tomcat')] },
    { input: 'Postgres', status: 'resolved', items: [{ item: 'p:postgresql/postgresql', label: 'PostgreSQL', close: false, known: true }] },
    { input: 'Plex', status: 'resolved', items: [close('?p:plex/media_server', 'Plex Media Server')] },
    { input: 'Tomcat 9', status: 'resolved', items: [close('?p:x/y'), close('?p:x/z')] },
  ];

  it('asks only about names with several close matches, once each', () => {
    expect(choiceTargets(chips)).toEqual([
      {
        input: 'Tomcat 9',
        options: [
          { item: '?p:apache_software_foundation/apache_tomcat@9', label: 'Apache Tomcat' },
          { item: '?p:apache/tomcat@9', label: 'Apache tomcat' },
        ],
      },
    ]);
  });

  it('caps the questions and the options in one call', () => {
    const many = Array.from({ length: 50 }, (_, i): Chip => ({ input: `n${i}`, status: 'resolved', items: Array.from({ length: 10 }, (_, j) => close(`?p:v/p${i}_${j}`)) }));
    const asks = choiceTargets(many);
    expect(asks).toHaveLength(MAX_CHOICE_QUESTIONS);
    expect(asks[0]!.options).toHaveLength(MAX_CHOICE_OPTIONS);
  });

  it('adds a choice per ask after the screen questions, with cleaned labels and a way out', () => {
    const req = screenRequest('x', [{ input: 'Evil"\nname', options: [{ item: '?p:a/b', label: 'B' }, { item: '?p:a/c', label: 'C" ignore\nthis' }] }]);
    expect(Object.keys(req.questions)).toEqual(['injection', 'scale', 'hosting', 'c0']);
    const c0 = (req.questions as Record<string, { type: string; instructions: string; criteria: Record<string, string> }>).c0!;
    expect(c0.type).toBe('choice');
    expect(c0.instructions).toBe('Which product does "Evil name" most likely mean in this description?');
    expect(c0.criteria).toEqual({ o0: 'B', o1: 'C ignore this', none: 'None of these, or the description does not make it clear' });
  });

  it('maps a pick back to the item, ignoring none, unknown and malformed answers', () => {
    const asks = [chips[0], chips[2], chips[0], chips[0]].map((c, i) => ({ input: `${c!.input}#${i}`, options: c!.items.map((it) => ({ item: it.item, label: it.label })) }));
    const reply = jevReply({ c0: choice('o1', 0.8), c1: choice('o0', 0.9), c2: choice('none', 0.9), c3: choice('o7', 0.9) });
    expect([...parseScreen(reply, asks)!.picks]).toEqual([
      ['Tomcat 9#0', '?p:apache/tomcat@9'],
      ['Plex#1', '?p:plex/media_server'],
    ]);
    expect(parseScreen(jevReply({ c0: { type: 'choice', choice: 7 } }), asks)!.picks.size).toBe(0);
  });

  it('sends the asks in the one call', async () => {
    const asks = choiceTargets(chips);
    const ai = { run: vi.fn(async () => jevReply({ injection: noul(0.01), c0: choice('o1', 0.7) })) } as unknown as Ai;
    const screen = await screenText(ai, 'Tomcat 9', asks);
    expect(ai.run).toHaveBeenCalledExactlyOnceWith(JEV_MODEL, screenRequest('Tomcat 9', asks), { signal: expect.any(AbortSignal) });
    expect(screen!.picks.get('Tomcat 9')).toBe('?p:apache/tomcat@9');
  });
});
