import { describe, expect, it } from 'vitest';
import headers from '../public/_headers?raw';
import about from '../public/about.html?raw';
import brand from '../public/brand.html?raw';
import compliance from '../public/compliance.html?raw';
import howItWorks from '../public/how-it-works.html?raw';
import index from '../public/index.html?raw';

/**
 * Stack links carry the stack in their query, so a Referer must never include
 * the path or query. Pages send their origin (strict-origin), which the
 * verification widget needs to know which site it is on; anything looser
 * would send the stack.
 */
describe('referrer policy', () => {
  it('sends at most the origin from every page', () => {
    expect(headers).toMatch(/^ {2}Referrer-Policy: strict-origin\r?$/m);
    for (const page of [index, about, brand, compliance, howItWorks]) {
      const policies = [...page.matchAll(/<meta name="referrer" content="([^"]*)"/g)].map((m) => m[1]);
      expect(policies).toEqual(['strict-origin']);
    }
  });
});
