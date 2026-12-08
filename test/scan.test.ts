import { describe, expect, it } from 'vitest';
import { scanText } from '../src/resolve/scan';

/** What the scan found, as "name@version [vendor] ~" (~ for tentative). */
const read = (text: string) =>
  scanText(text).map(({ candidate: c, tentative }) => `${c.name}${c.version ? `@${c.version}` : ''}${c.vendor ? ` [${c.vendor}]` : ''}${tentative ? ' ~' : ''}`);

describe('scanText', () => {
  it('reads a list, taking the version straight after each name', () => {
    expect(read('Apache httpd 2.4, nginx 1.25, PostgreSQL 16, Node 20\nReact 18; Java 21 | Exchange 2019')).toEqual([
      'Apache httpd@2.4',
      'nginx@1.25',
      'PostgreSQL@16',
      'Node@20',
      'React@18',
      'Java@21',
      'Exchange@2019',
    ]);
  });

  it('splits a sentence at common words, with or without punctuation', () => {
    expect(read('We run FortiGate firewalls, Exchange Server SE and Postgres 16. What should we patch first?')).toEqual(['FortiGate', 'Exchange Server SE', 'Postgres@16']);
    expect(read('we run a handful of ubuntu 22.04 servers with nginx in front of a django app and our office uses microsoft 365')).toEqual([
      'ubuntu@22.04',
      'nginx',
      'django',
      'microsoft 365',
    ]);
  });

  it('drops descriptive words around a name, keeping a category the catalog expands', () => {
    expect(read('nginx reverse proxy, Docker hosts, Grafana dashboards')).toEqual(['nginx', 'Docker', 'Grafana dashboards']);
    expect(read('Cisco switches, Juniper SRX firewalls')).toEqual(['Cisco switches', 'Juniper SRX firewalls']);
    expect(read('servers, Data')).toEqual([]);
  });

  it('splits a name from lowercase words after it in a sentence', () => {
    expect(read('Kafka handles our events and Elasticsearch powers search.')).toEqual(['Kafka', 'events ~', 'Elasticsearch', 'search ~']);
  });

  it('splits a vendor off the front of a name the tables know', () => {
    expect(read('Fortinet FortiGate, Citrix NetScaler ADC 14.1')).toEqual(['FortiGate [Fortinet]', 'NetScaler ADC@14.1 [Citrix]']);
  });

  it('keeps a version the tables know as part of the name, and several version words in the name', () => {
    expect(read('Microsoft 365, Windows 11 24H2, Windows Server 2012 R2, v20 of Node')).toEqual(['Microsoft 365', 'Windows 11 24H2', 'Windows Server 2012 R2', 'Node']);
  });

  it('marks only plain lowercase words in a sentence as tentative, unless the tables know them', () => {
    expect(read('our web tier is Zammad')).toEqual(['web ~', 'Zammad']);
    // A list entry is the person's own name for something, whatever its case.
    expect(read('zammad, web tier')).toEqual(['zammad', 'web']);
  });

  it('reads capitalised common words mid-sentence as names, and at the start of one as words', () => {
    expect(read('We use Office and Edge')).toEqual(['Office', 'Edge']);
    expect(read('we use office at the edge')).toEqual([]);
  });

  it('gives each name once and nothing for empty or hostile text', () => {
    expect(read('Redis, redis, REDIS 7')).toEqual(['Redis', 'REDIS@7']);
    expect(read('')).toEqual([]);
    expect(read('   ,,, . ! ? 1.2.3')).toEqual([]);
    expect(read('__proto__ constructor')).toEqual(['proto constructor']);
    // Several version words stay in the name as written, so every word is still the person's own.
    expect(read('nginx 100% v2')).toEqual(['nginx 100 v2']);
  });
});
