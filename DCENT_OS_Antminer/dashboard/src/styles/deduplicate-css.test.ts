import { describe, expect, it } from 'vitest';
import { deduplicateCss } from '../../scripts/deduplicate-css';

describe('dashboard CSS bundle deduplication', () => {
  it('keeps the last identical declaration and preserves intervening cascade order', () => {
    const css = '.card{color:red;display:block}.test{color:blue}.card{color:red}';
    expect(deduplicateCss(css)).toBe('.card{display:block}.test{color:blue}.card{color:red}');
  });

  it('isolates conditional rules and leaves cascade layers, nesting, and fallbacks alone', () => {
    const css = '.card{display:block;display:grid;color:red!important}' +
      '@media (width>600px){.card{color:red}}' +
      '@supports (display:grid){.card{display:grid}.card{display:grid}}' +
      '@layer a{.card{color:red}}' +
      '.card{color:red;&.active{color:blue}}';
    expect(deduplicateCss(css)).toBe(css.replace('.card{display:grid}.card{display:grid}', '.card{display:grid}'));
  });
});
