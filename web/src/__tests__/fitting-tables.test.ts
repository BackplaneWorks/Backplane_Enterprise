import { describe, expect, it } from 'vitest';
import { fitTables } from '../lib/fittingTables';

/** A wrapper whose table needs `needs` px and whose panel offers `has` px (jsdom lays nothing out). */
function wrap(needs: number, has: number): HTMLElement {
  const el = document.createElement('div');
  el.className = 'tbl-wrap';
  Object.defineProperty(el, 'scrollWidth', { get: () => (el.classList.contains('cards') ? has : needs) });
  Object.defineProperty(el, 'clientWidth', { get: () => has });
  return el;
}

describe('fitTables', () => {
  it('shows a table as cards only when it is wider than its panel', () => {
    const root = document.createElement('div');
    const fits = wrap(600, 720);
    const tooWide = wrap(990, 720);
    root.append(fits, tooWide);
    fitTables(root, 1024);
    expect(fits.classList.contains('cards')).toBe(false);
    expect(tooWide.classList.contains('cards')).toBe(true);
  });

  it('decides from the table laid out as a table, so cards do not flip back while it still would not fit', () => {
    const root = document.createElement('div');
    const tooWide = wrap(990, 720);
    root.append(tooWide);
    fitTables(root, 1024);
    fitTables(root, 1024);
    expect(tooWide.classList.contains('cards')).toBe(true);
  });

  it('shows every table as cards on a phone', () => {
    const root = document.createElement('div');
    const fits = wrap(300, 350);
    root.append(fits);
    fitTables(root, 390);
    expect(fits.classList.contains('cards')).toBe(true);
    fitTables(root, 1440);
    expect(fits.classList.contains('cards')).toBe(false);
  });
});
