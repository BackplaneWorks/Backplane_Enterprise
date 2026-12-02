import { useLayoutEffect, type RefObject } from 'react';

/** Below this viewport width every table reads as cards, whether or not it would fit. */
const PHONE = 560;

/**
 * A table that does not fit its panel reads as cards (`.tbl-wrap.cards`, styled in components.css)
 * instead of hiding its last columns behind a sideways scroll. How wide the panel is depends on the
 * window, the sidebar and the page's own columns, so it is measured, not guessed from the viewport:
 * each table is laid out as a table once, and kept that way only when all of it shows.
 */
export function fitTables(root: ParentNode, viewportWidth: number): void {
  const wraps = Array.from(root.querySelectorAll<HTMLElement>('.tbl-wrap'));
  // Measure every table as a table first, then write: one layout pass, not one per table.
  for (const wrap of wraps) wrap.classList.remove('cards');
  const cards = wraps.map((wrap) => viewportWidth <= PHONE || wrap.scrollWidth > wrap.clientWidth + 1);
  wraps.forEach((wrap, i) => wrap.classList.toggle('cards', cards[i]));
}

/** Keeps the tables under `ref` fitted as the window resizes and as rows come and go. */
export function useFittingTables(ref: RefObject<HTMLElement | null>): void {
  useLayoutEffect(() => {
    const root = ref.current;
    if (!root) return;
    const fit = () => fitTables(root, window.innerWidth);
    fit();

    let frame = 0;
    const later = () => {
      if (frame) return;
      frame = window.requestAnimationFrame(() => {
        frame = 0;
        fit();
      });
    };
    // Rows and whole pages arrive after the first paint. A change of class is not watched, so
    // fitting does not call itself.
    const mutations = new MutationObserver(fit);
    mutations.observe(root, { childList: true, subtree: true, characterData: true });
    const sizes = typeof ResizeObserver === 'undefined' ? null : new ResizeObserver(later);
    sizes?.observe(root);
    window.addEventListener('resize', later);
    return () => {
      if (frame) window.cancelAnimationFrame(frame);
      mutations.disconnect();
      sizes?.disconnect();
      window.removeEventListener('resize', later);
    };
  }, [ref]);
}
