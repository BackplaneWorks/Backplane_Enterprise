import { useEffect, useRef } from 'react';

/**
 * A strip of tabs that scrolls sideways on a narrow screen: keep the selected one in view,
 * so the page never opens with its own tab off-screen. `key` is whatever names the selection.
 */
export function useActiveInView<T extends HTMLElement>(key: string) {
  const ref = useRef<T>(null);
  useEffect(() => {
    const on = ref.current?.querySelector<HTMLElement>('.on');
    // jsdom has no scrollIntoView.
    on?.scrollIntoView?.({ block: 'nearest', inline: 'center' });
  }, [key]);
  return ref;
}
