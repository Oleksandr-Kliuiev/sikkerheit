import { useEffect, useState } from 'react';

/** The phone width of the portal's layout (the same breakpoint as the CSS). */
export const PHONE = '(max-width: 759px)';

/** True while the window matches a media query, kept in step with the window. */
export function useMatches(query: string): boolean {
  const matches = () => typeof window.matchMedia === 'function' && window.matchMedia(query).matches;
  const [matching, setMatching] = useState(matches);
  useEffect(() => {
    if (typeof window.matchMedia !== 'function') return;
    const media = window.matchMedia(query);
    const change = () => setMatching(media.matches);
    media.addEventListener('change', change);
    return () => media.removeEventListener('change', change);
  }, [query]);
  return matching;
}

/** True on a phone, kept in step with the window. */
export function useNarrow(): boolean {
  return useMatches(PHONE);
}
