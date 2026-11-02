import { useEffect, useState } from 'react';

/** The phone width of the portal's layout (the same breakpoint as the CSS). */
export const PHONE = '(max-width: 759px)';

/** True on a phone, kept in step with the window. */
export function useNarrow(): boolean {
  const query = () => typeof window.matchMedia === 'function' && window.matchMedia(PHONE).matches;
  const [narrow, setNarrow] = useState(query);
  useEffect(() => {
    if (typeof window.matchMedia !== 'function') return;
    const media = window.matchMedia(PHONE);
    const change = () => setNarrow(media.matches);
    media.addEventListener('change', change);
    return () => media.removeEventListener('change', change);
  }, []);
  return narrow;
}
