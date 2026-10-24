import { createContext, useCallback, useContext, useLayoutEffect, useMemo, useState, type ReactNode } from 'react';
import { withViewTransition } from './motion';

export type ThemeChoice = 'system' | 'light' | 'dark';
export type MotionChoice = 'system' | 'reduced';

const themeKey = 'sikkerheit.theme';
const motionKey = 'sikkerheit.motion';

/** Browser storage is untrusted: anything but the known values means «follow the system». */
export function readTheme(raw: string | null): ThemeChoice {
  return raw === 'light' || raw === 'dark' ? raw : 'system';
}

export function readMotion(raw: string | null): MotionChoice {
  return raw === 'reduced' ? 'reduced' : 'system';
}

function stored(key: string): string | null {
  try {
    return window.localStorage.getItem(key);
  } catch {
    return null;
  }
}

function store(key: string, value: string): void {
  try {
    if (value === 'system') window.localStorage.removeItem(key);
    else window.localStorage.setItem(key, value);
  } catch {
    // The choice then lasts for this page only.
  }
}

/** data-theme is set only for an explicit choice, so the CSS follows prefers-color-scheme otherwise. */
export function applyPreferences(theme: ThemeChoice, motion: MotionChoice, root: HTMLElement = document.documentElement): void {
  if (theme === 'system') delete root.dataset.theme;
  else root.dataset.theme = theme;
  if (motion === 'reduced') root.dataset.motion = 'reduced';
  else delete root.dataset.motion;
}

/** Applied before the first render, so a dark choice never flashes light. */
export function bootPreferences(): void {
  applyPreferences(readTheme(stored(themeKey)), readMotion(stored(motionKey)));
}

interface Preferences {
  theme: ThemeChoice;
  motion: MotionChoice;
  setTheme: (theme: ThemeChoice) => void;
  setMotion: (motion: MotionChoice) => void;
}

const PreferencesContext = createContext<Preferences | null>(null);

export function PreferencesProvider({ children }: { children: ReactNode }) {
  const [theme, setThemeState] = useState<ThemeChoice>(() => readTheme(stored(themeKey)));
  const [motion, setMotionState] = useState<MotionChoice>(() => readMotion(stored(motionKey)));
  useLayoutEffect(() => applyPreferences(theme, motion), [theme, motion]);
  const setTheme = useCallback((next: ThemeChoice) => {
    store(themeKey, next);
    // The whole page changes colour at once; a cross-fade keeps it calm.
    withViewTransition(() => {
      applyPreferences(next, readMotion(stored(motionKey)));
      setThemeState(next);
    });
  }, []);
  const setMotion = useCallback((next: MotionChoice) => {
    store(motionKey, next);
    setMotionState(next);
  }, []);
  const value = useMemo(() => ({ theme, motion, setTheme, setMotion }), [theme, motion, setTheme, setMotion]);
  return <PreferencesContext.Provider value={value}>{children}</PreferencesContext.Provider>;
}

export function usePreferences(): Preferences {
  const context = useContext(PreferencesContext);
  if (!context) {
    throw new Error('usePreferences outside PreferencesProvider');
  }
  return context;
}
