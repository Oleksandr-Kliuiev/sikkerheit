import { afterEach, describe, expect, it } from 'vitest';
import { prefersReducedMotion } from './motion';
import { applyPreferences, readMotion, readTheme } from './preferences';

afterEach(() => applyPreferences('system', 'system'));

describe('theme and motion preferences', () => {
  it('accept only known stored values', () => {
    expect(readTheme('dark')).toBe('dark');
    expect(readTheme('light')).toBe('light');
    expect(readTheme('<script>')).toBe('system');
    expect(readTheme(null)).toBe('system');
    expect(readMotion('reduced')).toBe('reduced');
    expect(readMotion('full')).toBe('system');
  });

  it('mark <html> only for explicit choices, so the CSS follows the system otherwise', () => {
    const root = document.documentElement;
    applyPreferences('dark', 'reduced');
    expect(root.dataset.theme).toBe('dark');
    expect(root.dataset.motion).toBe('reduced');
    expect(prefersReducedMotion()).toBe(true);
    applyPreferences('system', 'system');
    expect(root.dataset.theme).toBeUndefined();
    expect(root.dataset.motion).toBeUndefined();
  });
});
