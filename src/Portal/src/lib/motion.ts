import { useEffect, useLayoutEffect, useRef, useState, type RefObject } from 'react';
import { flushSync } from 'react-dom';

/** The portal setting «Redusert» or the system request; motion then stops completely (timers keep running). */
export function prefersReducedMotion(): boolean {
  if (typeof document !== 'undefined' && document.documentElement.dataset.motion === 'reduced') {
    return true;
  }
  try {
    return window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  } catch {
    return false;
  }
}

let currentReveal: ViewTransition | undefined;

/** Reveal the new theme from the button that changed it. Other page transitions keep their own timing. */
export function withThemeTransition(origin: HTMLElement, update: () => void): void {
  if (!document.startViewTransition || prefersReducedMotion()) {
    update();
    return;
  }
  const box = origin.getBoundingClientRect();
  const x = box.left + box.width / 2;
  const y = box.top + box.height / 2;
  const radius = Math.hypot(Math.max(x, window.innerWidth - x), Math.max(y, window.innerHeight - y));
  const root = document.documentElement;
  root.style.setProperty('--theme-origin', `${x}px ${y}px`);
  root.style.setProperty('--theme-radius', `${Math.ceil(radius)}px`);
  root.dataset.themeReveal = '';
  const transition = document.startViewTransition(() => flushSync(update));
  currentReveal = transition;
  const reset = () => {
    if (currentReveal !== transition) return;
    currentReveal = undefined;
    delete root.dataset.themeReveal;
    root.style.removeProperty('--theme-origin');
    root.style.removeProperty('--theme-radius');
  };
  void transition.finished.then(reset, reset);
}

const easeOut = (p: number) => 1 - (1 - p) ** 3;

/** A figure that counts up on its first reading and rolls to later values; reduced motion shows the value at once. */
export function useCountUp(target: number, duration = 900): number {
  const [shown, setShown] = useState(0);
  const from = useRef(0);
  const animate = !prefersReducedMotion() && typeof requestAnimationFrame === 'function';
  useEffect(() => {
    if (typeof requestAnimationFrame !== 'function') return;
    const start = from.current;
    const began = performance.now();
    let frame = 0;
    const step = (now: number) => {
      // Also settle the stored value on pause, so returning to motion cannot replay an old count.
      const p = !animate || prefersReducedMotion() ? 1 : Math.min(1, (now - began) / duration);
      const value = Math.round(start + (target - start) * easeOut(p));
      from.current = value;
      setShown(value);
      if (p < 1) frame = requestAnimationFrame(step);
    };
    frame = requestAnimationFrame(step);
    return () => cancelAnimationFrame(frame);
  }, [target, duration, animate]);
  return animate ? shown : target;
}

/**
 * Rows that change place (sorting, filters) travel to their new place instead of jumping (FLIP).
 * Rows carry data-flip with a stable key; positions are relative to the container, so scrolling is ignored.
 */
export function useFlip(container: RefObject<HTMLElement | null>, order: string): void {
  const positions = useRef(new Map<string, number>());
  useLayoutEffect(() => {
    const root = container.current;
    if (!root) {
      positions.current.clear();
      return;
    }
    const origin = root.getBoundingClientRect().top;
    const reduce = prefersReducedMotion();
    const next = new Map<string, number>();
    const animations: Animation[] = [];
    for (const element of root.querySelectorAll<HTMLElement>('[data-flip]')) {
      const key = element.dataset.flip ?? '';
      const top = element.getBoundingClientRect().top - origin;
      next.set(key, top);
      const before = positions.current.get(key);
      if (!reduce && before !== undefined && Math.abs(before - top) > 1 && typeof element.animate === 'function') {
        const shift = Math.max(-360, Math.min(360, before - top));
        animations.push(element.animate([{ transform: `translateY(${shift}px)` }, { transform: 'none' }],
          { duration: 460, easing: 'cubic-bezier(.2, 0, 0, 1)' }));
      }
    }
    positions.current = next;
    return () => animations.forEach((animation) => animation.cancel());
  }, [container, order]);
}

let heroCustomer: string | null = null;

/**
 * The customer whose card or overview tile becomes the customer page header, and back again: the View Transition
 * pairs the two states by the shared name customer-hero, which only that one element carries.
 */
export function rememberHeroCustomer(id: string | null): void {
  heroCustomer = id;
}

export function heroCustomerId(): string | null {
  return heroCustomer;
}
