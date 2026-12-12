import { useLayoutEffect, useRef, type ComponentPropsWithoutRef } from 'react';

/** Slide the shared background across variable-width controls. Keep the native, individually focusable buttons. */
export function Segments({ className = '', children, ...props }: ComponentPropsWithoutRef<'div'>) {
  const ref = useRef<HTMLDivElement>(null);
  useLayoutEffect(() => {
    const root = ref.current;
    if (!root) return;
    const buttons = root.querySelectorAll('.segment');
    const active = root.querySelector<HTMLElement>('[aria-pressed="true"]');
    if (!active) {
      delete root.dataset.indicator;
      return;
    }
    const update = () => {
      root.style.setProperty('--segment-x', active.offsetLeft + 'px');
      root.style.setProperty('--segment-width', active.offsetWidth + 'px');
      root.style.setProperty('--segment-y', active.offsetTop + 'px');
      root.style.setProperty('--segment-height', active.offsetHeight + 'px');
      root.dataset.indicator = '';
    };
    update();
    if (typeof ResizeObserver === 'undefined') return;
    const sizes = new ResizeObserver(update);
    sizes.observe(root);
    buttons.forEach((button) => sizes.observe(button));
    return () => sizes.disconnect();
  }, [children]);
  return (
    <div ref={ref} role="group" {...props} className={`segmented-control segments ${className}`}>
      {children}
    </div>
  );
}
