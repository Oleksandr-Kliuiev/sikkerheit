/** The items around one that may leave a list, taken while it is still there (when its drawer opens). */
export function neighboursOf(item: Element | null | undefined): Element[] {
  return [item?.nextElementSibling, item?.previousElementSibling].filter((element): element is Element => element != null);
}

/**
 * Focus for an item that left a list while its drawer was open: the next item, else the previous one, else the
 * fallback. Without this, focus drops to <body> once the item is removed.
 */
export function focusNeighbour(neighbours: Element[], target: string, fallback: HTMLElement | null): void {
  const neighbour = neighbours.find((element) => element.isConnected)?.querySelector<HTMLElement>(target);
  (neighbour ?? fallback)?.focus({ preventScroll: true });
}
