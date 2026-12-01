import { afterEach, describe, expect, it } from 'vitest';
import { focusNeighbour, neighboursOf } from './focus';

function list(count: number) {
  document.body.innerHTML = `<h2 tabindex="-1">Heading</h2><ul>${Array.from({ length: count }, (_, index) =>
    `<li><button type="button">Item ${index + 1}</button></li>`).join('')}</ul>`;
  return {
    items: [...document.querySelectorAll('li')],
    heading: document.querySelector('h2') as HTMLElement,
  };
}

describe('focusNeighbour', () => {
  afterEach(() => {
    document.body.innerHTML = '';
  });

  it('moves focus to the next item once the item has left', () => {
    const { items, heading } = list(3);
    const neighbours = neighboursOf(items[1]);
    items[1]?.remove();
    focusNeighbour(neighbours, 'button', heading);
    expect(document.activeElement?.textContent).toBe('Item 3');
  });

  it('takes the previous item when the last one leaves or the next one is gone too', () => {
    const { items, heading } = list(3);
    focusNeighbour(neighboursOf(items[2]), 'button', heading);
    expect(document.activeElement?.textContent).toBe('Item 2');
    const neighbours = neighboursOf(items[1]);
    items[2]?.remove();
    focusNeighbour(neighbours, 'button', heading);
    expect(document.activeElement?.textContent).toBe('Item 1');
  });

  it('falls back when the only item leaves or the item is unknown', () => {
    const { items, heading } = list(1);
    focusNeighbour(neighboursOf(items[0]), 'button', heading);
    expect(document.activeElement).toBe(heading);
    heading.blur();
    focusNeighbour(neighboursOf(null), 'button', heading);
    expect(document.activeElement).toBe(heading);
  });
});
