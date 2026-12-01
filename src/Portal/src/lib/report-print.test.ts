import { afterEach, describe, expect, it, vi } from 'vitest';
import { printReport } from './report-print';

const href = '/api/v1/organizations/00000000-0000-4000-8000-000000000001/reports/00000000-0000-4000-8000-000000000002/download';

afterEach(() => { vi.restoreAllMocks(); vi.useRealTimers(); document.querySelectorAll('iframe').forEach(f => f.remove()); });

function response(type = 'text/html', event = 'load') {
  const print = vi.fn();
  const focus = vi.fn();
  const append = document.body.append.bind(document.body);
  vi.spyOn(document.body, 'append').mockImplementation((...nodes) => {
    append(...nodes);
    const frame = nodes[0] as HTMLIFrameElement;
    const doc = document.implementation.createHTMLDocument('Archived report');
    doc.documentElement.lang = 'nb';
    Object.defineProperty(doc, 'contentType', { value: type });
    Object.defineProperty(frame, 'contentDocument', { value: doc });
    Object.defineProperty(frame, 'contentWindow', { value: { print, focus, addEventListener: vi.fn() } });
    queueMicrotask(() => frame.dispatchEvent(new Event(event)));
  });
  return { print, focus };
}

describe('stored report printing', () => {
  it('loads an independent authenticated document, not srcdoc or a re-render of its HTML', async () => {
    const { print } = response();
    await printReport(href);
    const frame = document.querySelector('iframe')!;
    expect(frame.src).toBe(new URL(href.replace('/download', '/print'), window.location.origin).href);
    expect(frame.hasAttribute('srcdoc')).toBe(false);
    expect(frame.getAttribute('sandbox')).toBe('allow-same-origin allow-modals');
    expect(print).toHaveBeenCalledOnce();
  });

  it.each(['https://external.invalid/report', href + '?format=html', href + '#fragment', '/api/v1/other/download'])(
    'refuses a URL outside the exact same-origin report route: %s', async (url) => {
      await expect(printReport(url)).rejects.toThrow('Invalid report URL');
      expect(document.querySelector('iframe')).toBeNull();
    });

  it('does not print an authorization or API problem response and removes the frame', async () => {
    const { print } = response('application/problem+json');
    await expect(printReport(href)).rejects.toThrow('Report unavailable');
    expect(print).not.toHaveBeenCalled();
    expect(document.querySelector('iframe')).toBeNull();
  });

  it('keeps at most one frame when a browser omits afterprint, without expiring an open dialog', async () => {
    vi.useFakeTimers();
    response();
    await printReport(href);
    const first = document.querySelector('iframe')!;
    await vi.advanceTimersByTimeAsync(120_000);
    expect(first.isConnected).toBe(true);
    await printReport(href);
    expect(first.isConnected).toBe(false);
    expect(document.querySelectorAll('iframe')).toHaveLength(1);
  });

  it('cleans up a network error', async () => {
    response('text/html', 'error');
    await expect(printReport(href)).rejects.toThrow('Report load failed');
    expect(document.querySelector('iframe')).toBeNull();
  });

  it('bounds the loading wait and removes a frame that never loads', async () => {
    vi.useFakeTimers();
    vi.spyOn(document.body, 'append').mockImplementation(() => {});
    const pending = expect(printReport(href)).rejects.toThrow('Report load timed out');
    await vi.advanceTimersByTimeAsync(15_000);
    await pending;
    expect(document.querySelector('iframe')).toBeNull();
  });
});
