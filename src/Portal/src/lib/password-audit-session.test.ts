import { afterEach, expect, it, vi } from 'vitest';
import { downloadPasswordAuditSession, passwordAuditSessionRequest } from './password-audit-session';

const organizationId = '00000000-0000-4000-8000-000000000001';
const requestId = '00000000-0000-4000-8000-000000000002';
afterEach(() => { vi.useRealTimers(); vi.unstubAllGlobals(); vi.restoreAllMocks(); });

it('builds the closed cross-platform request with no audit inputs or authority claim', () => {
  expect(passwordAuditSessionRequest(organizationId, 'nn', 18, requestId)).toEqual({
    schemaVersion: 'password-audit-session-request-v1', requestId, organizationId, language: 'nn', minimumLength: 18,
  });
  for (const minimum of [8, 128]) expect(passwordAuditSessionRequest(organizationId, 'en', minimum, requestId).minimumLength).toBe(minimum);
});

it('rejects invalid settings before preparing a download', () => {
  for (const minimum of [0, 7, 129, 15.5, NaN, Infinity]) {
    expect(() => passwordAuditSessionRequest(organizationId, 'en', minimum, requestId)).toThrow('invalid_session_request');
  }
  for (const bad of ['', '../export.csv', '00000000-0000-0000-0000-000000000000',
    '00000000-0000-0000-8000-000000000001', '00000000-0000-4000-0000-000000000001']) {
    expect(() => passwordAuditSessionRequest(bad, 'en', 15, requestId)).toThrow();
    expect(() => passwordAuditSessionRequest(organizationId, 'en', 15, bad)).toThrow();
  }
  expect(() => passwordAuditSessionRequest(organizationId, 'ru' as 'en', 15, requestId)).toThrow();
});

it('downloads only metadata, then removes its anchor and releases the object URL without network or storage', async () => {
  vi.useFakeTimers();
  const create = vi.fn<(blob: Blob) => string>().mockReturnValue('blob:local-audit'), revoke = vi.fn();
  vi.stubGlobal('URL', { createObjectURL: create, revokeObjectURL: revoke });
  const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});
  const fetch = vi.fn(); vi.stubGlobal('fetch', fetch);
  const storage = vi.spyOn(Storage.prototype, 'setItem');
  const request = passwordAuditSessionRequest(organizationId, 'nb', 15, requestId);
  downloadPasswordAuditSession({ ...request, password: 'MUST-NOT-BE-SERIALIZED' } as typeof request);
  expect(click).toHaveBeenCalledOnce();
  expect(document.querySelector('a[download]')).toBeNull();
  expect(create).toHaveBeenCalledOnce();
  const blob = create.mock.calls[0]![0];
  vi.advanceTimersByTime(1000);
  expect(revoke).toHaveBeenCalledWith('blob:local-audit');
  vi.useRealTimers();
  const text = await new Promise<string>((resolve, reject) => {
    const reader = new FileReader(); reader.onload = () => resolve(String(reader.result)); reader.onerror = reject; reader.readAsText(blob);
  });
  expect(JSON.parse(text)).toEqual(request);
  expect(text).not.toContain('MUST-NOT-BE-SERIALIZED');
  expect(fetch).not.toHaveBeenCalled(); expect(storage).not.toHaveBeenCalled();
});
