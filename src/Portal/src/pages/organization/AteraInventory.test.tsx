import { cleanup, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it } from 'vitest';
import type { Device } from '../../api/types';
import { I18nProvider } from '../../i18n/i18n';
import { AteraInventory } from './AteraInventory';

const data: NonNullable<Device['atera']> = {
  deviceId: 'test', agentId: 1, customerId: 20, deviceGuid: 'guid', status: 'imported', errorCode: null,
  importedAt: '2026-10-27T10:00:00Z', name: 'Lab', operatingSystem: 'Windows 11', online: true,
  lastSeenAt: '2026-10-27T09:58:00Z', patches: { availableAt: '2026-10-27T09:00:00Z', available: [],
    installedAt: '2026-10-27T09:00:00Z', installedCount: 2, installedSha256: null },
};
describe('Atera provenance', () => {
  afterEach(cleanup);
  it('shows source time and limits without claiming a security pass', () => {
    localStorage.setItem('sikkerheit.language', 'en');
    render(<I18nProvider><AteraInventory data={data} /></I18nProvider>);
    expect(screen.getByText('Atera data')).toBeDefined();
    expect(screen.getByText('Imported')).toBeDefined();
    expect(screen.getByText(/not a vulnerability assessment/)).toBeDefined();
    expect(screen.queryByText('Secure')).toBeNull();
  });
  it('does not turn a missing patch array into zero', () => {
    localStorage.setItem('sikkerheit.language', 'en');
    render(<I18nProvider><AteraInventory data={{ ...data, status: 'partial', patches: null }} /></I18nProvider>);
    expect(screen.getByText('Partial data')).toBeDefined();
    expect(screen.queryByText('0')).toBeNull();
  });
});
