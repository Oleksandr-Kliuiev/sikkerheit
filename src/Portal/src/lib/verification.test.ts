import { describe, expect, it } from 'vitest';
import type { Finding, FindingEvent } from '../api/types';
import { runFinished, verificationOutcome, verificationRoute } from './verification';

const subject = (type: Finding['subject']['type'], key: string, deviceId: string | null = null) => ({ type, key, displayName: null, deviceId });
const event = (eventType: FindingEvent['eventType'], cause: FindingEvent['cause'], occurredAt: string) =>
  ({ id: occurredAt, eventType, cause, occurredAt } as FindingEvent);

describe('verified close', () => {
  it('asks the source that can prove the fix', () => {
    expect(verificationRoute({ checkId: 'M365-002', subject: subject('user', 'u-1') })).toEqual({ kind: 'collection' });
    expect(verificationRoute({ checkId: 'SYS-009', subject: subject('organization', 'org') })).toEqual({ kind: 'scheduled' });
    expect(verificationRoute({ checkId: 'WIN-002', subject: subject('volume', 'C:', 'dev-1') })).toEqual({ kind: 'device', deviceId: 'dev-1' });
    expect(verificationRoute({ checkId: 'SYS-002', subject: subject('device', 'dev-2') })).toEqual({ kind: 'device', deviceId: 'dev-2' });
    expect(verificationRoute({ checkId: 'SYS-005', subject: subject('organization', 'org') })).toEqual({ kind: 'scheduled' });
    expect(verificationRoute({ checkId: 'DNS-001', subject: subject('domain', 'asset') })).toEqual({ kind: 'external' });
    for (const checkId of ['TLS-001', 'SSH-001', 'WEB-001'] as const) {
      expect(verificationRoute({ checkId, subject: subject('service', 'asset') })).toEqual({ kind: 'external' });
    }
  });

  it('calls a resolution verified only when the source changed', () => {
    expect(verificationOutcome({ technicalState: 'open' }, [])).toEqual({ kind: 'open' });
    const events = [event('opened', 'source_change', '2026-10-22T02:10:00Z'), event('resolved', 'source_change', '2026-10-23T08:32:00Z')];
    expect(verificationOutcome({ technicalState: 'resolved' }, events)).toEqual({ kind: 'verified', at: '2026-10-23T08:32:00Z' });
    const byPolicy = [...events, event('reopened', 'source_change', '2026-10-24T02:00:00Z'), event('resolved', 'policy_change', '2026-10-25T09:00:00Z')];
    expect(verificationOutcome({ technicalState: 'resolved' }, byPolicy)).toEqual({ kind: 'closed', at: '2026-10-25T09:00:00Z', eventType: 'resolved', cause: 'policy_change' });
    expect(verificationOutcome({ technicalState: 'resolved' }, [])).toEqual({ kind: 'closed', at: null, eventType: null, cause: null });
    // Verified once, then reopened and closed because the PC was revoked: not verified any more.
    const retired = [...events, event('reopened', 'source_change', '2026-10-24T02:00:00Z'), event('subject_retired', 'manual_action', '2026-10-26T10:00:00Z')];
    expect(verificationOutcome({ technicalState: 'resolved' }, retired)).toEqual({ kind: 'closed', at: '2026-10-26T10:00:00Z', eventType: 'subject_retired', cause: 'manual_action' });
    const turnedOff = [event('opened', 'source_change', '2026-10-22T02:10:00Z'), event('policy_changed', 'policy_change', '2026-10-27T10:00:00Z')];
    expect(verificationOutcome({ technicalState: 'resolved' }, turnedOff)).toMatchObject({ kind: 'closed', eventType: 'policy_changed' });
  });

  it('treats completed, partial and failed runs as finished', () => {
    expect(runFinished(undefined)).toBe(false);
    expect(runFinished({ state: 'queued' })).toBe(false);
    expect(runFinished({ state: 'running' })).toBe(false);
    expect(['completed', 'partial', 'failed'].every((state) => runFinished({ state } as { state: 'completed' }))).toBe(true);
  });
});
