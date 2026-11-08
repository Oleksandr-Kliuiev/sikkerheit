import { expect, it } from 'vitest';
import { unreadable } from './readable-text';

it('finds what a reader cannot understand and lets ordinary text through', () => {
  expect(unreadable('Lukket: kontrollen gjelder ikke lenger. Se example.no og WIN-002.')).toEqual([]);
  expect(unreadable('policy.param.maxLockSeconds')).toEqual(['key policy.param.maxLockSeconds']);
  expect(unreadable('Kunde 6f856bb2-93ec-457c-bb58-783df7d4d921')).toEqual(['id 6f856bb2-93ec-457c-bb58-783df7d4d921']);
  expect(unreadable('Mangler: permission_denied')).toEqual(['code permission_denied']);
  expect(unreadable('restore.policy_epoch')).toEqual(['code restore.policy_epoch']);
  expect(unreadable('Regler: [object Object], undefined')).toEqual(['value [object Object]', 'value undefined']);
});
