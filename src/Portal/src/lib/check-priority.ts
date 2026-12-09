/**
 * The order of deviations after severity, the same as «Prioriterte tiltak» in the reports
 * (`PriorityOrder` in `Reports/Paper/PaperReport.Plain.cs`; a test keeps the two lists equal): access to Microsoft 365
 * first, then what protects the PC and its data, then rights and hardening. A check not named here comes after them.
 */
export const priorityOrder: readonly string[] = [
  'M365-002', 'M365-003', 'M365-001', 'M365-004', 'WIN-002', 'MAC-002', 'WIN-003', 'WIN-005', 'MAC-003', 'SYS-002', 'SYS-003', 'WIN-007',
  'WIN-004', 'SYS-005', 'WIN-016', 'WIN-008', 'MAC-007', 'M365-005', 'M365-006', 'WIN-017', 'WIN-020', 'WIN-018', 'WIN-024', 'WIN-022',
  'WIN-021', 'WIN-010',
];

const rank = new Map(priorityOrder.map((checkId, index) => [checkId, index]));

export function priorityRank(checkId: string): number {
  return rank.get(checkId) ?? priorityOrder.length;
}
