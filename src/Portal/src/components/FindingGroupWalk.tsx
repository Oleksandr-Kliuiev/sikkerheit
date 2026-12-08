import { useQueryClient } from '@tanstack/react-query';
import { useCallback, useMemo, useState } from 'react';
import { useOpenFindings } from '../api/hooks';
import type { Finding } from '../api/types';
import { useI18n } from '../i18n/i18n';
import { groupFindings, type FindingGroup } from '../lib/finding-groups';
import { FindingDrawer, subjectText } from './FindingDrawer';
import { FindingGroupDialog } from './FindingGroupDialog';

const keyOf = (finding: Pick<Finding, 'organizationId' | 'checkId'>) => `${finding.organizationId}:${finding.checkId}`;

/**
 * The deviation dialog opened from a list of single findings (the shared queue, «Alle rader», the overview): a row opens
 * its check at its customer with every PC or account, and «Forrige»/«Neste» follow the list in its order, one step per
 * check and customer. The list may hold only some subjects of a check (a filter, a page), so the shown deviation is
 * completed from all open findings of that customer. «Detaljer» opens the panel of one PC or account (owner review
 * 2026-12-08: a row opens the dialog, never the side panel).
 */
export function FindingGroupWalk({ findings, start, organizationNames, onClose }: {
  /** The list as shown; only open findings take part. */
  findings: readonly Finding[];
  start: Pick<Finding, 'organizationId' | 'checkId'>;
  organizationNames?: Map<string, string>;
  onClose: () => void;
}) {
  const { t, language } = useI18n();
  const client = useQueryClient();
  const name = useCallback((finding: Finding) => subjectText(finding, t), [t]);
  const listed = useMemo(() => {
    const open = findings.filter((finding) => finding.technicalState === 'open');
    const byKey = new Map(groupFindings(open, name).map((group) => [group.key, group]));
    return [...new Set(open.map(keyOf))].flatMap((key) => byKey.get(key) ?? []);
  }, [findings, name]);
  const [key, setKey] = useState(() => keyOf(start));
  const [finding, setFinding] = useState<Finding | null>(null);
  // The row, item or link that opened the dialog, read before the dialog takes focus. A modal dialog that leaves the page
  // cannot give focus back itself (nothing outside it can take focus while it is open), so it is given back after it has gone.
  const [opener] = useState(() => (document.activeElement instanceof HTMLElement && document.activeElement !== document.body ? document.activeElement : null));
  function close() {
    onClose();
    window.requestAnimationFrame(() => { if (opener?.isConnected) opener.focus({ preventScroll: true }); });
  }
  const index = listed.findIndex((group) => group.key === key);
  const current = listed[index];
  const all = useOpenFindings(current?.organizationId ?? '', language, Boolean(current));
  const complete = useMemo(() => groupFindings(all.data ?? [], name).find((group) => group.key === key), [all.data, key, name]);
  const walk: FindingGroup[] = useMemo(
    () => (complete ? listed.map((group) => (group.key === key ? complete : group)) : listed),
    [listed, complete, key]);
  if (!current) return null;
  const organizationName = organizationNames?.get(current.organizationId);
  return (
    <>
      <FindingGroupDialog groups={walk} index={index} organizationName={organizationName}
        onIndex={(next) => { const group = walk[next]; if (group) setKey(group.key); }}
        onClose={close} onOpenFinding={setFinding} />
      {finding && (
        <FindingDrawer organizationId={finding.organizationId} findingId={finding.id}
          organizationName={organizationNames?.get(finding.organizationId)}
          onClose={() => {
            setFinding(null);
            void client.invalidateQueries({ queryKey: ['findings'] });
          }} />
      )}
    </>
  );
}
