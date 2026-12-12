import { useRef, useState } from 'react';
import { useI18n } from '../i18n/i18n';
import { useLeaveGuard } from '../lib/use-leave-guard';
import { Button, Dialog, Notice } from './ui';

type Action = () => void;
type Save = () => Promise<boolean>;

function LeaveQuestion({ stay, discard, save }: { stay: Action; discard: Action; save?: Save | undefined }) {
  const { t } = useI18n();
  const [saving, setSaving] = useState(false);
  const [failed, setFailed] = useState(false);
  async function submit() {
    if (!save) return;
    setSaving(true);
    try {
      if (await save()) discard();
      else stay();
    } catch {
      setSaving(false);
      setFailed(true);
    }
  }
  return <Dialog open title={t('policy.leave.title')} onClose={() => { if (!saving) stay(); }} footer={<>
    <Button disabled={saving} onClick={stay}>{t('policy.leave.stay')}</Button>
    <Button disabled={saving} variant="danger" onClick={discard}>{t('ux.discard')}</Button>
    {save && <Button variant="primary" busy={saving} onClick={() => void submit()}>{t('ux.saveLeave')}</Button>}
  </>}>
    <p>{t('ux.leave')}</p>
    {failed && <Notice tone="bad">{t('ux.failedSave')}</Notice>}
  </Dialog>;
}

export function DraftGuard({ dirty, save }: { dirty: boolean; save?: Save | undefined }) {
  const guard = useLeaveGuard(dirty);
  return guard.leaving ? <LeaveQuestion stay={guard.stay} discard={guard.leave} save={save} /> : null;
}

/** Use the same question when moving between objects without changing the URL. */
export function useDraftAction(dirty: boolean) {
  const pending = useRef<Action | null>(null);
  const [asking, setAsking] = useState(false);
  function ask(action: Action) {
    if (!dirty) { action(); return; }
    pending.current = action;
    setAsking(true);
  }
  function finish(proceed: boolean) {
    const action = pending.current;
    pending.current = null;
    setAsking(false);
    if (proceed) action?.();
  }
  return { ask, question: asking ? <LeaveQuestion stay={() => finish(false)} discard={() => finish(true)} /> : null };
}
