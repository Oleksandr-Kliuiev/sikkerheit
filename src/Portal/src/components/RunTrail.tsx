import type { CollectionRun } from '../api/types';
import { useI18n } from '../i18n/i18n';
import { Icon } from './Icon';

/**
 * A Microsoft 365 collection that was asked for and is not finished: ordered, collecting (the module read now), assessing.
 * The run's own progress (05 «Подключение M365 и сбор»); `run` is undefined until the list of runs has it.
 */
export function RunTrail({ run, name }: { run: CollectionRun | undefined; name: string }) {
  const { t } = useI18n();
  const progress = run?.state === 'running' ? run.progress : null;
  const step = !run || run.state === 'queued' ? 0 : progress?.phase === 'assessing' ? 2 : 1;
  const done = run?.capabilities.length ?? 0;
  const phase = step === 0 ? t('runState.queued') : progress ? t(`runPhase.${progress.phase}`) : t('runState.running');
  return (
    <div className="verify-card verify-running">
      <p>{t('verify.running', { name })}</p>
      {/* Only a new phase is announced; the modules change every few seconds and stay in the trail. */}
      <p className="visually-hidden" role="status">{t('verify.phase', { phase })}</p>
      <ol className="trail" aria-label={t('verify.progress')}>
        {(['verify.stepQueued', 'verify.stepRunning', 'verify.stepAssess'] as const).map((key, index) => (
          <li key={key} className={index < step ? 'trail-done' : index === step ? 'trail-active' : undefined}>
            <span className="trail-stone" aria-hidden="true"><Icon name="check" /></span>
            <span className="trail-text">
              <span>{t(key)}</span>
              {index === 1 && step === 1 && progress?.module && (
                <span className="trail-detail">
                  {t('verify.module', { module: t(`module.${progress.module}`), done, total: progress.modulesTotal })}
                </span>
              )}
              {index === 2 && step === 2 && <span className="trail-detail">{t('verify.assessing')}</span>}
            </span>
          </li>
        ))}
      </ol>
      {progress && (
        <progress className="trail-progress" max={progress.modulesTotal} value={progress.phase === 'assessing' ? progress.modulesTotal : done}
          aria-label={t('verify.progress')} />
      )}
      <p className="help">{t('verify.runningHelp')}</p>
    </div>
  );
}
