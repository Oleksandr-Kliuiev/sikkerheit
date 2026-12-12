import { useI18n } from '../../i18n/i18n';

export function focusProblem() {
  const root = document.querySelector('.revision-editor');
  const field = root?.querySelector<HTMLElement>('[aria-invalid="true"]') ?? root?.querySelector<HTMLElement>('input[type="checkbox"]');
  field?.scrollIntoView?.({ block: 'center' });
  field?.focus({ preventScroll: true });
}

export function RevisionNavigation({ previous }: { previous: boolean }) {
  const { t } = useI18n();
  const sections = ['metrics', ...(previous ? ['previous'] : []), 'work', 'checklist', 'devices', 'recommendations'];
  return <nav className="section-jumps" aria-label={t('ux.jump')}>
    {sections.map(key => <a key={key} href={`#revision-${key}-title`}>{t(`revision.${key}.title`)}</a>)}
  </nav>;
}
