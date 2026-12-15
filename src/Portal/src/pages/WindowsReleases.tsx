import { useState } from 'react';
import { useWindowsReleases } from '../api/hooks';
import { PageHeading, Button, Empty, ErrorMessage, Field, Loading, Notice, Section } from '../components/ui';
import { useI18n } from '../i18n/i18n';
import { formatDateTime } from '../lib/format';

/** The Windows release catalog for SYS-003: Microsoft's monthly release data, imported and put into effect by the service (03, RB-13). */
export function WindowsReleasesPage() {
  const { t, locale } = useI18n();
  const [month, setMonth] = useState('');
  const [applied, setApplied] = useState('');
  const validMonth = /^(?!0000)\d{4}-(0[1-9]|1[0-2])$/;
  const monthValid = (month === '' && !applied) || validMonth.test(month);
  const releases = useWindowsReleases({ securityMonth: applied, state: '' });
  const items = releases.data?.pages.flatMap((page) => page.items) ?? [];
  return (
    <>
      <PageHeading title={t('releases.title')} lead={t('releases.lead')} icon="releases" />
      <div className="stack">
        <Section icon="history" title={t('releases.list')} id="releases-title">
          <div className="form-row align-end">
            <Field label={t('releases.month')} help={t('releases.monthHelp')}>
              {(id) => <input id={id} type="month" value={month} placeholder="2026-10" min="0001-01" max="9999-12"
                aria-invalid={!monthValid || undefined} onChange={(event) => {
                  const value = event.target.value.trim();
                  setMonth(value);
                  if (validMonth.test(value)) setApplied(value);
                }} />}
            </Field>
            <Button onClick={() => { setMonth(''); setApplied(''); }}>{t('ux.clear')}</Button>
          </div>
          <p role="status">{`${t('releases.month')}:\u00a0${applied || t('common.all')}`}</p>
          {!monthValid && <Notice tone="warn">{t('releases.monthInvalid')}</Notice>}
          {releases.isPending && <Loading />}
          <ErrorMessage error={releases.error} onRetry={() => void releases.refetch()} />
          {releases.data && items.length === 0 && <Empty>{t('releases.empty')}</Empty>}
          {items.length > 0 && (
            <div className="table-wrap record-table release-table">
              <table className="table">
                <thead>
                  <tr>
                    <th scope="col">{t('releases.build')}</th>
                    <th scope="col">KB</th>
                    <th scope="col">{t('releases.kind')}</th>
                    <th scope="col">{t('releases.securityMonth')}</th>
                    <th scope="col">{t('releases.releaseAt')}</th>
                    <th scope="col">{t('releases.autoOffered')}</th>
                  </tr>
                </thead>
                <tbody>
                  {items.map((release) => (
                    <tr key={`${release.branchBuild}.${release.ubr}`}>
                      <th scope="row" className="mono">
                        {release.branchBuild}.{release.ubr}
                      </th>
                      <td data-label="KB">{release.kb}</td>
                      <td data-label={t('releases.kind')}>{t(`releaseKind.${release.kind}`)}</td>
                      <td data-label={t('releases.securityMonth')}>{release.securityMonth ?? '—'}</td>
                      <td data-label={t('releases.releaseAt')}>{formatDateTime(release.releaseAt, locale)}</td>
                      <td data-label={t('releases.autoOffered')}>{t(release.autoOffered ? 'common.yes' : 'common.no')}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {releases.hasNextPage && (
            <Button busy={releases.isFetchingNextPage} onClick={() => void releases.fetchNextPage()}>
              {t('common.loadMore')}
            </Button>
          )}
        </Section>
      </div>
    </>
  );
}
