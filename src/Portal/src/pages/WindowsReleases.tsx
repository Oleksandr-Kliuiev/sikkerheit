import { useState } from 'react';
import { useWindowsReleases } from '../api/hooks';
import { Button, Empty, ErrorMessage, Field, Loading, Notice, Section } from '../components/ui';
import { useI18n } from '../i18n/i18n';
import { formatDateTime } from '../lib/format';

/** The Windows release catalog for SYS-003: Microsoft's monthly release data, imported and put into effect by the service (03, RB-13). */
export function WindowsReleasesPage() {
  const { t, locale } = useI18n();
  const [month, setMonth] = useState('');
  const monthValid = month === '' || /^\d{4}-(0[1-9]|1[0-2])$/.test(month);
  const releases = useWindowsReleases({ securityMonth: monthValid ? month : '', state: '' });
  const items = releases.data?.pages.flatMap((page) => page.items) ?? [];
  return (
    <>
      <div className="page-header">
        <div>
          <h1>{t('releases.title')}</h1>
          <p className="muted">{t('releases.lead')}</p>
        </div>
      </div>
      <div className="stack">
        <Section title={t('releases.list')} id="releases-title">
          <div className="form-row align-end">
            <Field label={t('releases.month')} help={t('releases.monthHelp')}>
              {(id) => <input id={id} value={month} placeholder="2026-10" maxLength={7} onChange={(event) => setMonth(event.target.value.trim())} />}
            </Field>
          </div>
          {!monthValid && <Notice tone="warn">{t('releases.monthInvalid')}</Notice>}
          {releases.isPending && <Loading />}
          <ErrorMessage error={releases.error} onRetry={() => void releases.refetch()} />
          {releases.data && items.length === 0 && <Empty>{t('releases.empty')}</Empty>}
          {items.length > 0 && (
            <div className="table-wrap">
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
                      <th scope="row">
                        {release.branchBuild}.{release.ubr}
                      </th>
                      <td>{release.kb}</td>
                      <td>{t(`releaseKind.${release.kind}`)}</td>
                      <td>{release.securityMonth ?? '—'}</td>
                      <td>{formatDateTime(release.releaseAt, locale)}</td>
                      <td>{t(release.autoOffered ? 'common.yes' : 'common.no')}</td>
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
