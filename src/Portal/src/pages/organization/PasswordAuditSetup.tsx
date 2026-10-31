import { useState } from 'react';
import { useOutletContext } from 'react-router';
import type { Organization } from '../../api/types';
import { Button, Field, Notice, Section } from '../../components/ui';
import { languages, useI18n, type Language } from '../../i18n/i18n';
import { downloadPasswordAuditSession, passwordAuditSessionRequest, type PasswordAuditSessionRequest } from '../../lib/password-audit-session';

export function PasswordAuditSetup({ organizationId }: { organizationId: string }) {
  const { t, language } = useI18n();
  const organization = useOutletContext<Organization | undefined>();
  const [chosenLanguage, setLanguage] = useState<Language>(language);
  const [minimum, setMinimum] = useState('15');
  const [review, setReview] = useState<PasswordAuditSessionRequest | null>(null);
  const [downloaded, setDownloaded] = useState(false), [error, setError] = useState(false);
  return <Section title={t('passwordAudit.setup.title')}>
    <p className="password-audit-copy">{t('passwordAudit.setup.intro')}</p>
    <ol className="password-audit-steps">
      <li>{t('passwordAudit.setup.stepPrepare')}</li>
      <li>{t('passwordAudit.setup.stepLocal')}</li>
      <li>{t('passwordAudit.setup.stepReview')}</li>
    </ol>
    <details className="password-audit-setup">
      <summary>{t('passwordAudit.setup.configure')}</summary>
      <form className="password-audit-setup-form" onSubmit={event => {
        event.preventDefault(); setError(false); setDownloaded(false);
        try { setReview(passwordAuditSessionRequest(organizationId, chosenLanguage, Number(minimum))); }
        catch { setReview(null); setError(true); }
      }}>
        <Field label={t('passwordAudit.setup.language')}>{id => <select id={id} value={chosenLanguage}
          onChange={event => { setLanguage(event.target.value as Language); setReview(null); setDownloaded(false); }}>
          {languages.map(value => <option key={value} value={value}>{t(`language.${value}`)}</option>)}
        </select>}</Field>
        <Field label={t('passwordAudit.setup.minimum')} help={t('passwordAudit.setup.minimumHelp')}>{id => <input id={id}
          required type="number" min={8} max={128} step={1} value={minimum}
          onChange={event => { setMinimum(event.target.value); setReview(null); setDownloaded(false); }} />}</Field>
        <Button type="submit" variant="primary">{t('passwordAudit.setup.review')}</Button>
      </form>
      {review && <div className="password-audit-request-review">
        <h3>{t('passwordAudit.setup.reviewTitle')}</h3>
        {organization && <p>{organization.name}</p>}
        <p>{t('passwordAudit.setup.settings', { minimum: review.minimumLength, language: t(`language.${review.language}`) })}</p>
        <Notice>{t('passwordAudit.setup.metadataOnly')}</Notice>
        <div className="password-audit-actions"><Button variant="primary" onClick={() => {
          setError(false);
          try { downloadPasswordAuditSession(review); setDownloaded(true); } catch { setError(true); }
        }}>{t('passwordAudit.setup.download')}</Button>
          <Button onClick={() => { setReview(null); setDownloaded(false); }}>{t('common.cancel')}</Button></div>
      </div>}
      {downloaded && <Notice tone="good">{t('passwordAudit.setup.downloaded')}</Notice>}
      {error && <Notice tone="bad">{t('passwordAudit.setup.error')}</Notice>}
    </details>
    <p className="password-audit-copy help">{t('passwordAudit.setup.availability')}</p>
  </Section>;
}
