import { useState } from 'react';
import { idempotencyKey } from '../../../api/client';
import { Button, Facts, Field, Notice, Section } from '../../../components/ui';
import { useI18n } from '../../../i18n/i18n';
import { useAuth } from '../../../lib/auth';
import { dot } from '../../../lib/format';
import { useExternalPage } from './api';
import { adapters, checkChoices, type Adapter, type Capabilities, type Profile } from './model';
import { CheckNames, ListState, PageFooter, ProfileDetails, ProfileName, type Review } from './shared';

export function Profiles({ id, capabilities, review, active }: { id: string; capabilities?: Capabilities; review: Review; active: boolean }) {
  const { t } = useI18n(); const { isAdmin } = useAuth(); const page = useExternalPage<Profile>(id, 'profiles');
  const profiles = page.data?.pages.flatMap(p => p.items) ?? [];
  const [adapter, setAdapter] = useState<Adapter>('checkdmarc'); const [version, setVersion] = useState('');
  const [toolHash, setToolHash] = useState(''); const [rulesHash, setRulesHash] = useState(''); const [checks, setChecks] = useState<string[]>(['spf', 'dmarc']);
  const [templates, setTemplates] = useState('');
  function propose(profile: Omit<Profile, 'id' | 'revision'>) {
    if (!active) return;
    review({ title: t('external.addProfile'), summary: <><Facts items={[
        [t('external.profile'), `${t(`external.adapter.${profile.adapter}`)}${dot}${profile.toolVersion}`],
        [t('external.checks'), <CheckNames key="checks" checks={profile.checks} />],
      ]} /><ProfileDetails profile={{ id: '', revision: 1, ...profile }} /></>,
      success: t('external.profileSaved'), path: 'profiles', body: { idempotencyKey: idempotencyKey(), ...profile } });
  }
  return <div className="external-columns">
    {isAdmin && <Section title={t('external.addProfile')}>
      <p className="external-copy">{t('external.profilesHelp')}</p>
      {capabilities?.enabled && capabilities.profiles.map(candidate => <div key={candidate.approvalSha256} className="external-candidate">
        <h3>{t(`external.adapter.${candidate.adapter}`)}{dot}{candidate.toolVersion}</h3><p><CheckNames checks={candidate.checks} /></p>
        <Button disabled={!active || !capabilities?.enabled} onClick={() => propose({ adapter: candidate.adapter,
          toolVersion: candidate.toolVersion, toolSha256: candidate.toolSha256, rulesRevision: candidate.rulesRevision,
          checks: candidate.checks })}>{t('external.useApproved')}</Button>
      </div>)}
      {capabilities?.enabled && !capabilities.profiles.length && <Notice>{t('external.noApproved')}</Notice>}
      <details className="external-details"><summary>{t('external.operatorProfile')}</summary>
        <Notice tone="warn">{t('external.operatorProfileHelp')}</Notice>
        <form className="external-form" onSubmit={event => { event.preventDefault(); propose({ adapter, toolVersion: version.trim(),
          toolSha256: toolHash.trim(), rulesRevision: rulesHash.trim(), checks: adapter === 'nuclei' ? templates.split(/\s+/).filter(Boolean) : checks }); }}>
          <Field label={t('external.adapter')}>{field => <select id={field} value={adapter} onChange={e => {
            const next = e.target.value as Adapter; setAdapter(next); setChecks([...checkChoices[next]]);
          }}>{adapters.map(value => <option value={value} key={value}>{t(`external.adapter.${value}`)}</option>)}</select>}</Field>
          <Field label={t('external.version')}>{field => <input id={field} required maxLength={80} pattern="[A-Za-z0-9.+\-]+" value={version} onChange={e => setVersion(e.target.value)} />}</Field>
          <Field label={t('external.toolHash')}>{field => <input id={field} required minLength={64} maxLength={64} pattern="[0-9a-f]{64}" value={toolHash} onChange={e => setToolHash(e.target.value)} />}</Field>
          <Field label={t('external.rulesRevision')}>{field => <input id={field} required minLength={71} maxLength={71} pattern="sha256:[0-9a-f]{64}" value={rulesHash} onChange={e => setRulesHash(e.target.value)} />}</Field>
          {adapter === 'nuclei' ? <Field label={t('external.templateIds')} help={t('external.templateIdsHelp')}>{field => <textarea id={field} required rows={3} maxLength={33024} value={templates} onChange={e => setTemplates(e.target.value)} />}</Field>
            : <fieldset><legend>{t('external.checks')}</legend>{checkChoices[adapter].map(check => <label className="check" key={check}>
              <input type="checkbox" checked={checks.includes(check)} onChange={e => setChecks(current => e.target.checked ? [...current, check] : current.filter(value => value !== check))} />{t(`external.check.${check}`)}
            </label>)}</fieldset>}
          <Button type="submit" variant="primary" disabled={!active || (adapter !== 'nuclei' && !checks.length)}>{t('external.review')}</Button>
        </form>
      </details>
    </Section>}
    <Section title={t('external.profiles')}>
      <ListState pending={page.isPending} error={page.error} empty={!profiles.length} />
      <ul className="external-list">{profiles.map(profile => <li key={`${profile.id}:${profile.revision}`}>
        <h3><ProfileName profile={profile} /></h3><p><CheckNames checks={profile.checks} /></p><ProfileDetails profile={profile} />
      </li>)}</ul><PageFooter page={page} />
    </Section>
  </div>;
}
