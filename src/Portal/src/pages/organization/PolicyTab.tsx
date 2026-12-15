import { PolicyNavigator, undoChange } from './PolicyNavigator';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { useEffect, useId, useRef, useState } from 'react';
import { useLocation } from 'react-router';
import { post } from '../../api/client';
import { org, usePolicyRevisions } from '../../api/hooks';
import type { PolicyConfiguration, PolicyRevision } from '../../api/types';
import { Button, Dialog, ErrorMessage, Field, Loading, Notice, Section } from '../../components/ui';
import { Whole } from '../../components/Whole';
import { useI18n } from '../../i18n/i18n';
import { useAuth } from '../../lib/auth';
import { isCore, needsReason, type CheckId } from '../../lib/core-policy';
import { dot, formatDateTime } from '../../lib/format';
import { policyChanges } from '../../lib/policy-changes';
import { useLeaveGuard } from '../../lib/use-leave-guard';
import generatedDefaults from '../../lib/policy-defaults.g.json';
import { useOrganizationId } from './OrganizationLayout';
import { WindowsPolicyFields } from './WindowsPolicyFields';
import { SecurityExpansionFields } from './SecurityExpansionFields';
import { AssuranceFields } from './AssuranceFields';
import { PolicyReview } from './PolicyReview';
import { TemplateFields } from '../policy-templates/TemplateFields';

type Checks = PolicyConfiguration['checks'];

const defaults = generatedDefaults as PolicyConfiguration;
const allChecks = Object.keys(defaults.checks) as CheckId[];
// macOS, Linux and the external checks have their own settings blocks.
const windowsHealth = ['WIN-027', 'WIN-028', 'WIN-029', 'WIN-030', 'WIN-032', 'WIN-033', 'WIN-034', 'WIN-035'];
const macMore = allChecks.filter((id) => id.startsWith('MAC-') && needsReason(id));
const linuxMore = allChecks.filter((id) => id.startsWith('LIN-') && needsReason(id));
const externalChecks = allChecks.filter((id) => ['DNS-', 'TLS-', 'SSH-', 'WEB-'].some((prefix) => id.startsWith(prefix)));
const macCore = allChecks.filter((id) => id.startsWith('MAC-') && isCore(id));

export function PolicyTab() {
  const { t } = useI18n();
  const id = useOrganizationId();
  const revisions = usePolicyRevisions(id);
  const [saved, setSaved] = useState<number | null>(null);
  const current = revisions.data?.items[0];
  return (
    <>
      {revisions.isPending && <Loading />}
      <ErrorMessage error={revisions.error} />
      {saved !== null && <Notice tone="good">{t('policy.saved', { version: saved })}</Notice>}
      {current && <PolicyEditor key={current.version} revision={current} onSaved={setSaved} />}
    </>
  );
}

function lines(value: string): string[] {
  return value.split('\n').map((line) => line.trim()).filter(Boolean);
}

/**
 * Every save is a new policy revision (FR-03). Every check is on and assessed for every client (standard policy, owner decision
 * 2026-11-30): the editor changes settings and exceptions only; the service saves the standard form.
 */
function PolicyEditor({ revision, onSaved }: { revision: PolicyRevision; onSaved: (version: number) => void }) {
  const { t, locale } = useI18n();
  const { isAdmin } = useAuth();
  const id = useOrganizationId();
  const client = useQueryClient();
  const { hash } = useLocation();
  const [config, setConfig] = useState<PolicyConfiguration>(() => structuredClone(revision.configuration));
  const [excluded, setExcluded] = useState(revision.configuration.m365.excludedUserIds.join('\n'));
  const [allowedConsent, setAllowedConsent] = useState(
    revision.configuration.checks['M365-006'].parameters.allowedPermissionGrantPolicies.join('\n'));
  const [proposed, setProposed] = useState<PolicyConfiguration | null>(null);
  const [moreOpen, setMoreOpen] = useState(hash === '#domain-settings');
  const policyForm = useId();
  const editedRef = useRef<HTMLElement | null>(null);
  const [onlyChanged, setOnlyChanged] = useState(false);
  const [invalid, setInvalid] = useState<HTMLElement[]>([]);
  function validateFields() {
    const fields = document.getElementById(policyForm)?.querySelectorAll<HTMLElement>('input:invalid,select:invalid,textarea:invalid');
    setInvalid(Array.from(fields ?? []));
  }
  const save = useMutation({
    mutationFn: (next: PolicyConfiguration) => post<PolicyRevision>(`${org(id)}/policy-revisions`, { configuration: next }, `"${revision.version}"`),
    onSuccess: async (created) => {
      setProposed(null);
      onSaved(created.version);
      await client.invalidateQueries({ queryKey: ['policies', id] });
    },
  });

  // «Domenekontroller» links here from the external checks: the block is inside the collapsed section.
  useEffect(() => {
    if (hash === '#domain-settings') document.getElementById('domain-settings')?.scrollIntoView?.();
  }, [hash]);

  function update(change: (draft: PolicyConfiguration) => void) {
    setConfig((current) => {
      const next = structuredClone(current);
      change(next);
      return next;
    });
  }

  function setCheck<K extends keyof Checks>(checkId: K, change: (check: NonNullable<Checks[K]>) => void) {
    update((draft) => change(draft.checks[checkId]!));
  }

  const disabled = !isAdmin;
  // The draft as it would be saved: the two lists are text while they are edited.
  // The React compiler memoizes both.
  const draft = structuredClone(config);
  draft.m365.excludedUserIds = lines(excluded);
  draft.checks['M365-006'].parameters.allowedPermissionGrantPolicies = lines(allowedConsent);
  const changes = policyChanges(revision.configuration, draft);
  const unsaved = isAdmin && !save.isPending && !save.isSuccess && (changes.length > 0 || invalid.length > 0);
  const guard = useLeaveGuard(unsaved);

  return (
    <Section icon="shield" title={t('policy.version', { version: revision.version })} id="policy-title"
      actions={<span className="muted">{t('policy.effectiveFrom', { time: formatDateTime(revision.effectiveFrom, locale) })}</span>}>
      {!isAdmin && <Notice>{t('policy.readOnly')}</Notice>}
      <ErrorMessage error={save.error} />
      <Notice>{t('policy.standard')}</Notice>
      <PolicyNavigator editedRef={editedRef} defaults={defaults} invalid={invalid} onlyChanged={onlyChanged}
        toggle={() => setOnlyChanged(value => !value)} formId={policyForm} changes={changes} draft={draft} onUndo={change => {
        const reverted = undoChange(draft, change);
        if (change.path.at(-1) === 'excludedUserIds') setExcluded(reverted.m365.excludedUserIds.join('\n'));
        else if (change.path.at(-1) === 'allowedPermissionGrantPolicies')
          setAllowedConsent(reverted.checks['M365-006'].parameters.allowedPermissionGrantPolicies.join('\n'));
        else setConfig(reverted);
        requestAnimationFrame(validateFields);
      }} />
      <form id={policyForm} hidden={onlyChanged} onChangeCapture={event => {
        if (event.target instanceof HTMLElement) editedRef.current = event.target;
      }} onChange={validateFields} className="policy-form" onInvalidCapture={(event) => {
        setOnlyChanged(false);
        validateFields();
        // A browser cannot point at a field inside a closed section, so the section opens first.
        for (let section = (event.target as HTMLElement).closest('details'); section; section = section.parentElement?.closest('details') ?? null) section.open = true;
      }} onSubmit={(event) => {
        event.preventDefault();
        if (!isAdmin) return;
        save.reset();
        setProposed(draft);
      }}>
      <fieldset className="form-grid" disabled={disabled}>
        <legend>{t('policy.m365')}</legend>
        <Field label={t('policy.excludedUsers')} help={t('policy.excludedUsersHelp')}>
          {(fieldId) => <textarea id={fieldId} rows={3} value={excluded} onChange={(event) => setExcluded(event.target.value)} />}
        </Field>
        <Field label={t('policy.allowedConsent')}>
          {(fieldId) => <textarea id={fieldId} rows={3} value={allowedConsent} onChange={(event) => setAllowedConsent(event.target.value)} />}
        </Field>
        <div className="checks">
          <label className="check">
            <input type="checkbox" aria-describedby="mfa-registration-help" checked={config.checks['M365-002'].parameters.phishingResistantRegistrationRequired ?? false}
              onChange={(event) => setCheck('M365-002', (check) => { check.parameters.phishingResistantRegistrationRequired = event.target.checked; })} />
            <Whole text={t('policy.phishingResistantRegistration')} />
          </label>
          <p id="mfa-registration-help" className="help">{t('policy.phishingResistantRegistrationHelp')}</p>
          <label className="check">
            <input type="checkbox" checked={config.checks['M365-001'].parameters.phoneMethodsAccepted}
              onChange={(event) => setCheck('M365-001', (check) => { check.parameters.phoneMethodsAccepted = event.target.checked; })} />
            <Whole text={t('policy.phoneAccepted')} />
          </label>
          <label className="check">
            <input type="checkbox" checked={config.checks['M365-003'].parameters.deviceAlternativeAccepted}
              onChange={(event) => setCheck('M365-003', (check) => { check.parameters.deviceAlternativeAccepted = event.target.checked; })} />
            <Whole text={t('policy.deviceAlternative')} />
          </label>
          <label className="check">
            <input type="checkbox" checked={config.checks['M365-003'].parameters.trustedLocationsExclusionAccepted}
              onChange={(event) => setCheck('M365-003', (check) => { check.parameters.trustedLocationsExclusionAccepted = event.target.checked; })} />
            {t('policy.trustedLocations')}
          </label>
        </div>
      </fieldset>
      <WindowsPolicyFields configuration={config} disabled={disabled} update={update} part="core" />
      <fieldset disabled={disabled}><legend>macOS</legend>
        <TemplateFields configuration={config} scope="macos" only={macCore} onChange={setConfig} settingsOnly />
      </fieldset>
      <SecurityExpansionFields configuration={config} disabled={disabled} update={update} part="core" />
      <AssuranceFields configuration={config} disabled={disabled} update={update} part="core" />
      <details className="policy-more" open={moreOpen} onToggle={(event) => setMoreOpen(event.currentTarget.open)}>
        <summary>{t('policy.more.title')}</summary>
        <div className="stack">
          <p className="help">{t('policy.more.help')}</p>
          <fieldset disabled={disabled}><legend>macOS</legend>
            <TemplateFields configuration={config} scope="macos" only={macMore} onChange={setConfig} settingsOnly />
          </fieldset>
          <fieldset disabled={disabled}><legend>Linux</legend>
            <TemplateFields configuration={config} scope="linux" only={linuxMore} onChange={setConfig} settingsOnly />
          </fieldset>
          <fieldset id="domain-settings" disabled={disabled}><legend>{t('domain.settings')}</legend>
            <p className="help"><Whole text={t('domain.help')} /></p>
            <p className="help"><Whole text={t('service.help')} /></p>
            <TemplateFields configuration={config} scope="external" only={externalChecks} onChange={setConfig} />
          </fieldset>
          <fieldset disabled={disabled}><legend>{t('controls.extra.device-health.name')}{dot}Windows</legend>
            <TemplateFields configuration={config} scope="windows" only={windowsHealth} onChange={setConfig} settingsOnly />
          </fieldset>
          <WindowsPolicyFields configuration={config} disabled={disabled} update={update} part="more" />
          <SecurityExpansionFields configuration={config} disabled={disabled} update={update} part="more" />
          <AssuranceFields configuration={config} disabled={disabled} update={update} part="more" />
        </div>
      </details>
      </form>
      {isAdmin && (
        <div className={`button-row policy-savebar${unsaved ? ' policy-savebar-unsaved' : ''}`}>
          <p className="policy-savebar-text" role="status">{unsaved ? <><a href="#policy-title">{t('ux.changed')}{'\u00a0·\u00a0'}{changes.length}</a> {t('policy.unsaved')}</> : ''}</p>
          <Button variant="primary" type="submit" form={policyForm} disabled={invalid.length > 0} busy={save.isPending}>
            {t('policy.save')}
          </Button>
        </div>
      )}
      {isAdmin && proposed && <PolicyReview before={revision.configuration} after={proposed} pending={save.isPending} error={save.error}
        impact={{ organizationId: id, version: revision.version }}
        onClose={() => setProposed(null)} onConfirm={() => save.mutate(proposed)} />}
      <Dialog open={guard.leaving} title={t('policy.leave.title')} onClose={guard.stay} footer={<>
        <Button onClick={guard.stay}>{t('policy.leave.stay')}</Button>
        <Button variant="danger" onClick={guard.leave}>{t('policy.leave.confirm')}</Button>
      </>}>
        <p>{t('policy.leave.body')}</p>
      </Dialog>
    </Section>
  );
}
