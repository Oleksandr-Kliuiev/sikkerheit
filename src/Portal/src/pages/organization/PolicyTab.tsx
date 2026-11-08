import { useMutation, useQueryClient } from '@tanstack/react-query';
import { useEffect, useId, useMemo, useRef, useState } from 'react';
import { Link, useLocation } from 'react-router';
import { post } from '../../api/client';
import { org, usePolicyRevisions } from '../../api/hooks';
import type { PolicyConfiguration, PolicyRevision } from '../../api/types';
import { Badge, Button, Dialog, ErrorMessage, Field, Loading, Notice, Section } from '../../components/ui';
import { useI18n } from '../../i18n/i18n';
import { useAuth } from '../../lib/auth';
import { activateCheck, coreAreas, coreControls, corePrerequisites, deactivateCheck, enabledReasonMax, isActive, isCore, needsReason, validReason, type CheckId } from '../../lib/core-policy';
import { formatDateTime } from '../../lib/format';
import { policyChanges } from '../../lib/policy-changes';
import { useLeaveGuard } from '../../lib/use-leave-guard';
import generatedDefaults from '../../lib/policy-defaults.g.json';
import policyFields from '../../lib/policy-template-fields.g.json';
import { useOrganizationId } from './OrganizationLayout';
import { WindowsPolicyFields } from './WindowsPolicyFields';
import { SecurityExpansionFields } from './SecurityExpansionFields';
import { AssuranceFields } from './AssuranceFields';
import { PolicyReview } from './PolicyReview';
import { PolicyTemplates } from './PolicyTemplates';
import { TemplateFields } from '../policy-templates/TemplateFields';

type Checks = PolicyConfiguration['checks'];

const defaults = generatedDefaults as PolicyConfiguration;
const allChecks = Object.keys(defaults.checks) as CheckId[];
// macOS, Linux and the external checks have their own settings blocks; the rest are rows of the table.
const separate = ['MAC-', 'LIN-', 'DNS-', 'TLS-', 'SSH-', 'WEB-'];
const moreRows = allChecks.filter((id) => needsReason(id) && !separate.some((prefix) => id.startsWith(prefix)));
const macMore = allChecks.filter((id) => id.startsWith('MAC-') && needsReason(id));
const linuxMore = allChecks.filter((id) => id.startsWith('LIN-') && needsReason(id));
const externalChecks = allChecks.filter((id) => ['DNS-', 'TLS-', 'SSH-', 'WEB-'].some((prefix) => id.startsWith(prefix)));
const offByDefault = allChecks.filter(needsReason);
const macCore = allChecks.filter((id) => id.startsWith('MAC-') && isCore(id));
const coreOf = (area: string) => coreControls.filter((control) => control.area === area).flatMap((control) => control.checks);
// Turned on, these stay unknown until the customer's mail data reaches the service («Kontrollene»).
const noDataSource = new Set<string>(['SYS-007', 'SYS-008', 'SYS-009']);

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

/** Every save is a new policy revision (FR-03), including the Windows and server checks. */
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
  const [asking, setAsking] = useState<CheckId | null>(null);
  const [reason, setReason] = useState('');
  const [moreOpen, setMoreOpen] = useState(hash === '#domain-settings');
  const policyForm = useId();
  const reasonForm = useId();
  const reasonError = useId();
  const reasonField = useRef<HTMLInputElement>(null);
  // The dialog gives focus to its first control, the close button; the question is what the dialog is for.
  useEffect(() => { if (asking) reasonField.current?.focus(); }, [asking]);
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

  /** On or off in the draft. A check outside the core that was off in the saved policy is turned on only with a reason. */
  function toggle(checkId: CheckId, on: boolean) {
    if (on && needsReason(checkId) && !isActive(revision.configuration, checkId)) {
      setReason(config.checks[checkId]?.enabledReason ?? '');
      setAsking(checkId);
      return;
    }
    update((draft) => { if (on) activateCheck(draft, checkId, undefined, revision.configuration); else deactivateCheck(draft, checkId); });
  }

  function confirmReason() {
    if (!asking || !validReason(reason)) return;
    update((draft) => activateCheck(draft, asking, reason.trim(), revision.configuration));
    setAsking(null);
  }

  const disabled = !isAdmin;
  const moreOn = offByDefault.filter((checkId) => isActive(config, checkId)).length;
  // The draft as it would be saved: the two lists are text while they are edited.
  const draft = useMemo(() => {
    const next = structuredClone(config);
    next.m365.excludedUserIds = lines(excluded);
    next.checks['M365-006'].parameters.allowedPermissionGrantPolicies = lines(allowedConsent);
    return next;
  }, [config, excluded, allowedConsent]);
  const unsaved = useMemo(() => isAdmin && !save.isPending && !save.isSuccess && policyChanges(revision.configuration, draft).length > 0,
    [isAdmin, save.isPending, save.isSuccess, revision.configuration, draft]);
  const guard = useLeaveGuard(unsaved);
  const askingMode = asking ? (config.checks[asking] ?? defaults.checks[asking]).assessmentMode : null;
  const reasonInvalid = reason.trim() !== '' && !validReason(reason);

  function table(ids: CheckId[], marked: boolean) {
    return <div className="table-wrap policy-checks">
      <table className="table compact">
        <thead>
          <tr>
            <th scope="col">{t('findings.check')}</th>
            <th scope="col">{t('policy.active')}</th>
            <th scope="col">{t('policy.mode')}</th>
            <th scope="col">{t('policy.freshness')}</th>
          </tr>
        </thead>
        <tbody>
          {ids.map((checkId) => {
            const check = config.checks[checkId];
            const shown = check ?? defaults.checks[checkId];
            const named = `${t(`check.${checkId}`)} (${checkId})`;
            // A server check of the core is always on; one outside the core is turned on here.
            const fixed = checkId.startsWith('SYS-') && isCore(checkId);
            return <tr key={checkId}>
              <th scope="row">
                {t(`check.${checkId}`)} <span className="id">{checkId}</span>
                {marked && <> <Badge>{t('policy.offByDefault')}</Badge></>}
                {checkId === 'M365-007' && <p className="help">{t('policy.inactiveAccountsDeferred')}</p>}
                {noDataSource.has(checkId) && <p className="help">{t('policy.noDataSource')}</p>}
                {isActive(config, checkId) && check?.enabledReason && <p className="help">{t('policy.reasonShown', { reason: check.enabledReason })}</p>}
              </th>
              <td data-label={t('policy.active')}>
                {fixed ? t('policy.serverCheck') : <input type="checkbox" aria-label={`${t('policy.active')}: ${named}`} checked={isActive(config, checkId)}
                  onChange={(event) => toggle(checkId, event.target.checked)} />}
              </td>
              <td data-label={t('policy.mode')}>
                <select aria-label={`${t('policy.mode')}: ${named}`} value={shown.assessmentMode}
                  disabled={!check || policyFields.constraints[checkId].modes.length === 1}
                  onChange={(event) => setCheck(checkId, (entry) => {
                    entry.assessmentMode = event.target.value as 'assessed' | 'informational';
                  })}>
                  {policyFields.constraints[checkId].modes.map((mode) => <option key={mode} value={mode}>
                    {t(mode === 'assessed' ? 'policy.modeAssessed' : 'policy.modeInformational')}
                  </option>)}
                </select>
              </td>
              <td data-label={t('policy.freshness')}>
                <input type="number" min={1} max={720} aria-label={`${t('policy.freshness')}: ${named}`}
                  disabled={!check} value={shown.freshnessWindowHours}
                  onChange={(event) => setCheck(checkId, (entry) => { entry.freshnessWindowHours = Number(event.target.value); })} />
              </td>
            </tr>;
          })}
        </tbody>
      </table>
    </div>;
  }

  return (
    <Section title={t('policy.version', { version: revision.version })} id="policy-title"
      actions={<span className="muted">{t('policy.effectiveFrom', { time: formatDateTime(revision.effectiveFrom, locale) })}</span>}>
      {!isAdmin && <Notice>{t('policy.readOnly')}</Notice>}
      <ErrorMessage error={save.error} />
      {isAdmin && <PolicyTemplates configuration={draft}
        onApply={(next) => { setConfig(next); setProposed(null); save.reset(); }} />}
      <form id={policyForm} className="policy-form" onInvalidCapture={(event) => {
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
        <Field label={t('policy.collectionHour')}>
          {(fieldId) => (
            <input id={fieldId} type="number" min={0} max={23} value={config.m365.collectionHourLocal}
              onChange={(event) => update((draft) => { draft.m365.collectionHourLocal = Number(event.target.value); })} />
          )}
        </Field>
        <Field label={t('policy.minAdmins')}>
          {(fieldId) => (
            <input id={fieldId} type="number" min={0} max={10} value={config.checks['M365-005'].parameters.minGlobalAdmins}
              onChange={(event) => setCheck('M365-005', (check) => { check.parameters.minGlobalAdmins = Number(event.target.value); })} />
          )}
        </Field>
        <Field label={t('policy.maxAdmins')}>
          {(fieldId) => (
            <input id={fieldId} type="number" min={1} max={20} value={config.checks['M365-005'].parameters.maxGlobalAdmins}
              onChange={(event) => setCheck('M365-005', (check) => { check.parameters.maxGlobalAdmins = Number(event.target.value); })} />
          )}
        </Field>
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
            {t('policy.phishingResistantRegistration')}
          </label>
          <p id="mfa-registration-help" className="help">{t('policy.phishingResistantRegistrationHelp')}</p>
          <label className="check">
            <input type="checkbox" checked={config.checks['M365-001'].parameters.phoneMethodsAccepted}
              onChange={(event) => setCheck('M365-001', (check) => { check.parameters.phoneMethodsAccepted = event.target.checked; })} />
            {t('policy.phoneAccepted')}
          </label>
          <label className="check">
            <input type="checkbox" checked={config.checks['M365-003'].parameters.deviceAlternativeAccepted}
              onChange={(event) => setCheck('M365-003', (check) => { check.parameters.deviceAlternativeAccepted = event.target.checked; })} />
            {t('policy.deviceAlternative')}
          </label>
          <label className="check">
            <input type="checkbox" checked={config.checks['M365-003'].parameters.trustedLocationsExclusionAccepted}
              onChange={(event) => setCheck('M365-003', (check) => { check.parameters.trustedLocationsExclusionAccepted = event.target.checked; })} />
            {t('policy.trustedLocations')}
          </label>
        </div>
      </fieldset>
      <fieldset className="policy-core" disabled={disabled}>
        <legend>{t('policy.core.legend')}</legend>
        <p className="help">{t('policy.core.help')} <Link className="inline-link" to="/controls">{t('policy.core.link')}</Link></p>
        {coreAreas.map((area) => <section key={area} className="policy-area">
          <h4>{t(`controls.area.${area}.name`)}</h4>
          {table(coreOf(area), false)}
        </section>)}
        <p className="help">{t('policy.core.data', { list: corePrerequisites.map((checkId) => `${t(`check.${checkId}`)} (${checkId})`).join(', ') })} {t('policy.windowsNote')}</p>
      </fieldset>
      <WindowsPolicyFields configuration={config} disabled={disabled} update={update} part="core" />
      <fieldset disabled={disabled}><legend>macOS</legend>
        <TemplateFields configuration={config} scope="macos" only={macCore} onChange={setConfig} settingsOnly />
      </fieldset>
      <SecurityExpansionFields configuration={config} disabled={disabled} update={update} part="core" onToggle={toggle} />
      <AssuranceFields configuration={config} disabled={disabled} update={update} part="core" />
      <details className="policy-more" open={moreOpen} onToggle={(event) => setMoreOpen(event.currentTarget.open)}>
        <summary>{t('policy.more.title')} <span className="muted">{t('policy.more.count', { on: moreOn, total: offByDefault.length })}</span></summary>
        <div className="stack">
          <p className="help">{t('policy.more.help')}</p>
          <fieldset className="form-grid" disabled={disabled}>
            <legend>{t('policy.checks')}</legend>
            {table(moreRows, true)}
          </fieldset>
          <fieldset disabled={disabled}><legend>macOS</legend>
            <TemplateFields configuration={config} scope="macos" only={macMore} onChange={setConfig} onToggle={toggle} />
          </fieldset>
          <fieldset disabled={disabled}><legend>Linux</legend>
            <TemplateFields configuration={config} scope="linux" only={linuxMore} onChange={setConfig} onToggle={toggle} />
          </fieldset>
          <fieldset id="domain-settings" disabled={disabled}><legend>{t('domain.settings')}</legend>
            <p className="help">{t('domain.help')}</p>
            <p className="help">{t('service.help')}</p>
            <TemplateFields configuration={config} scope="external" only={externalChecks} onChange={setConfig} onToggle={toggle} />
          </fieldset>
          <WindowsPolicyFields configuration={config} disabled={disabled} update={update} part="more" />
          <SecurityExpansionFields configuration={config} disabled={disabled} update={update} part="more" onToggle={toggle} />
          <AssuranceFields configuration={config} disabled={disabled} update={update} part="more" />
        </div>
      </details>
      </form>
      {isAdmin && (
        <div className={`button-row policy-savebar${unsaved ? ' policy-savebar-unsaved' : ''}`}>
          <p className="policy-savebar-text" role="status">{unsaved ? t('policy.unsaved') : ''}</p>
          <Button variant="primary" type="submit" form={policyForm} busy={save.isPending}>
            {t('policy.save')}
          </Button>
        </div>
      )}
      {isAdmin && proposed && <PolicyReview before={revision.configuration} after={proposed} pending={save.isPending} error={save.error}
        impact={{ organizationId: id, version: revision.version }}
        onClose={() => setProposed(null)} onConfirm={() => save.mutate(proposed)} />}
      {asking && <Dialog open title={t('policy.reason.title', { name: t(`check.${asking}`) })} onClose={() => setAsking(null)} footer={<>
        <Button onClick={() => setAsking(null)}>{t('common.cancel')}</Button>
        <Button variant="primary" type="submit" form={reasonForm} disabled={!validReason(reason)}>{t('policy.reason.confirm')}</Button>
      </>}>
        <form id={reasonForm} className="stack" onSubmit={(event) => { event.preventDefault(); confirmReason(); }}>
          <p className="help">{t('policy.reason.help')}</p>
          {askingMode === 'informational' && <Notice>
            {t(policyFields.constraints[asking].modes.length === 1 ? 'policy.reason.informationalOnly' : 'policy.reason.informational')}
          </Notice>}
          <Field label={t('policy.reason.label')}>
            {(fieldId) => <input ref={reasonField} id={fieldId} value={reason} maxLength={enabledReasonMax} required
              aria-invalid={reasonInvalid || undefined} aria-describedby={reasonInvalid ? reasonError : undefined} onChange={(event) => setReason(event.target.value)} />}
          </Field>
          {reasonInvalid && <p id={reasonError} className="builder-field-error" role="alert">{t('policy.reason.invalid')}</p>}
        </form>
      </Dialog>}
      <Dialog open={guard.leaving} title={t('policy.leave.title')} onClose={guard.stay} footer={<>
        <Button onClick={guard.stay}>{t('policy.leave.stay')}</Button>
        <Button variant="danger" onClick={guard.leave}>{t('policy.leave.confirm')}</Button>
      </>}>
        <p>{t('policy.leave.body')}</p>
      </Dialog>
    </Section>
  );
}
