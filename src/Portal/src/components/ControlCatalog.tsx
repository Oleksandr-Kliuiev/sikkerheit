import { Fragment } from 'react';
import { useI18n } from '../i18n/i18n';
import { coreAreas, coreControls, offByDefaultChecks } from '../lib/core-policy';
import { Whole } from './Whole';

const offWith = (...prefixes: string[]) => offByDefaultChecks.filter((id) => prefixes.some((prefix) => id.startsWith(prefix)));

// Every check outside the core has its row here. All of them are on for every customer (standard policy, 2026-11-30);
// the last column says where the answer comes from and when a check without its source starts to answer.
export const extraChecks: [string, string[]][] = [
  ['m365-more', offWith('M365-')],
  ['pc-health', ['WIN-001', 'WIN-006', 'WIN-007', 'WIN-010']],
  ['device-health', ['WIN-026', 'WIN-027', 'WIN-028', 'WIN-029', 'WIN-030', 'WIN-031', 'WIN-032', 'WIN-033', 'WIN-034', 'WIN-035', 'WIN-036']],
  ['secure-boot', ['WIN-009', 'WIN-012']],
  ['legacy-services', ['WIN-013', 'WIN-014', 'WIN-023', 'WIN-025']],
  ['logging', ['WIN-018', 'WIN-019', 'WIN-020', 'WIN-021']],
  ['hardening', ['WIN-017', 'WIN-022', 'WIN-024']],
  ['mail', ['SYS-007', 'SYS-008', 'SYS-009']],
  ['unwanted', ['SYS-010']],
  ['directory', ['SYS-011', 'SYS-012']],
  ['external', offWith('DNS-', 'TLS-', 'SSH-', 'WEB-')],
  ['mac-linux', offWith('MAC-', 'LIN-')],
];

const answers = ['ok', 'bad', 'unknown', 'fix', 'verify', 'source'] as const;

function Control({ slug, checks }: { slug: string; checks: string[] }) {
  const { t } = useI18n();
  // The same names as in the policy table, so the two can be read side by side.
  const inPolicy = checks.map((id) => `${t(`check.${id}`)} (${id})`).join(', ');
  return (
    <article tabIndex={-1} className="control-card" id={`control-${slug}`}>
      <h4><a className="control-anchor" href={`#control-${slug}`}>{t(`controls.${slug}.name`)}</a></h4>
      <p><Whole text={t(`controls.${slug}.what`)} /></p>
      <p><strong>{t('controls.why')}</strong> <Whole text={t(`controls.${slug}.why`)} /></p>
      <details>
        <summary>{t('controls.more')}<span className="visually-hidden">: {t(`controls.${slug}.name`)}</span></summary>
        <dl className="control-facts">
          {answers.map((answer) => (
            <div key={answer}>
              <dt>{t(`controls.label.${answer}`)}</dt>
              <dd><Whole text={t(`controls.${slug}.${answer}`)} /></dd>
            </div>
          ))}
          <div>
            <dt>{t('controls.label.ids')}</dt>
            <dd><Whole text={inPolicy} /></dd>
          </div>
        </dl>
      </details>
    </article>
  );
}

/** The 18 core controls by area: what each one checks, why it matters, and on demand what its answers mean. */
export function CoreControls() {
  const { t } = useI18n();
  return (
    <>
      {coreAreas.map((area) => (
        <div key={area} className="how-area" id={`controls-${area}`}>
          <h3>{t(`controls.area.${area}.name`)}</h3>
          <p className="muted">{t(`how.area.${area}`)}</p>
          {area === 'data' && <p className="how-note">{t('how.area.dataNote')}</p>}
          <div className="control-cards">
            {coreControls.filter((control) => control.area === area).map((control) => (
              <Control key={control.slug} slug={control.slug} checks={control.checks} />
            ))}
          </div>
        </div>
      ))}
    </>
  );
}

/** Every check outside the core, by topic, and where its answer comes from. */
export function ExtraChecks() {
  const { t } = useI18n();
  return (
    <section className="how-area" id="controls-extra" aria-labelledby="controls-extra-title">
      <h3 id="controls-extra-title">{t('controls.extra.title')}</h3>
      <p className="muted">{t('controls.extra.lead')}</p>
      <div className="table-wrap controls-extra">
        <table className="table">
          <thead>
            <tr>
              <th scope="col">{t('controls.extra.area')}</th>
              <th scope="col">{t('controls.extra.ids')}</th>
              <th scope="col">{t('controls.extra.when')}</th>
            </tr>
          </thead>
          <tbody>
            {extraChecks.map(([key, ids]) => (
              <tr key={key} id={`extra-${key}`} tabIndex={-1}>
                <th scope="row"><a className="control-anchor" href={`#extra-${key}`}>{t(`controls.extra.${key}.name`)}</a></th>
                <td className="wrap" data-label={t('controls.extra.ids')}>
                  {ids.map((id, index) => <Fragment key={id}>{index > 0 && ', '}<Whole text={t(`check.${id}`)} /> <span className="control-id">({id})</span></Fragment>)}
                </td>
                <td className="wrap" data-label={t('controls.extra.when')}><Whole text={t(`controls.extra.${key}.when`)} /></td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}
