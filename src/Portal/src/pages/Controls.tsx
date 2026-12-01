import { Fragment } from 'react';
import { Rich, Term } from '../components/Hint';
import { PageIntro } from '../components/PageIntro';
import { Section } from '../components/ui';
import { useI18n } from '../i18n/i18n';
import { coreAreas, coreControls, offByDefaultChecks } from '../lib/core-policy';

const offWith = (...prefixes: string[]) => offByDefaultChecks.filter((id) => prefixes.some((prefix) => id.startsWith(prefix)));

// What is off by default, and when to turn it on. Every check outside the core has its place here.
const extraChecks: [string, string[]][] = [
  ['m365-more', offWith('M365-')],
  ['pc-health', ['WIN-001', 'WIN-006', 'WIN-007', 'WIN-010']],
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
  // The same names as in the policy table, so the two pages can be read side by side.
  const inPolicy = checks.map((id) => `${t(`check.${id}`)} (${id})`).join(', ');
  return (
    <article className="control-card" id={`control-${slug}`}>
      <h3>{t(`controls.${slug}.name`)}</h3>
      <p>{t(`controls.${slug}.what`)}</p>
      <p><strong>{t('controls.why')}</strong> {t(`controls.${slug}.why`)}</p>
      <details>
        <summary>{t('controls.more')}<span className="visually-hidden">: {t(`controls.${slug}.name`)}</span></summary>
        <dl className="control-facts">
          {answers.map((answer) => (
            <div key={answer}>
              <dt>{t(`controls.label.${answer}`)}</dt>
              <dd>{t(`controls.${slug}.${answer}`)}</dd>
            </div>
          ))}
          <div>
            <dt>{t('controls.label.ids')}</dt>
            <dd>{inPolicy}</dd>
          </div>
        </dl>
      </details>
    </article>
  );
}

/** The 18 controls by area: what each one checks, why it matters and what its answers mean; and what is off by default. */
export function ControlsPage() {
  const { t } = useI18n();
  return (
    <>
      <div className="page-header">
        <div>
          <h1 tabIndex={-1}>{t('controls.title')}</h1>
          <p className="page-sub">{t('controls.lead')}</p>
        </div>
      </div>
      <PageIntro page="controls" title={t('intro.controls.title')} lines={[
        t('intro.controls.1'),
        t('intro.controls.2'),
        t('intro.controls.3'),
        <Rich text={t('intro.controls.4')} parts={{ informational: <Term word="informasjon" inline /> }} />,
      ]} />
      <div className="stack">
        {coreAreas.map((area) => (
          <Section key={area} title={t(`controls.area.${area}.name`)} id={`controls-${area}`}>
            <p className="help">{t(`controls.area.${area}.what`)}</p>
            <div className="control-cards">
              {coreControls.filter((control) => control.area === area).map((control) => (
                <Control key={control.slug} slug={control.slug} checks={control.checks} />
              ))}
            </div>
          </Section>
        ))}
        <Section title={t('controls.extra.title')} id="controls-extra">
          <p className="help">{t('controls.extra.lead')}</p>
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
                  <tr key={key}>
                    <th scope="row">{t(`controls.extra.${key}.name`)}</th>
                    <td className="wrap" data-label={t('controls.extra.ids')}>
                      {ids.map((id, index) => <Fragment key={id}>{index > 0 && ', '}{t(`check.${id}`)} <span className="control-id">({id})</span></Fragment>)}
                    </td>
                    <td className="wrap" data-label={t('controls.extra.when')}>{t(`controls.extra.${key}.when`)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Section>
      </div>
    </>
  );
}
