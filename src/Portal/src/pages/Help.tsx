import { useEffect } from 'react';
import { Link, useLocation } from 'react-router';
import { glossaryWords } from '../components/Hint';
import { Section } from '../components/ui';
import { useI18n } from '../i18n/i18n';
import { STANDARD_M365_HOUR, STANDARD_SCAN_HOURS } from '../lib/check-sources';
import { coreAreas, coreControls } from '../lib/core-policy';

const questions = [1, 2, 3, 4, 5, 6, 7, 8];
const sources = ['agent', 'm365', 'atera', 'open'] as const;
const answers = [
  { key: 'ok', tone: 'good', mark: '✓' }, { key: 'warning', tone: 'warn', mark: '▲' }, { key: 'critical', tone: 'bad', mark: '■' },
  { key: 'unknown', tone: 'unknown', mark: '?' }, { key: 'na', tone: 'neutral', mark: '–' },
] as const;

/**
 * «Slik fungerer Sikkerheit» (owner request 2026-12-01: a person who opens the portal for the first time understands what is
 * checked, how, how often and what the answers mean), then the common questions and the glossary every dotted word opens.
 */
export function HelpPage() {
  const { t, locale } = useI18n();
  const { hash } = useLocation();
  // «Se i ordlisten» from a dotted word lands on that word.
  useEffect(() => {
    if (!hash.startsWith('#ord-')) return;
    const entry = document.getElementById(decodeURIComponent(hash.slice(1)));
    if (!entry) return;
    entry.scrollIntoView?.({ block: 'center' });
    entry.focus({ preventScroll: true });
  }, [hash]);
  const words = [...glossaryWords].sort((a, b) => t(`glossary.${a}.title`).localeCompare(t(`glossary.${b}.title`), locale));
  const often: [string, string][] = [
    [t('how.often.pcs'), t('how.often.pcsWhen', { hours: STANDARD_SCAN_HOURS })],
    ['Microsoft 365', t('how.often.m365When', { hour: String(STANDARD_M365_HOUR).padStart(2, '0') })],
    [t('how.often.atera'), t('how.often.ateraWhen')],
    [t('how.often.domains'), t('how.often.domainsWhen')],
    [t('how.often.windows'), t('how.often.windowsWhen')],
    [t('how.often.weekly'), t('how.often.weeklyWhen')],
    [t('how.often.monthly'), t('how.often.monthlyWhen')],
  ];
  return (
    <>
      <div className="page-header">
        <div>
          <h1 tabIndex={-1}>{t('how.title')}</h1>
          <p className="page-sub">{t('how.lead')}</p>
        </div>
      </div>
      <nav className="how-nav" aria-label={t('how.nav')}>
        <a href="#how-what">{t('how.what.title').replace(/^\d\. /, '')}</a>
        <a href="#how-sources">{t('how.sources.title').replace(/^\d\. /, '')}</a>
        <a href="#how-often">{t('how.often.title').replace(/^\d\. /, '')}</a>
        <a href="#how-answers">{t('how.answers.title').replace(/^\d\. /, '')}</a>
      </nav>
      <div className="stack">
        <Section title={t('how.what.title')} id="how-what">
          <p className="help">{t('how.what.lead')}</p>
          <div className="how-grid">
            {coreAreas.map((area) => (
              <article key={area} className="how-card">
                <h3>{t(`controls.area.${area}.name`)}</h3>
                <p className="muted">{t(`how.area.${area}`)}</p>
                <ul>
                  {coreControls.filter((control) => control.area === area).map((control) => <li key={control.slug}>{t(`controls.${control.slug}.name`)}</li>)}
                </ul>
                {area === 'data' && <p className="how-note">{t('how.area.dataNote')}</p>}
              </article>
            ))}
          </div>
          <p>{t('how.what.more')} <Link className="inline-link" to="/controls">{t('how.what.all')}</Link></p>
        </Section>
        <Section title={t('how.sources.title')} id="how-sources">
          <p className="help">{t('how.sources.lead')}</p>
          <div className="how-grid">
            {sources.map((source) => (
              <article key={source} className="how-card">
                <h3>{t(`how.source.${source}.name`)}</h3>
                <p>{t(`how.source.${source}.text`)}</p>
              </article>
            ))}
          </div>
        </Section>
        <Section title={t('how.often.title')} id="how-often">
          <dl className="how-often" aria-label={t('how.often.title')}>
            {often.map(([what, when]) => <div key={what}><dt>{what}</dt><dd>{when}</dd></div>)}
          </dl>
          <p className="help">{t('how.often.note')}</p>
        </Section>
        <Section title={t('how.answers.title')} id="how-answers">
          <div className="how-answers">
            {answers.map((answer) => (
              <div key={answer.key} className={`how-answer how-answer-${answer.tone}`}>
                <strong><span aria-hidden="true">{answer.mark} </span>{t(`how.answer.${answer.key}.name`)}</strong>
                <span>{t(`how.answer.${answer.key}.text`)}</span>
              </div>
            ))}
          </div>
        </Section>
        <Section title={t('help.faqTitle')} id="help-faq">
          <div className="help-faq">
            {questions.map((n) => (
              <details key={n}>
                <summary>{t(`help.faq${n}.q`)}</summary>
                <p>{t(`help.faq${n}.a`)}</p>
              </details>
            ))}
          </div>
        </Section>
        <Section title={t('help.wordsTitle')} id="help-words">
          <p className="help">{t('help.wordsLead')}</p>
          <dl className="glossary">
            {words.map((word) => (
              <div key={word} id={`ord-${word}`} tabIndex={-1} className="glossary-entry">
                <dt>{t(`glossary.${word}.title`)}</dt>
                <dd>
                  {t(`glossary.${word}.text`)}
                  <span className="glossary-example"><span>{t('glossary.example')}</span> {t(`glossary.${word}.example`)}</span>
                </dd>
              </div>
            ))}
          </dl>
        </Section>
      </div>
    </>
  );
}
