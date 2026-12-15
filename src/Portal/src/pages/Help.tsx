import { coreControls } from '../lib/core-policy';
import { useEffect, useState } from 'react';
import { useLocation } from 'react-router';
import { CoreControls, ExtraChecks, extraChecks } from '../components/ControlCatalog';
import { glossaryWords } from '../components/Hint';
import { PageHeading, Section } from '../components/ui';
import { Whole } from '../components/Whole';
import { useI18n } from '../i18n/i18n';
import { STANDARD_M365_HOUR, STANDARD_SCAN_HOURS } from '../lib/check-sources';
import { dot } from '../lib/format';

// «Hva betyr Ukjent?» was the second question; «Hva svarene betyr» and the glossary answer it now.
const questions = [1, 3, 4, 5, 6, 7, 8];
const sources = ['agent', 'm365', 'atera', 'open'] as const;
const answers = [
  { key: 'ok', tone: 'good', mark: '✓' }, { key: 'warning', tone: 'warn', mark: '▲' }, { key: 'critical', tone: 'bad', mark: '■' },
  { key: 'unknown', tone: 'unknown', mark: '?' }, { key: 'na', tone: 'neutral', mark: '–' },
] as const;

/**
 * «Slik fungerer Sikkerheit» (owner request 2026-12-01: a person who opens the portal for the first time understands what is
 * checked, how, how often and what the answers mean), then the common questions and the glossary every dotted word opens.
 * The 18 controls and the additional checks are explained here only (owner 2026-12-02: one page, «Kontrollene» merged in).
 */
export function HelpPage() {
  const { t, locale } = useI18n();
  const { hash, search } = useLocation();
  const [typed, setTyped] = useState<{ search: string; text: string }>();
  const query = typed?.search === search ? typed.text : new URLSearchParams(search).get('check') ?? '';
  // «Se i ordlisten» from a dotted word lands on that word; the old «Kontrollene» address lands on «Hva vi sjekker».
  useEffect(() => {
    const code = new URLSearchParams(search).get('check');
    const core = code && coreControls.find(item => item.checks.some(id => id === code));
    const extra = code && extraChecks.find(([, ids]) => ids.includes(code));
    const target = hash.slice(1) || (core ? 'control-' + core.slug : extra ? 'extra-' + extra[0] : '');
    if (!target) return;
    const entry = document.getElementById(target);
    if (!entry) return;
    entry.scrollIntoView?.({ block: hash.startsWith('#ord-') ? 'center' : 'start' });
    if (entry.matches('article.control-card')) entry.querySelector('details')?.setAttribute('open', '');
    if (entry.hasAttribute('tabindex')) entry.focus({ preventScroll: true });
  }, [hash, search]);
  const words = [...glossaryWords].sort((a, b) => t(`glossary.${a}.title`).localeCompare(t(`glossary.${b}.title`), locale));
  const term = query.trim().toLocaleLowerCase();
  const hits = term ? [
    ...coreControls.map(({ slug, checks }) => ({ id: 'control-' + slug, name: t(`controls.${slug}.name`), checks })),
    ...extraChecks.map(([key, checks]) => ({ id: 'extra-' + key, name: t(`controls.extra.${key}.name`), checks })),
    ...words.map(word => ({ id: 'ord-' + word, name: t(`glossary.${word}.title`), checks: [] })),
  ].filter(item => [item.name, ...item.checks.map(id => `${id} ${t(`check.${id}`)}`)]
    .some(text => text.toLocaleLowerCase().includes(term))) : [];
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
      <PageHeading title={t('how.title')} lead={t('how.lead')} icon="help" />
      <label className="help-search">{t('ux.searchHelp')}
        <input type="search" value={query} onChange={event => setTyped({ search, text: event.target.value })} />
      </label>
      {term && <div className="jump-links">
        {!hits.length && <p role="status">{t('ux.none')}</p>}
        {hits.map(hit => <a href={`#${hit.id}`} key={hit.id}>{hit.name}
          {hit.checks.length > 0 && `${dot}${hit.checks.join(', ')}`}</a>)}
      </div>}
      <nav className="how-nav" aria-label={t('how.nav')}>
        <a href="#how-what">{t('how.what.title').replace(/^\d\. /, '')}</a>
        <a href="#how-sources">{t('how.sources.title').replace(/^\d\. /, '')}</a>
        <a href="#how-often">{t('how.often.title').replace(/^\d\. /, '')}</a>
        <a href="#how-answers">{t('how.answers.title').replace(/^\d\. /, '')}</a>
        <a href="#help-faq">{t('help.faqTitle')}</a>
        <a href="#help-words">{t('help.wordsTitle')}</a>
      </nav>
      <div className="stack">
        <Section icon="shield" title={t('how.what.title')} id="how-what">
          <p className="help">{t('how.what.lead')}</p>
          <CoreControls />
          <ExtraChecks />
        </Section>
        <Section icon="plug" title={t('how.sources.title')} id="how-sources">
          <p className="help">{t('how.sources.lead')}</p>
          <div className="how-grid">
            {sources.map((source) => (
              <article key={source} className="how-card">
                <h3>{t(`how.source.${source}.name`)}</h3>
                <p><Whole text={t(`how.source.${source}.text`)} /></p>
              </article>
            ))}
          </div>
        </Section>
        <Section icon="clock" title={t('how.often.title')} id="how-often">
          <dl className="how-often" aria-label={t('how.often.title')}>
            {often.map(([what, when]) => <div key={what}><dt>{what}</dt><dd><Whole text={when} /></dd></div>)}
          </dl>
          <p className="help">{t('how.often.note')}</p>
        </Section>
        <Section icon="info" title={t('how.answers.title')} id="how-answers">
          <div className="how-answers">
            {answers.map((answer) => (
              <div key={answer.key} className={`how-answer how-answer-${answer.tone}`}>
                <strong><span aria-hidden="true">{answer.mark} </span>{t(`how.answer.${answer.key}.name`)}</strong>
                <span><Whole text={t(`how.answer.${answer.key}.text`)} /></span>
              </div>
            ))}
          </div>
        </Section>
        <Section icon="help" title={t('help.faqTitle')} id="help-faq">
          <div className="help-faq">
            {questions.map((n) => (
              <details key={n}>
                <summary>{t(`help.faq${n}.q`)}</summary>
                <p><Whole text={t(`help.faq${n}.a`, { hours: STANDARD_SCAN_HOURS })} /></p>
              </details>
            ))}
          </div>
        </Section>
        <Section icon="reportTemplates" title={t('help.wordsTitle')} id="help-words">
          <p className="help">{t('help.wordsLead')}</p>
          <dl className="glossary">
            {words.map((word) => (
              <div key={word} id={`ord-${word}`} tabIndex={-1} className="glossary-entry">
                <dt>{t(`glossary.${word}.title`)}</dt>
                <dd>
                  <Whole text={t(`glossary.${word}.text`)} />
                  <span className="glossary-example"><span>{t('glossary.example')}</span> <Whole text={t(`glossary.${word}.example`)} /></span>
                </dd>
              </div>
            ))}
          </dl>
        </Section>
      </div>
    </>
  );
}
