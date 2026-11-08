import { useEffect } from 'react';
import { useLocation } from 'react-router';
import { glossaryWords } from '../components/Hint';
import { Section } from '../components/ui';
import { useI18n } from '../i18n/i18n';

const steps = [1, 2, 3, 4, 5, 6];
const questions = [1, 2, 3, 4, 5, 6, 7, 8];

/** How the service works, common questions and the glossary that every dotted word in the portal opens. */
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
  return (
    <>
      <div className="page-header">
        <div>
          <h1 tabIndex={-1}>{t('help.title')}</h1>
          <p className="page-sub">{t('help.lead')}</p>
        </div>
      </div>
      <div className="stack">
        <Section title={t('help.howTitle')} id="help-how">
          <ol className="help-steps">
            {steps.map((n) => (
              <li key={n} className="help-step">
                <span className="help-step-n" aria-hidden="true">{n}</span>
                <span><strong>{t(`help.step${n}.title`)}.</strong> {t(`help.step${n}.text`)}</span>
              </li>
            ))}
          </ol>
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
