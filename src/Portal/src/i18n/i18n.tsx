import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { setApiLanguage } from '../api/client';
import { typeset } from '../lib/format';

export type Language = 'nb' | 'nn' | 'en';

export const languages: readonly Language[] = ['nb', 'nn', 'en'];

/** Portal strings live in external resources per language (02 «Компоненты»); bokmål is the default. */
export const dictionaries: Record<Language, Record<string, string>> = { nb: {}, nn: {}, en: {} };
const loaders = { nb: () => import('./nb.json'), nn: () => import('./nn.json'), en: () => import('./en.json') };
async function load(language: Language) {
  const texts = (await loaders[language]()).default;
  dictionaries[language] = Object.fromEntries(Object.entries(texts).map(([key, text]) => [key, typeset(text)]));
}

const storageKey = 'sikkerheit.language';
const locales: Record<Language, string> = { nb: 'nb-NO', nn: 'nn-NO', en: 'en-GB' };

/**
 * The tag for dates, numbers and lists. Chrome has no Nynorsk data and would answer in the language of the computer, so there
 * Nynorsk uses Bokmål, the closest it has.
 */
export function localeOf(language: Language): string {
  return language === 'nn' && Intl.DateTimeFormat.supportedLocalesOf([locales.nn]).length === 0 ? locales.nb : locales[language];
}

function stored(): Language {
  try {
    const value = window.localStorage.getItem(storageKey);
    if (value === 'nb' || value === 'nn' || value === 'en') {
      return value;
    }
  } catch {
    // Storage may be blocked; the default language is used.
  }
  return 'nb';
}

// Load before the first render. The development environment also validates parity across all languages.
const first = stored();
await Promise.all((import.meta.env.DEV ? languages : [first]).map(load));
export const messageKeys = Object.keys(dictionaries[first]);

export function translate(language: Language, key: string, values?: Record<string, string | number>): string {
  const text = dictionaries[language][key] ?? dictionaries.nb[key] ?? key;
  if (!values) return text;
  return text.replace(/(: )?\{(\w+)\}/g, (match, label: string | undefined, name: string) => {
    if (!(name in values)) return match;
    const value = String(values[name]);
    // A count stays with its label: no line ends with «Atera:» while the next one begins with «2».
    return (label && /^\d+$/.test(value) ? ':\u00a0' : label ?? '') + value;
  });
}

interface I18n {
  language: Language;
  locale: string;
  setLanguage: (language: Language) => void;
  t: (key: string, values?: Record<string, string | number>) => string;
}

const I18nContext = createContext<I18n | null>(null);

export function I18nProvider({ children, initial }: { children: ReactNode; initial?: Language }) {
  const [language, setLanguageState] = useState<Language>(() => initial ?? stored());
  setApiLanguage(language);
  useEffect(() => {
    document.documentElement.lang = language;
  }, [language]);
  const desired = useRef(language);
  const [failed, setFailed] = useState<Language | null>(null);
  const setLanguage = useCallback(async (next: Language) => {
    desired.current = next;
    setFailed(null);
    try {
      if (Object.keys(dictionaries[next]).length === 0) await load(next);
    } catch {
      if (desired.current === next) setFailed(next);
      return;
    }
    if (desired.current !== next) return;
    setLanguageState(next);
    try {
      window.localStorage.setItem(storageKey, next);
    } catch {
      // The choice then lasts for this page only.
    }
  }, []);
  const value = useMemo<I18n>(
    () => ({
      language,
      locale: localeOf(language),
      setLanguage,
      t: (key, values) => translate(language, key, values),
    }),
    [language, setLanguage],
  );
  return <I18nContext.Provider value={value}>
    {failed && <button type="button" onClick={() => void setLanguage(failed)}>{translate(language, 'common.retry')} ({failed})</button>}
    {children}</I18nContext.Provider>;
}

export function useI18n(): I18n {
  const context = useContext(I18nContext);
  if (!context) {
    throw new Error('useI18n outside I18nProvider');
  }
  return context;
}
