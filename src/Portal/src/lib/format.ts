/** A date keeps its time and its year beside it: no line ends with «14.12.2026,» and no line begins with «2026».
 *  A range keeps its second day: after a dash a browser may break a line even before a no-break space, so a word joiner holds it. */
export function unbroken(text: string): string {
  return text.replace(/ /g, '\u00a0').replace(/–/g, '–\u2060');
}

/** Between two facts of one line. The dot stays with the words before it: a line may end with it, none begins with it. */
export const dot = '\u00a0· ';

/** Between the two ends of a period, and between a value and what became of it: the second one may go to the next line. */
export const dash = '\u00a0– ';
export const arrow = '\u00a0→ ';

/** The same for a text that was joined with ordinary spaces: no line of it begins with a dot, a dash or an arrow. */
export function dotted(text: string): string {
  return text.replace(/ ([·–—→›]) /g, '\u00a0$1 ');
}

/** A text as it is set on the page: the marks stay with the words before them, a unit with its number, «14. oktober 2025» whole. */
export function typeset(text: string): string {
  return dotted(text)
    .replace(/([\d}]) (?=(?:%|[KMGT]i?B|min|[sh])(?![\p{L}\d]))/gu, '$1\u00a0')
    .replace(/([≥≤]) (?=[\d{])/g, '$1\u00a0')
    .replace(/(\S) (?=[≥≤]|v[\d{])/g, '$1\u00a0')
    .replace(/(\d{1,2}\.?) (\p{L}{3,}) (?=(?:19|20)\d{2}(?!\d))/gu, '$1\u00a0$2\u00a0');
}

/** A text that leaves the portal, pasted into Atera, carries ordinary spaces and no hidden marks. */
export function plainSpaces(text: string): string {
  return text.replace(/\u00a0/g, ' ').replace(/\u2060/g, '');
}

/** A measured value with its unit: «0,4 %», «64 MiB». The unit stays beside its number. */
export function formatMeasure(value: number, unit: string, locale: string): string {
  return unit === '%'
    ? new Intl.NumberFormat(locale, { style: 'percent', maximumFractionDigits: 1 }).format(value / 100)
    : `${new Intl.NumberFormat(locale, { maximumFractionDigits: 1 }).format(value)}\u00a0${unit}`;
}

/** Dates in the browser's time zone in the locale of the portal language. */
export function formatDateTime(value: string | null | undefined, locale: string): string {
  if (!value) {
    return '—';
  }
  return unbroken(new Intl.DateTimeFormat(locale, { dateStyle: 'short', timeStyle: 'short' }).format(new Date(value)));
}

/** The time of day of a moment, in the browser's time zone. */
export function formatTime(value: number, locale: string): string {
  return new Intl.DateTimeFormat(locale, { timeStyle: 'short' }).format(new Date(value));
}

export function formatDate(value: string | null | undefined, locale: string): string {
  if (!value) {
    return '—';
  }
  return unbroken(new Intl.DateTimeFormat(locale, { dateStyle: 'medium' }).format(new Date(value)));
}

/** Coverage and compliance as a percentage with one decimal; null is «no data» (05 «Отчёт и покрытие»). */
export function formatPercent(value: number | null | undefined, locale: string, noData: string): string {
  if (value === null || value === undefined) {
    return noData;
  }
  return new Intl.NumberFormat(locale, { style: 'percent', minimumFractionDigits: 1, maximumFractionDigits: 1 }).format(value);
}

/** ISO week of a date (Monday-based) as {year, week}. */
export function isoWeek(date: Date): { year: number; week: number } {
  const day = new Date(Date.UTC(date.getFullYear(), date.getMonth(), date.getDate()));
  const weekday = day.getUTCDay() || 7;
  day.setUTCDate(day.getUTCDate() + 4 - weekday);
  const yearStart = new Date(Date.UTC(day.getUTCFullYear(), 0, 1));
  const week = Math.ceil(((day.getTime() - yearStart.getTime()) / 86_400_000 + 1) / 7);
  return { year: day.getUTCFullYear(), week };
}

/** Value for <input type="datetime-local"> from an ISO time, and back to ISO with the browser offset. */
export function toLocalInput(value: string | null | undefined): string {
  if (!value) {
    return '';
  }
  const date = new Date(value);
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`;
}

export function fromLocalInput(value: string): string | null {
  return value ? new Date(value).toISOString() : null;
}

/** A value that stands alone starts with a capital: Norwegian months and weekdays are lower case only inside a sentence. */
export function capital(text: string, locale: string): string {
  return text.charAt(0).toLocaleUpperCase(locale) + text.slice(1);
}
