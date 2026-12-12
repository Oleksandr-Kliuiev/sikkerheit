import type { ReactNode } from 'react';
import { useI18n } from '../i18n/i18n';
import { Logo, MountainMark } from './Brand';
import { LanguageSelect } from './LanguageSelect';

// A static contour on public pages. It never represents customers or loads monitoring data.
const contours = Array.from({ length: 34 }, (_, index) => {
  const offset = index * 3.4;
  return `M-8 ${105 + offset} C90 ${45 + offset} 105 ${187 - offset / 4} 205 ${90 + offset / 2}
    S316 ${60 + offset} 380 ${63 + offset / 2} S465 ${15 + offset} 510 ${20 + offset}`;
});

export function AccessShell({ children }: { children: ReactNode }) {
  const { t } = useI18n();
  return (
    <main className="signin">
      <div className="signin-card">
        <div className="access-cover">
          <svg aria-hidden="true" viewBox="0 0 500 154" preserveAspectRatio="none">
            {contours.map((path) => <path key={path} d={path} />)}
          </svg>
          <span><MountainMark />{t('app.name')}</span>
        </div>
        <div className="access-body">{children}</div>
        <div className="signin-top">
          <Logo />
          <LanguageSelect />
        </div>
      </div>
    </main>
  );
}
