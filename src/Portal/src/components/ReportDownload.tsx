import { useId, useRef } from 'react';
import { useI18n } from '../i18n/i18n';
import { Icon } from './Icon';
import { useToast } from './Toasts';
import { printReport } from '../lib/report-print';

const MENU_WIDTH = 320;
const MENU_HEIGHT = 250;
const GAP = 8;

/**
 * The download button of a ready report: a popover (top layer, so a table never clips it) with the HTML report and the CSV
 * table of open findings. Placed under the button, or above it when the screen has no room below.
 */
export function ReportDownload({ href, variant = 'primary' }: { href: string; variant?: 'primary' | 'secondary' }) {
  const { t } = useI18n();
  const toast = useToast();
  const menuId = useId();
  const menu = useRef<HTMLDivElement>(null);
  const formats = [
    { format: 'html', label: t('reports.formatHtml'), hint: t('reports.formatHtmlHint') },
    { format: 'csv', label: t('reports.formatCsv'), hint: t('reports.formatCsvHint') },
  ];
  function position(button: HTMLElement) {
    const box = button.getBoundingClientRect();
    const width = Math.min(MENU_WIDTH, window.innerWidth - 2 * GAP * 2);
    const below = window.innerHeight - box.bottom >= MENU_HEIGHT + GAP * 2;
    // CSSOM custom properties, like the chart tooltip: no CSP-blocked style attribute in the rendered HTML.
    menu.current?.style.setProperty('--download-width', `${width}px`);
    menu.current?.style.setProperty('--download-left', `${Math.max(GAP * 2, Math.min(box.right - width, window.innerWidth - width - GAP * 2))}px`);
    menu.current?.style.setProperty('--download-top', `${below ? box.bottom + GAP : Math.max(GAP, box.top - MENU_HEIGHT - GAP)}px`);
  }
  return (
    <>
      <button type="button" className={`button button-${variant}`} popoverTarget={menuId} onClick={(event) => position(event.currentTarget)}>
        <Icon name="download" />{t('reports.download')}<Icon name="chevron" className="download-caret" />
      </button>
      <div ref={menu} id={menuId} popover="auto" className="download-list" role="group" aria-label={t('reports.formatLabel')}>
        {formats.map(({ format, label, hint }) => (
          <a key={format} className="download-option" href={`${href}?format=${format}`} download
            onClick={() => document.getElementById(menuId)?.hidePopover?.()}>
            <span className="download-option-label">{label}</span>
            <span className="download-option-hint">{hint}</span>
          </a>
        ))}
        <button type="button" className="download-option"
          onClick={() => {
            document.getElementById(menuId)?.hidePopover?.();
            printReport(href).catch(() => toast({ tone: 'warn', text: t('reports.printFailed') }));
          }}>
          <span className="download-option-label">{t('reports.formatPdf')}</span>
          <span className="download-option-hint">{t('reports.formatPdfHint')}</span>
        </button>
      </div>
    </>
  );
}
