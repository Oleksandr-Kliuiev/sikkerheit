import type { ReactNode } from 'react';

/** Stroke icons drawn for the portal; colour follows the text (currentColor), size comes from the class. */
const paths = {
  settings: <><path d="M4 6h7m4 0h5M4 12h3m4 0h9M4 18h9m4 0h3" /><circle cx="13" cy="6" r="2" /><circle cx="9" cy="12" r="2" /><circle cx="15" cy="18" r="2" /></>,
  overview: <><rect x="3" y="3" width="7" height="7" rx="1.5" /><rect x="14" y="3" width="7" height="7" rx="1.5" /><rect x="3" y="14" width="7" height="7" rx="1.5" /><rect x="14" y="14" width="7" height="7" rx="1.5" /></>,
  sun: <><circle cx="12" cy="12" r="5" /><path d="M12 1v3m0 16v3M1 12h3m16 0h3M4 4l2 2m12 12 2 2M4 20l2-2M18 6l2-2" /></>,
  moon: <path d="M20.7 14.5A9 9 0 0 1 9.5 3.3 9 9 0 1 0 20.7 14.5Z" />,
  pulse: <path d="M2 12H7L10 4L14 20L17 12H22" />,
  pause: <path d="M8 5V19M16 5V19" />,
  play: <path d="M6 4 20 12 6 20Z" />,
  arrow: <path d="M4 12H20M14 6L20 12L14 18" />,
  queue: <><path d="M3.5 13.5h4.5l1.5 2.5h5l1.5-2.5h4.5" /><path d="M6 5h12l2.5 8.5V19a1 1 0 0 1-1 1h-15a1 1 0 0 1-1-1v-5.5z" /></>,
  customers: <><path d="M4.5 20.5V5a1 1 0 0 1 1-1h8a1 1 0 0 1 1 1v15.5" /><path d="M14.5 9.5h4a1 1 0 0 1 1 1v10" /><path d="M3 20.5h18" /><path d="M8 8h3M8 11.5h3M8 15h3" /></>,
  templates: <><path d="m12 3.5 8.5 4.5-8.5 4.5L3.5 8z" /><path d="m3.5 12.5 8.5 4.5 8.5-4.5" /><path d="m3.5 16.5 8.5 4.5 8.5-4.5" /></>,
  releases: <><rect x="3" y="4" width="18" height="12" rx="1.5" /><path d="M8.5 20h7M12 16v4" /></>,
  staff: <><circle cx="9" cy="8" r="3.5" /><path d="M2.5 20a6.5 6.5 0 0 1 13 0" /><path d="M16 4.6a3.5 3.5 0 0 1 0 6.8" /><path d="M18 14.3a6.5 6.5 0 0 1 3.5 5.7" /></>,
  critical: <><path d="M8.2 3h7.6L21 8.2v7.6L15.8 21H8.2L3 15.8V8.2z" /><path d="M12 7.5v5.5" /><path d="M12 16.6h.01" /></>,
  warning: <><path d="M10.3 4 2.6 17.5a2 2 0 0 0 1.7 3h15.4a2 2 0 0 0 1.7-3L13.7 4a2 2 0 0 0-3.4 0z" /><path d="M12 9.5v4" /><path d="M12 17h.01" /></>,
  ok: <><circle cx="12" cy="12" r="9" /><path d="m8 12.4 2.8 2.8 5.2-5.4" /></>,
  unknown: <><circle cx="12" cy="12" r="9" strokeDasharray="3.2 2.6" /><path d="M9.6 9.4a2.5 2.5 0 0 1 4.8 1c0 1.7-2.4 2.1-2.4 3.6" /><path d="M12 17h.01" /></>,
  info: <><circle cx="12" cy="12" r="9" /><path d="M12 11v5.5" /><path d="M12 7.6h.01" /></>,
  shield: <><path d="M12 3.5 5 6v5.5c0 4.3 2.9 7.4 7 9 4.1-1.6 7-4.7 7-9V6z" /><path d="m9 12 2.2 2.2L15.2 10" /></>,
  help: <><circle cx="12" cy="12" r="9" /><path d="M9.6 9.4a2.5 2.5 0 0 1 4.8 1c0 1.7-2.4 2.1-2.4 3.6" /><path d="M12 17h.01" /></>,
  refresh: <><path d="M19.5 11A7.5 7.5 0 0 0 6.2 7.2L4.5 9" /><path d="M4.5 4.5V9H9" /><path d="M4.5 13a7.5 7.5 0 0 0 13.3 3.8l1.7-1.8" /><path d="M19.5 19.5V15H15" /></>,
  check: <path d="M5 12.5 9.5 17 19 7" />,
  close: <path d="M6 6l12 12M18 6 6 18" />,
  chevron: <path d="m9 6 6 6-6 6" />,
  clock: <><circle cx="12" cy="12" r="9" /><path d="M12 7v5l3.2 2" /></>,
  history: <><path d="M4.6 9A8 8 0 1 1 4 12" /><path d="M4.5 4.5V9H9" /><path d="M12 7.5V12l3 2" /></>,
  plug: <><path d="M9 3.5v4.5M15 3.5v4.5" /><path d="M6.5 8h11v3a5.5 5.5 0 0 1-11 0z" /><path d="M12 16.5v4" /></>,
  menu: <path d="M4 7h16M4 12h16M4 17h16" />,
  logout: <><path d="M14 4h4.5a1 1 0 0 1 1 1v14a1 1 0 0 1-1 1H14" /><path d="M9.5 16.5 5 12l4.5-4.5" /><path d="M5 12h10" /></>,
  cairn: <><ellipse cx="12" cy="19" rx="8" ry="2.6" /><ellipse cx="12" cy="13.7" rx="5.8" ry="2.3" /><ellipse cx="12" cy="8.9" rx="3.9" ry="2" /><ellipse cx="12" cy="5" rx="2.1" ry="1.4" /></>,
  user: <><circle cx="12" cy="8" r="4" /><path d="M4.5 20.5a7.5 7.5 0 0 1 15 0" /></>,
  search: <><circle cx="10.5" cy="10.5" r="6.5" /><path d="m20 20-4.9-4.9" /></>,
  report: <><path d="M6.5 3.5h7.5l4 4v13h-11.5z" /><path d="M14 3.5V7.5h4" /><path d="M9.5 12.5h5M9.5 16h5" /></>,
  download: <><path d="M12 4v11" /><path d="m7.5 10.5 4.5 4.5 4.5-4.5" /><path d="M5 19.5h14" /></>,
  cloud: <path d="M7 18.5a4.5 4.5 0 0 1-.6-8.96A6 6 0 0 1 17.9 8.6 4.5 4.5 0 0 1 17 18.5z" />,
  laptop: <><rect x="4.5" y="5" width="15" height="10" rx="1" /><path d="M2.5 19h19" /></>,
  copy: <><rect x="9" y="9" width="11.5" height="11.5" rx="1.5" /><path d="M5.5 15H5a1.5 1.5 0 0 1-1.5-1.5V5A1.5 1.5 0 0 1 5 3.5h8.5A1.5 1.5 0 0 1 15 5v.5" /></>,
  lock: <><rect x="5" y="10.5" width="14" height="10" rx="1.5" /><path d="M8 10.5V7.5a4 4 0 0 1 8 0v3" /></>,
  arrowUp: <><path d="M12 19.5v-15" /><path d="m6 10.5 6-6 6 6" /></>,
  arrowDown: <><path d="M12 4.5v15" /><path d="m6 13.5 6 6 6-6" /></>,
  reportTemplates: <><path d="M9 7.5v-3a1 1 0 0 1 1-1h6.5l3 3V16a1 1 0 0 1-1 1H16" /><path d="M5.5 7.5H12l3 3v9a1 1 0 0 1-1 1H5.5a1 1 0 0 1-1-1v-11a1 1 0 0 1 1-1z" /><path d="M8 14h4M8 17h4" /></>,
  external: <><path d="M14.5 3.5h6v6" /><path d="M20.5 3.5 11 13" /><path d="M18.5 14v5a1.5 1.5 0 0 1-1.5 1.5H5A1.5 1.5 0 0 1 3.5 19V7A1.5 1.5 0 0 1 5 5.5h5" /></>,
} satisfies Record<string, ReactNode>;

export type IconName = keyof typeof paths;

export function Icon({ name, className }: { name: IconName; className?: string }) {
  return (
    <svg className={`icon${className ? ` ${className}` : ''}`} viewBox="0 0 24 24" aria-hidden="true" focusable="false">
      {paths[name]}
    </svg>
  );
}

export function severityIcon(severity: string): IconName {
  return severity === 'critical' ? 'critical' : 'warning';
}
