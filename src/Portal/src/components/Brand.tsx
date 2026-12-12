import logoDarkUrl from '../assets/vardahei-logo-dark.png';
import logoUrl from '../assets/vardahei-logo.png';

/** The Vardahei logo in both themes; the dark file keeps the brand colours exact where a CSS filter would only approximate them. */
export function Logo() {
  return (
    <span className="brand-logo">
      <img className="logo-light" src={logoUrl} alt="Vardahei IT" width={131} height={30} />
      <img className="logo-dark" src={logoDarkUrl} alt="Vardahei IT" width={131} height={30} />
    </span>
  );
}

export function MountainMark() {
  return (
    <svg viewBox="0 0 36 26" width="38" height="28" aria-hidden="true">
      <path fill="var(--accent)" d="M0 25L15 1L19 10L10 25Z" />
      <path fill="currentColor" d="M13 25L20.5 13L28 25Z" />
      <path fill="var(--series-opened)" d="M20 3L36 25L31 25Z" />
    </svg>
  );
}
