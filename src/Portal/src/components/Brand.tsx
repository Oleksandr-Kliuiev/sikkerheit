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
