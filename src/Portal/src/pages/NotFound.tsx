import { Link } from 'react-router';
import { Icon } from '../components/Icon';
import { useI18n } from '../i18n/i18n';

export function NotFoundPage() {
  const { t } = useI18n();
  return (
    <div className="card not-found">
      <span className="missing-code" aria-hidden="true">404</span>
      <h1>{t('error.notFound')}</h1>
      <Link className="button button-primary" to="/organizations">{t('error.back')}<Icon name="arrow" /></Link>
    </div>
  );
}
