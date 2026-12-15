import { CustomerMark } from '../components/CustomerMark';
import { useStaff } from '../api/hooks';
import { PageHeading, Badge, ErrorMessage, Loading } from '../components/ui';
import { Whole } from '../components/Whole';
import { useI18n } from '../i18n/i18n';
import { formatDateTime } from '../lib/format';

export function StaffPage() {
  const { t, locale } = useI18n();
  const staff = useStaff();
  return (
    <>
      <PageHeading title={t('staff.title')} lead={t('staff.lead')} icon="staff" />
      {staff.isPending && <Loading />}
      <ErrorMessage error={staff.error} onRetry={() => void staff.refetch()} />
      {staff.data && (
        <div className="table-wrap record-table staff-table">
          <table className="table">
            <thead>
              <tr>
                <th scope="col">{t('staff.name')}</th>
                <th scope="col">{t('staff.roles')}</th>
                <th scope="col"><Whole text={t('staff.lastSignIn')} /></th>
                <th scope="col">{t('staff.status')}</th>
              </tr>
            </thead>
            <tbody>
              {staff.data.map((member) => (
                <tr key={member.entraUserId}>
                  <th scope="row">
                    <span className="person-name">
                      <CustomerMark name={member.displayName ?? member.entraUserId} />
                      {member.displayName ?? member.entraUserId}
                    </span>
                  </th>
                  <td data-label={t('staff.roles')}>{member.roles.map((role) => t(`role.${role}`)).join(', ')}</td>
                  <td data-label={t('staff.lastSignIn')}>{formatDateTime(member.lastSignInAt, locale)}</td>
                  <td data-label={t('staff.status')}>
                    <Badge tone={member.active ? 'good' : 'neutral'}>{t(member.active ? 'staff.active' : 'staff.inactive')}</Badge>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}
