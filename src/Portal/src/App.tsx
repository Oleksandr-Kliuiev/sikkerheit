import { useQueryClient } from '@tanstack/react-query';
import { lazy } from 'react';
import { Navigate, Route, Routes, useLocation } from 'react-router';
import { ApiError } from './api/client';
import { useMe } from './api/hooks';
import { Layout } from './components/Layout';
import { ErrorMessage, Loading } from './components/ui';
import { AuthProvider } from './lib/auth';
import { FindingsQueuePage } from './pages/FindingsQueue';
import { NotFoundPage } from './pages/NotFound';
import { OrganizationsPage } from './pages/Organizations';
import { ConsentCompletePage } from './pages/ConsentComplete';
import { FindingsTab } from './pages/organization/FindingsTab';
import { OrganizationLayout } from './pages/organization/OrganizationLayout';
import { OverviewTab } from './pages/organization/Overview';
import { SignInPage } from './pages/SignIn';
import { DashboardPage } from './pages/Dashboard';

// Pages of the daily work load with the portal; settings, policy and admin pages load on their first visit.
const AssessmentsTab = lazy(() => import('./pages/organization/AssessmentsTab').then((module) => ({ default: module.AssessmentsTab })));
const RevisionsTab = lazy(() => import('./pages/organization/RevisionsTab').then((module) => ({ default: module.RevisionsTab })));
const RevisionEditor = lazy(() => import('./pages/organization/RevisionEditor').then((module) => ({ default: module.RevisionEditor })));
const DirectoryTab = lazy(() => import('./pages/organization/DirectoryTab').then((module) => ({ default: module.DirectoryTab })));
const BackupsTab = lazy(() => import('./pages/organization/BackupsTab').then((module) => ({ default: module.BackupsTab })));
const DevicesTab = lazy(() => import('./pages/organization/DevicesTab').then((module) => ({ default: module.DevicesTab })));
const PolicyTab = lazy(() => import('./pages/organization/PolicyTab').then((module) => ({ default: module.PolicyTab })));
const ReportsTab = lazy(() => import('./pages/organization/ReportsTab').then((module) => ({ default: module.ReportsTab })));
const ReportBuilderPage = lazy(() => import('./pages/organization/ReportBuilder').then((module) => ({ default: module.ReportBuilderPage })));
const SettingsTab = lazy(() => import('./pages/organization/SettingsTab').then((module) => ({ default: module.SettingsTab })));
const CollectionQualityTab = lazy(() => import('./pages/organization/CollectionQualityTab')
  .then((module) => ({ default: module.CollectionQualityTab })));
const StaffPage = lazy(() => import('./pages/Staff').then((module) => ({ default: module.StaffPage })));
const PolicyTemplateLibrary = lazy(() => import('./pages/policy-templates/PolicyTemplateLibrary')
  .then((module) => ({ default: module.PolicyTemplateLibrary })));
const ReportTemplateLibrary = lazy(() => import('./pages/report-templates/ReportTemplateLibrary')
  .then((module) => ({ default: module.ReportTemplateLibrary })));
const WindowsReleasesPage = lazy(() => import('./pages/WindowsReleases').then((module) => ({ default: module.WindowsReleasesPage })));
const WeeklyReportsPage = lazy(() => import('./pages/WeeklyReports').then((module) => ({ default: module.WeeklyReportsPage })));
const PasswordAuditTab = lazy(() => import('./pages/organization/PasswordAuditTab').then((module) => ({ default: module.PasswordAuditTab })));
const ExternalChecksTab = lazy(() => import('./pages/organization/ExternalChecksTab').then((module) => ({ default: module.ExternalChecksTab })));
const HelpPage = lazy(() => import('./pages/Help').then((module) => ({ default: module.HelpPage })));
const SinceLastPage = lazy(() => import('./pages/SinceLast').then((module) => ({ default: module.SinceLastPage })));
const ControlsPage = lazy(() => import('./pages/Controls').then((module) => ({ default: module.ControlsPage })));

/** The consent return page is public; everything else needs a staff session. */
export function Root() {
  const location = useLocation();
  return location.pathname === '/consent-complete' ? <ConsentCompletePage /> : <App />;
}

export function App() {
  const me = useMe();
  const client = useQueryClient();
  if (me.isPending) {
    return (
      <main className="content">
        <Loading />
      </main>
    );
  }
  if (me.error instanceof ApiError && me.error.status === 401) {
    return <SignInPage onSignedIn={() => void client.invalidateQueries({ queryKey: ['me'] })} />;
  }
  if (!me.data) {
    return (
      <main className="content">
        <ErrorMessage error={me.error} onRetry={() => void me.refetch()} />
      </main>
    );
  }
  return (
    <AuthProvider staff={me.data}>
      <Routes>
        <Route element={<Layout />}>
          <Route index element={<Navigate to="/overview" replace />} />
          <Route path="overview" element={<DashboardPage />} />
          <Route path="organizations" element={<OrganizationsPage />} />
          <Route path="organizations/:organizationId/reports/new" element={<ReportBuilderPage />} />
          <Route path="organizations/:organizationId" element={<OrganizationLayout />}>
            <Route index element={<OverviewTab />} />
            <Route path="findings" element={<FindingsTab />} />
            <Route path="assessments" element={<AssessmentsTab />} />
            <Route path="devices" element={<DevicesTab />} />
            <Route path="backups" element={<BackupsTab />} />
            <Route path="directory" element={<DirectoryTab />} />
            <Route path="revisions" element={<RevisionsTab />} />
            <Route path="revisions/:revisionId" element={<RevisionEditor />} />
            <Route path="password-audit" element={<PasswordAuditTab />} />
            <Route path="external-checks" element={<ExternalChecksTab />} />
            <Route path="quality" element={<CollectionQualityTab />} />
            <Route path="reports" element={<ReportsTab />} />
            <Route path="policy" element={<PolicyTab />} />
            <Route path="settings" element={<SettingsTab />} />
          </Route>
          <Route path="policy-templates" element={<PolicyTemplateLibrary />} />
          <Route path="report-templates" element={<ReportTemplateLibrary />} />
          <Route path="findings" element={<FindingsQueuePage />} />
          <Route path="reports" element={<WeeklyReportsPage />} />
          <Route path="windows-releases" element={<WindowsReleasesPage />} />
          <Route path="staff" element={<StaffPage />} />
          <Route path="help" element={<HelpPage />} />
          <Route path="controls" element={<ControlsPage />} />
          <Route path="since" element={<SinceLastPage />} />
          <Route path="*" element={<NotFoundPage />} />
        </Route>
      </Routes>
    </AuthProvider>
  );
}
