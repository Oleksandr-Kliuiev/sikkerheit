import { useInfiniteQuery, useQueries, useQuery, useQueryClient } from '@tanstack/react-query';
import { ApiError, get, query, request, setCsrfToken } from './client';
import type {
  Assessment,
  AuditEvent,
  CollectionRun,
  CurrentStaff,
  Device,
  EnrollmentKeySummary,
  Finding,
  FindingEvent,
  FindingWeeklySummary,
  Organization,
  OrganizationExport,
  OrganizationOverview,
  OrganizationWeekReports,
  Page,
  PolicyRevision,
  Report,
  ReportBlockCatalog,
  StaffUser,
  TenantConnection,
  WindowsRelease,
} from './types';

export const org = (id: string) => `/api/v1/organizations/${encodeURIComponent(id)}`;

export function useMe() {
  return useQuery({
    queryKey: ['me'],
    queryFn: async () => {
      const me = await get<CurrentStaff>('/api/v1/me');
      setCsrfToken(me.csrfToken);
      return me;
    },
    retry: (count, error) => !(error instanceof ApiError && error.status === 401) && count < 2,
    staleTime: 5 * 60_000,
  });
}

/** All pages of a cursor list; the service caps a page at 100 records. */
export async function all<T>(path: string, maxPages = 20): Promise<T[]> {
  const items: T[] = [];
  let cursor: string | null = null;
  for (let pageNo = 0; pageNo < maxPages; pageNo++) {
    const separator = path.includes('?') ? '&' : '?';
    const page: Page<T> = await get<Page<T>>(`${path}${separator}limit=100${cursor ? `&cursor=${encodeURIComponent(cursor)}` : ''}`);
    items.push(...page.items);
    cursor = page.nextCursor;
    if (!cursor) {
      break;
    }
  }
  return items;
}

/** A cursor list read page by page («Vis flere»). */
export function usePaged<T>(key: readonly unknown[], path: string, enabled = true) {
  return useInfiniteQuery({
    queryKey: key,
    enabled,
    initialPageParam: null as string | null,
    queryFn: ({ pageParam }) => {
      const separator = path.includes('?') ? '&' : '?';
      return get<Page<T>>(`${path}${separator}limit=100${pageParam ? `&cursor=${encodeURIComponent(pageParam)}` : ''}`);
    },
    getNextPageParam: (last) => last.nextCursor,
  });
}

export function useOrganizations() {
  return useQuery({ queryKey: ['organizations'], queryFn: () => all<OrganizationOverview>('/api/v1/organizations') });
}

export function useOrganization(id: string, enabled = true) {
  return useQuery({ queryKey: ['organization', id], enabled, queryFn: () => get<Organization>(org(id)) });
}

export function useConnection(id: string) {
  return useQuery({ queryKey: ['connection', id], queryFn: () => get<TenantConnection>(`${org(id)}/m365-connection`) });
}

/** While a run is queued or running it is read every 2 s: its progress moves module by module (05). */
export function useRuns(id: string, enabled = true) {
  const client = useQueryClient();
  return useQuery({
    queryKey: ['runs', id],
    enabled,
    queryFn: async () => {
      const previous = client.getQueryData<Page<CollectionRun>>(['runs', id]);
      const page = await get<Page<CollectionRun>>(`${org(id)}/collection-runs?limit=20`);
      if (previous && page.items.some((run) => run.state !== 'queued' && run.state !== 'running'
        && previous.items.find((old) => old.id === run.id)?.state !== run.state)) {
        await Promise.all([
          client.invalidateQueries({ queryKey: ['connection', id] }),
          client.invalidateQueries({ queryKey: ['organizations'] }),
        ]);
      }
      return page;
    },
    refetchInterval: (q) => (q.state.data?.items.some((r) => r.state === 'queued' || r.state === 'running') ? 2000 : false),
  });
}

export interface FindingFilters {
  technicalState?: string[];
  severity?: string[];
  freshness?: string[];
  workflowState?: string[];
  checkId?: string[];
}

export function useFindings(organizationId: string | null, filters: FindingFilters, language: string) {
  const base = organizationId ? `${org(organizationId)}/findings` : '/api/v1/findings';
  return usePaged<Finding>(['findings', organizationId ?? 'all', filters, language], base + query({ ...filters }));
}

/** poll: re-read while a scan request waits for the device's next check-in. */
export function useFinding(organizationId: string, findingId: string, language: string, poll?: number) {
  return useQuery({
    queryKey: ['finding', organizationId, findingId, language],
    refetchInterval: poll,
    queryFn: async () => {
      const result = await request<Finding>(`${org(organizationId)}/findings/${encodeURIComponent(findingId)}`);
      return { finding: result.data, etag: result.etag, contentLanguage: result.contentLanguage };
    },
  });
}

export function useFindingEvents(organizationId: string, findingId: string, poll?: number) {
  return useQuery({
    queryKey: ['finding-events', organizationId, findingId],
    refetchInterval: poll,
    queryFn: () => all<FindingEvent>(`${org(organizationId)}/findings/${encodeURIComponent(findingId)}/events`, 5),
  });
}

/** Every open finding of a customer (up to 2 000): counts per PC and the summary on the customer overview. */
export function useOpenFindings(organizationId: string, language: string, enabled = true) {
  return useQuery({
    queryKey: ['findings', organizationId, 'open-all', language],
    queryFn: () => all<Finding>(`${org(organizationId)}/findings${query({ technicalState: ['open'] })}`),
    enabled,
  });
}

/** Every open finding of every customer, one paged list: the queue by check. «Søk eller gå til» reads the same list. */
export function useAllOpenFindings(language: string, enabled = true) {
  return useQuery({
    queryKey: ['findings', 'all', 'open-all', language],
    queryFn: () => all<Finding>(`/api/v1/findings${query({ technicalState: ['open'] })}`),
    enabled,
  });
}

/**
 * PCs and accounts for «Søk eller gå til». There is no search endpoint: the open findings of every customer are one paged
 * list, the PCs are read customer by customer. Both start when the user types and are kept for five minutes.
 */
export function useSubjectIndex(organizationIds: readonly string[], language: string, enabled: boolean) {
  const staleTime = 5 * 60_000;
  const findings = useQuery({
    queryKey: ['findings', 'all', 'open-all', language],
    queryFn: () => all<Finding>(`/api/v1/findings${query({ technicalState: ['open'] })}`),
    enabled,
    staleTime,
  });
  const devices = useQueries({
    queries: organizationIds.map((id) => ({
      queryKey: ['devices', id, 'search'],
      queryFn: async () => ({ organizationId: id, devices: await all<Device>(`${org(id)}/devices${query({ status: 'active' })}`, 5) }),
      enabled,
      staleTime,
    })),
  });
  return {
    findings: findings.data,
    devices: devices.flatMap((result) => result.data ?? []),
    loading: enabled && (findings.isPending || devices.some((result) => result.isPending)),
  };
}

export function useAssessments(organizationId: string, scope: 'current' | 'all', language: string) {
  return usePaged<Assessment>(['assessments', organizationId, scope, language], `${org(organizationId)}/assessments${query({ scope })}`);
}

/** The current result of one check on one subject; its explanation says in words what is wrong there. */
export function useCurrentAssessment(finding: Pick<Finding, 'organizationId' | 'checkId' | 'subject'>, language: string, enabled = true) {
  const { organizationId, checkId, subject } = finding;
  return useQuery({
    queryKey: ['assessment-current', organizationId, checkId, subject.type, subject.key, language],
    enabled,
    queryFn: async () => {
      const page = await get<Page<Assessment>>(`${org(organizationId)}/assessments${query({ scope: 'current', checkId, subjectType: subject.type, subjectKey: subject.key, limit: 1 })}`);
      return page.items[0] ?? null;
    },
  });
}

/** The current results of one check on every subject of a customer: the facts table of a deviation dialog. */
export function useCheckAssessments(organizationId: string, checkId: string, language: string, enabled = true) {
  return useQuery({
    queryKey: ['assessments-check', organizationId, checkId, language],
    enabled,
    queryFn: () => all<Assessment>(`${org(organizationId)}/assessments${query({ scope: 'current', checkId })}`, 5),
  });
}

/** The current customer-wide result of one check (SYS-004, SYS-005, SYS-009): its evidence says what the source delivered. */
export function useOrganizationCheck(organizationId: string, checkId: Assessment['checkId'], enabled = true) {
  return useQuery({
    queryKey: ['assessment-organization', organizationId, checkId],
    enabled,
    queryFn: async () => {
      const page = await get<Page<Assessment>>(`${org(organizationId)}/assessments${query({ scope: 'current', checkId, subjectType: 'organization', limit: 1 })}`);
      return page.items[0] ?? null;
    },
  });
}

export function useReports(organizationId: string) {
  return useQuery({
    queryKey: ['reports', organizationId],
    queryFn: () => get<Page<Report>>(`${org(organizationId)}/reports?limit=100`),
    refetchInterval: (q) => (q.state.data?.items.some((r) => r.state === 'queued') ? 5000 : false),
  });
}

/** What a report can hold: the blocks of each kind, their locks and options. It only changes with a new version of the service. */
export function useReportBlocks() {
  return useQuery({ queryKey: ['report-blocks'], queryFn: () => get<ReportBlockCatalog>('/api/v1/report-blocks'), staleTime: 60 * 60_000 });
}

/** Opened and verified fixes per week across all customers, each week in the customer's own time zone (05). */
/** A Windows agent that registered and waits for an admin to tie it to a customer; the list is the admin's only (05). */
export interface PendingRegistration {
  requestId: string;
  displayName: string;
  keyProtection: string;
  createdAt: string;
  expiresAt: string;
}

export function usePendingRegistrations(enabled = true) {
  return useQuery({
    queryKey: ['pending-registrations'],
    queryFn: () => get<{ items: PendingRegistration[] }>('/api/v1/pending-registrations'),
    refetchInterval: 60_000,
    enabled,
  });
}

export function useWeeklySummary(weeks = 8) {
  return useQuery({
    queryKey: ['weekly-summary', weeks],
    queryFn: () => get<FindingWeeklySummary>(`/api/v1/findings/weekly-summary?weeks=${weeks}`),
    staleTime: 60_000,
  });
}

/** Every active customer with the week's boundaries in its time zone and the reports of that week. */
/** The reports of one week (2026-W48) or one month (2026-11) for every active customer. */
export function usePeriodReports(kind: 'week' | 'month', key: string) {
  return useQuery({
    queryKey: [`${kind}-reports`, key],
    queryFn: () => all<OrganizationWeekReports>(`/api/v1/reports?${kind}=${encodeURIComponent(key)}`),
    refetchInterval: (q) => (q.state.data?.some((row) => row.reports.some((report) => report.state === 'queued')) ? 5000 : false),
  });
}

export function usePolicyRevisions(organizationId: string) {
  return useQuery({
    queryKey: ['policies', organizationId],
    queryFn: () => get<Page<PolicyRevision>>(`${org(organizationId)}/policy-revisions?limit=20`),
  });
}

export function useStaff() {
  return useQuery({ queryKey: ['staff'], queryFn: () => all<StaffUser>('/api/v1/staff') });
}

export function useAudit(organizationId: string, enabled: boolean) {
  return usePaged<AuditEvent>(['audit', organizationId], `${org(organizationId)}/audit-events`, enabled);
}

export function useExport(organizationId: string, exportId: string | null) {
  return useQuery({
    queryKey: ['export', organizationId, exportId],
    enabled: exportId !== null,
    queryFn: () => get<OrganizationExport>(`${org(organizationId)}/exports/${encodeURIComponent(exportId ?? '')}`),
    refetchInterval: (q) => (q.state.data?.state === 'queued' ? 3000 : false),
  });
}

export interface DeviceFilters {
  status?: string;
  enrollmentKeyId?: string;
}

export function useDevices(organizationId: string, filters: DeviceFilters) {
  return usePaged<Device>(['devices', organizationId, filters], `${org(organizationId)}/devices${query({ ...filters })}`);
}

export function useEnrollmentKeys(organizationId: string, enabled: boolean) {
  return useQuery({
    queryKey: ['enrollment-keys', organizationId],
    enabled,
    queryFn: () => all<EnrollmentKeySummary>(`${org(organizationId)}/enrollment-keys`, 5),
  });
}

export interface ReleaseFilters {
  securityMonth?: string;
  state?: string;
}

/** The Windows release catalog is shared by all customers (03 «Правило SYS-003 и каталог выпусков»). */
export function useWindowsReleases(filters: ReleaseFilters) {
  return usePaged<WindowsRelease>(['windows-releases', filters], `/api/v1/windows-releases${query({ ...filters })}`);
}

