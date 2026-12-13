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
  RevisionSummary,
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
export async function all<T>(path: string, signal?: AbortSignal, serverDefault = false): Promise<T[]> {
  const items: T[] = [];
  let cursor: string | null = null;
  const seen = new Set<string>();
  for (;;) {
    signal?.throwIfAborted();
    const params = new URLSearchParams();
    if (!serverDefault) params.set('limit', '100');
    if (cursor) params.set('cursor', cursor);
    const url = params.size ? path + (path.includes('?') ? '&' : '?') + params.toString() : path;
    const page: Page<T> = await get<Page<T>>(url, signal);
    items.push(...page.items);
    cursor = page.nextCursor;
    if (!cursor) break;
    if (seen.has(cursor)) throw new Error('Repeated pagination cursor');
    seen.add(cursor);
  }
  return items;
}

/** A cursor list read page by page («Vis flere»). */
export function usePaged<T>(key: readonly unknown[], path: string, enabled = true) {
  return useInfiniteQuery({
    queryKey: key,
    enabled,
    initialPageParam: null as string | null,
    queryFn: ({ pageParam, signal }) => {
      const separator = path.includes('?') ? '&' : '?';
      return get<Page<T>>(`${path}${separator}limit=100${pageParam ? `&cursor=${encodeURIComponent(pageParam)}` : ''}`, signal);
    },
    getNextPageParam: (last) => last.nextCursor,
  });
}

export function useOrganizations() {
  return useQuery({ queryKey: ['organizations'], queryFn: ({ signal }) => all<OrganizationOverview>('/api/v1/organizations', signal) });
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
    refetchOnMount: 'always',
    retry: false,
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

export function useFindings(organizationId: string | null, filters: FindingFilters, language: string, enabled = true) {
  const base = organizationId ? `${org(organizationId)}/findings` : '/api/v1/findings';
  return usePaged<Finding>(['findings', organizationId ?? 'all', filters, language], base + query({ ...filters }), enabled);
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
    queryFn: ({ signal }) => all<FindingEvent>(`${org(organizationId)}/findings/${encodeURIComponent(findingId)}/events`, signal),
  });
}

/** Every open finding of a customer: counts per PC and the summary on the customer overview. */
export function useOpenFindings(organizationId: string, language: string, enabled = true) {
  return useQuery({
    queryKey: ['findings', organizationId, 'open-all', language],
    queryFn: ({ signal }) => all<Finding>(`${org(organizationId)}/findings${query({ technicalState: ['open'] })}`, signal),
    enabled,
  });
}

/** Every open finding of every customer. Totals, filters and search must follow the cursor to the end. */
export function useAllOpenFindings(language: string, enabled = true) {
  return useQuery({
    queryKey: ['findings', 'all', 'open-all', language],
    queryFn: ({ signal }) => all<Finding>(`/api/v1/findings${query({ technicalState: ['open'] })}`, signal),
    enabled,
  });
}

/**
 * PCs and accounts for «Søk eller gå til». There is no search endpoint: the open findings of every customer are one paged
 * list, the PCs are read customer by customer. Both start when the user types and are kept for five minutes.
 */
export function useSubjectIndex(organizationIds: readonly string[], language: string, enabled: boolean, mode: 'search' | 'care' = 'search') {
  const staleTime = 5 * 60_000;
  const findings = useQuery({
    queryKey: enabled ? ['findings', 'all', 'open-all', language] : ['palette-idle'],
    queryFn: ({ signal }) => all<Finding>(`/api/v1/findings${query({ technicalState: ['open'] })}`, signal),
    enabled,
    staleTime,
  });
  const devices = useQueries({
    queries: (enabled ? organizationIds : []).map((id) => ({
      queryKey: ['devices', id, mode],
      queryFn: ({ signal }: { signal: AbortSignal }) => readDevices(id, signal, mode === 'care'),
      staleTime,
      retry: false,
    })),
  });
  return {
    findings: findings.data,
    devices: devices.flatMap((result) => result.data ?? []),
    unknown: !findings.data || findings.isError,
    unavailable: organizationIds.filter((_, i) => devices[i]?.isError),
    incomplete: enabled && (findings.isError || devices.some((result) => result.isError)),
    loading: enabled && (findings.isFetching || devices.some((result) => result.isFetching)),
    retry: () => {
      if (findings.isError) void findings.refetch();
      devices.forEach((result) => { if (result.isError) void result.refetch(); });
    },
  };
}

// Keep capacity for the open-findings query and navigation while indexing many customers.
let activeReads = 0;
const waiting: Array<() => void> = [];
function readDevices(id: string, signal: AbortSignal, history: boolean) {
  const filters = query({ status: 'active', includeTimeoutHistory: history ? 'true' : undefined });
  return customerRead(signal, async () => ({
    organizationId: id, devices: await all<Device>(`${org(id)}/devices${filters}`, signal),
  }));
}

export function useRevisionLists(ids: readonly string[]) {
  return useQueries({
    queries: ids.map(id => ({
      queryKey: ['revisions', id],
      queryFn: ({ signal }: { signal: AbortSignal }) =>
        customerRead(signal, () => all<RevisionSummary>(org(id) + '/revisions', signal)),
      staleTime: 60_000,
      retry: false,
    })),
  });
}

async function customerRead<T>(signal: AbortSignal, load: () => Promise<T>) {
  if (activeReads >= 4) await new Promise<void>((resolve) => waiting.push(resolve));
  else activeReads++;
  try {
    signal.throwIfAborted();
    return await load();
  } finally {
    const next = waiting.shift();
    if (next) next();
    else activeReads--;
  }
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
    queryFn: ({ signal }) => all<Assessment>(`${org(organizationId)}/assessments${query({ scope: 'current', checkId })}`, signal),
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
    queryFn: async ({ signal }): Promise<Page<Report>> => ({
      items: await all<Report>(org(organizationId) + '/reports', signal), nextCursor: null,
    }),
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
    queryFn: async ({ signal }) => ({ items: await all<PendingRegistration>('/api/v1/pending-registrations', signal, true) }),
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
    queryFn: ({ signal }) => all<OrganizationWeekReports>(`/api/v1/reports?${kind}=${encodeURIComponent(key)}`, signal),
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
  return useQuery({ queryKey: ['staff'], queryFn: ({ signal }) => all<StaffUser>('/api/v1/staff', signal) });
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
  includeTimeoutHistory?: 'true';
}

export function useDevices(organizationId: string, filters: DeviceFilters) {
  return usePaged<Device>(['devices', organizationId, filters], `${org(organizationId)}/devices${query({ ...filters })}`);
}

export function useEnrollmentKeys(organizationId: string, enabled: boolean) {
  return useQuery({
    queryKey: ['enrollment-keys', organizationId],
    enabled,
    queryFn: ({ signal }) => all<EnrollmentKeySummary>(`${org(organizationId)}/enrollment-keys`, signal),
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

