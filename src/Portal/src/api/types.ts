import type { components } from './schema';

type Schemas = components['schemas'];
export type PolicyImpact = Schemas['PolicyImpact'];
export type CollectionQuality = Schemas['CollectionQuality'];

export type Organization = Schemas['Organization'];
export type OrganizationOverview = Schemas['OrganizationOverview'];
export type TenantConnection = Schemas['TenantConnection'];
export type ConsentStart = Schemas['ConsentStart'];
export type CollectionRun = Schemas['CollectionRun'];
export type CollectionRunProgress = Schemas['CollectionRunProgress'];
export type Finding = Schemas['Finding'];
export type FindingEvent = Schemas['FindingEvent'];
export type Assessment = Schemas['Assessment'];
export type CurrentStaff = Schemas['CurrentStaff'];
export type StaffUser = Schemas['StaffUser'];
export type AuditEvent = Schemas['AuditEvent'];
export type Report = Schemas['Report'];
export type ReportSummary = Schemas['ReportSummary'];
export type ReportBlockCatalog = Schemas['ReportBlockCatalog'];
export type ReportKindBlocks = Schemas['ReportKindBlocks'];
export type ReportBlockInfo = Schemas['ReportBlockInfo'];
export type ReportCompositionBlock = Schemas['ReportCompositionBlock'];
export type ReportComposition = Schemas['ReportComposition'];
export type ReportTemplate = Schemas['ReportTemplate'];
export type ReportPreview = Schemas['ReportPreview'];
export type ReportPreviewBlock = Schemas['ReportPreviewBlock'];
export type OrganizationReportSettings = Schemas['OrganizationReportSettings'];
export type OrganizationWeekReports = Schemas['OrganizationWeekReports'];
export type FindingWeeklySummary = Schemas['FindingWeeklySummary'];
export type FindingWeek = Schemas['FindingWeek'];
export type OrganizationExport = Schemas['OrganizationExport'];
export type PolicyRevision = Schemas['PolicyRevision'];
export type PolicyConfiguration = Schemas['PolicyConfiguration'];
export type Problem = Schemas['Problem'];
export type Device = Schemas['Device'];
export type EnrollmentKey = Schemas['EnrollmentKey'];
export type EnrollmentKeySummary = Schemas['EnrollmentKeySummary'];
export type BackupUploadKey = Schemas['BackupUploadKey'];
export type BackupUploadKeySummary = Schemas['BackupUploadKeySummary'];
export type BackupWorkload = Schemas['BackupWorkload'];
export type Revision = Schemas['Revision'];
export type DirectoryAccount = Schemas['DirectoryAccount'];
export type DirectoryAccountList = Schemas['DirectoryAccountList'];
export type RevisionSummary = Schemas['RevisionSummary'];
export type RevisionChecklistItem = Schemas['RevisionChecklistItem'];
export type RevisionDevice = Schemas['RevisionDevice'];
export type RevisionMetric = Schemas['RevisionMetric'];
export type RevisionUpdate = Schemas['RevisionUpdate'];
export type ScanRequest = Schemas['ScanRequest'];
export type WindowsRelease = Schemas['WindowsRelease'];
export type WindowsReleaseMonth = Schemas['WindowsReleaseMonth'];
export type WindowsReleaseImport = Schemas['WindowsReleaseImport'];
export type DeviceDecision = Schemas['DeviceIdentityResolution']['decision'];
export type Capability = Schemas['Capability'];
export type Role = CurrentStaff['roles'][number];

export interface Page<T> {
  items: T[];
  nextCursor: string | null;
}

export type PolicyTemplate = Schemas['PolicyTemplate'];
export type PolicyTemplateContent = Schemas['PolicyTemplateContent'];
export type PolicyTemplatePreview = Schemas['PolicyTemplatePreview'];
export type PolicyTemplatePreviewItem = Schemas['PolicyTemplatePreviewItem'];
export type PolicyTemplateApplication = Schemas['PolicyTemplateApplication'];
