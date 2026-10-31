import type { Language } from '../i18n/i18n';

/** Public, unsigned handoff metadata. It grants no access and contains no audit inputs. */
export interface PasswordAuditSessionRequest {
  schemaVersion: 'password-audit-session-request-v1';
  requestId: string;
  organizationId: string;
  language: Language;
  minimumLength: number;
}

const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
export function passwordAuditSessionRequest(organizationId: string, language: Language,
  minimumLength: number, requestId: string = crypto.randomUUID()): PasswordAuditSessionRequest {
  if (!uuid.test(organizationId) || !uuid.test(requestId) || !['nb', 'nn', 'en'].includes(language)
    || !Number.isInteger(minimumLength) || minimumLength < 8 || minimumLength > 128) {
    throw new Error('invalid_session_request');
  }
  return { schemaVersion: 'password-audit-session-request-v1', requestId, organizationId, language, minimumLength };
}

export function downloadPasswordAuditSession(request: PasswordAuditSessionRequest): void {
  // Rebuild the closed shape; never serialize unrelated component state or an uploaded file.
  const checked = passwordAuditSessionRequest(request.organizationId, request.language, request.minimumLength, request.requestId);
  const url = URL.createObjectURL(new Blob([JSON.stringify(checked, null, 2) + '\n'], { type: 'application/json' }));
  const link = document.createElement('a');
  link.href = url; link.download = 'password-audit-session.json';
  document.body.append(link);
  try { link.click(); } finally { link.remove(); window.setTimeout(() => URL.revokeObjectURL(url), 1000); }
}
