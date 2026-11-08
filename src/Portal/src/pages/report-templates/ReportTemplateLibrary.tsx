import { useMutation, useQueryClient } from '@tanstack/react-query';
import { useId, useRef, useState, type FormEvent } from 'react';
import { ApiError, put } from '../../api/client';
import { useReportTemplates } from '../../api/hooks';
import type { ReportTemplate } from '../../api/types';
import { useToast } from '../../components/Toasts';
import { Badge, Button, Dialog, Empty, ErrorMessage, Field, Loading, Notice, Section } from '../../components/ui';
import { useI18n } from '../../i18n/i18n';
import { useAuth } from '../../lib/auth';
import { templateNameProblem } from '../../lib/report-builder';

const kinds = ['weekly', 'monthly'] as const;
const path = (template: ReportTemplate) => `/api/v1/report-templates/${encodeURIComponent(template.id)}`;
const change = (template: ReportTemplate, patch: Partial<Pick<ReportTemplate, 'name' | 'archived'>>) => put<ReportTemplate>(path(template), {
  name: template.name, description: template.description, composition: template.composition, archived: template.archived, ...patch,
}, `"${template.revision}"`);

/** «Rapportmaler»: every template by kind. An administrator can rename and archive saved ones; built-in ones never change. */
export function ReportTemplateLibrary() {
  const { t } = useI18n();
  const { isAdmin } = useAuth();
  const client = useQueryClient();
  const toast = useToast();
  const heading = useRef<HTMLHeadingElement>(null);
  const [includeArchived, setIncludeArchived] = useState(false);
  const templates = useReportTemplates(null, includeArchived);
  const [renaming, setRenaming] = useState<ReportTemplate | null>(null);
  const [archiving, setArchiving] = useState<ReportTemplate | null>(null);
  const refresh = () => client.invalidateQueries({ queryKey: ['report-templates'] });
  const archive = useMutation({
    mutationFn: (template: ReportTemplate) => change(template, { archived: true }),
    onSuccess: async ({ data }) => {
      setArchiving(null);
      toast({ tone: 'good', text: t('reportTemplates.archivedToast', { name: data.name }) });
      await refresh();
      // The row is gone with its buttons; the page heading takes over focus.
      heading.current?.focus();
    },
  });
  const restore = useMutation({
    mutationFn: (template: ReportTemplate) => change(template, { archived: false }),
    onSuccess: async ({ data }) => {
      toast({ tone: 'good', text: t('reportTemplates.restoredToast', { name: data.name }) });
      await refresh();
    },
  });
  const rows = templates.data ?? [];
  return (
    <>
      <div className="page-header">
        <div>
          <h1 ref={heading} tabIndex={-1}>{t('reportTemplates.title')}</h1>
          <p className="page-sub">{t('reportTemplates.lead')}</p>
        </div>
      </div>
      {!isAdmin && <Notice>{t('reportTemplates.readOnly')}</Notice>}
      <ErrorMessage error={templates.error ?? restore.error} onRetry={templates.error ? () => void templates.refetch() : undefined} />
      <label className="check report-templates-archived">
        <input type="checkbox" checked={includeArchived} onChange={(event) => setIncludeArchived(event.target.checked)} />
        {t('library.includeArchived')}
      </label>
      {templates.isPending && <Loading />}
      {templates.data && (
        <div className="stack">
          {kinds.map((kind) => {
            const ofKind = rows.filter((template) => template.kind === kind);
            return (
              <Section key={kind} title={t(kind === 'monthly' ? 'reports.monthly' : 'reports.weekly')} id={`report-templates-${kind}`}>
                {ofKind.length === 0 && <Empty>{t('reportTemplates.empty')}</Empty>}
                <ul className="report-templates">
                  {ofKind.map((template) => (
                    <li key={template.id} className="report-template">
                      <div className="report-template-head">
                        <h3>{template.name}</h3>
                        {template.builtIn && <Badge>{t('reportTemplates.builtIn')}</Badge>}
                        {template.archived && <Badge tone="warn">{t('library.archived')}</Badge>}
                      </div>
                      {template.description && <p className="help">{template.description}</p>}
                      <ul className="report-template-blocks" aria-label={t('reportTemplates.blocksLabel')}>
                        {template.composition.blocks.map((block) => <li key={block.id}>{t(`reportBlock.${block.id}.name`)}</li>)}
                      </ul>
                      {isAdmin && !template.builtIn && (
                        <div className="button-row">
                          {template.archived ? (
                            <Button busy={restore.isPending} aria-label={t('reportTemplates.restoreLabel', { name: template.name })} onClick={() => restore.mutate(template)}>
                              {t('reportTemplates.restore')}
                            </Button>
                          ) : (
                            <>
                              <Button aria-label={t('reportTemplates.renameLabel', { name: template.name })} onClick={() => setRenaming(template)}>{t('reportTemplates.rename')}</Button>
                              <Button variant="danger" aria-label={t('reportTemplates.archiveLabel', { name: template.name })} onClick={() => setArchiving(template)}>{t('reportTemplates.archive')}</Button>
                            </>
                          )}
                        </div>
                      )}
                    </li>
                  ))}
                </ul>
              </Section>
            );
          })}
        </div>
      )}
      <RenameDialog key={renaming?.id ?? 'none'} template={renaming} others={rows.filter((row) => row.id !== renaming?.id && row.kind === renaming?.kind && !row.archived)}
        onClose={() => setRenaming(null)} />
      <Dialog open={archiving !== null} title={t('reportTemplates.archiveTitle', { name: archiving?.name ?? '' })} onClose={() => { setArchiving(null); archive.reset(); }}
        footer={<>
          <Button onClick={() => { setArchiving(null); archive.reset(); }}>{t('common.cancel')}</Button>
          <Button variant="danger" busy={archive.isPending} onClick={() => { if (archiving) archive.mutate(archiving); }}>{t('reportTemplates.archive')}</Button>
        </>}>
        <ErrorMessage error={archive.error} />
        <p>{t('reportTemplates.archiveBody')}</p>
      </Dialog>
    </>
  );
}

function RenameDialog({ template, others, onClose }: { template: ReportTemplate | null; others: ReportTemplate[]; onClose: () => void }) {
  const { t } = useI18n();
  const client = useQueryClient();
  const toast = useToast();
  const formId = useId();
  const errorId = useId();
  const [name, setName] = useState(template?.name ?? '');
  const [problem, setProblem] = useState<string | null>(null);
  const rename = useMutation({
    mutationFn: (chosen: string) => change(template!, { name: chosen }),
    onSuccess: async () => {
      await client.invalidateQueries({ queryKey: ['report-templates'] });
      toast({ tone: 'good', text: t('reportTemplates.renamedToast', { name: name.trim() }) });
      onClose();
    },
    onError: (error) => {
      if (error instanceof ApiError && error.code === 'validation_failed') setProblem('templateName.taken');
    },
  });
  function submit(event: FormEvent) {
    event.preventDefault();
    const found = templateNameProblem(name, others);
    setProblem(found);
    if (!found) rename.mutate(name.trim());
  }
  return (
    <Dialog open={template !== null} title={t('reportTemplates.renameTitle')} onClose={onClose}
      footer={<>
        <Button onClick={onClose}>{t('common.cancel')}</Button>
        <Button variant="primary" type="submit" form={formId} busy={rename.isPending}>{t('common.save')}</Button>
      </>}>
      <form id={formId} noValidate onSubmit={submit}>
        {!problem && <ErrorMessage error={rename.error instanceof ApiError && rename.error.code === 'validation_failed' ? null : rename.error} />}
        <Field label={t('builder.saveName')}>
          {(id) => <input id={id} value={name} maxLength={80} aria-invalid={problem ? true : undefined} aria-describedby={problem ? errorId : undefined}
            onChange={(event) => { setName(event.target.value); setProblem(null); }} />}
        </Field>
        {problem && <p id={errorId} className="builder-field-error" role="alert">{t(problem)}</p>}
      </form>
    </Dialog>
  );
}
