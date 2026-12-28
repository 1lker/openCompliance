import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Tab, TabList } from "@astryxdesign/core/TabList";
import { Text } from "@astryxdesign/core/Text";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useLayoutEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { engagementHref } from "../audit-engagements/helpers";
import { ControlScopeError } from "../controls/transport";
import { documentSearch } from "../evidence-documents/route";
import { hrefForViewSearch } from "../routes/paths";
import { useOwnPageHeader } from "../routes/workspaceRouteContext";
import { useIncompletePdf } from "../pdf-characters/useIncompletePdf";
import { ApiError } from "../shared/apiError";
import { documentName } from "../shared/documentName";
import { saveBlob } from "../shared/download";
import { downloadFailureText } from "../shared/downloadFailure";
import { LARGE_DOWNLOAD_TIMEOUT_MS, withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import { useRecordTitle } from "../ui/documentTitle";
import { useActionToast } from "../ui/feedback";
import { formatInlineDate } from "../i18n/policiesRisksChecks";
import { formatCount } from "../ui/format";
import { MarkdownText } from "../ui/forms/MarkdownEditorPreview";
import {
  ContentStack, EmptyState, Facts, InlineFacts, ListRow, Notice, Page, PageFailure, PageHeaderMenu, ProseMeasure, Region, Rows,
  TextLink, Timeline, TimelineEntry, useTabPanelIds,
} from "../ui/layout";
import { usePageHostContext } from "../ui/layout/PageHostContext";
import { TabCount } from "../ui/layout/TabCount";
import { WayfindingBreadcrumbs } from "../ui/layout/WayfindingBreadcrumbs";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { Person } from "../ui/Person";
import { RecordNotFound } from "../ui/states";
import { PageSkeleton } from "../ui/states/PageSkeleton";
import { LifecycleText } from "../ui/status/LifecycleText";
import { reachesSection } from "../workspace-session/capabilities";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import ApproveDialog from "./ApproveDialog";
import { DocumentOutcome } from "./DocumentOutcome";
import EditDetailsDrawer from "./EditDetailsDrawer";
import EditSectionDrawer from "./EditSectionDrawer";
import { gapMarks } from "./gaps";
import { kindLabels, reportTypeLabels } from "./labels";
import { rememberSoc2Document, soc2DocumentQuery } from "./queries";
import { reportPeriod } from "./ReportPeriod";
import { soc2DocumentsHref, soc2DocumentsSearch, type Soc2DocumentTab } from "./route";
import SignedCopyDrawer from "./SignedCopyDrawer";
import { exportSoc2Document, type Soc2Document, type Soc2Format, withdrawSoc2SignedCopy } from "./transport";
import { useDocumentWrite } from "./useDocumentWrite";

type Editor = { kind: "section"; key: string; isStep?: true } | { kind: "compare"; key: string } | { kind: "details" }
  | { kind: "approve" } | { kind: "signed" };

/** The sign of a revision in the document's history: approved, first written, or changed. */
function revisionSign({ revision, approval }: Soc2Document["revisions"][number]) {
  if (approval) return { icon: "oc:approved", tone: "success" } as const;
  return { icon: revision === 1 ? "oc:add" : "oc:draft" } as const;
}

/**
 * What the newest revision needs next: its first gap, a look at the first section whose records changed, an approval, or
 * the signed file. A document about time that is not over yet has no next step.
 */
function nextStep(document: Soc2Document): Editor | undefined {
  if (document.state === "signed") return undefined;
  if (document.state === "approved") return { kind: "signed" };
  if (document.missingDetails.length > 0) return { kind: "details" };
  const gap = nextGap(document);
  if (gap) return gap;
  const changed = document.sections.find(({ recordsChanged }) => recordsChanged);
  if (changed) return { kind: "compare", key: changed.key };
  return document.approvableFrom === null ? { kind: "approve" } : undefined;
}

/** The first section with a gap after section `after`, starting over from the top when none follows it. */
function nextGap(document: Soc2Document, after?: string): Editor | undefined {
  const from = document.sections.findIndex(({ key }) => key === after) + 1;
  const open = [...document.sections.slice(from), ...document.sections.slice(0, from)]
    .find(({ key, gaps }) => key !== after && gaps.length > 0);
  return open && { kind: "section", key: open.key, isStep: true };
}

/** Asks before a wrongly chosen file stops counting as the signed copy. */
function RemoveSignedCopy({ access, document, copy, onClose, onSaved, onAccessChange }: {
  access: WorkspaceAccess;
  document: Soc2Document;
  copy: Soc2Document["signedCopies"][number];
  onClose: () => void;
  onSaved: (document: Soc2Document) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("soc2-documents");
  const write = useDocumentWrite({ onSaved, onAccessChange });
  return (
    <ConfirmDialog
      title={t("signed.removeTitle", { name: documentName(copy.title) })}
      description={t("signed.removeHint")}
      actionLabel={t("signed.remove")}
      actionVariant="destructive"
      isBusy={write.busy}
      error={write.error || undefined}
      onClose={onClose}
      onConfirm={() => write.run({ copy: copy.id }, (_, signal) => withdrawSoc2SignedCopy(access, document.id, copy.id, signal))}
    />
  );
}

/**
 * DESIGN.md pattern 1 (record detail): one SOC 2 document as it will read, its gaps marked in the text. The one primary
 * action is the next step: fill the next gap, compare with changed records, approve, or add the signed copy. An earlier revision opens read-only.
 */
export default function DocumentRecord({ access, documentId, revision, tab, onNavigateSearch, onAccessChange }: {
  access: WorkspaceAccess;
  documentId: string;
  revision: number | null;
  tab: Soc2DocumentTab;
  onNavigateSearch: (search: string, options?: NavigateSearchOptions) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("soc2-documents");
  useOwnPageHeader(true);
  const host = usePageHostContext();
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const query = useQuery(soc2DocumentQuery(access, documentId, revision));
  const heading = useRef<HTMLHeadingElement>(null);
  const exporting = useRef<AbortController | null>(null);
  const [isExporting, setIsExporting] = useState(false);
  const incompletePdf = useIncompletePdf();
  const [editor, setEditor] = useState<Editor | null>(null);
  const [removing, setRemoving] = useState<string | null>(null);
  const { tabId, panelId } = useTabPanelIds<Soc2DocumentTab>();
  const document = query.data;
  useRecordTitle(document?.title);
  useEffect(() => () => exporting.current?.abort(), []);
  useLayoutEffect(() => {
    if (document) heading.current?.focus();
  }, [document?.id]);

  const failure = query.error;
  const isRefused = failure instanceof ControlScopeError
    || (failure instanceof ApiError && (failure.status === 401 || failure.status === 403));
  useLayoutEffect(() => {
    if (isRefused) onAccessChange(failure instanceof ApiError ? failure : undefined);
  }, [isRefused]);

  const crumbs = (title: string) => (
    <Breadcrumbs label={t("record.navigation")}>
      <BreadcrumbItem href={soc2DocumentsHref()}>{t("title")}</BreadcrumbItem>
      <BreadcrumbItem isCurrent>{title}</BreadcrumbItem>
    </Breadcrumbs>
  );

  if (!document) {
    const untitled = t("list.document");
    if (failure instanceof ApiError && failure.status === 404) {
      return (
        <Page type="record" title={untitled} breadcrumbs={crumbs(untitled)}>
          <RecordNotFound title={t("record.notFound")} back={{ href: soc2DocumentsHref(), label: t("record.back") }} />
        </Page>
      );
    }
    if (failure && !isRefused) {
      return (
        <Page type="record" title={untitled} breadcrumbs={crumbs(untitled)}>
          <PageFailure kind="load" title={t("record.failed")} isRetrying={query.isRefetching} onRetry={() => void query.refetch()} />
        </Page>
      );
    }
    return (
      <Page type="record" hideHeader>
        <ContentStack>
          <WayfindingBreadcrumbs areaBreadcrumbs={host?.areaBreadcrumbs} screenBreadcrumbs={crumbs(untitled)} />
          <PageSkeleton kind="record" label={t("record.loading")} hasOutcome hasTabs />
        </ContentStack>
      </Page>
    );
  }

  const isCurrent = document.revision === document.currentRevision;
  const canManage = isCurrent && reachesSection(access, "manageSoc2Documents");
  const canApprove = isCurrent && reachesSection(access, "approveSoc2Document");
  const step = nextStep(document);
  const canStep = step?.kind === "approve" ? canApprove : canManage;
  const stepLabels: Record<Editor["kind"], string> = {
    details: t("details.fill"), section: t("section.next"), compare: t("section.compare"), approve: t("approve.open"), signed: t("signed.add"),
  };
  const editing = editor?.kind === "section" || editor?.kind === "compare" ? document.sections.find(({ key }) => key === editor.key) : undefined;
  // Fill next gap goes on to the following section with a gap after each save; Edit saves one section.
  const isStepping = editor?.kind === "section" && editor.isStep === true;
  const changedSections = document.sections.filter(({ recordsChanged }) => recordsChanged).length;
  const seesChanged = changedSections > 0 && (canManage || (canApprove && document.state === "draft"));
  // A signed file belongs to an approved revision: the one open, or the newest one while a draft is open.
  const approvedRevision = document.approval ? document.revision
    : document.revisions.find(({ approval }) => approval !== null)?.revision;
  const canAddSigned = reachesSection(access, "manageSoc2Documents") && approvedRevision !== undefined
    && (isCurrent || document.approval !== null);
  const removedCopy = document.signedCopies.find(({ id }) => id === removing);

  const goTo = (next: { tab?: Soc2DocumentTab; revision?: number | null }) => onNavigateSearch(
    soc2DocumentsSearch({ documentId: document.id, revision: next.revision ?? null, tab: next.tab }),
    { replace: next.revision === undefined, settled: true },
  );
  const saved = (message: string, following?: (next: Soc2Document) => Editor | undefined) => (next: Soc2Document) => {
    rememberSoc2Document(queryClient, access, next);
    setEditor(following?.(next) ?? null);
    toast.done(message);
  };

  async function download(format: Soc2Format, allowMissingCharacters = false) {
    if (!document || exporting.current) return;
    const controller = new AbortController();
    exporting.current = controller;
    setIsExporting(true);
    try {
      const { blob, filename } = await exportSoc2Document(access, document.id, document.revision, format,
        withRequestTimeout(controller.signal, LARGE_DOWNLOAD_TIMEOUT_MS), allowMissingCharacters);
      if (controller.signal.aborted) return;
      saveBlob(blob, filename);
      toast.done(t("download.done"));
    } catch (error) {
      if (controller.signal.aborted) return;
      if (error instanceof ApiError && (error.status === 401 || error.status === 403)) onAccessChange(error);
      else if (error instanceof ControlScopeError) onAccessChange();
      else if (!incompletePdf.offer(error, () => void download(format, true))) toast.failed(downloadFailureText(error, t("download.failed")));
    } finally {
      exporting.current = null;
      if (!controller.signal.aborted) setIsExporting(false);
    }
  }

  const notice = query.isRefetchError ? (
    <PageFailure kind="refresh" title={t("record.refreshFailed")} loadedAt={query.dataUpdatedAt} isRetrying={query.isRefetching}
      onRetry={() => void query.refetch()} />
  ) : !isCurrent ? (
    <Notice status="info" title={t("revision.earlier", { revision: formatCount(document.revision) })}
      action={<Button label={t("revision.openCurrent")} variant="secondary" onClick={() => goTo({ revision: null })} />} />
  ) : tab === "document" ? undefined : seesChanged ? (
    <Notice status="info" title={t("section.changed", { count: changedSections, value: formatCount(changedSections) })}
      description={canManage ? t("section.changedHint") : t("section.changedApprover")} />
  ) : document.state === "draft" && document.approvableFrom ? (
    <Notice status="info" title={t("approve.periodOpen", { date: formatInlineDate(document.approvableFrom) })}
      description={t("approve.periodOpenHint")} />
  ) : undefined;

  return (
    <Page
      type="record"
      breadcrumbs={crumbs(document.title)}
      title={document.title}
      status={<LifecycleText kind="soc2_document" state={document.state} />}
      headingRef={heading}
      primaryAction={step && canStep ? (
        <Button label={stepLabels[step.kind]} variant="primary" onClick={() => setEditor(step)} />
      ) : undefined}
      secondaryActions={(
        <PageHeaderMenu label={t("record.more")} items={[
          ...(canManage ? [{ label: t("details.edit"), onClick: () => setEditor({ kind: "details" }) }] : []),
          ...(canAddSigned && !(canManage && step?.kind === "signed")
            ? [{ label: t("signed.add"), onClick: () => setEditor({ kind: "signed" }) }] : []),
          { label: t("download.word"), isDisabled: isExporting, onClick: () => void download("docx") },
          { label: t("download.pdf"), isDisabled: isExporting, onClick: () => void download("pdf") },
        ]} />
      )}
      notice={notice}
      plainFacts
      leadFacts={[document.reportType === "type1" ? t("details.asOf") : t("details.period"), t("record.gaps")]}
      facts={(
        <Facts placement="page" items={[
          { label: t("list.document"), value: kindLabels[document.kind] },
          { label: t("reportType.label"), value: reportTypeLabels[document.reportType] },
          {
            label: document.reportType === "type1" ? t("details.asOf") : t("details.period"),
            value: reportPeriod(document),
          },
          {
            label: t("details.bridgeThrough"),
            value: document.details.bridgeThrough && <DateText value={document.details.bridgeThrough} />,
          },
          {
            label: t("record.audit"),
            value: document.engagement && (
              <TextLink href={engagementHref({ engagementId: document.engagement.id })} type="inherit">
                <bdi>{document.engagement.title}</bdi>
              </TextLink>
            ),
          },
          {
            label: t("details.auditorFirm"),
            value: document.details.auditorFirm && <bdi>{document.details.auditorFirm}</bdi>,
          },
          { label: t("record.gaps"), value: document.gapCount > 0 && formatCount(document.gapCount) },
          {
            label: t("record.changedBy"),
            value: <Person person={document.revisedBy} secondary={<DateText value={document.revisedAt} />} inline />,
          },
          {
            label: t("record.approvedBy"),
            value: document.approval && (
              <Person person={document.approval.approvedBy} secondary={<DateText value={document.approval.approvedAt} />} inline />
            ),
          },
        ]} />
      )}
      tabs={(
        <TabList role="tablist" value={tab} aria-label={t("record.sections")}
          onChange={(value) => onNavigateSearch(
            soc2DocumentsSearch({ documentId: document.id, revision, tab: value as Soc2DocumentTab }), { replace: true, settled: true },
          )}>
          <Tab id={tabId("document")} panelId={panelId("document")} value="document" label={t("list.document")} />
          <Tab id={tabId("signed")} panelId={panelId("signed")} value="signed" label={t("signed.title")}
            endContent={<TabCount value={document.signedCopies.length || undefined} />} />
          <Tab id={tabId("history")} panelId={panelId("history")} value="history" label={t("revision.history")} />
        </TabList>
      )}
      tabPanel={{ id: panelId(tab), labelledBy: tabId(tab) }}
      overlays={(
        <>
          <OverlayPresence value={editing}>
            {(section) => (
              <EditSectionDrawer key={section.key} access={access} document={document} section={section}
                hasNext={isStepping && nextGap(document, section.key) !== undefined} onClose={() => setEditor(null)}
                onSaved={saved(t("section.saved"), isStepping ? (next) => nextGap(next, section.key) : undefined)}
                onAccessChange={onAccessChange} />
            )}
          </OverlayPresence>
          <OverlayPresence value={editor?.kind === "details"}>
            <EditDetailsDrawer access={access} document={document} onClose={() => setEditor(null)}
              onSaved={saved(t("details.saved"))} onAccessChange={onAccessChange} />
          </OverlayPresence>
          <OverlayPresence value={editor?.kind === "approve"}>
            <ApproveDialog access={access} document={document} onClose={() => setEditor(null)}
              onSaved={saved(t("approve.done"))} onAccessChange={onAccessChange} />
          </OverlayPresence>
          <OverlayPresence value={editor?.kind === "signed" ? approvedRevision : undefined}>
            {(approved) => (
              <SignedCopyDrawer access={access} document={document} revision={approved} onClose={() => setEditor(null)}
                onSaved={saved(t("signed.done"))} onAccessChange={onAccessChange} />
            )}
          </OverlayPresence>
          <OverlayPresence value={removedCopy}>
            {(copy) => (
              <RemoveSignedCopy access={access} document={document} copy={copy} onClose={() => setRemoving(null)}
                onSaved={(next) => { setRemoving(null); saved(t("signed.removed"))(next); }} onAccessChange={onAccessChange} />
            )}
          </OverlayPresence>
        </>
      )}
    >
      {tab === "document" && (
        <ContentStack>
          {isCurrent && (
            <DocumentOutcome document={document} changedSections={seesChanged ? changedSections : 0} canManage={canManage} />
          )}
          {document.sections.map((section) => (
            <Region
              key={section.key}
              title={section.heading}
              notice={canManage && section.recordsChanged ? t("section.recordsDiffer") : undefined}
              actions={canManage ? (
                <Button label={t("section.edit", { section: section.heading })} variant="ghost"
                  onClick={() => setEditor({ kind: "section", key: section.key })}>
                  {t("actions.edit")}
                </Button>
              ) : undefined}
            >
              <ProseMeasure><MarkdownText text={section.body} placeholders={gapMarks(section.body)} /></ProseMeasure>
            </Region>
          ))}
        </ContentStack>
      )}
      {tab === "signed" && (document.signedCopies.length === 0 ? (
        <EmptyState variant="first-use" headingLevel={2}
          hint={approvedRevision === undefined ? t("signed.emptyDraft") : t("signed.emptyApproved")}>
          {t("signed.empty")}
        </EmptyState>
      ) : (
        <Rows aria-label={t("signed.title")}>
          {document.signedCopies.map((copy) => (
            <ListRow
              key={copy.id}
              title={<bdi>{documentName(copy.title)}</bdi>}
              href={hrefForViewSearch(documentSearch(copy.documentId))}
              meta={(
                <InlineFacts items={[
                  t("revision.number", { revision: formatCount(copy.revision) }),
                  copy.fileName ? <bdi key="file">{copy.fileName}</bdi> : null,
                  <Person key="person" person={copy.addedBy} inline />,
                  <DateText key="date" value={copy.addedAt} />,
                ]} />
              )}
              menu={canManage ? (
                <MoreMenu label={t("signed.more", { name: documentName(copy.title) })} alignment="end"
                  items={[{ label: t("signed.remove"), variant: "destructive", onClick: () => setRemoving(copy.id) }]} />
              ) : undefined}
            />
          ))}
        </Rows>
      ))}
      {tab === "history" && (
        <Timeline aria-label={t("revision.history")}>
          {document.revisions.map((item) => (
            <TimelineEntry
              key={item.revision}
              {...revisionSign(item)}
              title={(
                <TextLink href={soc2DocumentsHref({ documentId: document.id, revision: item.revision === document.currentRevision ? null : item.revision })}>
                  {t("revision.number", { revision: formatCount(item.revision) })}
                </TextLink>
              )}
              status={item.approval ? <LifecycleText kind="soc2_document" state="approved" /> : undefined}
              at={<DateText value={item.revisedAt} withTime />}
              by={[<Person key="person" person={item.revisedBy} inline />]}
            >
              {item.approval?.singleOperator && <Text as="p" color="secondary">{t("approve.aloneMark")}</Text>}
            </TimelineEntry>
          ))}
        </Timeline>
      )}
      {incompletePdf.dialog}
    </Page>
  );
}
