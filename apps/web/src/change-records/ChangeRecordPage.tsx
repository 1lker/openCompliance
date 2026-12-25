import { Trans, useTranslation } from "react-i18next";
import { formatInlineCount, translate } from "../i18n/securityOperations";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { EmptyState as FirstUse } from "../ui/states/EmptyState";
import { Icon } from "@astryxdesign/core/Icon";
import { Link } from "@astryxdesign/core/Link";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu, type MoreMenuProps } from "@astryxdesign/core/MoreMenu";
import { Tab, TabList } from "@astryxdesign/core/TabList";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { useEffect, useMemo, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { documentSearch } from "../evidence-documents/route";
import { classificationLabels, type Classification } from "../evidence-documents/transport";
import { hrefForViewSearch } from "../routes/paths";
import { documentName } from "../shared/documentName";
import { REGISTER_PAGE_SIZE } from "../shared/limits";
import { DateText } from "../ui/DateText";
import { useRecordTitle } from "../ui/documentTitle";
import { useActionToast } from "../ui/feedback";
import {
  ContentStack,
  DetailRegion,
  Facts,
  InlineFact,
  InlineFacts,
  ItemLines,
  MachineText,
  Page,
  PageFailure,
  ProseMeasure,
  Region,
  RegisterTable,
  Rows,
  TabPanel,
  TechnicalDetails,
  Timeline,
  TimelineEntry,
} from "../ui/layout";
import { OutcomeSection } from "../ui/layout/OutcomePanel";
import { usePageHostContext } from "../ui/layout/PageHostContext";
import { WayfindingBreadcrumbs } from "../ui/layout/WayfindingBreadcrumbs";
import { Person, personName } from "../ui/Person";
import { PageSkeleton } from "../ui/states/PageSkeleton";
import { DueText } from "../ui/status/DueText";
import { StatusMark } from "../ui/status/StatusMark";
import { WrittenText } from "../ui/WrittenText";
import { reachesSection } from "../workspace-session/capabilities";
import {
  canApproveChangeIndependently,
  canCloseChange,
  canCreateChange,
  canEditChange,
  canImplementChange,
  canManageChanges,
  canRecordNotCarriedOut,
  canRejectChange,
  canReturnToDraft,
  canSubmitChange,
  isAwaitingOtherApprover,
  isBlockedSelfApproval,
  resolveChangePrimaryAction,
  type ChangeActionKind,
} from "./changeActions";
import {
  ApproveChangeDialog,
  CloseChangeDialog,
  NotCarriedOutDialog,
  RejectChangeDialog,
  ReturnToDraftDialog,
  SubmitForApprovalDialog,
} from "./ChangeApprovalDialogs";
import { ChangeDocumentPeek } from "./ChangeDocumentPeek";
import { ChangeImplementationDrawer } from "./ChangeImplementationDrawer";
import { CHANGE_APPROVAL_ID, ChangeOutcome } from "./ChangeOutcome";
import { ChangeRecordFormDrawer } from "./ChangeRecordFormDrawer";
import { NoOtherApprover } from "./NoOtherApprover";
import { ChangeOutcomeText, ChangeStateText, EmergencyApprovalStatusText } from "./ChangeStatusText";
import {
  CHANGE_CATEGORY_LABEL_KEYS,
  CHANGE_CATEGORY_SHORT_LABEL_KEYS,
  CHANGE_CHECKLIST_KEYS,
  CHANGE_HISTORY_ACTION_LABEL_KEYS,
  CHANGE_HISTORY_ACTION_SIGNS,
  CHANGE_SOURCE_LABEL_KEYS,
  CHANGE_STATE_LABEL_KEYS,
  CHANGE_TYPE_LABEL_KEYS,
  effectiveChecklist,
  isPreApproved,
} from "./constants";
import { useChangeMutationsSync, useChangeRecordQuery, useChangeSystemsQuery, otherChangeApproverStatus } from "./queries";
import {
  buildChangeRecordSearch,
  changeRegisterHref,
  isValidChangeId,
  parseChangeRecordTab,
  parseChangeRegisterRoute,
  type ChangeRecordTab,
} from "./route";
import type { ChangeEvidenceDocument, ChangeHistoryEvent, ChangeRecord } from "./types";
import { Pager, RecordNotFound } from "../ui/states";

function renderTimeFact(record: ChangeRecord) {
  if (
    record.changeType === "emergency"
    && record.state === "implemented"
    && record.approvedAt === null
    && record.emergencyApprovalStatus !== "not_applicable"
    && (record.actualAt || record.emergencyApprovalDueAt)
  ) {
    return (
      <ItemLines>
        {record.actualAt && (
          <Text><Trans ns="security-operations" i18nKey="changes.actualAt" components={{ date: <DateText value={record.actualAt} withTime /> }} /></Text>
        )}
        {record.emergencyApprovalDueAt && (
          <DueText
            date={record.emergencyApprovalDueAt}
            state={record.emergencyApprovalStatus === "overdue" ? "overdue" : "due_soon"}
          />
        )}
      </ItemLines>
    );
  }
  if (record.actualAt) {
    return <Text><Trans ns="security-operations" i18nKey="changes.actualAt" components={{ date: <DateText value={record.actualAt} withTime /> }} /></Text>;
  }
  if (record.plannedAt) {
    return <Text color="secondary"><Trans ns="security-operations" i18nKey="changes.plannedAt" components={{ date: <DateText value={record.plannedAt} withTime /> }} /></Text>;
  }
  return null;
}

function renderApprovalDetail(
  access: WorkspaceAccess,
  record: ChangeRecord,
  blockedSelfApproval: boolean,
  noOtherApprover: boolean,
) {
  if (record.approvedAt) {
    const sourceApprovalLabel = record.changeType === "standard"
      ? translate("changes.standardPreApproved")
      : record.source === "csv_import"
        ? translate("changes.importedApproval")
        : translate("changes.externalApproval");
    return (
      <ItemLines>
        {record.approvedBy ? (
          <Person
            person={record.approvedBy}
            secondary={translate(
              record.submittedBy?.id === record.approvedBy.id ? "changes.approverSubmitted" : "changes.approver",
            )}
            inline
          />
        ) : (
          <Text color="secondary">{sourceApprovalLabel}</Text>
        )}
        <Text><Trans ns="security-operations" i18nKey="changes.approvalDate" components={{ date: <DateText value={record.approvedAt} withTime /> }} /></Text>
        {record.approvalNote && <WrittenText>{record.approvalNote}</WrittenText>}
      </ItemLines>
    );
  }
  if (isPreApproved(record)) {
    return <Text color="secondary">{translate("changes.standardPreApproved")}</Text>;
  }
  if (record.rejectedAt) {
    return (
      <ItemLines>
        {record.rejectedBy && <Person person={record.rejectedBy} secondary={translate("changes.rejectedBy")} inline />}
        <Text>
          <Trans
            ns="security-operations"
            i18nKey={record.rejectionReason ? "changes.rejectionWithReason" : "changes.rejectionDate"}
            components={{ date: <DateText value={record.rejectedAt} withTime />, reason: <>{record.rejectionReason}</> }}
          />
        </Text>
      </ItemLines>
    );
  }
  if (record.implementedWithoutApproval) {
    return <StatusMark form="attention" label={translate(CHANGE_STATE_LABEL_KEYS.implemented_without_approval)} />;
  }
  if (
    record.changeType === "emergency"
    && record.state === "implemented"
    && record.emergencyApprovalStatus !== "not_applicable"
  ) {
    return (
      <ItemLines>
        <EmergencyApprovalStatusText
          status={record.emergencyApprovalStatus}
          dueAt={record.emergencyApprovalDueAt}
        />
        {noOtherApprover ? (
          <NoOtherApprover access={access} />
        ) : blockedSelfApproval ? (
          <Text color="secondary">{translate("changes.waitingForApprover")}</Text>
        ) : null}
      </ItemLines>
    );
  }
  if (noOtherApprover && record.state === "awaiting_approval") {
    return <NoOtherApprover access={access} />;
  }
  if (blockedSelfApproval) {
    return <Text color="secondary">{translate("changes.waitingForApprover")}</Text>;
  }
  return <Text color="secondary">{translate("changes.notApproved")}</Text>;
}

function renderImplementationApproval(record: ChangeRecord) {
  if (record.changeType === "emergency") {
    if (record.implementedWithoutApproval && record.approvedAt === null && record.rejectedAt === null) {
      return <StatusMark form="attention" label={translate(CHANGE_STATE_LABEL_KEYS.implemented_without_approval)} />;
    }
    return (
      <ItemLines>
        <EmergencyApprovalStatusText
          status={record.emergencyApprovalStatus}
          dueAt={record.emergencyApprovalDueAt}
        />
        {record.approvedAt ? (
          <Text type="supporting" color="secondary">
            <Trans
              ns="security-operations"
              i18nKey={record.approvedBy ? "changes.approvalBy" : "changes.approvalDate"}
              components={{
                date: <DateText value={record.approvedAt} withTime />,
                person: <>{record.approvedBy && personName(record.approvedBy)}</>,
              }}
            />
          </Text>
        ) : record.rejectedAt ? (
          <Text type="supporting" color="secondary">
            <Trans
              ns="security-operations"
              i18nKey={record.rejectedBy ? "changes.rejectionBy" : "changes.rejectionDate"}
              components={{
                date: <DateText value={record.rejectedAt} withTime />,
                person: <>{record.rejectedBy && personName(record.rejectedBy)}</>,
              }}
            />
          </Text>
        ) : record.emergencyApprovalDueAt
          && (record.emergencyApprovalStatus === "pending" || record.emergencyApprovalStatus === "overdue") ? (
            <Text type="supporting" color="secondary">
              <Trans ns="security-operations" i18nKey="changes.dueDate" components={{ date: <DateText value={record.emergencyApprovalDueAt} withTime /> }} />
            </Text>
          ) : null}
      </ItemLines>
    );
  }
  if (record.approvedAt) {
    return (
      <ItemLines>
        <StatusMark form="done" label={record.changeType === "standard" ? translate("changes.preApproved") : translate("changes.approved")} />
        <Text type="supporting" color="secondary">
          {record.approvedBy ? (
            <Trans
              ns="security-operations"
              i18nKey="changes.dateAndPerson"
              components={{
                date: <DateText value={record.approvedAt} withTime />,
                person: <>{personName(record.approvedBy)}</>,
              }}
            />
          ) : <DateText value={record.approvedAt} withTime />}
        </Text>
      </ItemLines>
    );
  }
  if (isPreApproved(record)) {
    return <Text color="secondary">{translate("changes.standardPreApproved")}</Text>;
  }
  if (record.rejectedAt) {
    return (
      <ItemLines>
        <StatusMark form="plain" label={translate("changes.rejected")} />
        <Text type="supporting" color="secondary">
          {record.rejectedBy ? (
            <Trans
              ns="security-operations"
              i18nKey="changes.dateAndPerson"
              components={{
                date: <DateText value={record.rejectedAt} withTime />,
                person: <>{personName(record.rejectedBy)}</>,
              }}
            />
          ) : <DateText value={record.rejectedAt} withTime />}
        </Text>
      </ItemLines>
    );
  }
  if (record.implementedWithoutApproval) {
    return <StatusMark form="attention" label={translate(CHANGE_STATE_LABEL_KEYS.implemented_without_approval)} />;
  }
  return <Text color="secondary">{translate("changes.notApproved")}</Text>;
}

function HistoryEntry({ event }: { event: ChangeHistoryEvent }) {
  const { t } = useTranslation("security-operations");
  const changes = event.fromState && event.toState && event.fromState !== event.toState
    ? [{ key: "state", label: t("changes.state"), before: t(CHANGE_STATE_LABEL_KEYS[event.fromState]), after: t(CHANGE_STATE_LABEL_KEYS[event.toState]) }]
    : undefined;
  return (
    <TimelineEntry
      {...CHANGE_HISTORY_ACTION_SIGNS[event.action]}
      title={t(CHANGE_HISTORY_ACTION_LABEL_KEYS[event.action])}
      at={<DateText value={event.occurredAt} withTime />}
      by={[event.actor ? <Person key="by" person={event.actor} inline /> : t("changes.unknownMember")]}
      changes={changes}
    >
      {event.note && <WrittenText as="p">{event.note}</WrittenText>}
    </TimelineEntry>
  );
}

function classificationLabel(value: string): string {
  return Object.hasOwn(classificationLabels, value)
    ? classificationLabels[value as Classification]
    : value;
}

function EvidenceDocumentsTable({
  documents,
  opensDocuments,
  onOpenDocument,
}: {
  documents: readonly ChangeEvidenceDocument[];
  opensDocuments: boolean;
  onOpenDocument: (documentId: string) => void;
}) {
  const { t } = useTranslation("security-operations");
  const renderDocumentTitle = (doc: ChangeEvidenceDocument, emphasize: boolean) => {
    if (!opensDocuments) {
      return emphasize ? <Text weight="semibold">{documentName(doc.title)}</Text> : <Text>{documentName(doc.title)}</Text>;
    }
    return (
      <Link
        href={hrefForViewSearch(documentSearch(doc.documentId))}
        color="inherit"
        onClick={(event) => {
          if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey || event.button !== 0) return;
          event.preventDefault();
          onOpenDocument(doc.documentId);
        }}
      >
        {documentName(doc.title)}
      </Link>
    );
  };

  const narrowColumns: TableColumn<ChangeEvidenceDocument>[] = [
    {
      key: "document",
      header: t("changes.document"),
      width: proportional(1),
      renderCell: (doc) => (
        <ItemLines>
          {renderDocumentTitle(doc, true)}
          <InlineFacts>
            <InlineFact>{t("changes.versionNumber", { value: formatInlineCount(doc.version) })}</InlineFact>
            <InlineFact>{classificationLabel(doc.classification)}</InlineFact>
            <InlineFact><DateText value={doc.linkedAt} withTime /></InlineFact>
          </InlineFacts>
        </ItemLines>
      ),
    },
  ];

  const desktopColumns: TableColumn<ChangeEvidenceDocument>[] = [
    {
      key: "title",
      header: t("changes.document"),
      width: proportional(2),
      renderCell: (doc) => (
        <ItemLines>
          {renderDocumentTitle(doc, false)}
          {doc.fileName && <Text type="supporting" color="secondary">{doc.fileName}</Text>}
        </ItemLines>
      ),
    },
    {
      key: "classification",
      header: t("changes.classification"),
      renderCell: (doc) => <Text color="secondary">{classificationLabel(doc.classification)}</Text>,
    },
    {
      key: "version",
      header: t("changes.version"),
      renderCell: (doc) => <Text hasTabularNumbers>{t("changes.versionNumber", { value: formatInlineCount(doc.version) })}</Text>,
    },
    {
      key: "linkedBy",
      header: t("changes.linkedBy"),
      width: proportional(1.5),
      renderCell: (doc) => <Person person={doc.linkedBy} emptyLabel={t("changes.unknownMember")} />,
    },
    {
      key: "linkedAt",
      header: t("changes.linked"),
      width: proportional(1.5),
      renderCell: (doc) => <Text><DateText value={doc.linkedAt} withTime /></Text>,
    },
  ];

  return (
    <RegisterTable
      kind="records"
      aria-label={t("changes.linkedDocuments")}
      data={documents}
      idKey="documentId"
      verticalAlign="middle"
      columns={desktopColumns}
      narrowColumns={narrowColumns}
    />
  );
}

/**
 * Heavy record page for one non-code change (`/changes/$changeId`).
 * Follows Astryx `detail-page` + `table-page` (facts strip) capped at `contentWidth={960}`,
 * `DESIGN.md` pattern 1, `DESIGN-BAR.md`, and `DESIGN-GATE.md` checks 1–14.
 */
export default function ChangeRecordPage({
  access,
  changeId,
  search,
  onNavigateSearch,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  changeId: string;
  search: string;
  onNavigateSearch: (nextSearch: string, options?: { replace?: boolean; settled?: boolean }) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("security-operations");
  const host = usePageHostContext();
  const toast = useActionToast();
  const headingRef = useRef<HTMLHeadingElement>(null);
  const tab = parseChangeRecordTab(search);
  const registerRoute = useMemo(() => {
    const parsed = parseChangeRegisterRoute(search);
    const { peekId: _peekId, ...filters } = parsed;
    return filters;
  }, [search]);
  const registerHref = changeRegisterHref({ ...registerRoute, peekId: null });
  const validId = isValidChangeId(changeId);

  const [historyCursors, setHistoryCursors] = useState<string[]>([]);
  const historyBefore = historyCursors.at(-1) ?? null;
  const historyPage = historyCursors.length + 1;

  const { detail, loadedAt, loading, fetching, notFound, error, retry } = useChangeRecordQuery(
    access,
    validId ? changeId : null,
    onAccessChange,
    historyBefore,
  );
  const { invalidateListAndRecord } = useChangeMutationsSync(access);
  const [activeAction, setActiveAction] = useState<ChangeActionKind | null>(null);
  const [openDocumentId, setOpenDocumentId] = useState<string | null>(null);

  const change = detail?.change;
  const needsApproverCheck = Boolean(
    change
    && canManageChanges(access)
    && (
      isAwaitingOtherApprover(access, change)
      || (change.changeType === "emergency" && change.state === "implemented" && change.approvedAt === null)
    ),
  );
  const otherApprover = otherChangeApproverStatus(
    access,
    change,
    needsApproverCheck,
  );
  const systemsQuery = useChangeSystemsQuery(
    access,
    Boolean(change && !change.systemScopeEntryId && canCreateChange(access) && access.workspaceId !== "demo"),
  );
  const hasInScopeSystems = systemsQuery.data !== undefined ? systemsQuery.data.length > 0 : undefined;
  useRecordTitle(change?.title);
  useEffect(() => {
    setOpenDocumentId(null);
  }, [changeId]);
  useEffect(() => {
    if (change?.id) headingRef.current?.focus();
  }, [change?.id]);
  // An action takes its own button away once the new state is read: go on from the title.
  useEffect(() => {
    if (document.activeElement === document.body) headingRef.current?.focus({ preventScroll: true });
  }, [change?.state]);

  function handleTabChange(nextTab: string) {
    const target: ChangeRecordTab = nextTab === "implementation" || nextTab === "history" ? nextTab : "overview";
    onNavigateSearch(buildChangeRecordSearch(changeId, target, registerRoute), { replace: true, settled: true });
  }

  function handleSaved(saved: ChangeRecord, message: string) {
    setActiveAction(null);
    setHistoryCursors([]);
    invalidateListAndRecord(saved.id);
    toast.done(message);
  }

  function goToHistoryPage(targetPage: number) {
    if (fetching) return;
    if (targetPage > historyPage && detail?.nextHistoryBefore) {
      setHistoryCursors((current) => [...current, detail.nextHistoryBefore!]);
    } else if (targetPage < historyPage) {
      setHistoryCursors((current) => current.slice(0, Math.max(0, targetPage - 1)));
    }
  }

  const breadcrumbs = (current: string) => (
    <Breadcrumbs label={t("changes.navigation")}>
      <BreadcrumbItem href={registerHref}>{t("changes.changes")}</BreadcrumbItem>
      <BreadcrumbItem isCurrent>{current}</BreadcrumbItem>
    </Breadcrumbs>
  );

  if (!validId || notFound) {
    return (
      <Page type="record" title={t("changes.record")} breadcrumbs={breadcrumbs(t("changes.notFound"))}>
        <RecordNotFound title={t("changes.recordNotFound")} back={{ href: registerHref, label: t("changes.backToChanges") }} />
      </Page>
    );
  }

  if (!detail && loading) {
    return (
      <Page type="record" hideHeader>
        <ContentStack>
          <WayfindingBreadcrumbs
            areaBreadcrumbs={host?.areaBreadcrumbs}
            screenBreadcrumbs={breadcrumbs(t("changes.loading"))}
          />
          <PageSkeleton kind="record" label={t("changes.loadingRecord")} hasSummary hasOutcome hasTabs />
        </ContentStack>
      </Page>
    );
  }

  if (!detail) {
    return (
      <Page type="record" breadcrumbs={breadcrumbs(t("changes.loadError"))} title={t("changes.record")}>
        <PageFailure
          kind="load"
          title={t("changes.recordLoadFailed")}
          description={t("changes.retryRecord")}
          onRetry={retry}
        />
      </Page>
    );
  }

  const record = detail.change;
  const soloEmergencyClose = otherApprover === "none";
  const primary = resolveChangePrimaryAction(access, record, soloEmergencyClose);
  const canEdit = canEditChange(access, record);
  const canImplement = canImplementChange(access, record);
  const canReturn = canReturnToDraft(access, record);
  const blockedSelfApproval = isBlockedSelfApproval(access, record);
  const opensDocuments = access.role === "operator"
    && access.workspaceId !== "demo"
    && reachesSection(access, "evidenceDocuments");

  const menuItems: MoreMenuProps["items"] = [];
  if (canEdit) {
    menuItems.push({ label: t("changes.editDetails"), onClick: () => setActiveAction("edit") });
  }
  if (canSubmitChange(access, record) && primary?.kind !== "submit") {
    menuItems.push({ label: t("changes.submit"), onClick: () => setActiveAction("submit") });
  }
  if (canReturn) {
    menuItems.push({ label: t("changes.returnToDraft"), onClick: () => setActiveAction("return_to_draft") });
  }
  if (canApproveChangeIndependently(access, record) && primary?.kind !== "approve") {
    menuItems.push({
      label: record.changeType === "emergency" && record.state === "implemented"
        ? t("changes.approveEmergency")
        : t("changes.approve"),
      onClick: () => setActiveAction("approve"),
    });
  }
  if (canImplement && primary?.kind !== "implement") {
    menuItems.push({ label: t("changes.recordImplementation"), onClick: () => setActiveAction("implement") });
  }
  if (canRecordNotCarriedOut(access, record)) {
    menuItems.push({ label: t("changes.recordNotCarriedOut"), onClick: () => setActiveAction("not_carried_out") });
  }
  if (canCloseChange(access, record, soloEmergencyClose) && primary?.kind !== "close") {
    menuItems.push({
      label: record.changeType === "emergency" && record.approvedAt === null
        ? t("changes.closeWithoutApproval")
        : t("changes.close"),
      onClick: () => setActiveAction("close"),
    });
  }
  if (canRejectChange(access, record)) {
    if (menuItems.length > 0) menuItems.push({ type: "divider" });
    menuItems.push({
      label: t("changes.reject"),
      variant: "destructive",
      onClick: () => setActiveAction("reject"),
    });
  }

  const timeFact = renderTimeFact(record);
  const checklist = effectiveChecklist(record, hasInScopeSystems);
  const completedChecklist = checklist.filter(Boolean).length;
  const evidenceCount = detail.evidenceDocuments.length;
  const historyCount = detail.history.length;
  const historyPaginated = historyPage > 1 || detail.nextHistoryBefore !== null;
  const historyMeta = historyPaginated
    ? t("changes.pageHistory", { count: historyCount, page: formatInlineCount(historyPage), value: formatInlineCount(historyCount) })
    : t("changes.historyCount", { count: historyCount, value: formatInlineCount(historyCount) });

  const overlays = (
    <>
      <ChangeRecordFormDrawer
        isOpen={activeAction === "edit"}
        access={access}
        record={record}
        onClose={() => setActiveAction(null)}
        onSaved={handleSaved}
        onAccessChange={onAccessChange}
      />
      <ChangeImplementationDrawer
        isOpen={activeAction === "implement"}
        access={access}
        record={record}
        onClose={() => setActiveAction(null)}
        onSaved={handleSaved}
        onAccessChange={onAccessChange}
      />
      <SubmitForApprovalDialog
        isOpen={activeAction === "submit"}
        access={access}
        record={record}
        onStale={invalidateListAndRecord}
        onClose={() => setActiveAction(null)}
        onSaved={handleSaved}
        onAccessChange={onAccessChange}
      />
      <ReturnToDraftDialog
        isOpen={activeAction === "return_to_draft"}
        access={access}
        record={record}
        onClose={() => setActiveAction(null)}
        onSaved={handleSaved}
        onAccessChange={onAccessChange}
      />
      <ApproveChangeDialog
        isOpen={activeAction === "approve"}
        access={access}
        record={record}
        onStale={invalidateListAndRecord}
        onClose={() => setActiveAction(null)}
        onSaved={handleSaved}
        onAccessChange={onAccessChange}
      />
      <RejectChangeDialog
        isOpen={activeAction === "reject"}
        access={access}
        record={record}
        onStale={invalidateListAndRecord}
        onClose={() => setActiveAction(null)}
        onSaved={handleSaved}
        onAccessChange={onAccessChange}
      />
      <NotCarriedOutDialog
        isOpen={activeAction === "not_carried_out"}
        access={access}
        record={record}
        onClose={() => setActiveAction(null)}
        onSaved={handleSaved}
        onAccessChange={onAccessChange}
      />
      <CloseChangeDialog
        isOpen={activeAction === "close"}
        access={access}
        record={record}
        allowSoloEmergencyClose={soloEmergencyClose}
        onApproverChange={() => invalidateListAndRecord(change?.id)}
        onClose={() => setActiveAction(null)}
        onSaved={handleSaved}
        onAccessChange={onAccessChange}
      />
      <ChangeDocumentPeek
        access={access}
        documentId={openDocumentId}
        onClose={() => setOpenDocumentId(null)}
        onAccessChange={onAccessChange}
      />
    </>
  );

  const refreshNotice = error ? (
    <PageFailure
      kind="refresh"
      title={t("changes.recordRefreshFailed")}
      description={loadedAt ? undefined : t("changes.lastRecord")}
      loadedAt={loadedAt || undefined}
      onRetry={retry}
    />
  ) : undefined;

  return (
    <Page
      type="record"
      breadcrumbs={breadcrumbs(record.title)}
      title={record.title}
      summary={t("changes.recordSummary", {
        id: record.id,
        type: t(CHANGE_TYPE_LABEL_KEYS[record.changeType]),
        category: t(CHANGE_CATEGORY_SHORT_LABEL_KEYS[record.category]),
      })}
      isSummaryQuiet
      headingRef={headingRef}
      status={<ChangeStateText state={record.state} implementedWithoutApproval={record.implementedWithoutApproval} />}
      primaryAction={primary ? (
        <Button label={t(primary.labelKey)} variant="primary" onClick={() => setActiveAction(primary.kind)} />
      ) : undefined}
      secondaryActions={menuItems.length > 0 ? (
        <MoreMenu
          label={t("changes.moreActions", { title: record.title })}
          alignment="end"
          items={menuItems}
        />
      ) : undefined}
      notice={refreshNotice}
      tabs={(
        <TabList role="tablist" value={tab} onChange={handleTabChange} aria-label={t("changes.sections")}>
          <Tab value="overview" label={t("changes.overview")} panelId="change-tab-overview" />
          <Tab
            value="implementation"
            label={t("changes.implementation")}
            panelId="change-tab-implementation"
          />
          <Tab
            value="history"
            label={t("changes.history")}
            panelId="change-tab-history"
          />
        </TabList>
      )}
      facts={(
        <Facts placement="page">
          {record.changeType === "emergency" && (
            <MetadataListItem label={t("changes.type")}>
              <Text>{t("changes.permanentEmergency")}</Text>
            </MetadataListItem>
          )}
          <MetadataListItem label={t("changes.requester")}>
            <Person person={record.requester} emptyLabel={t("changes.unknownMember")} />
          </MetadataListItem>
          {timeFact && (
            <MetadataListItem label={t("changes.time")}>
              {timeFact}
            </MetadataListItem>
          )}
          <MetadataListItem label={t("changes.source")}>
            <Text>
              {record.sourceName
                ? t("changes.sourceWithName", { source: t(CHANGE_SOURCE_LABEL_KEYS[record.source]), name: record.sourceName })
                : t(CHANGE_SOURCE_LABEL_KEYS[record.source])}
            </Text>
          </MetadataListItem>
        </Facts>
      )}
      plainFacts
      leadFacts={[t("changes.requester"), t("changes.time")]}
      overlays={overlays}
    >
      {tab === "overview" && (
        <TabPanel id="change-tab-overview" aria-label={t("changes.overview")}>
          <ChangeOutcome record={record} hasNoApprover={otherApprover === "none"} onSelectTab={handleTabChange} />
          {/* Read the way an approver reads a change: what changes, its risk, how it was tested, how to undo it, then
              who approved it. The source is in the facts strip. */}
          <Region
            title={t("changes.changeDetails")}
            actions={canEdit ? (
              <Button label={t("changes.editDetails")} variant="secondary" onClick={() => setActiveAction("edit")} />
            ) : undefined}
          >
            <ContentStack>
              <ProseMeasure>
                {record.description.trim() ? (
                  <WrittenText>{record.description}</WrittenText>
                ) : (
                  <Text color="secondary">{t("changes.notRecorded")}</Text>
                )}
              </ProseMeasure>
              <Facts placement="page">
                <MetadataListItem label={t("changes.category")}>
                  <Text>{t(CHANGE_CATEGORY_LABEL_KEYS[record.category])}</Text>
                </MetadataListItem>
                {record.systemName && (
                  <MetadataListItem label={t("changes.targetSystem")}>
                    <Text>{record.systemName}</Text>
                  </MetadataListItem>
                )}
                {record.plannedAt && record.actualAt && (
                  <MetadataListItem label={t("changes.plannedTime")}>
                    <Text><DateText value={record.plannedAt} withTime /></Text>
                  </MetadataListItem>
                )}
                {record.linkedTicketRef && (
                  <MetadataListItem label={t("changes.linkedTicket")}>
                    <MachineText>{record.linkedTicketRef}</MachineText>
                  </MetadataListItem>
                )}
                {record.importedAt && (
                  <MetadataListItem label={t("changes.imported")}>
                    <Text><DateText value={record.importedAt} withTime /></Text>
                  </MetadataListItem>
                )}
              </Facts>
              <TechnicalDetails
                facts={[{ label: t("changes.externalReference"), value: record.externalRef ? <MachineText>{record.externalRef}</MachineText> : null }]}
              />
            </ContentStack>
          </Region>

          <DetailRegion title={t("changes.riskAndImpact")}>
            {record.riskImpactNote?.trim()
              ? <WrittenText>{record.riskImpactNote}</WrittenText>
              : <Text color="secondary">{t("changes.notRecorded")}</Text>}
          </DetailRegion>

          <DetailRegion title={t("changes.testing")}>
            {record.testingNote?.trim()
              ? <WrittenText>{record.testingNote}</WrittenText>
              : <Text color="secondary">{t("changes.notRecorded")}</Text>}
          </DetailRegion>

          <DetailRegion title={t("changes.rollbackPlan")}>
            {record.rollbackPlan?.trim()
              ? <WrittenText>{record.rollbackPlan}</WrittenText>
              : <Text color="secondary">{t("changes.notRecorded")}</Text>}
          </DetailRegion>

          <OutcomeSection id={CHANGE_APPROVAL_ID} title={record.closedAt ? t("changes.approvalAndClosure") : t("changes.approval")}>
            {renderApprovalDetail(access, record, blockedSelfApproval, soloEmergencyClose)}
            {record.closedAt && (
              <ItemLines>
                {record.closedBy && <Person person={record.closedBy} secondary={record.state === "not_carried_out" ? undefined : t("changes.closedBy")} inline />}
                <Text><Trans ns="security-operations" i18nKey={record.state === "not_carried_out" ? "changes.notCarriedOutDate" : "changes.closedDate"} components={{ date: <DateText value={record.closedAt} withTime /> }} /></Text>
                {record.closureNote && <WrittenText>{record.closureNote}</WrittenText>}
              </ItemLines>
            )}
          </OutcomeSection>

          <Region
            title={t("changes.approvalChecklist")}
            meta={t("changes.checklistCompleted", { done: formatInlineCount(completedChecklist), total: formatInlineCount(CHANGE_CHECKLIST_KEYS.length) })}
          >
            <Rows aria-label={t("changes.approvalChecklist")}>
              {CHANGE_CHECKLIST_KEYS.map((stepKey, index) => {
                const checked = Boolean(checklist[index]);
                return (
                  <ListItem
                    key={index}
                    startContent={checked
                      ? <Icon icon="check" size="sm" color="success" />
                      : <Icon icon="oc:notRun" size="sm" color="secondary" />}
                    label={(
                      <>
                        <Text>{t(stepKey)}</Text>
                        <VisuallyHidden>{checked ? t("changes.completed") : t("changes.notCompleted")}</VisuallyHidden>
                      </>
                    )}
                  />
                );
              })}
            </Rows>
          </Region>
        </TabPanel>
      )}

      {tab === "implementation" && (
        <TabPanel id="change-tab-implementation" aria-label={t("changes.implementation")}>
          <Region title={t("changes.implementationRecord")}>
            {record.implementedAt ? (
              <Facts placement="page">
                <MetadataListItem label={t("changes.outcome")}>
                  {record.outcome
                    ? <ChangeOutcomeText outcome={record.outcome} />
                    : <Text color="secondary">{t("changes.notRecorded")}</Text>}
                </MetadataListItem>
                <MetadataListItem label={t("changes.approval")}>
                  {renderImplementationApproval(record)}
                </MetadataListItem>
                {record.implementedBy?.id !== record.requester?.id && (
                  <MetadataListItem label={t("changes.implementedBy")}>
                    <Person person={record.implementedBy} emptyLabel={t("changes.unknownMember")} />
                  </MetadataListItem>
                )}
                {record.actualAt && (
                  <MetadataListItem label={t("changes.actualTime")}>
                    <Text><DateText value={record.actualAt} withTime /></Text>
                  </MetadataListItem>
                )}
                {record.implementedAt !== record.actualAt && (
                  <MetadataListItem label={t("changes.recordedAt")}>
                    <Text><DateText value={record.implementedAt} withTime /></Text>
                  </MetadataListItem>
                )}
              </Facts>
            ) : (
              <FirstUse variant="first-use" action={canImplement
                ? <Button label={t("changes.recordImplementation")} variant="secondary" onClick={() => setActiveAction("implement")} />
                : undefined}>
                {t(record.state === "not_carried_out" ? "changes.opening.notCarriedOut" : "changes.notImplemented")}
              </FirstUse>
            )}
          </Region>

          {record.implementedAt && (
            <DetailRegion title={t("changes.implementationNotes")}>
              {record.implementationNotes?.trim()
                ? <WrittenText>{record.implementationNotes}</WrittenText>
                : <Text color="secondary">{t("changes.notRecorded")}</Text>}
            </DetailRegion>
          )}

          {evidenceCount > 0 && (
            <Region
              title={t("changes.linkedEvidence")}
              meta={t("changes.documents", { count: evidenceCount, value: formatInlineCount(evidenceCount) })}
            >
              <EvidenceDocumentsTable
                documents={detail.evidenceDocuments}
                opensDocuments={opensDocuments}
                onOpenDocument={setOpenDocumentId}
              />
            </Region>
          )}
        </TabPanel>
      )}

      {tab === "history" && (
        <TabPanel id="change-tab-history" aria-label={t("changes.history")}>
          <Region title={t("changes.auditTimeline")} meta={historyMeta}>
            {historyCount > 0 ? (
              <ContentStack>
                <Timeline aria-label={t("changes.changeHistory")}>
                  {detail.history.map((event) => (
                    <HistoryEntry key={event.id} event={event} />
                  ))}
                </Timeline>
                {historyPaginated && (
                  <Pager
                    label={t("changes.historyPages")}
                    page={historyPage}
                    pageSize={REGISTER_PAGE_SIZE}
                    itemCount={historyCount}
                    hasMore={detail.nextHistoryBefore !== null}
                    isDisabled={fetching}
                    onChange={goToHistoryPage}
                  />
                )}
              </ContentStack>
            ) : (
              <EmptyState
                isCompact
                headingLevel={3}
                title={t("changes.noHistory")}
              />
            )}
          </Region>
        </TabPanel>
      )}
    </Page>
  );
}
