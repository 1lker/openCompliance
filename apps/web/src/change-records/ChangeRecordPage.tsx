import { Banner } from "@astryxdesign/core/Banner";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu, type MoreMenuProps } from "@astryxdesign/core/MoreMenu";
import { Pagination } from "@astryxdesign/core/Pagination";
import { Tab, TabList } from "@astryxdesign/core/TabList";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { useEffect, useMemo, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { documentSearch } from "../evidence-documents/route";
import { classificationLabels, type Classification } from "../evidence-documents/transport";
import { hrefForViewSearch } from "../routes/paths";
import { useIsNarrow } from "../ui/breakpoints";
import { DateText } from "../ui/DateText";
import { useRecordTitle } from "../ui/documentTitle";
import { useActionToast } from "../ui/feedback";
import {
  ContentStack,
  Facts,
  InlineFact,
  InlineFacts,
  ItemLines,
  MachineText,
  Page,
  PageFailure,
  Region,
  RegisterTable,
  Rows,
  TabPanel,
} from "../ui/layout";
import { usePageHostContext } from "../ui/layout/PageHostContext";
import { WayfindingBreadcrumbs } from "../ui/layout/WayfindingBreadcrumbs";
import { Person, personName, UNKNOWN_MEMBER_LABEL } from "../ui/Person";
import { PageSkeleton } from "../ui/states/PageSkeleton";
import { DueText } from "../ui/status/DueText";
import { StatusMark } from "../ui/status/StatusMark";
import { WrittenText } from "../ui/WrittenText";
import { reachesSection } from "../workspace-session/capabilities";
import {
  canApproveChangeIndependently,
  canApproveChanges,
  canCloseChange,
  canCreateChange,
  canEditChange,
  canImplementChange,
  canManageChanges,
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
  RejectChangeDialog,
  ReturnToDraftDialog,
  SubmitForApprovalDialog,
} from "./ChangeApprovalDialogs";
import { ChangeDocumentPeek } from "./ChangeDocumentPeek";
import { ChangeImplementationDrawer } from "./ChangeImplementationDrawer";
import { ChangeRecordFormDrawer } from "./ChangeRecordFormDrawer";
import { ChangeOutcomeText, ChangeStateText, EmergencyApprovalStatusText } from "./ChangeStatusText";
import {
  CHANGE_CATEGORY_LABELS,
  CHANGE_CATEGORY_SHORT_LABELS,
  CHANGE_CHECKLIST_STEPS,
  CHANGE_HISTORY_ACTION_LABELS,
  CHANGE_SOURCE_LABELS,
  CHANGE_STATE_LABELS,
  CHANGE_TYPE_LABELS,
  effectiveChecklist,
} from "./constants";
import { useChangeMutationsSync, useChangeRecordQuery, useChangeSystemsQuery, useHasOtherChangeApprover } from "./queries";
import {
  buildChangeRecordSearch,
  changeRegisterHref,
  isValidChangeId,
  parseChangeRecordTab,
  parseChangeRegisterRoute,
  type ChangeRecordTab,
} from "./route";
import type { ChangeEvidenceDocument, ChangeHistoryEvent, ChangeRecord } from "./types";

function renderTimeFact(record: ChangeRecord) {
  if (
    record.changeType === "emergency"
    && record.state === "implemented"
    && record.approvedAt === null
    && record.emergencyApprovalStatus !== "not_applicable"
  ) {
    return (
      <ItemLines>
        {record.actualAt && (
          <Text>Actual: <DateText value={record.actualAt} withTime /></Text>
        )}
        {record.emergencyApprovalDueAt ? (
          <DueText
            date={record.emergencyApprovalDueAt}
            state={record.emergencyApprovalStatus === "overdue" ? "overdue" : "due_soon"}
          />
        ) : (
          <EmergencyApprovalStatusText
            status={record.emergencyApprovalStatus}
            dueAt={null}
          />
        )}
      </ItemLines>
    );
  }
  if (record.actualAt) {
    return <Text>Actual: <DateText value={record.actualAt} withTime /></Text>;
  }
  if (record.plannedAt) {
    return <Text color="secondary">Planned: <DateText value={record.plannedAt} withTime /></Text>;
  }
  return <Text color="secondary">No time recorded</Text>;
}

function renderApprovalDetail(
  record: ChangeRecord,
  blockedSelfApproval: boolean,
  noOtherApprover: boolean,
) {
  if (record.approvedAt) {
    const sourceApprovalLabel = record.changeType === "standard"
      ? "Pre-approved standard change"
      : record.source === "csv_import"
        ? "Imported approval"
        : "External approval recorded";
    return (
      <ItemLines>
        {record.approvedBy ? (
          <Person person={record.approvedBy} secondary="Approver" inline />
        ) : (
          <Text color="secondary">{sourceApprovalLabel}</Text>
        )}
        <Text>
          Approved <DateText value={record.approvedAt} withTime />
          {record.approvalNote ? ` · ${record.approvalNote}` : ""}
        </Text>
      </ItemLines>
    );
  }
  if (
    record.changeType === "standard"
    && (record.state === "approved" || record.state === "implemented" || record.state === "closed")
  ) {
    return <Text color="secondary">Pre-approved standard change</Text>;
  }
  if (record.rejectedAt) {
    return (
      <ItemLines>
        {record.rejectedBy && <Person person={record.rejectedBy} secondary="Rejected by" inline />}
        <Text>
          Rejected <DateText value={record.rejectedAt} withTime />
          {record.rejectionReason ? ` · ${record.rejectionReason}` : ""}
        </Text>
      </ItemLines>
    );
  }
  if (record.implementedWithoutApproval) {
    return <StatusMark form="attention" label={CHANGE_STATE_LABELS.implemented_without_approval} />;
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
          <Text color="secondary">No other approver in this workspace</Text>
        ) : blockedSelfApproval ? (
          <Text color="secondary">Waiting for another approver</Text>
        ) : null}
      </ItemLines>
    );
  }
  if (noOtherApprover && record.state === "awaiting_approval") {
    return <Text color="secondary">No other approver in this workspace</Text>;
  }
  if (blockedSelfApproval) {
    return <Text color="secondary">Waiting for another approver</Text>;
  }
  return <Text color="secondary">Not approved yet</Text>;
}

function renderImplementationApproval(record: ChangeRecord) {
  if (record.changeType === "emergency") {
    if (record.implementedWithoutApproval && record.approvedAt === null && record.rejectedAt === null) {
      return <StatusMark form="attention" label={CHANGE_STATE_LABELS.implemented_without_approval} />;
    }
    return (
      <ItemLines>
        <EmergencyApprovalStatusText
          status={record.emergencyApprovalStatus}
          dueAt={record.emergencyApprovalDueAt}
        />
        {record.approvedAt ? (
          <Text type="supporting" color="secondary">
            Approved <DateText value={record.approvedAt} withTime />
            {record.approvedBy ? ` by ${personName(record.approvedBy)}` : ""}
          </Text>
        ) : record.rejectedAt ? (
          <Text type="supporting" color="secondary">
            Rejected <DateText value={record.rejectedAt} withTime />
            {record.rejectedBy ? ` by ${personName(record.rejectedBy)}` : ""}
          </Text>
        ) : record.emergencyApprovalDueAt
          && (record.emergencyApprovalStatus === "pending" || record.emergencyApprovalStatus === "overdue") ? (
            <Text type="supporting" color="secondary">
              Due <DateText value={record.emergencyApprovalDueAt} withTime />
            </Text>
          ) : null}
      </ItemLines>
    );
  }
  if (record.approvedAt) {
    return (
      <ItemLines>
        <StatusMark form="done" label={record.changeType === "standard" ? "Pre-approved" : "Approved"} />
        <Text type="supporting" color="secondary">
          <DateText value={record.approvedAt} withTime />
          {record.approvedBy ? ` · ${personName(record.approvedBy)}` : ""}
        </Text>
      </ItemLines>
    );
  }
  if (
    record.changeType === "standard"
    && (record.state === "approved" || record.state === "implemented" || record.state === "closed")
  ) {
    return <Text color="secondary">Pre-approved standard change</Text>;
  }
  if (record.rejectedAt) {
    return (
      <ItemLines>
        <StatusMark form="plain" label="Rejected" />
        <Text type="supporting" color="secondary">
          <DateText value={record.rejectedAt} withTime />
          {record.rejectedBy ? ` · ${personName(record.rejectedBy)}` : ""}
        </Text>
      </ItemLines>
    );
  }
  if (record.implementedWithoutApproval) {
    return <StatusMark form="attention" label={CHANGE_STATE_LABELS.implemented_without_approval} />;
  }
  return <Text color="secondary">Not approved yet</Text>;
}

function HistoryEntry({ event }: { event: ChangeHistoryEvent }) {
  const actor = event.actor ? personName(event.actor) : UNKNOWN_MEMBER_LABEL;
  const transition = event.fromState && event.toState && event.fromState !== event.toState
    ? `${CHANGE_STATE_LABELS[event.fromState]} → ${CHANGE_STATE_LABELS[event.toState]}`
    : null;
  return (
    <ListItem
      label={<Text weight="semibold">{CHANGE_HISTORY_ACTION_LABELS[event.action]}</Text>}
      description={(
        <ItemLines>
          <InlineFacts>
            <InlineFact>{actor}</InlineFact>
            <InlineFact><DateText value={event.occurredAt} withTime /></InlineFact>
            {transition && <InlineFact>{transition}</InlineFact>}
          </InlineFacts>
          {event.note && <WrittenText>{event.note}</WrittenText>}
        </ItemLines>
      )}
    />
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
  const renderDocumentTitle = (doc: ChangeEvidenceDocument, emphasize: boolean) => {
    if (!opensDocuments) {
      return emphasize ? <Text weight="semibold">{doc.title}</Text> : <Text>{doc.title}</Text>;
    }
    return (
      <Link
        href={hrefForViewSearch(documentSearch(doc.documentId))}
        hasUnderline
        onClick={(event) => {
          if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey || event.button !== 0) return;
          event.preventDefault();
          onOpenDocument(doc.documentId);
        }}
      >
        {doc.title}
      </Link>
    );
  };

  const narrowColumns: TableColumn<ChangeEvidenceDocument>[] = [
    {
      key: "document",
      header: "Document",
      width: proportional(1),
      renderCell: (doc) => (
        <ItemLines>
          {renderDocumentTitle(doc, true)}
          <InlineFacts>
            <InlineFact>Version {doc.version}</InlineFact>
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
      header: "Document",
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
      header: "Classification",
      renderCell: (doc) => <Text color="secondary">{classificationLabel(doc.classification)}</Text>,
    },
    {
      key: "version",
      header: "Version",
      renderCell: (doc) => <Text hasTabularNumbers>Version {doc.version}</Text>,
    },
    {
      key: "linkedBy",
      header: "Linked by",
      width: proportional(1.5),
      renderCell: (doc) => <Person person={doc.linkedBy} emptyLabel="Unknown member" />,
    },
    {
      key: "linkedAt",
      header: "Linked",
      width: proportional(1.5),
      renderCell: (doc) => <Text><DateText value={doc.linkedAt} withTime /></Text>,
    },
  ];

  return (
    <RegisterTable
      kind="records"
      aria-label="Linked evidence documents"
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
  const narrow = useIsNarrow();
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
  const { invalidateListAndRecord, invalidateApprovers } = useChangeMutationsSync(access);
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
  const otherApprover = useHasOtherChangeApprover(
    access,
    change?.requesterMemberId ?? null,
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
    <Breadcrumbs label="Change navigation">
      <BreadcrumbItem href={registerHref}>Changes</BreadcrumbItem>
      <BreadcrumbItem isCurrent>{current}</BreadcrumbItem>
    </Breadcrumbs>
  );

  if (!validId || notFound) {
    return (
      <Page type="record" title="Change record" breadcrumbs={breadcrumbs("Not found")}>
        <EmptyState
          headingLevel={2}
          title="Change record not found"
          description="It may not exist, or it may not be shared with you."
          actions={<Link href={registerHref} hasUnderline>Back to changes</Link>}
        />
      </Page>
    );
  }

  if (!detail && loading) {
    return (
      <Page type="record" hideHeader>
        <ContentStack>
          <WayfindingBreadcrumbs
            areaBreadcrumbs={host?.areaBreadcrumbs}
            screenBreadcrumbs={breadcrumbs("Loading")}
          />
          <PageSkeleton kind="record" label="Loading change record" />
        </ContentStack>
      </Page>
    );
  }

  if (!detail) {
    return (
      <Page type="record" breadcrumbs={breadcrumbs("Load error")} title="Change record">
        <PageFailure
          kind="load"
          title="Could not load this change record."
          description="Try reading the change record again."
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
  const canApprove = canApproveChanges(access);
  const canReturn = canReturnToDraft(access, record);
  const blockedSelfApproval = isBlockedSelfApproval(access, record);
  const awaitingOtherApprover = isAwaitingOtherApprover(access, record);
  const showingAwaitingNotice = awaitingOtherApprover && !error;
  const opensDocuments = access.role === "operator"
    && access.workspaceId !== "demo"
    && reachesSection(access, "evidenceDocuments");

  const menuItems: MoreMenuProps["items"] = [];
  if (canEdit) {
    menuItems.push({ label: "Edit details", onClick: () => setActiveAction("edit") });
  }
  if (canSubmitChange(access, record) && primary?.kind !== "submit") {
    menuItems.push({ label: "Submit for approval", onClick: () => setActiveAction("submit") });
  }
  if (canReturn && !showingAwaitingNotice) {
    menuItems.push({ label: "Return to draft", onClick: () => setActiveAction("return_to_draft") });
  }
  if (canApproveChangeIndependently(access, record) && primary?.kind !== "approve") {
    menuItems.push({
      label: record.changeType === "emergency" && record.state === "implemented"
        ? "Approve emergency change"
        : "Approve change",
      onClick: () => setActiveAction("approve"),
    });
  }
  if (canImplement && primary?.kind !== "implement") {
    menuItems.push({ label: "Record implementation", onClick: () => setActiveAction("implement") });
  }
  if (canCloseChange(access, record, soloEmergencyClose) && primary?.kind !== "close") {
    menuItems.push({
      label: record.changeType === "emergency" && record.approvedAt === null
        ? "Close without approval"
        : "Close change",
      onClick: () => setActiveAction("close"),
    });
  }
  if (canRejectChange(access, record)) {
    if (menuItems.length > 0) menuItems.push({ type: "divider" });
    menuItems.push({
      label: "Reject change",
      variant: "destructive",
      onClick: () => setActiveAction("reject"),
    });
  }

  const checklist = effectiveChecklist(record, hasInScopeSystems);
  const completedChecklist = checklist.filter(Boolean).length;
  const evidenceCount = detail.evidenceDocuments.length;
  const historyCount = detail.history.length;
  const historyPaginated = historyPage > 1 || detail.nextHistoryBefore !== null;
  const historyTabCount = historyPage === 1
    ? (detail.nextHistoryBefore !== null ? `${historyCount}+` : String(historyCount))
    : undefined;
  const historyMeta = historyPaginated
    ? `Page ${historyPage} · ${historyCount} ${historyCount === 1 ? "event" : "events"} on this page · newest first`
    : `${historyCount} ${historyCount === 1 ? "event" : "events"} · newest first`;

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
        onClose={() => setActiveAction(null)}
        onSaved={handleSaved}
        onAccessChange={onAccessChange}
      />
      <RejectChangeDialog
        isOpen={activeAction === "reject"}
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
        onApproverChange={invalidateApprovers}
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
      title="Could not refresh this change record."
      description={loadedAt ? undefined : "Showing the last loaded record."}
      loadedAt={loadedAt || undefined}
      onRetry={retry}
    />
  ) : undefined;

  const awaitingNotice = showingAwaitingNotice ? (
    <Banner
      status="info"
      role="status"
      title={record.state === "awaiting_approval"
        ? (soloEmergencyClose
          ? "No other operator available to approve"
          : canApprove
            ? "Waiting for another operator to approve"
            : "Waiting for an operator to approve")
        : (soloEmergencyClose
          ? "No other operator available for follow-up approval"
          : canApprove
            ? "Waiting for another operator to approve"
            : "Waiting for an operator to approve")}
      description={record.state === "awaiting_approval"
        ? (soloEmergencyClose
          ? "You requested this change and no other operator with approval rights is in this workspace. Add another operator to approve it, return it to draft to edit, or record implementation from More actions (marked as implemented without approval)."
          : canApprove
            ? "You requested this change, so another operator must approve it. Return it to draft if you need to edit details."
            : "An operator with approval rights must approve this change. Return it to draft if you need to edit details.")
        : (soloEmergencyClose
          ? "You requested this emergency change and no other operator with approval rights is in this workspace. Close it without approval, or add another operator to record follow-up approval first."
          : canApprove
            ? "You requested this emergency change, so another operator must record follow-up approval."
            : "An operator with approval rights must record follow-up approval for this emergency change.")}
      endContent={canReturn ? (
        <Button
          label="Return to draft"
          variant="secondary"
          onClick={() => setActiveAction("return_to_draft")}
        />
      ) : undefined}
    />
  ) : undefined;

  const pageNotice = refreshNotice ?? awaitingNotice;

  return (
    <Page
      type="record"
      breadcrumbs={breadcrumbs(record.title)}
      title={record.title}
      description={`Change #${record.id} · ${CHANGE_TYPE_LABELS[record.changeType]} change · ${CHANGE_CATEGORY_SHORT_LABELS[record.category]}`}
      headingRef={headingRef}
      primaryAction={primary ? (
        <Button label={primary.label} variant="primary" onClick={() => setActiveAction(primary.kind)} />
      ) : undefined}
      secondaryActions={menuItems.length > 0 ? (
        <MoreMenu
          label={`More actions for ${record.title}`}
          alignment="end"
          items={menuItems}
        />
      ) : undefined}
      notice={pageNotice}
      tabs={(
        <TabList role="tablist" value={tab} onChange={handleTabChange} aria-label="Change record sections">
          <Tab value="overview" label="Overview" panelId="change-tab-overview" />
          <Tab
            value="implementation"
            label="Implementation"
            panelId="change-tab-implementation"
          />
          <Tab
            value="history"
            label="History"
            panelId="change-tab-history"
            endContent={historyTabCount !== undefined
              ? <Text type="supporting" hasTabularNumbers>{historyTabCount}</Text>
              : undefined}
          />
        </TabList>
      )}
      facts={(
        <Facts placement="page">
          <MetadataListItem label="State">
            <ChangeStateText
              state={record.state}
              implementedWithoutApproval={record.implementedWithoutApproval}
            />
          </MetadataListItem>
          <MetadataListItem label="Type">
            <Text>
              {CHANGE_TYPE_LABELS[record.changeType]}
              {record.changeType === "emergency" ? " · permanent" : ""}
            </Text>
          </MetadataListItem>
          <MetadataListItem label="Requester">
            <Person person={record.requester} emptyLabel="Unknown member" />
          </MetadataListItem>
          <MetadataListItem label="Time">
            {renderTimeFact(record)}
          </MetadataListItem>
          <MetadataListItem label="Source">
            <Text>
              {CHANGE_SOURCE_LABELS[record.source]}
              {record.sourceName ? ` · ${record.sourceName}` : ""}
            </Text>
          </MetadataListItem>
        </Facts>
      )}
      overlays={overlays}
    >
      {tab === "overview" && (
        <TabPanel id="change-tab-overview" aria-label="Overview">
          <Region
            title="Change details"
            actions={canEdit ? (
              <Button label="Edit details" variant="secondary" onClick={() => setActiveAction("edit")} />
            ) : undefined}
          >
            <ContentStack>
              <Facts placement="page">
                <MetadataListItem label="Category">
                  <Text>{CHANGE_CATEGORY_LABELS[record.category]}</Text>
                </MetadataListItem>
                <MetadataListItem label="Target system">
                  <Text color={record.systemName ? "primary" : "secondary"}>
                    {record.systemName ?? "Not recorded"}
                  </Text>
                </MetadataListItem>
                <MetadataListItem label="Planned time">
                  {record.plannedAt
                    ? <Text><DateText value={record.plannedAt} withTime /></Text>
                    : <Text color="secondary">Not recorded</Text>}
                </MetadataListItem>
                <MetadataListItem label="Linked ticket">
                  {record.linkedTicketRef
                    ? <MachineText>{record.linkedTicketRef}</MachineText>
                    : <Text color="secondary">Not recorded</Text>}
                </MetadataListItem>
                {record.importedAt && (
                  <MetadataListItem label="Imported">
                    <Text>
                      <DateText value={record.importedAt} withTime />
                      {record.sourceName ? ` · ${record.sourceName}` : ""}
                      {record.externalRef ? ` · ${record.externalRef}` : ""}
                    </Text>
                  </MetadataListItem>
                )}
              </Facts>
              <Facts placement="stack">
                <MetadataListItem label="Description">
                  {record.description.trim() ? (
                    <WrittenText>{record.description}</WrittenText>
                  ) : (
                    <Text color="secondary">Not recorded</Text>
                  )}
                </MetadataListItem>
                <MetadataListItem label="Risk and impact">
                  {record.riskImpactNote?.trim()
                    ? <WrittenText>{record.riskImpactNote}</WrittenText>
                    : <Text color="secondary">Not recorded</Text>}
                </MetadataListItem>
                <MetadataListItem label="Testing note">
                  {record.testingNote?.trim()
                    ? <WrittenText>{record.testingNote}</WrittenText>
                    : <Text color="secondary">Not recorded</Text>}
                </MetadataListItem>
                <MetadataListItem label="Rollback plan">
                  {record.rollbackPlan?.trim()
                    ? <WrittenText>{record.rollbackPlan}</WrittenText>
                    : <Text color="secondary">Not recorded</Text>}
                </MetadataListItem>
                <MetadataListItem label="Approval">
                  {renderApprovalDetail(record, blockedSelfApproval, soloEmergencyClose)}
                </MetadataListItem>
                {record.closedAt && (
                  <MetadataListItem label="Closure">
                    <ItemLines>
                      {record.closedBy && <Person person={record.closedBy} secondary="Closed by" inline />}
                      <Text>
                        Closed <DateText value={record.closedAt} withTime />
                        {record.closureNote ? ` · ${record.closureNote}` : ""}
                      </Text>
                    </ItemLines>
                  </MetadataListItem>
                )}
              </Facts>
            </ContentStack>
          </Region>

          <Region
            title="Approval and rollback checklist"
            meta={`${completedChecklist} of ${CHANGE_CHECKLIST_STEPS.length} completed`}
          >
            <Rows aria-label="Approval and rollback checklist">
              {CHANGE_CHECKLIST_STEPS.map((stepText, index) => {
                const checked = Boolean(checklist[index]);
                const status = (
                  <StatusMark
                    form={checked ? "on" : "plain"}
                    label={checked ? "Completed" : "Not completed"}
                  />
                );
                return (
                  <ListItem
                    key={index}
                    label={<Text>{stepText}</Text>}
                    description={narrow ? status : undefined}
                    endContent={narrow ? undefined : status}
                  />
                );
              })}
            </Rows>
          </Region>
        </TabPanel>
      )}

      {tab === "implementation" && (
        <TabPanel id="change-tab-implementation" aria-label="Implementation">
          <Region title="Implementation record">
            {record.implementedAt ? (
              <ContentStack>
                <Facts placement="page">
                  <MetadataListItem label="Outcome">
                    {record.outcome
                      ? <ChangeOutcomeText outcome={record.outcome} />
                      : <Text color="secondary">Not recorded</Text>}
                  </MetadataListItem>
                  <MetadataListItem label="Approval">
                    {renderImplementationApproval(record)}
                  </MetadataListItem>
                  <MetadataListItem label="Implemented by">
                    <Person person={record.implementedBy} emptyLabel="Unknown member" />
                  </MetadataListItem>
                  <MetadataListItem label="Actual time">
                    {record.actualAt
                      ? <Text><DateText value={record.actualAt} withTime /></Text>
                      : <Text color="secondary">Not recorded</Text>}
                  </MetadataListItem>
                  <MetadataListItem label="Recorded at">
                    <Text><DateText value={record.implementedAt} withTime /></Text>
                  </MetadataListItem>
                </Facts>
                <Facts placement="stack">
                  <MetadataListItem label="Notes">
                    {record.implementationNotes?.trim()
                      ? <WrittenText>{record.implementationNotes}</WrittenText>
                      : <Text color="secondary">Not recorded</Text>}
                  </MetadataListItem>
                </Facts>
              </ContentStack>
            ) : (
              <EmptyState
                isCompact
                headingLevel={3}
                title="Not implemented yet"
                description={canImplement
                  ? "Record who carried out the change, when it ran, its outcome and any supporting evidence."
                  : "Implementation details appear here once an operator records them."}
                actions={canImplement && primary?.kind !== "implement" ? (
                  <Button label="Record implementation" variant="secondary" onClick={() => setActiveAction("implement")} />
                ) : undefined}
              />
            )}
          </Region>

          {(record.implementedAt !== null || evidenceCount > 0) && (
            <Region
              title="Linked evidence"
              meta={`${evidenceCount} ${evidenceCount === 1 ? "document" : "documents"}`}
            >
              {evidenceCount > 0 ? (
                <EvidenceDocumentsTable
                  documents={detail.evidenceDocuments}
                  opensDocuments={opensDocuments}
                  onOpenDocument={setOpenDocumentId}
                />
              ) : (
                <EmptyState
                  isCompact
                  headingLevel={3}
                  title="No evidence linked"
                  description="No evidence documents were attached when implementation was recorded."
                />
              )}
            </Region>
          )}
        </TabPanel>
      )}

      {tab === "history" && (
        <TabPanel id="change-tab-history" aria-label="History">
          <Region title="Audit timeline" meta={historyMeta}>
            {historyCount > 0 ? (
              <ContentStack>
                <Rows aria-label="Change history">
                  {detail.history.map((event) => (
                    <HistoryEntry key={event.id} event={event} />
                  ))}
                </Rows>
                {historyPaginated && (
                  <Pagination
                    variant="none"
                    label="Change history pages"
                    page={historyPage}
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
                title="No history recorded yet"
                description="Lifecycle events for this change appear here in reverse chronological order."
              />
            )}
          </Region>
        </TabPanel>
      )}
    </Page>
  );
}
