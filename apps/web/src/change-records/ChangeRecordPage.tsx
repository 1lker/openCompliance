import { Banner } from "@astryxdesign/core/Banner";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Layout, LayoutContent } from "@astryxdesign/core/Layout";
import { List, ListItem } from "@astryxdesign/core/List";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu, type MoreMenuProps } from "@astryxdesign/core/MoreMenu";
import { Pagination } from "@astryxdesign/core/Pagination";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { Tab, TabList } from "@astryxdesign/core/TabList";
import { proportional, Table, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { classificationLabels, type Classification } from "../evidence-documents/transport";
import { useIsNarrow } from "../my-work/useIsNarrow";
import { DateText } from "../ui/DateText";
import { useRecordTitle } from "../ui/documentTitle";
import { Fact } from "../ui/Fact";
import { useActionToast } from "../ui/feedback";
import { PageHeader } from "../ui/PageHeader";
import { Person, personName, UNKNOWN_MEMBER_LABEL } from "../ui/Person";
import { Region } from "../ui/Region";
import { DueText } from "../ui/status/DueText";
import { StatusMark } from "../ui/status/StatusMark";
import {
  canApproveChangeIndependently,
  canCloseChange,
  canEditChange,
  canImplementChange,
  canRejectChange,
  canSubmitChange,
  isBlockedSelfApproval,
  resolveChangePrimaryAction,
  type ChangeActionKind,
} from "./changeActions";
import {
  ApproveChangeDialog,
  CloseChangeDialog,
  RejectChangeDialog,
  SubmitForApprovalDialog,
} from "./ChangeApprovalDialogs";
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
} from "./constants";
import { useChangeMutationsSync, useChangeRecordQuery } from "./queries";
import {
  buildChangeRecordSearch,
  changeRegisterHref,
  isValidChangeId,
  parseChangeRecordTab,
  parseChangeRegisterRoute,
  type ChangeRecordTab,
} from "./route";
import type { ChangeEvidenceDocument, ChangeHistoryEvent, ChangeRecord } from "./types";

function RecordColumn({ narrow, children }: { narrow: boolean; children: ReactNode }) {
  if (narrow) {
    return <>{children}</>;
  }
  return (
    <Layout
      height="auto"
      contentWidth={960}
      content={(
        <LayoutContent isScrollable={false}>
          {children}
        </LayoutContent>
      )}
    />
  );
}

function renderTimeFact(record: ChangeRecord) {
  if (
    record.changeType === "emergency"
    && record.state === "implemented"
    && record.approvedAt === null
    && record.emergencyApprovalStatus !== "not_applicable"
  ) {
    return (
      <VStack gap={0.5}>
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
      </VStack>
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

function renderApprovalDetail(record: ChangeRecord, blockedSelfApproval: boolean) {
  if (record.approvedAt) {
    const sourceApprovalLabel = record.changeType === "standard"
      ? "Pre-approved standard change"
      : record.source === "csv_import"
        ? "Imported approval"
        : "External approval recorded";
    return (
      <VStack gap={1}>
        {record.approvedBy ? (
          <Person person={record.approvedBy} secondary="Approver" inline />
        ) : (
          <Text color="secondary">{sourceApprovalLabel}</Text>
        )}
        <Text>
          Approved <DateText value={record.approvedAt} withTime />
          {record.approvalNote ? ` · ${record.approvalNote}` : ""}
        </Text>
      </VStack>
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
      <VStack gap={1}>
        {record.rejectedBy && <Person person={record.rejectedBy} secondary="Reviewer" inline />}
        <Text>
          Rejected <DateText value={record.rejectedAt} withTime />
          {record.rejectionReason ? ` · ${record.rejectionReason}` : ""}
        </Text>
      </VStack>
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
      <VStack gap={1}>
        <EmergencyApprovalStatusText
          status={record.emergencyApprovalStatus}
          dueAt={record.emergencyApprovalDueAt}
        />
        {blockedSelfApproval && (
          <Text color="secondary">You requested this change. Another approver must approve it.</Text>
        )}
      </VStack>
    );
  }
  if (blockedSelfApproval) {
    return <Text color="secondary">You requested this change. Another approver must approve it.</Text>;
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
        <VStack gap={1}>
          <Text type="supporting" color="secondary" className="oc-facts-line">
            <Fact>{actor}</Fact>
            <Fact><DateText value={event.occurredAt} withTime /></Fact>
            {transition && <Fact>{transition}</Fact>}
          </Text>
          {event.note && <Text className="oc-written-text">{event.note}</Text>}
        </VStack>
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
  narrow,
}: {
  documents: readonly ChangeEvidenceDocument[];
  narrow: boolean;
}) {
  const columns: TableColumn<ChangeEvidenceDocument>[] = narrow
    ? [
      {
        key: "document",
        header: "Document",
        width: proportional(1),
        renderCell: (doc) => (
          <VStack gap={1}>
            <Text weight="semibold">{doc.title}</Text>
            <Text type="supporting" color="secondary" className="oc-facts-line">
              <Fact>Version {doc.version}</Fact>
              <Fact>{classificationLabel(doc.classification)}</Fact>
              <Fact><DateText value={doc.linkedAt} withTime /></Fact>
            </Text>
          </VStack>
        ),
      },
    ]
    : [
      {
        key: "title",
        header: "Document",
        width: proportional(2),
        renderCell: (doc) => (
          <VStack gap={0.5}>
            <Text>{doc.title}</Text>
            {doc.fileName && <Text type="supporting" color="secondary">{doc.fileName}</Text>}
          </VStack>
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
        renderCell: (doc) => <Text hasTabularNumbers>v{doc.version}</Text>,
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
    <VStack className="oc-whole-times">
      <Table
        aria-label="Linked evidence documents"
        data={[...documents]}
        idKey="documentId"
        density="compact"
        dividers="rows"
        hasHover
        verticalAlign="middle"
        columns={columns}
      />
    </VStack>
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

  const change = detail?.change;
  useRecordTitle(change?.title);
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

  const breadcrumbs = (
    <Breadcrumbs label="Change navigation">
      <BreadcrumbItem href={registerHref}>Changes</BreadcrumbItem>
      <BreadcrumbItem isCurrent>{validId ? `Change #${changeId}` : "Change record"}</BreadcrumbItem>
    </Breadcrumbs>
  );

  if (!validId || notFound) {
    return (
      <RecordColumn narrow={narrow}>
        <VStack gap={4}>
          {breadcrumbs}
          <EmptyState
            headingLevel={1}
            title="Change record not found"
            description="It may not exist, or it may not be shared with you."
            actions={<Button label="Back to changes" variant="secondary" href={registerHref} />}
          />
        </VStack>
      </RecordColumn>
    );
  }

  if (!detail && loading) {
    return (
      <RecordColumn narrow={narrow}>
        <VStack gap={6} role="status" aria-busy="true" aria-label="Loading change record">
          <VStack gap={3}>
            {breadcrumbs}
            <PageHeader title="Change record" />
          </VStack>
          <Skeleton width="100%" height="var(--spacing-12)" />
          <Skeleton width="100%" height="var(--spacing-12)" />
        </VStack>
      </RecordColumn>
    );
  }

  if (!detail) {
    return (
      <RecordColumn narrow={narrow}>
        <VStack gap={6}>
          <VStack gap={3}>
            {breadcrumbs}
            <PageHeader title="Change record" />
          </VStack>
          <Banner
            status="error"
            role="alert"
            title="Could not load this change record."
            description="Try reading the change record again."
            endContent={<Button label="Retry" variant="secondary" onClick={retry} />}
          />
        </VStack>
      </RecordColumn>
    );
  }

  const record = detail.change;
  const primary = resolveChangePrimaryAction(access, record);
  const canEdit = canEditChange(access, record);
  const canImplement = canImplementChange(access, record);
  const blockedSelfApproval = isBlockedSelfApproval(access, record);

  const menuItems: MoreMenuProps["items"] = [];
  if (canEdit) {
    menuItems.push({ label: "Edit details", onClick: () => setActiveAction("edit") });
  }
  if (canSubmitChange(access, record) && primary?.kind !== "submit") {
    menuItems.push({ label: "Submit for approval", onClick: () => setActiveAction("submit") });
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
  if (canCloseChange(access, record) && primary?.kind !== "close") {
    menuItems.push({ label: "Close change", onClick: () => setActiveAction("close") });
  }
  if (canRejectChange(access, record)) {
    if (menuItems.length > 0) menuItems.push({ type: "divider" });
    menuItems.push({
      label: "Reject change",
      variant: "destructive",
      onClick: () => setActiveAction("reject"),
    });
  }

  const completedChecklist = record.checklist.filter(Boolean).length;
  const evidenceCount = detail.evidenceDocuments.length;
  const historyCount = detail.history.length;
  const historyPaginated = historyPage > 1 || detail.nextHistoryBefore !== null;
  const historyTabCount = historyPage === 1
    ? (detail.nextHistoryBefore !== null ? `${historyCount}+` : String(historyCount))
    : undefined;
  const historyMeta = historyPaginated
    ? `Page ${historyPage} · ${historyCount} ${historyCount === 1 ? "event" : "events"} on this page · newest first`
    : `${historyCount} ${historyCount === 1 ? "event" : "events"} · newest first`;

  return (
    <RecordColumn narrow={narrow}>
      <VStack gap={6}>
        <VStack gap={3}>
          {breadcrumbs}
          <PageHeader
            title={record.title}
            description={`${CHANGE_TYPE_LABELS[record.changeType]} change · ${CHANGE_CATEGORY_SHORT_LABELS[record.category]}`}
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
          />
        </VStack>

        {error && (
          <Banner
            status="warning"
            role="status"
            title="Could not refresh this change record."
            description={loadedAt ? <>Showing results loaded at <DateText value={loadedAt} withTime />.</> : "Showing the last loaded record."}
            endContent={<Button label="Retry" variant="secondary" onClick={retry} />}
          />
        )}

        <MetadataList columns="multi" orientation="vertical" label={{ position: "top" }}>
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
        </MetadataList>

        <VStack gap={6}>
          <TabList role="tablist" value={tab} onChange={handleTabChange} hasDivider aria-label="Change record sections">
            <Tab value="overview" label="Overview" panelId="change-tab-overview" />
            <Tab
              value="implementation"
              label="Implementation"
              panelId="change-tab-implementation"
              endContent={<Text type="supporting" hasTabularNumbers>{evidenceCount}</Text>}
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

          {tab === "overview" && (
            <VStack gap={6} id="change-tab-overview" role="tabpanel">
              <Region
                title="Change details"
                actions={canEdit ? (
                  <Button label="Edit details" variant="secondary" onClick={() => setActiveAction("edit")} />
                ) : undefined}
              >
                <MetadataList label={narrow ? { position: "top" } : undefined}>
                  <MetadataListItem label="Description">
                    {record.description.trim() ? (
                      <Text className="oc-written-text">{record.description}</Text>
                    ) : (
                      <Text color="secondary">No description recorded.</Text>
                    )}
                  </MetadataListItem>
                  <MetadataListItem label="Category">
                    <Text>{CHANGE_CATEGORY_LABELS[record.category]}</Text>
                  </MetadataListItem>
                  <MetadataListItem label="Target system">
                    <Text color={record.systemName ? "primary" : "secondary"}>
                      {record.systemName ?? "None specified"}
                    </Text>
                  </MetadataListItem>
                  <MetadataListItem label="Planned time">
                    {record.plannedAt
                      ? <Text><DateText value={record.plannedAt} withTime /></Text>
                      : <Text color="secondary">Not scheduled</Text>}
                  </MetadataListItem>
                  <MetadataListItem label="Risk and impact">
                    <Text className="oc-written-text" color={record.riskImpactNote ? "primary" : "secondary"}>
                      {record.riskImpactNote ?? "Not recorded"}
                    </Text>
                  </MetadataListItem>
                  <MetadataListItem label="Testing note">
                    <Text className="oc-written-text" color={record.testingNote ? "primary" : "secondary"}>
                      {record.testingNote ?? "Not recorded"}
                    </Text>
                  </MetadataListItem>
                  <MetadataListItem label="Rollback plan">
                    <Text className="oc-written-text" color={record.rollbackPlan ? "primary" : "secondary"}>
                      {record.rollbackPlan ?? "Not recorded"}
                    </Text>
                  </MetadataListItem>
                  <MetadataListItem label="Linked ticket">
                    {record.linkedTicketRef
                      ? <Text className="oc-machine-text">{record.linkedTicketRef}</Text>
                      : <Text color="secondary">None</Text>}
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
                  <MetadataListItem label="Approval">
                    {renderApprovalDetail(record, blockedSelfApproval)}
                  </MetadataListItem>
                  {record.closedAt && (
                    <MetadataListItem label="Closure">
                      <VStack gap={1}>
                        {record.closedBy && <Person person={record.closedBy} secondary="Closed by" inline />}
                        <Text>
                          Closed <DateText value={record.closedAt} withTime />
                          {record.closureNote ? ` · ${record.closureNote}` : ""}
                        </Text>
                      </VStack>
                    </MetadataListItem>
                  )}
                </MetadataList>
              </Region>

              <Divider />

              <Region
                title="Approval and rollback checklist"
                meta={`${completedChecklist} of ${CHANGE_CHECKLIST_STEPS.length} completed`}
              >
                <List hasDividers edge="flush" aria-label="Approval and rollback checklist">
                  {CHANGE_CHECKLIST_STEPS.map((stepText, index) => {
                    const checked = Boolean(record.checklist[index]);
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
                </List>
              </Region>
            </VStack>
          )}

          {tab === "implementation" && (
            <VStack gap={6} id="change-tab-implementation" role="tabpanel">
              <Region
                title="Implementation record"
                actions={canImplement && !record.implementedAt ? (
                  <Button label="Record implementation" variant="secondary" onClick={() => setActiveAction("implement")} />
                ) : undefined}
              >
                {record.implementedAt ? (
                  <MetadataList label={narrow ? { position: "top" } : undefined}>
                    <MetadataListItem label="Outcome">
                      {record.outcome
                        ? <ChangeOutcomeText outcome={record.outcome} />
                        : <Text color="secondary">Not recorded</Text>}
                    </MetadataListItem>
                    <MetadataListItem label="Approval state">
                      <ChangeStateText
                        state={record.state}
                        implementedWithoutApproval={record.implementedWithoutApproval}
                      />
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
                    {record.changeType === "emergency" && (
                      <MetadataListItem label="Emergency post-hoc approval">
                        <VStack gap={1}>
                          <EmergencyApprovalStatusText
                            status={record.emergencyApprovalStatus}
                            dueAt={record.emergencyApprovalDueAt}
                          />
                          {record.approvedAt ? (
                            <Text>
                              Approved <DateText value={record.approvedAt} withTime />
                              {record.approvedBy ? ` by ${personName(record.approvedBy)}` : ""}
                            </Text>
                          ) : record.rejectedAt ? (
                            <Text>
                              Rejected <DateText value={record.rejectedAt} withTime />
                              {record.rejectedBy ? ` by ${personName(record.rejectedBy)}` : ""}
                            </Text>
                          ) : record.emergencyApprovalDueAt ? (
                            <DueText
                              date={record.emergencyApprovalDueAt}
                              state={record.emergencyApprovalStatus === "overdue" ? "overdue" : "due_soon"}
                            />
                          ) : (
                            <Text color="secondary">No due time configured for this workspace.</Text>
                          )}
                        </VStack>
                      </MetadataListItem>
                    )}
                    <MetadataListItem label="Notes">
                      <Text className="oc-written-text" color={record.implementationNotes ? "primary" : "secondary"}>
                        {record.implementationNotes ?? "No notes recorded"}
                      </Text>
                    </MetadataListItem>
                  </MetadataList>
                ) : (
                  <EmptyState
                    isCompact
                    headingLevel={3}
                    title="Not implemented yet"
                    description={canImplement
                      ? "Record who carried out the change, when it ran, its outcome and any supporting evidence."
                      : "Implementation details appear here once an operator records them."}
                    actions={canImplement ? (
                      <Button label="Record implementation" variant="secondary" onClick={() => setActiveAction("implement")} />
                    ) : undefined}
                  />
                )}
              </Region>

              <Divider />

              <Region
                title="Linked evidence"
                meta={`${evidenceCount} ${evidenceCount === 1 ? "document" : "documents"}`}
              >
                {evidenceCount > 0 ? (
                  <EvidenceDocumentsTable documents={detail.evidenceDocuments} narrow={narrow} />
                ) : (
                  <EmptyState
                    isCompact
                    headingLevel={3}
                    title="No evidence linked yet"
                    description="Attach evidence documents when recording implementation to document the before and after state."
                  />
                )}
              </Region>
            </VStack>
          )}

          {tab === "history" && (
            <VStack gap={4} id="change-tab-history" role="tabpanel">
              <Region title="Audit timeline" meta={historyMeta}>
                {historyCount > 0 ? (
                  <VStack gap={3}>
                    <List hasDividers edge="flush" aria-label="Change history">
                      {detail.history.map((event) => (
                        <HistoryEntry key={event.id} event={event} />
                      ))}
                    </List>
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
                  </VStack>
                ) : (
                  <EmptyState
                    isCompact
                    headingLevel={3}
                    title="No history recorded yet"
                    description="Lifecycle events for this change appear here in reverse chronological order."
                  />
                )}
              </Region>
            </VStack>
          )}
        </VStack>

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
          onClose={() => setActiveAction(null)}
          onSaved={handleSaved}
          onAccessChange={onAccessChange}
        />
      </VStack>
    </RecordColumn>
  );
}
