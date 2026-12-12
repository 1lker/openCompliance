import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu, type MoreMenuProps } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import type { ApiError, WorkspaceAccess } from "../api";
import { DateText } from "../ui/DateText";
import { ContentStack, Facts, ItemLines, PageFailure, Rows } from "../ui/layout";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { Person } from "../ui/Person";
import { PeekSkeleton } from "../ui/states/PageSkeleton";
import { DueText } from "../ui/status/DueText";
import { WrittenText } from "../ui/WrittenText";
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
  resolveChangePrimaryAction,
  type ChangeActionKind,
} from "./changeActions";
import { ChangeStateText, EmergencyApprovalStatusText } from "./ChangeStatusText";
import {
  CHANGE_CATEGORY_LABELS,
  CHANGE_CHECKLIST_STEPS,
  CHANGE_OUTCOME_LABELS,
  CHANGE_SOURCE_LABELS,
  CHANGE_TYPE_LABELS,
  effectiveChecklist,
} from "./constants";
import { useChangeRecordQuery, useChangeSystemsQuery, useHasOtherChangeApprover } from "./queries";
import { changeRecordHref, type ChangeRegisterRoute } from "./route";
import type { ChangeRecord } from "./types";

export function ChangeRecordPeek({
  access,
  isOpen,
  changeId,
  listRecord,
  registerFilters,
  hasNavigation,
  onPrevious,
  onNext,
  onClose,
  onAction,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  isOpen: boolean;
  changeId: string | null;
  listRecord?: ChangeRecord;
  registerFilters: Omit<ChangeRegisterRoute, "peekId">;
  hasNavigation?: boolean;
  onPrevious?: () => void;
  onNext?: () => void;
  onClose: () => void;
  onAction: (action: ChangeActionKind, record: ChangeRecord) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { detail, loading, notFound, error, retry } = useChangeRecordQuery(
    access,
    isOpen ? changeId : null,
    onAccessChange,
  );
  const record = detail?.change ?? listRecord ?? null;
  const needsApproverCheck = Boolean(
    isOpen
    && record
    && canManageChanges(access)
    && (
      isAwaitingOtherApprover(access, record)
      || (record.changeType === "emergency" && record.state === "implemented" && record.approvedAt === null)
    ),
  );
  const otherApprover = useHasOtherChangeApprover(
    access,
    record?.requesterMemberId ?? null,
    needsApproverCheck,
  );
  const systemsQuery = useChangeSystemsQuery(
    access,
    Boolean(isOpen && record && !record.systemScopeEntryId && canCreateChange(access) && access.workspaceId !== "demo"),
  );
  const hasInScopeSystems = systemsQuery.data !== undefined ? systemsQuery.data.length > 0 : undefined;
  const soloEmergencyClose = otherApprover === "none";

  const primary = record ? resolveChangePrimaryAction(access, record, soloEmergencyClose) : null;
  const fullRecordHref = record ? changeRecordHref(record.id, "overview", registerFilters) : undefined;

  const menuItems: MoreMenuProps["items"] = [];
  if (record) {
    if (canEditChange(access, record)) {
      menuItems.push({ label: "Edit details", onClick: () => onAction("edit", record) });
    }
    if (canSubmitChange(access, record) && primary?.kind !== "submit") {
      menuItems.push({ label: "Submit for approval", onClick: () => onAction("submit", record) });
    }
    if (canReturnToDraft(access, record)) {
      menuItems.push({ label: "Return to draft", onClick: () => onAction("return_to_draft", record) });
    }
    if (canApproveChangeIndependently(access, record) && primary?.kind !== "approve") {
      menuItems.push({
        label: record.changeType === "emergency" && record.state === "implemented"
          ? "Approve emergency change"
          : "Approve change",
        onClick: () => onAction("approve", record),
      });
    }
    if (canImplementChange(access, record) && primary?.kind !== "implement") {
      menuItems.push({ label: "Record implementation", onClick: () => onAction("implement", record) });
    }
    if (canCloseChange(access, record, soloEmergencyClose) && primary?.kind !== "close") {
      menuItems.push({
        label: record.changeType === "emergency" && record.approvedAt === null
          ? "Close without approval"
          : "Close change",
        onClick: () => onAction("close", record),
      });
    }
    if (canRejectChange(access, record)) {
      if (menuItems.length > 0) menuItems.push({ type: "divider" });
      menuItems.push({
        label: "Reject change",
        variant: "destructive",
        onClick: () => onAction("reject", record),
      });
    }
  }

  const footer = record && fullRecordHref ? (
    <>
      <Button label="Open full record" variant="secondary" href={fullRecordHref} />
      {primary && (
        <Button label={primary.label} variant="primary" onClick={() => onAction(primary.kind, record)} />
      )}
    </>
  ) : undefined;

  const subtitle = record
    ? `Change #${record.id} · ${CHANGE_TYPE_LABELS[record.changeType]}`
    : "Change record";

  const checklistDone = record ? effectiveChecklist(record, hasInScopeSystems).filter(Boolean).length : 0;
  const evidenceCount = detail?.evidenceDocuments.length ?? record?.evidenceDocumentCount ?? 0;
  const historyCount = detail?.history.length ?? null;
  const historyHasMore = Boolean(detail?.nextHistoryBefore);
  const historySummary = historyCount !== null
    ? ` · ${historyHasMore ? `${historyCount}+` : historyCount} ${historyCount === 1 && !historyHasMore ? "event" : "events"}`
    : "";
  const awaitingOtherApprover = record ? isAwaitingOtherApprover(access, record) : false;
  const canApprove = canApproveChanges(access);

  return (
    <PeekPanel
      title={record?.title ?? "Change record"}
      subtitle={subtitle}
      isOpen={isOpen && changeId !== null}
      onClose={onClose}
      onPrevious={onPrevious}
      onNext={onNext}
      hasNavigation={hasNavigation}
      headerEndContent={record && menuItems.length > 0 ? (
        <MoreMenu
          label={`More actions for ${record.title}`}
          alignment="end"
          items={menuItems}
        />
      ) : undefined}
      footer={footer}
      focusKey={changeId}
    >
      {notFound ? (
        <EmptyState
          isCompact
          headingLevel={2}
          title="Change record not found"
          description="It may not exist, or it may not be shared with you."
        />
      ) : !record && loading ? (
        <PeekSkeleton label="Loading change record" />
      ) : !record && error ? (
        <PageFailure
          kind="load"
          title="Could not load this change record."
          onRetry={retry}
        />
      ) : record && (
        <>
          <ContentStack>
            <ChangeStateText
              state={record.state}
              implementedWithoutApproval={record.implementedWithoutApproval}
            />

            {error && (
              <PageFailure
                kind="refresh"
                title="Could not refresh full record details."
                description="Showing the summary from the register."
                onRetry={retry}
              />
            )}

            {awaitingOtherApprover && (
              <Text color="secondary">
                {record.state === "awaiting_approval"
                  ? (soloEmergencyClose
                    ? "No other operator with approval rights is in this workspace. Add another operator, return to draft, or record implementation from More actions."
                    : canApprove
                      ? "Waiting for another operator to approve."
                      : "Waiting for an operator to approve.")
                  : (soloEmergencyClose
                    ? "No other operator with approval rights is in this workspace. Close without approval, or add another operator for follow-up approval."
                    : canApprove
                      ? "Waiting for another operator to record follow-up approval."
                      : "Waiting for an operator to record follow-up approval.")}
              </Text>
            )}

            <Facts placement="peek">
              <MetadataListItem label="Type">
                <Text>
                  {CHANGE_TYPE_LABELS[record.changeType]}
                  {record.changeType === "emergency" ? " · permanently marked emergency" : ""}
                </Text>
              </MetadataListItem>
              <MetadataListItem label="Category">
                <Text>{CHANGE_CATEGORY_LABELS[record.category]}</Text>
              </MetadataListItem>
              <MetadataListItem label="System">
                <Text color={record.systemName ? "primary" : "secondary"}>
                  {record.systemName ?? "Not recorded"}
                </Text>
              </MetadataListItem>
              <MetadataListItem label="Requester">
                <Person person={record.requester} emptyLabel="Unknown member" />
              </MetadataListItem>
              <MetadataListItem label="Time">
                <ItemLines>
                  {record.plannedAt && (
                    <Text color="secondary">Planned: <DateText value={record.plannedAt} withTime /></Text>
                  )}
                  {record.actualAt && (
                    <Text>Actual: <DateText value={record.actualAt} withTime /></Text>
                  )}
                  {!record.plannedAt && !record.actualAt && (
                    <Text color="secondary">No time recorded</Text>
                  )}
                  {record.changeType === "emergency" && record.approvedAt && (
                    <Text>Approved: <DateText value={record.approvedAt} withTime /></Text>
                  )}
                  {record.changeType === "emergency" && record.emergencyApprovalStatus !== "not_applicable" && (
                    record.emergencyApprovalDueAt && !record.approvedAt && record.emergencyApprovalStatus !== "rejected" ? (
                      <DueText
                        date={record.emergencyApprovalDueAt}
                        state={record.emergencyApprovalStatus === "overdue" ? "overdue" : "due_soon"}
                      />
                    ) : (
                      <EmergencyApprovalStatusText
                        status={record.emergencyApprovalStatus}
                        dueAt={record.emergencyApprovalDueAt}
                      />
                    )
                  )}
                </ItemLines>
              </MetadataListItem>
              <MetadataListItem label="Source">
                <Text>
                  {CHANGE_SOURCE_LABELS[record.source]}
                  {record.sourceName ? ` · ${record.sourceName}` : ""}
                </Text>
              </MetadataListItem>
            </Facts>
          </ContentStack>

          <PeekBlock title="Description">
            {record.description.trim() ? (
              <WrittenText>{record.description}</WrittenText>
            ) : (
              <Text color="secondary">Not recorded</Text>
            )}
          </PeekBlock>

          <PeekBlock title="Record sections">
            <Rows aria-label="Record sections">
              <ListItem
                label={(
                  <Link href={changeRecordHref(record.id, "overview", registerFilters)} hasUnderline>
                    Overview · {checklistDone} of {CHANGE_CHECKLIST_STEPS.length} checklist steps
                  </Link>
                )}
              />
              <ListItem
                label={(
                  <Link href={changeRecordHref(record.id, "implementation", registerFilters)} hasUnderline>
                    Implementation · {record.outcome ? CHANGE_OUTCOME_LABELS[record.outcome] : "Not recorded"} · {evidenceCount}{" "}
                    {evidenceCount === 1 ? "evidence document" : "evidence documents"}
                  </Link>
                )}
              />
              <ListItem
                label={(
                  <Link href={changeRecordHref(record.id, "history", registerFilters)} hasUnderline>
                    History{historySummary}
                  </Link>
                )}
              />
            </Rows>
          </PeekBlock>
        </>
      )}
    </PeekPanel>
  );
}
