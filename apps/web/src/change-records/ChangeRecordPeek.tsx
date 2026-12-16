import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu, type MoreMenuProps } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import type { ApiError, WorkspaceAccess } from "../api";
import { DateText } from "../ui/DateText";
import { ContentStack, Facts, ItemLines, PageFailure } from "../ui/layout";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { Person } from "../ui/Person";
import { PeekSkeleton } from "../ui/states/PageSkeleton";
import { DueText } from "../ui/status/DueText";
import { WrittenText } from "../ui/WrittenText";
import {
  canApproveChangeIndependently,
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
  const awaitingOtherApprover = record ? isAwaitingOtherApprover(access, record) : false;

  return (
    <PeekPanel
      title={record?.title ?? "Change record"}
      subtitle={subtitle}
      status={record && !notFound ? (
        <ChangeStateText state={record.state} implementedWithoutApproval={record.implementedWithoutApproval} />
      ) : undefined}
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
          headingLevel={3}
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
            {error && (
              <PageFailure
                kind="refresh"
                title="Could not refresh full record details."
                description="Showing the summary from the register."
                onRetry={retry}
              />
            )}

            <Facts placement="peek">
              {record.changeType === "emergency" && (
                <MetadataListItem label="Type">
                  <Text>Emergency · permanently marked</Text>
                </MetadataListItem>
              )}
              <MetadataListItem label="Category">
                <Text>{CHANGE_CATEGORY_LABELS[record.category]}</Text>
              </MetadataListItem>
              {record.systemName && (
                <MetadataListItem label="System">
                  <Text>{record.systemName}</Text>
                </MetadataListItem>
              )}
              <MetadataListItem label="Requester">
                <Person person={record.requester} emptyLabel="Unknown member" />
              </MetadataListItem>
              {awaitingOtherApprover && (
                <MetadataListItem label="Approval">
                  <Text color="secondary">
                    {soloEmergencyClose ? "No other approver in this workspace" : "Waiting for another approver"}
                  </Text>
                </MetadataListItem>
              )}
              {(record.plannedAt
                || record.actualAt
                || (record.changeType === "emergency"
                  && (record.approvedAt || record.emergencyApprovalStatus !== "not_applicable"))) && (
                <MetadataListItem label="Time">
                  <ItemLines>
                    {record.plannedAt && (
                      <Text color="secondary">Planned: <DateText value={record.plannedAt} withTime /></Text>
                    )}
                    {record.actualAt && (
                      <Text>Actual: <DateText value={record.actualAt} withTime /></Text>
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
              )}
              <MetadataListItem label="Source">
                <Text>
                  {CHANGE_SOURCE_LABELS[record.source]}
                  {record.sourceName ? ` · ${record.sourceName}` : ""}
                </Text>
              </MetadataListItem>
              <MetadataListItem label="Checklist">
                <Text hasTabularNumbers>{checklistDone} of {CHANGE_CHECKLIST_STEPS.length} steps</Text>
              </MetadataListItem>
              {record.outcome && (
                <MetadataListItem label="Outcome">
                  <Text>{CHANGE_OUTCOME_LABELS[record.outcome]}</Text>
                </MetadataListItem>
              )}
              {evidenceCount > 0 && (
                <MetadataListItem label="Evidence">
                  <Text hasTabularNumbers>
                    {evidenceCount} {evidenceCount === 1 ? "document" : "documents"}
                  </Text>
                </MetadataListItem>
              )}
              {historyCount !== null && (
                <MetadataListItem label="History">
                  <Text hasTabularNumbers>
                    {historyHasMore ? `${historyCount}+` : historyCount} {historyCount === 1 && !historyHasMore ? "event" : "events"}
                  </Text>
                </MetadataListItem>
              )}
            </Facts>
          </ContentStack>

          {record.description.trim() && (
            <PeekBlock title="Description">
              <WrittenText>{record.description}</WrittenText>
            </PeekBlock>
          )}
        </>
      )}
    </PeekPanel>
  );
}
