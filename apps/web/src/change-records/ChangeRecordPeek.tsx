import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Icon } from "@astryxdesign/core/Icon";
import { IconButton } from "@astryxdesign/core/IconButton";
import { Link } from "@astryxdesign/core/Link";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu, type MoreMenuProps } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import { Tooltip } from "@astryxdesign/core/Tooltip";
import { useEffect } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { DateText } from "../ui/DateText";
import { Actions, ContentStack, Facts, InlineRow, ItemLines, Rows } from "../ui/layout";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { Person } from "../ui/Person";
import { PeekSkeleton } from "../ui/states/PageSkeleton";
import { DueText } from "../ui/status/DueText";
import { WrittenText } from "../ui/WrittenText";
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
import { ChangeStateText, EmergencyApprovalStatusText } from "./ChangeStatusText";
import {
  CHANGE_CATEGORY_LABELS,
  CHANGE_CHECKLIST_STEPS,
  CHANGE_OUTCOME_LABELS,
  CHANGE_SOURCE_LABELS,
  CHANGE_TYPE_LABELS,
} from "./constants";
import { useChangeRecordQuery } from "./queries";
import { changeRecordHref, type ChangeRegisterRoute } from "./route";
import type { ChangeRecord } from "./types";

function isEditableTarget(target: EventTarget | null): boolean {
  if (!(target instanceof Element)) return false;
  if (target.closest("input, textarea, select, [contenteditable='true']")) return true;
  return (target as HTMLElement).isContentEditable === true;
}

export function ChangeRecordPeek({
  access,
  isOpen,
  changeId,
  listRecord,
  registerFilters,
  hasPrevious,
  hasNext,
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
  hasPrevious: boolean;
  hasNext: boolean;
  onPrevious: () => void;
  onNext: () => void;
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

  useEffect(() => {
    if (!isOpen) return;
    function onKeyDown(event: KeyboardEvent) {
      if (event.metaKey || event.ctrlKey || event.altKey || isEditableTarget(event.target)) return;
      if (event.key === "j" || event.key === "J") {
        if (hasNext) {
          event.preventDefault();
          onNext();
        }
      } else if (event.key === "k" || event.key === "K") {
        if (hasPrevious) {
          event.preventDefault();
          onPrevious();
        }
      }
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [hasNext, hasPrevious, isOpen, onNext, onPrevious]);

  const primary = record ? resolveChangePrimaryAction(access, record) : null;
  const fullRecordHref = record ? changeRecordHref(record.id, "overview", registerFilters) : undefined;

  const menuItems: MoreMenuProps["items"] = [];
  if (record) {
    if (canEditChange(access, record)) {
      menuItems.push({ label: "Edit details", onClick: () => onAction("edit", record) });
    }
    if (canSubmitChange(access, record) && primary?.kind !== "submit") {
      menuItems.push({ label: "Submit for approval", onClick: () => onAction("submit", record) });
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
    if (canCloseChange(access, record) && primary?.kind !== "close") {
      menuItems.push({ label: "Close change", onClick: () => onAction("close", record) });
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

  const checklistDone = record ? record.checklist.filter(Boolean).length : 0;
  const evidenceCount = detail?.evidenceDocuments.length ?? record?.evidenceDocumentCount ?? 0;
  const historyCount = detail?.history.length ?? null;
  const historyHasMore = Boolean(detail?.nextHistoryBefore);
  const historySummary = historyCount !== null
    ? ` · ${historyHasMore ? `${historyCount}+` : historyCount} ${historyCount === 1 && !historyHasMore ? "event" : "events"}`
    : "";
  const blockedSelfApproval = record ? isBlockedSelfApproval(access, record) : false;

  return (
    <InfoDrawer
      title={record?.title ?? "Change record"}
      subtitle={subtitle}
      isOpen={isOpen && changeId !== null}
      onClose={onClose}
      footer={footer}
    >
      <ContentStack>
        <InlineRow justify={record ? "between" : "end"}>
          {record && (
            <ChangeStateText
              state={record.state}
              implementedWithoutApproval={record.implementedWithoutApproval}
            />
          )}
          <Actions align="end">
            <Tooltip content="Previous change (K)" placement="below">
              <IconButton
                label="Previous change"
                icon={<Icon icon="chevronLeft" size="sm" />}
                variant="ghost"
                size="sm"
                isDisabled={!hasPrevious}
                onClick={onPrevious}
              />
            </Tooltip>
            <Tooltip content="Next change (J)" placement="below">
              <IconButton
                label="Next change"
                icon={<Icon icon="chevronRight" size="sm" />}
                variant="ghost"
                size="sm"
                isDisabled={!hasNext}
                onClick={onNext}
              />
            </Tooltip>
            {record && menuItems.length > 0 && (
              <MoreMenu
                label={`More actions for ${record.title}`}
                alignment="end"
                size="sm"
                items={menuItems}
              />
            )}
          </Actions>
        </InlineRow>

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
          <Banner
            status="error"
            role="alert"
            title="Could not load this change record."
            endContent={<Button label="Retry" variant="secondary" onClick={retry} />}
          />
        ) : record && (
          <>
            {error && (
              <Banner
                status="warning"
                role="status"
                title="Could not refresh full record details."
                description="Showing the summary from the register."
                endContent={<Button label="Retry" variant="secondary" onClick={retry} />}
              />
            )}

            {blockedSelfApproval && (
              <Text type="supporting" color="secondary">
                You requested this change. Another approver must approve it.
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
                  {record.systemName ?? "None specified"}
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

            <Divider />

            <PeekBlock title="Description">
              {record.description.trim() ? (
                <WrittenText>{record.description}</WrittenText>
              ) : (
                <Text color="secondary">No description recorded.</Text>
              )}
            </PeekBlock>

            <Divider />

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
          </>
        )}
      </ContentStack>
    </InfoDrawer>
  );
}
