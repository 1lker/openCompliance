import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { IconButton } from "@astryxdesign/core/IconButton";
import { Link } from "@astryxdesign/core/Link";
import { List, ListItem } from "@astryxdesign/core/List";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu, type MoreMenuProps } from "@astryxdesign/core/MoreMenu";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { Text } from "@astryxdesign/core/Text";
import { Tooltip } from "@astryxdesign/core/Tooltip";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { DateText } from "../ui/DateText";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { Person } from "../ui/Person";
import { DueText } from "../ui/status/DueText";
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
      <VStack gap={4}>
        <HStack gap={2} justify={record ? "between" : "end"} vAlign="center" wrap="wrap">
          {record && (
            <ChangeStateText
              state={record.state}
              implementedWithoutApproval={record.implementedWithoutApproval}
            />
          )}
          <HStack gap={1} vAlign="center">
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
          </HStack>
        </HStack>

        {notFound ? (
          <EmptyState
            isCompact
            headingLevel={2}
            title="Change record not found"
            description="It may not exist, or it may not be shared with you."
          />
        ) : !record && loading ? (
          <VStack gap={3} role="status" aria-busy="true" aria-label="Loading change record">
            <Skeleton width="100%" height="var(--spacing-10)" />
            <Skeleton width="100%" height="var(--spacing-12)" />
            <Skeleton width="100%" height="var(--spacing-10)" />
          </VStack>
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

            <MetadataList label={{ position: "top" }}>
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
                <VStack gap={1}>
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
                </VStack>
              </MetadataListItem>
              <MetadataListItem label="Source">
                <Text>
                  {CHANGE_SOURCE_LABELS[record.source]}
                  {record.sourceName ? ` · ${record.sourceName}` : ""}
                </Text>
              </MetadataListItem>
            </MetadataList>

            <Divider />

            <VStack gap={1}>
              <Text type="label" color="secondary">Description</Text>
              {record.description.trim() ? (
                <Text className="oc-written-text">{record.description}</Text>
              ) : (
                <Text color="secondary">No description recorded.</Text>
              )}
            </VStack>

            <Divider />

            <List hasDividers edge="flush" aria-label="Record sections">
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
            </List>
          </>
        )}
      </VStack>
    </InfoDrawer>
  );
}
