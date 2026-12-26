import { Trans, useTranslation } from "react-i18next";
import { formatInlineCount } from "../i18n/securityOperations";
import { Button } from "@astryxdesign/core/Button";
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
  canRecordNotCarriedOut,
  canRejectChange,
  canReturnToDraft,
  canSubmitChange,
  isAwaitingOtherApprover,
  resolveChangePrimaryAction,
  type ChangeActionKind,
} from "./changeActions";
import { ChangeStateText, EmergencyApprovalStatusText } from "./ChangeStatusText";
import {
  CHANGE_CATEGORY_LABEL_KEYS,
  CHANGE_CHECKLIST_KEYS,
  CHANGE_OUTCOME_LABEL_KEYS,
  CHANGE_SOURCE_LABEL_KEYS,
  CHANGE_TYPE_LABEL_KEYS,
  effectiveChecklist,
} from "./constants";
import { NoOtherApprover } from "./NoOtherApprover";
import { useChangeRecordQuery, useChangeSystemsQuery, otherChangeApproverStatus } from "./queries";
import { changeRecordHref, type ChangeRegisterRoute } from "./route";
import type { ChangeRecord } from "./types";
import { PeekNotFound } from "../ui/states";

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
  const { t } = useTranslation("security-operations");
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
  const otherApprover = otherChangeApproverStatus(
    access,
    record,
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
      menuItems.push({ label: t("changes.editDetails"), onClick: () => onAction("edit", record) });
    }
    if (canSubmitChange(access, record) && primary?.kind !== "submit") {
      menuItems.push({ label: t("changes.submit"), onClick: () => onAction("submit", record) });
    }
    if (canReturnToDraft(access, record)) {
      menuItems.push({ label: t("changes.returnToDraft"), onClick: () => onAction("return_to_draft", record) });
    }
    if (canApproveChangeIndependently(access, record) && primary?.kind !== "approve") {
      menuItems.push({
        label: record.changeType === "emergency" && record.state === "implemented"
          ? t("changes.approveEmergency")
          : t("changes.approve"),
        onClick: () => onAction("approve", record),
      });
    }
    if (canImplementChange(access, record) && primary?.kind !== "implement") {
      menuItems.push({ label: t("changes.recordImplementation"), onClick: () => onAction("implement", record) });
    }
    if (canRecordNotCarriedOut(access, record)) {
      menuItems.push({ label: t("changes.recordNotCarriedOut"), onClick: () => onAction("not_carried_out", record) });
    }
    if (canCloseChange(access, record, soloEmergencyClose) && primary?.kind !== "close") {
      menuItems.push({
        label: record.changeType === "emergency" && record.approvedAt === null
          ? t("changes.closeWithoutApproval")
          : t("changes.close"),
        onClick: () => onAction("close", record),
      });
    }
    if (canRejectChange(access, record)) {
      if (menuItems.length > 0) menuItems.push({ type: "divider" });
      menuItems.push({
        label: t("changes.reject"),
        variant: "destructive",
        onClick: () => onAction("reject", record),
      });
    }
  }

  const footer = record && fullRecordHref ? (
    <>
      <Button label={t("changes.openRecord")} variant="secondary" href={fullRecordHref} />
      {primary && (
        <Button label={t(primary.labelKey)} variant="primary" onClick={() => onAction(primary.kind, record)} />
      )}
    </>
  ) : undefined;

  const subtitle = record
    ? t("changes.peekSummary", { id: record.id, type: t(CHANGE_TYPE_LABEL_KEYS[record.changeType]) })
    : t("changes.record");

  const checklistDone = record ? effectiveChecklist(record, hasInScopeSystems).filter(Boolean).length : 0;
  const evidenceCount = detail?.evidenceDocuments.length ?? record?.evidenceDocumentCount ?? 0;
  const historyCount = detail?.history.length ?? null;
  const historyHasMore = Boolean(detail?.nextHistoryBefore);
  const awaitingOtherApprover = record ? isAwaitingOtherApprover(access, record) : false;

  return (
    <PeekPanel
      title={record?.title ?? t("changes.record")}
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
          label={t("changes.moreActions", { title: record.title })}
          alignment="end"
          items={menuItems}
        />
      ) : undefined}
      footer={footer}
      focusKey={changeId}
    >
      {notFound ? (
        <PeekNotFound title={t("changes.recordNotFound")} description={t("changes.notFoundHelp")} />
      ) : !record && loading ? (
        <PeekSkeleton label={t("changes.loadingRecord")} />
      ) : !record && error ? (
        <PageFailure
          kind="load"
          title={t("changes.recordLoadFailed")}
          onRetry={retry}
        />
      ) : record && (
        <>
          <ContentStack>
            {error && (
              <PageFailure
                kind="refresh"
                title={t("changes.detailsRefreshFailed")}
                description={t("changes.showingSummary")}
                onRetry={retry}
              />
            )}

            <Facts placement="peek">
              {record.changeType === "emergency" && (
                <MetadataListItem label={t("changes.type")}>
                  <Text>{t("changes.permanentlyMarked")}</Text>
                </MetadataListItem>
              )}
              <MetadataListItem label={t("changes.category")}>
                <Text>{t(CHANGE_CATEGORY_LABEL_KEYS[record.category])}</Text>
              </MetadataListItem>
              {record.systemName && (
                <MetadataListItem label={t("changes.system")}>
                  <Text>{record.systemName}</Text>
                </MetadataListItem>
              )}
              <MetadataListItem label={t("changes.requester")}>
                <Person person={record.requester} emptyLabel={t("changes.unknownMember")} />
              </MetadataListItem>
              {awaitingOtherApprover && (
                <MetadataListItem label={t("changes.approval")}>
                  {soloEmergencyClose
                    ? <NoOtherApprover access={access} />
                    : <Text color="secondary">{t("changes.waitingForApprover")}</Text>}
                </MetadataListItem>
              )}
              {(record.plannedAt
                || record.actualAt
                || (record.changeType === "emergency"
                  && (record.approvedAt || record.emergencyApprovalStatus !== "not_applicable"))) && (
                <MetadataListItem label={t("changes.time")}>
                  <ItemLines>
                    {record.plannedAt && (
                      <Text color="secondary"><Trans ns="security-operations" i18nKey="changes.plannedAt" components={{ date: <DateText value={record.plannedAt} withTime /> }} /></Text>
                    )}
                    {record.actualAt && (
                      <Text><Trans ns="security-operations" i18nKey="changes.actualAt" components={{ date: <DateText value={record.actualAt} withTime /> }} /></Text>
                    )}
                    {record.changeType === "emergency" && record.approvedAt && (
                      <Text><Trans ns="security-operations" i18nKey="changes.approvedAt" components={{ date: <DateText value={record.approvedAt} withTime /> }} /></Text>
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
              <MetadataListItem label={t("changes.source")}>
                <Text>
                  {record.sourceName
                    ? t("changes.sourceWithName", { source: t(CHANGE_SOURCE_LABEL_KEYS[record.source]), name: record.sourceName })
                    : t(CHANGE_SOURCE_LABEL_KEYS[record.source])}
                </Text>
              </MetadataListItem>
              <MetadataListItem label={t("changes.checklist")}>
                <Text hasTabularNumbers>{t("changes.checklistProgress", {
                  count: CHANGE_CHECKLIST_KEYS.length,
                  done: formatInlineCount(checklistDone),
                  total: formatInlineCount(CHANGE_CHECKLIST_KEYS.length),
                })}</Text>
              </MetadataListItem>
              {record.outcome && (
                <MetadataListItem label={t("changes.outcome")}>
                  <Text>{t(CHANGE_OUTCOME_LABEL_KEYS[record.outcome])}</Text>
                </MetadataListItem>
              )}
              {evidenceCount > 0 && (
                <MetadataListItem label={t("changes.evidence")}>
                  <Text hasTabularNumbers>
                    {t("changes.documents", { count: evidenceCount, value: formatInlineCount(evidenceCount) })}
                  </Text>
                </MetadataListItem>
              )}
              {historyCount !== null && (
                <MetadataListItem label={t("changes.history")}>
                  <Text hasTabularNumbers>
                    {historyHasMore
                      ? t("changes.moreEvents", { value: formatInlineCount(historyCount) })
                      : t("changes.events", { count: historyCount, value: formatInlineCount(historyCount) })}
                  </Text>
                </MetadataListItem>
              )}
            </Facts>
          </ContentStack>

          {record.description.trim() && (
            <PeekBlock title={t("changes.description")}>
              <WrittenText>{record.description}</WrittenText>
            </PeekBlock>
          )}
        </>
      )}
    </PeekPanel>
  );
}
