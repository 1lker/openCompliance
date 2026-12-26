import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { ListItem } from "@astryxdesign/core/List";
import { Selector } from "@astryxdesign/core/Selector";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { keepPreviousData, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { formatNumber } from "../i18n";
import { formatInlineCount, translate } from "../i18n/privacy";
import { RetryButton } from "../privacy/PrivacyFeedback";
import type { WorkspaceAccess } from "../api";
import { useStableRequestId } from "../audit-engagements/useStableRequestId";
import { readableEvidenceClasses } from "../evidence-retention/classScope";
import { invalidateRetentionRunQueries } from "../evidence-retention/queries";
import { blockerLabel, blockerReason } from "../evidence-retention/blockerText";
import { EVIDENCE_RETENTION_CLASSES, formatHolders } from "../evidence-retention/types";
import { ApiError, apiErrorCode, isAuthError } from "../shared/apiError";
import { codePointLength } from "../shared/decoders";
import { REGISTER_PAGE_SIZE, RETENTION_RECORD_ID_MAX, TEXT_MAX } from "../shared/limits";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import {
  ContentStack,
  Facts,
  InlineFacts,
  InlineRow,
  ItemLines,
  PageFailure,
  Region,
  ListRow,
  Rows,
  TightStack,
  Timeline,
  TimelineEntry,
  type TimelineEntryProps,
  TruncatedMachineValue,
} from "../ui/layout";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { Person, personName } from "../ui/Person";
import { Pager, EmptyState } from "../ui/states";
import { LifecycleText } from "../ui/status/LifecycleText";
import { StatusMark } from "../ui/status/StatusMark";
import { WrittenText } from "../ui/WrittenText";
import {
  auditDetail,
  dsrBlockedItemsFromError,
  dsrErrorKey,
  dsrKeys,
  executeDsrErasure,
  hasPrivacyAccess,
  readDataSubjectRequestEventPage,
} from "./api";
import { DsrErasureTargetField } from "./DsrErasureTargetField";
import { DsrKeptAccounts } from "./DsrKeptAccounts";
import { formatDate, hasIdentifyingValues, isDsrClosed } from "./format";
import type {
  DataSubjectRequestDetail,
  DsrAuditEvent,
  DsrErasureBlockedItem,
  DsrEventKind,
  DsrEvidenceClass,
  DsrSettings,
} from "./types";

const ISO_DATE_IN_TEXT = /\b(\d{4}-\d{2}-\d{2})\b/g;
const MAX_LEGAL_BASIS_CHARS = TEXT_MAX;

const EVIDENCE_CLASS_KEYS: Record<DsrEvidenceClass, string> = {
  connector_receipts: "dsr.connectorReceipts",
  uploaded_documents: "dsr.uploadedDocuments",
  people_records: "dsr.peopleRecords",
  activity_log: "dsr.activityLog",
};

const EVENT_KEYS: Record<DsrEventKind, string> = {
  created: "dsr.logged",
  edited: "dsr.detailsEdited",
  owner_changed: "dsr.ownerChanged",
  identity_updated: "dsr.identityUpdated",
  clock_paused: "dsr.verificationPaused",
  clock_resumed: "dsr.statutoryResumed",
  deadline_extended: "dsr.statutoryExtended",
  workflow_updated: "dsr.workflowUpdated",
  accepted: "dsr.systemTasksOpened",
  system_task_closed: "dsr.remediationClosed",
  closed: "dsr.responseClosed",
  anonymised: "dsr.detailsAnonymized",
  engagement_selected: "dsr.engagementSelected",
  engagement_removed: "dsr.removedFromAudit",
};

/** The sign of each event on the request's audit trail. */
const EVENT_SIGNS: Record<DsrEventKind, Pick<TimelineEntryProps, "icon" | "tone">> = {
  created: { icon: "oc:add" },
  edited: { icon: "oc:draft" },
  owner_changed: { icon: "oc:factOwner" },
  identity_updated: { icon: "oc:draft" },
  clock_paused: { icon: "oc:queued" },
  clock_resumed: { icon: "oc:factDate" },
  deadline_extended: { icon: "oc:factDate", tone: "warning" },
  workflow_updated: { icon: "oc:draft" },
  accepted: { icon: "oc:tasks" },
  system_task_closed: { icon: "oc:tasks" },
  closed: { icon: "oc:statusOn", tone: "success" },
  anonymised: { icon: "oc:evidenceRetention" },
  engagement_selected: { icon: "oc:personalLink" },
  engagement_removed: { icon: "oc:personalLink" },
};

function formatEventDetail(detail: string): string {
  return detail.replace(ISO_DATE_IN_TEXT, (iso) => formatDate(iso));
}

function summarizeHolders(blockers: readonly { label: string; reason?: string | null }[]): string | null {
  if (blockers.length === 0) return null;
  if (blockers.length === 1) {
    return translate("dsr.heldBy", { holders: formatHolders(blockers) });
  }
  return translate("dsr.moreHolders", { first: blockers[0]!.label, more: formatInlineCount(blockers.length - 1) });
}

function AuditEventRow({ event }: { event: DsrAuditEvent }) {
  const { t } = useTranslation("privacy");
  const detail = auditDetail(event.kind, event.detail);
  return (
    <TimelineEntry
      {...EVENT_SIGNS[event.kind]}
      title={t(EVENT_KEYS[event.kind])}
      at={<DateText value={event.occurredAt} withTime />}
      by={[event.actor ? <Person key="by" person={event.actor} inline /> : t("dsr.workspace")]}
    >
      {detail && <WrittenText as="p">{formatEventDetail(detail)}</WrittenText>}
    </TimelineEntry>
  );
}

function DsrErasureDrawer({
  isOpen,
  access,
  allowedClasses,
  request,
  onClose,
  onExecuted,
  onAccessChange,
}: {
  isOpen: boolean;
  access: WorkspaceAccess;
  allowedClasses: readonly DsrEvidenceClass[];
  request: DataSubjectRequestDetail;
  onClose: () => void;
  onExecuted: (message: string) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("privacy");
  const allowedOptions = EVIDENCE_RETENTION_CLASSES
    .filter((value) => allowedClasses.includes(value))
    .map((value) => ({ value, label: t(EVIDENCE_CLASS_KEYS[value]) }));
  const defaultEvidenceClass: DsrEvidenceClass = allowedClasses.includes("uploaded_documents")
    ? "uploaded_documents"
    : (allowedClasses[0] ?? "uploaded_documents");

  const [evidenceClass, setEvidenceClass] = useState<DsrEvidenceClass>(defaultEvidenceClass);
  const [recordId, setRecordId] = useState("");
  const [legalBasis, setLegalBasis] = useState("");
  const [blockedItems, setBlockedItems] = useState<readonly DsrErasureBlockedItem[]>([]);
  const heldNotice = useRef<HTMLDivElement>(null);
  const [submitted, setSubmitted] = useState(false);
  const [busy, setBusy] = useState(false);
  const [waitingForTarget, setWaitingForTarget] = useState(false);
  const [sessionKey, setSessionKey] = useState(0);
  const [errorKey, setErrorKey] = useState("");
  const controllerRef = useRef<AbortController | null>(null);

  useEffect(() => {
    if (!isOpen) return;
    setSessionKey((count) => count + 1);
    setEvidenceClass(defaultEvidenceClass);
    setRecordId("");
    setLegalBasis("");
    setBlockedItems([]);
    setSubmitted(false);
    setWaitingForTarget(false);
    setErrorKey("");
  }, [defaultEvidenceClass, isOpen, request.id]);

  useEffect(() => () => controllerRef.current?.abort(), []);

  // The answer comes after the button at the end of a long list, so what holds the record is brought into view and
  // takes the focus once the button is no longer busy.
  useEffect(() => {
    if (blockedItems.length === 0 || busy) return;
    const frame = window.requestAnimationFrame(() => {
      heldNotice.current?.focus({ preventScroll: true });
      heldNotice.current?.scrollIntoView({ block: "start" });
    });
    return () => window.cancelAnimationFrame(frame);
  }, [blockedItems, busy]);

  const activeEvidenceClass = allowedClasses.includes(evidenceClass) ? evidenceClass : defaultEvidenceClass;
  const trimmedRecordId = recordId.trim();
  const trimmedLegalBasis = legalBasis.trim();
  const requiresLegalBasis = blockedItems.length > 0;

  const missingTargetMessage = activeEvidenceClass === "people_records"
    ? t("dsr.chooseMember")
    : activeEvidenceClass === "uploaded_documents"
      ? t("dsr.chooseDocument")
      : activeEvidenceClass === "connector_receipts"
        ? t("dsr.chooseReceipt")
        : t("dsr.chooseActivity");

  const recordIdError = !trimmedRecordId
    ? missingTargetMessage
    : codePointLength(trimmedRecordId) > RETENTION_RECORD_ID_MAX
      ? t("dsr.useLimit", { value: formatInlineCount(RETENTION_RECORD_ID_MAX) })
      : undefined;

  const legalBasisError = !requiresLegalBasis
    ? undefined
    : !trimmedLegalBasis
      ? t("dsr.basisRequired")
      : codePointLength(trimmedLegalBasis) > MAX_LEGAL_BASIS_CHARS
        ? t("dsr.useLimit", { value: formatNumber(MAX_LEGAL_BASIS_CHARS) })
        : undefined;

  const missing = recordIdError ?? legalBasisError;
  const isDirty = trimmedRecordId !== "" || trimmedLegalBasis !== "";

  const { getRequestId, rotateRequestId } = useStableRequestId(JSON.stringify([
    request.id,
    activeEvidenceClass,
    trimmedRecordId,
    requiresLegalBasis ? trimmedLegalBasis : "",
  ]));

  function handleTargetChange(nextClass: DsrEvidenceClass, nextRecordId: string) {
    setEvidenceClass(nextClass);
    setRecordId(nextRecordId);
    if (blockedItems.length > 0) {
      setBlockedItems([]);
      setLegalBasis("");
      setSubmitted(false);
    }
    setErrorKey("");
  }

  async function submit() {
    setSubmitted(true);
    if (missing || busy) return;
    controllerRef.current?.abort();
    const controller = new AbortController();
    controllerRef.current = controller;
    setBusy(true);
    setErrorKey("");
    const requestId = getRequestId("dsr-erase");
    try {
      const result = await executeDsrErasure(
        access,
        request.id,
        requestId,
        {
          targets: [{ evidenceClass: activeEvidenceClass, recordId: trimmedRecordId }],
          ...(requiresLegalBasis
            ? {
                retainedLegalBases: [
                  { evidenceClass: activeEvidenceClass, recordId: trimmedRecordId, legalBasis: trimmedLegalBasis },
                ],
              }
            : {}),
        },
        controller.signal,
      );
      if (controller.signal.aborted) return;
      rotateRequestId();
      const message = result.tombstones.length > 0 && result.retainedItems.length === 0
        ? translate("dsr.evidenceRemoved")
        : result.retainedItems.length > 0 && result.tombstones.length === 0
          ? translate("dsr.basisRecorded")
          : translate("dsr.erasureCompleted");
      onExecuted(result.auditFigureLost ? `${message} ${translate("dsr.auditFigureLost")}` : message);
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      const isRoleRefusal = failure instanceof ApiError
        && failure.status === 403
        && failure.code === "role_not_allowed";
      if (isAuthError(failure) && !isRoleRefusal) {
        onAccessChange(failure);
        return;
      }
      const code = apiErrorCode(failure);
      if (code === "retention_legal_basis_required") {
        rotateRequestId();
        const items = dsrBlockedItemsFromError(failure);
        if (items.length === 0) {
          setErrorKey("dsr.noRetainedItems");
          return;
        }
        setBlockedItems(items);
        setSubmitted(false);
        return;
      }
      if (code === "request_id_reused") {
        rotateRequestId();
      }
      setErrorKey(dsrErrorKey(failure, "dsr.erasureFailed"));
    } finally {
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  return (
    <FormDrawer
      cancelLabel={t("actions.cancel")}
      isOpen={isOpen}
      size="wide"
      title={t("dsr.eraseEvidence")}
      subtitle={request.requesterRef}
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel={requiresLegalBasis ? t("dsr.recordBasisAndExecute") : t("dsr.executeErasure")}
      submitVariant={requiresLegalBasis ? "primary" : "destructive"}
      isSubmitting={busy}
      isSubmitDisabled={waitingForTarget}
      isDirty={isDirty}
      disabledReason={waitingForTarget ? t("dsr.loadingVersions") : undefined}
      error={errorKey ? t(errorKey) : undefined}
    >
      <Selector
        label={t("dsr.evidenceClass")}
        labelTooltip={t("dsr.eraseDescription")}
        value={activeEvidenceClass}
        options={allowedOptions}
        onChange={(next) => {
          if (next) {
            const nextClass = next as DsrEvidenceClass;
            handleTargetChange(nextClass, nextClass === activeEvidenceClass ? recordId : "");
          }
        }}
        isDisabled={busy}
      />

      <DsrErasureTargetField
        key={`${sessionKey}-${activeEvidenceClass}`}
        access={access}
        open={isOpen}
        evidenceClass={activeEvidenceClass}
        value={recordId}
        onChange={(next) => handleTargetChange(activeEvidenceClass, next)}
        onWaitingChange={setWaitingForTarget}
        status={submitted && !waitingForTarget && recordIdError ? { type: "error", message: recordIdError } : undefined}
        isDisabled={busy}
        onAccessChange={onAccessChange}
      />

      {blockedItems.length > 0 && (
        <Banner
          ref={heldNotice}
          tabIndex={-1}
          status="warning"
          role="status"
          title={t("dsr.heldRecord")}
          description={(
            <Rows aria-label={t("dsr.heldRecord")}>
              {blockedItems.flatMap((item) => item.blockers.map((held) => ({ ...held, reason: held.reason ?? "" })).map((blocker) => (
                <ListRow
                  key={`${item.recordId}:${blocker.kind}:${blocker.id}`}
                  title={blockerLabel(blocker)}
                  meta={<Text type="supporting" color="secondary">{blockerReason(blocker)}</Text>}
                />
              )))}
            </Rows>
          )}
        />
      )}

      {requiresLegalBasis && (
        <TextArea
          label={t("dsr.retentionBasis")}
          placeholder={t("dsr.retentionExample")}
          value={legalBasis}
          onChange={setLegalBasis}
          rows={3}
          maxLength={MAX_LEGAL_BASIS_CHARS}
          status={submitted && legalBasisError ? { type: "error", message: legalBasisError } : undefined}
          isDisabled={busy}
        />
      )}
    </FormDrawer>
  );
}

export type DsrDetailRetentionSectionProps = {
  access: WorkspaceAccess;
  request: DataSubjectRequestDetail;
  canReadRequesterDetails: boolean;
  settings: DsrSettings;
  onAccessChange: (error?: ApiError) => void;
};

/**
 * Retention & audit trail section (unframed, aligned on the left content line): configured
 * retention rule (or "Not set"), personal data anonymization state, cursor-paged chronological
 * audit trail with the standard Astryx `Pagination` bar, and shared-path evidence erasure
 * receipts and retained legal bases for erasure requests.
 */
export function DsrDetailRetentionSection({
  access,
  request,
  canReadRequesterDetails,
  settings,
  onAccessChange,
}: DsrDetailRetentionSectionProps) {
  const { t } = useTranslation("privacy");
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const closed = isDsrClosed(request);
  const [pageNumber, setPageNumber] = useState(1);
  const [erasureOpen, setErasureOpen] = useState(false);

  // A later page is counted from the first page the record carries, so after any change to the request (which adds
  // an event and moves every page boundary) the same page number shows the events that now fall on it.
  const eventsQuery = useQuery({
    queryKey: dsrKeys.eventPage(access, request.id, pageNumber, request.eventsNextBefore, request.eventsTotal),
    queryFn: ({ signal }) => readDataSubjectRequestEventPage(
      queryClient, access, request.id, pageNumber, request.eventsNextBefore, signal),
    enabled: pageNumber > 1,
    placeholderData: keepPreviousData,
  });

  const onFirstPage = pageNumber === 1;
  // A later page shows only its own events: while it loads, the page it replaces; once it failed, none.
  const laterPage = eventsQuery.data;
  const events = onFirstPage ? request.events : (laterPage?.events ?? []);
  const totalEvents = onFirstPage || !laterPage || eventsQuery.isPlaceholderData ? request.eventsTotal : laterPage.total;
  const nextBefore = onFirstPage ? request.eventsNextBefore : (laterPage?.nextBefore ?? null);
  const pageFailed = !onFirstPage && eventsQuery.isError && !laterPage;

  const meta = t("dsr.events", { count: totalEvents, value: formatInlineCount(totalEvents) });
  const retentionText = settings.retentionDays === null
    ? t("dsr.notSet")
    : t("dsr.afterClosure", { count: settings.retentionDays, value: formatNumber(settings.retentionDays) });

  const erasureTombstones = request.erasureTombstones ?? [];
  const erasureRetainedItems = request.erasureRetainedItems ?? [];
  const isErasureRequest = request.requestTypes.includes("erasure");
  const allowedErasureClasses = useMemo(() => readableEvidenceClasses(access), [access]);
  const canExecuteErasure = isErasureRequest
    && !closed
    && hasPrivacyAccess(access)
    && allowedErasureClasses.length > 0;
  const showErasureSection = isErasureRequest
    && (canExecuteErasure || erasureTombstones.length > 0 || erasureRetainedItems.length > 0
      || request.erasureKeptCount > 0);

  function handlePageChange(target: number) {
    if (target < pageNumber) {
      setPageNumber(Math.max(1, target));
    } else if (target > pageNumber && nextBefore !== null) {
      setPageNumber(target);
    }
  }

  return (
    <>
      {showErasureSection && (
        <Region
          title={t("dsr.erasureAndBasis")}
          actions={canExecuteErasure ? (
            <Button
              label={t("dsr.executeErasure")}
              variant="secondary"
              onClick={(event) => {
                event.currentTarget.focus();
                setErasureOpen(true);
              }}
            />
          ) : undefined}
        >
          <ContentStack>
            {erasureTombstones.length > 0 && (
              <TightStack>
                <Heading level={3}>{t("dsr.removedReceipts")}</Heading>
                <Rows aria-label={t("dsr.tombstones")}>
                  {erasureTombstones.map((tombstone) => (
                    <ListItem
                      key={tombstone.id}
                      align="first-line"
                      label={(
                        <InlineRow>
                          <Text weight="semibold">{t(EVIDENCE_CLASS_KEYS[tombstone.evidenceClass])}</Text>
                          <LifecycleText kind="dsr_retention" state="tombstoned" />
                        </InlineRow>
                      )}
                      description={(
                        <ItemLines
                          supporting={(
                            <InlineFacts
                              items={[
                                <TruncatedMachineValue key="record" value={tombstone.recordId} as="span" />,
                                <TruncatedMachineValue key="digest" value={tombstone.originalDigest} as="span" />,
                                tombstone.deletedBy ? personName(tombstone.deletedBy) : false,
                                <DateText key="deleted" value={tombstone.deletedAt} withTime />,
                              ]}
                            />
                          )}
                          body={<WrittenText color="secondary">{t("dsr.reasonValue", { value: tombstone.deletionReason })}</WrittenText>}
                        />
                      )}
                    />
                  ))}
                </Rows>
              </TightStack>
            )}

            {erasureRetainedItems.length > 0 && (
              <TightStack>
                <Heading level={3}>{t("dsr.retainedWithBasis")}</Heading>
                <Rows aria-label={t("dsr.retainedItems")}>
                  {erasureRetainedItems.map((item) => {
                    const hasLegalHold = item.holdBlockers.some((blocker) => blocker.kind === "legal_hold");
                    const holdersSummary = summarizeHolders(item.holdBlockers);
                    return (
                      <ListItem
                        key={item.id}
                        align="first-line"
                        label={(
                          <InlineRow>
                            <Text weight="semibold">{t(EVIDENCE_CLASS_KEYS[item.evidenceClass])}</Text>
                            {hasLegalHold ? (
                              <LifecycleText kind="dsr_retention" state="active_hold" />
                            ) : (
                              <StatusMark form="plain" label={t("dsr.retainedUnderBasis")} />
                            )}
                          </InlineRow>
                        )}
                        description={(
                          <ItemLines
                            supporting={(
                              <InlineFacts
                                items={[
                                  <TruncatedMachineValue key="record" value={item.recordId} as="span" />,
                                  <TruncatedMachineValue key="digest" value={item.originalDigest} as="span" />,
                                  holdersSummary ?? false,
                                  item.recordedBy ? personName(item.recordedBy) : false,
                                  <DateText key="recorded" value={item.recordedAt} withTime />,
                                ]}
                              />
                            )}
                            body={<WrittenText>{t("dsr.basisValue", { value: item.legalBasis })}</WrittenText>}
                          />
                        )}
                      />
                    );
                  })}
                </Rows>
              </TightStack>
            )}

            <DsrKeptAccounts access={access} request={request} onAccessChange={onAccessChange} />

            {erasureTombstones.length === 0 && erasureRetainedItems.length === 0 && (
              <Text color="secondary">{t("dsr.nothingErased")}</Text>
            )}
          </ContentStack>

          {canExecuteErasure && (
            <DsrErasureDrawer
              isOpen={erasureOpen}
              access={access}
              allowedClasses={allowedErasureClasses}
              request={request}
              onClose={() => setErasureOpen(false)}
              onExecuted={(message) => {
                setErasureOpen(false);
                toast.done(message);
                invalidateRetentionRunQueries(queryClient, access);
                void Promise.all([
                  queryClient.invalidateQueries({ queryKey: dsrKeys.detail(access, request.id) }),
                  queryClient.invalidateQueries({ queryKey: dsrKeys.lists(access) }),
                ]);
              }}
              onAccessChange={onAccessChange}
            />
          )}
        </Region>
      )}

      <Region title={t("dsr.retentionAndAudit")} meta={meta}>
        <ContentStack>
          <Facts placement="page">
            <MetadataListItem label={t("dsr.retentionRule")}>
              {retentionText}
            </MetadataListItem>
            <MetadataListItem label={t("dsr.dataState")}>
              {request.anonymisedAt ? (
                <StatusMark
                  form="done"
                  label={t("dsr.anonymized")}
                  detail={<DateText value={request.anonymisedAt} />}
                />
              ) : closed ? (
                canReadRequesterDetails && !hasIdentifyingValues(request.requesterDetails) ? (
                  <StatusMark form="plain" label={t("dsr.noIdentifyingDetails")} />
                ) : (
                  <StatusMark form="progress" label={t("dsr.retainedUntilAnonymized")} />
                )
              ) : (
                <StatusMark form="progress" label={t("dsr.activeRequest")} />
              )}
            </MetadataListItem>
            <MetadataListItem label={request.anonymisedAt ? t("dsr.anonymizedBy") : t("dsr.loggedBy")}>
              <Person person={request.anonymisedAt ? request.anonymisedBy : request.createdBy} />
            </MetadataListItem>
          </Facts>

          <TightStack>
            {pageFailed && (
              <PageFailure
                kind="load"
                title={t("dsr.olderEventsFailed")}
                description={t("dsr.retryEvents")}
                action={<RetryButton onClick={() => void eventsQuery.refetch()} />}
              />
            )}
            {events.length === 0 && !pageFailed ? (
              <EmptyState variant="first-use">{t("dsr.noEvents")}</EmptyState>
            ) : (
              <ContentStack>
                {events.length > 0 && (
                  <Timeline aria-label={t("dsr.auditTrail")}>
                    {events.map((event) => (
                      <AuditEventRow key={event.id} event={event} />
                    ))}
                  </Timeline>
                )}
                {(pageNumber > 1 || nextBefore !== null) && (
                  <Pager
                    label={t("dsr.auditPages")}
                    page={pageNumber}
                    pageSize={REGISTER_PAGE_SIZE}
                    totalItems={totalEvents}
                    hasMore={nextBefore !== null}
                    onChange={handlePageChange}
                  />
                )}
              </ContentStack>
            )}
          </TightStack>
        </ContentStack>
      </Region>
    </>
  );
}
