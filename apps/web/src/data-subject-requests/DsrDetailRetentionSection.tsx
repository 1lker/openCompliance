import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { keepPreviousData, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { useStableRequestId } from "../audit-engagements/useStableRequestId";
import { readableEvidenceClasses } from "../evidence-retention/classScope";
import { invalidateRetentionRunQueries } from "../evidence-retention/queries";
import { EVIDENCE_CLASS_LABELS, formatHolders } from "../evidence-retention/types";
import { ApiError, apiErrorCode, isAuthError } from "../shared/apiError";
import { codePointLength } from "../shared/decoders";
import { REGISTER_PAGE_SIZE, RETENTION_RECORD_ID_MAX, TEXT_MAX } from "../shared/limits";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { formatDate } from "../ui/format";
import {
  ContentStack,
  Facts,
  InlineFact,
  InlineFacts,
  InlineRow,
  ItemLines,
  PageFailure,
  Region,
  Rows,
  TightStack,
  TruncatedMachineValue,
} from "../ui/layout";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { Person, personName } from "../ui/Person";
import { Pager } from "../ui/states";
import { LifecycleText } from "../ui/status/LifecycleText";
import { StatusMark } from "../ui/status/StatusMark";
import { truncateMiddle } from "../ui/truncate";
import { WrittenText } from "../ui/WrittenText";
import {
  dsrBlockedItemsFromError,
  dsrErrorMessage,
  dsrKeys,
  executeDsrErasure,
  hasPrivacyAccess,
  readDataSubjectRequestEventPage,
} from "./api";
import { DsrErasureTargetField } from "./DsrErasureTargetField";
import { hasIdentifyingValues, isDsrClosed } from "./format";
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

const EVIDENCE_CLASS_OPTIONS: Array<{ value: DsrEvidenceClass; label: string }> = [
  { value: "connector_receipts", label: EVIDENCE_CLASS_LABELS.connector_receipts },
  { value: "uploaded_documents", label: EVIDENCE_CLASS_LABELS.uploaded_documents },
  { value: "people_records", label: EVIDENCE_CLASS_LABELS.people_records },
  { value: "activity_log", label: EVIDENCE_CLASS_LABELS.activity_log },
];

/** Exhaustive human-readable labels for the 12 `dsr_events.kind` values emitted by the API. */
const EVENT_LABELS: Record<DsrEventKind, string> = {
  created: "Request logged",
  edited: "Request details edited",
  owner_changed: "Owner changed",
  identity_updated: "Identity verification updated",
  clock_paused: "Clock paused for identity verification",
  clock_resumed: "Statutory clock resumed",
  deadline_extended: "Statutory deadline extended",
  workflow_updated: "Workflow progress updated",
  accepted: "Request accepted and system tasks opened",
  system_task_closed: "System remediation task closed",
  closed: "Response recorded and request closed",
  anonymised: "Identifying details anonymized",
  engagement_selected: "Selected for audit engagement",
  engagement_removed: "Removed from audit engagement",
};

function eventTitle(kind: DsrEventKind): string {
  return EVENT_LABELS[kind];
}

function formatEventDetail(detail: string): string {
  return detail.replace(ISO_DATE_IN_TEXT, (iso) => formatDate(iso));
}

function summarizeHolders(blockers: readonly { label: string; reason?: string | null }[]): string | null {
  if (blockers.length === 0) return null;
  if (blockers.length === 1) {
    return `Held by ${formatHolders(blockers)}`;
  }
  return `Held by ${blockers[0]!.label} (+${blockers.length - 1} more)`;
}

function AuditEventRow({ event }: { event: DsrAuditEvent }) {
  return (
    <ListItem
      label={<Text>{eventTitle(event.kind)}</Text>}
      description={(
        <ItemLines>
          <InlineFacts>
            <InlineFact>{event.actor ? personName(event.actor) : "Workspace"}</InlineFact>
            <InlineFact><DateText value={event.occurredAt} withTime /></InlineFact>
          </InlineFacts>
          {event.detail && <WrittenText>{formatEventDetail(event.detail)}</WrittenText>}
        </ItemLines>
      )}
    />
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
  const allowedOptions = useMemo(
    () => EVIDENCE_CLASS_OPTIONS.filter((option) => allowedClasses.includes(option.value)),
    [allowedClasses],
  );
  const defaultEvidenceClass: DsrEvidenceClass = allowedClasses.includes("uploaded_documents")
    ? "uploaded_documents"
    : (allowedClasses[0] ?? "uploaded_documents");

  const [evidenceClass, setEvidenceClass] = useState<DsrEvidenceClass>(defaultEvidenceClass);
  const [recordId, setRecordId] = useState("");
  const [legalBasis, setLegalBasis] = useState("");
  const [blockedItems, setBlockedItems] = useState<readonly DsrErasureBlockedItem[]>([]);
  const [submitted, setSubmitted] = useState(false);
  const [busy, setBusy] = useState(false);
  const [waitingForTarget, setWaitingForTarget] = useState(false);
  const [sessionKey, setSessionKey] = useState(0);
  const [error, setError] = useState("");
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
    setError("");
  }, [defaultEvidenceClass, isOpen, request.id]);

  useEffect(() => () => controllerRef.current?.abort(), []);

  const activeEvidenceClass = allowedClasses.includes(evidenceClass) ? evidenceClass : defaultEvidenceClass;
  const trimmedRecordId = recordId.trim();
  const trimmedLegalBasis = legalBasis.trim();
  const requiresLegalBasis = blockedItems.length > 0;

  const missingTargetMessage = activeEvidenceClass === "people_records"
    ? "Choose a workspace member or enter the people record identifier."
    : activeEvidenceClass === "uploaded_documents"
      ? "Choose an uploaded document version to erase."
      : activeEvidenceClass === "connector_receipts"
        ? "Choose a connector receipt to erase."
        : "Choose an activity log entry to erase.";

  const recordIdError = !trimmedRecordId
    ? missingTargetMessage
    : codePointLength(trimmedRecordId) > RETENTION_RECORD_ID_MAX
      ? `Use up to ${RETENTION_RECORD_ID_MAX} characters.`
      : undefined;

  const legalBasisError = !requiresLegalBasis
    ? undefined
    : !trimmedLegalBasis
      ? "Enter the legal basis for retaining this held record."
      : codePointLength(trimmedLegalBasis) > MAX_LEGAL_BASIS_CHARS
        ? `Use up to ${MAX_LEGAL_BASIS_CHARS.toLocaleString("en")} characters.`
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
    setError("");
  }

  async function submit() {
    setSubmitted(true);
    if (missing || busy) return;
    controllerRef.current?.abort();
    const controller = new AbortController();
    controllerRef.current = controller;
    setBusy(true);
    setError("");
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
        ? "Evidence removed and deletion receipt recorded."
        : result.retainedItems.length > 0 && result.tombstones.length === 0
          ? "Retention legal basis recorded."
          : "Erasure execution completed.";
      onExecuted(message);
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
          setError("This erasure request could not be completed because the server did not list the retained items. Try again.");
          return;
        }
        setBlockedItems(items);
        setSubmitted(false);
        return;
      }
      if (code === "request_id_reused") {
        rotateRequestId();
      }
      setError(dsrErrorMessage(failure, "Could not execute erasure for this record. Check the class and record ID and try again."));
    } finally {
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  return (
    <FormDrawer
      isOpen={isOpen}
      size="wide"
      title="Execute evidence erasure"
      subtitle={`${request.requesterRef} · Removes the selected evidence and keeps a deletion receipt.`}
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel={requiresLegalBasis ? "Record legal basis and execute" : "Execute erasure"}
      isSubmitting={busy}
      isSubmitDisabled={waitingForTarget}
      isDirty={isDirty}
      disabledReason={waitingForTarget ? "Loading document versions." : submitted && missing ? missing : undefined}
      error={error || undefined}
    >
      {blockedItems.length > 0 && (
        <Banner
          status="warning"
          role="status"
          title="Held record — legal basis required to retain"
          description={blockedItems
            .map((item) => `${EVIDENCE_CLASS_LABELS[item.evidenceClass]} (${truncateMiddle(item.recordId)}) is held by: ${formatHolders(item.blockers)}.`)
            .join(" ")}
        />
      )}

      <Selector
        label="Evidence class"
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
        status={submitted && recordIdError ? { type: "error", message: recordIdError } : undefined}
        isDisabled={busy}
        onAccessChange={onAccessChange}
      />

      {requiresLegalBasis && (
        <TextArea
          label="Legal basis for retention"
          description="Record the statutory, regulatory, or legal-hold basis for retaining this held item."
          placeholder="GDPR Art. 17(3)(b) legal obligation / active audit engagement hold"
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

  const meta = totalEvents === 1 ? "1 event" : `${totalEvents} events`;
  const retentionText = settings.retentionDays === null
    ? "Not set"
    : settings.retentionDays === 1
      ? "1 day after closure"
      : `${settings.retentionDays.toLocaleString("en")} days after closure`;

  const erasureTombstones = request.erasureTombstones ?? [];
  const erasureRetainedItems = request.erasureRetainedItems ?? [];
  const isErasureRequest = request.requestTypes.includes("erasure");
  const allowedErasureClasses = useMemo(() => readableEvidenceClasses(access), [access]);
  const canExecuteErasure = isErasureRequest
    && !closed
    && hasPrivacyAccess(access)
    && allowedErasureClasses.length > 0;
  const showErasureSection = isErasureRequest
    && (canExecuteErasure || erasureTombstones.length > 0 || erasureRetainedItems.length > 0);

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
          title="Evidence erasure and legal basis"
          actions={canExecuteErasure ? (
            <Button
              label="Execute erasure"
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
                <Heading level={3} weight="semibold">Removed evidence receipts</Heading>
                <Rows aria-label="Erasure tombstones">
                  {erasureTombstones.map((tombstone) => (
                    <ListItem
                      key={tombstone.id}
                      align="first-line"
                      label={(
                        <InlineRow>
                          <Text weight="semibold">{EVIDENCE_CLASS_LABELS[tombstone.evidenceClass]}</Text>
                          <LifecycleText kind="retention" state="tombstoned" />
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
                          body={<WrittenText color="secondary">Reason: {tombstone.deletionReason}</WrittenText>}
                        />
                      )}
                    />
                  ))}
                </Rows>
              </TightStack>
            )}

            {erasureRetainedItems.length > 0 && (
              <TightStack>
                <Heading level={3} weight="semibold">Retained with recorded legal basis</Heading>
                <Rows aria-label="Retained items with legal basis">
                  {erasureRetainedItems.map((item) => {
                    const hasLegalHold = item.holdBlockers.some((blocker) => blocker.kind === "legal_hold");
                    const holdersSummary = summarizeHolders(item.holdBlockers);
                    return (
                      <ListItem
                        key={item.id}
                        align="first-line"
                        label={(
                          <InlineRow>
                            <Text weight="semibold">{EVIDENCE_CLASS_LABELS[item.evidenceClass]}</Text>
                            {hasLegalHold ? (
                              <LifecycleText kind="retention" state="active_hold" />
                            ) : (
                              <StatusMark form="plain" label="Retained under legal basis" />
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
                            body={<WrittenText>Legal basis: {item.legalBasis}</WrittenText>}
                          />
                        )}
                      />
                    );
                  })}
                </Rows>
              </TightStack>
            )}

            {erasureTombstones.length === 0 && erasureRetainedItems.length === 0 && (
              <Text color="secondary">Nothing erased or retained yet</Text>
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

      <Region title="Retention and audit trail" meta={meta}>
        <ContentStack>
          <Facts placement="page">
            <MetadataListItem label="Retention rule">
              {retentionText}
            </MetadataListItem>
            <MetadataListItem label="Personal data state">
              {request.anonymisedAt ? (
                <StatusMark
                  form="done"
                  label="Anonymized"
                  detail={<DateText value={request.anonymisedAt} />}
                />
              ) : closed ? (
                canReadRequesterDetails && !hasIdentifyingValues(request.requesterDetails) ? (
                  <StatusMark form="plain" label="No identifying details stored" />
                ) : (
                  <StatusMark form="progress" label="Retained until anonymized" />
                )
              ) : (
                <StatusMark form="plain" label="Active request" />
              )}
            </MetadataListItem>
            <MetadataListItem label={request.anonymisedAt ? "Anonymized by" : "Logged by"}>
              <Person person={request.anonymisedAt ? request.anonymisedBy : request.createdBy} />
            </MetadataListItem>
          </Facts>

          <TightStack>
            <Heading level={3} weight="semibold">Audit timeline</Heading>
            {pageFailed && (
              <PageFailure
                kind="load"
                title="Could not load older audit events"
                description="Try loading this page of events again."
                onRetry={() => void eventsQuery.refetch()}
              />
            )}
            {events.length === 0 && !pageFailed ? (
              <Text color="secondary">No audit events recorded yet.</Text>
            ) : (
              <ContentStack>
                {events.length > 0 && (
                  <Rows kind="log" aria-label="Request audit trail">
                    {events.map((event) => (
                      <AuditEventRow key={event.id} event={event} />
                    ))}
                  </Rows>
                )}
                {(pageNumber > 1 || nextBefore !== null) && (
                  <Pager
                    label="Audit trail pages"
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
