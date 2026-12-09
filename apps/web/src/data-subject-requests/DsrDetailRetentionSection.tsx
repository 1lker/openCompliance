import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Pagination } from "@astryxdesign/core/Pagination";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { keepPreviousData, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { useStableRequestId } from "../audit-engagements/useStableRequestId";
import { PeopleRecordField } from "../evidence-retention/PlaceLegalHoldDrawer";
import { invalidateRetentionRunQueries } from "../evidence-retention/queries";
import { EVIDENCE_CLASS_LABELS, formatHolders } from "../evidence-retention/types";
import { apiErrorCode, isAuthError, type ApiError } from "../shared/apiError";
import { codePointLength } from "../shared/decoders";
import { RETENTION_RECORD_ID_MAX, TEXT_MAX } from "../shared/limits";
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
  MachineText,
  Region,
  Rows,
  TightStack,
} from "../ui/layout";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { Person, personName } from "../ui/Person";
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
  listDataSubjectRequestEvents,
} from "./api";
import { isDsrClosed } from "./format";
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
  closed: "Response recorded and request closed",
  anonymised: "Identifying details anonymised",
  engagement_selected: "Selected for audit engagement",
  engagement_removed: "Removed from audit engagement",
};

function eventTitle(kind: DsrEventKind): string {
  return EVENT_LABELS[kind];
}

function formatEventDetail(detail: string): string {
  return detail.replace(ISO_DATE_IN_TEXT, (iso) => formatDate(iso));
}

function TruncatedMachineValue({ value }: { value: string }) {
  const display = truncateMiddle(value);
  return (
    <MachineText
      as="span"
      type="supporting"
      color="secondary"
      title={display !== value ? value : undefined}
    >
      {display}
    </MachineText>
  );
}

const VISIBLE_INLINE_HOLDERS = 2;

function summarizeHolders(blockers: readonly { label: string; reason?: string | null }[]): string | null {
  if (blockers.length === 0) return null;
  if (blockers.length <= VISIBLE_INLINE_HOLDERS) {
    return `Held by ${formatHolders(blockers)}`;
  }
  const extra = blockers.length - VISIBLE_INLINE_HOLDERS;
  return `Held by ${formatHolders(blockers.slice(0, VISIBLE_INLINE_HOLDERS))} (+${extra} more)`;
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
  request,
  onClose,
  onExecuted,
  onAccessChange,
}: {
  isOpen: boolean;
  access: WorkspaceAccess;
  request: DataSubjectRequestDetail;
  onClose: () => void;
  onExecuted: (message: string) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const [evidenceClass, setEvidenceClass] = useState<DsrEvidenceClass>("uploaded_documents");
  const [recordId, setRecordId] = useState("");
  const [legalBasis, setLegalBasis] = useState("");
  const [blockedItems, setBlockedItems] = useState<readonly DsrErasureBlockedItem[]>([]);
  const [submitted, setSubmitted] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const controllerRef = useRef<AbortController | null>(null);

  useEffect(() => {
    if (!isOpen) return;
    setEvidenceClass("uploaded_documents");
    setRecordId("");
    setLegalBasis("");
    setBlockedItems([]);
    setSubmitted(false);
    setError("");
  }, [isOpen, request.id]);

  useEffect(() => () => controllerRef.current?.abort(), []);

  const trimmedRecordId = recordId.trim();
  const trimmedLegalBasis = legalBasis.trim();
  const requiresLegalBasis = blockedItems.length > 0;

  const recordIdError = !trimmedRecordId
    ? (evidenceClass === "people_records"
      ? "Choose a workspace member or enter the people record identifier."
      : "Enter the target record ID.")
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
    evidenceClass,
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
          targets: [{ evidenceClass, recordId: trimmedRecordId }],
          ...(requiresLegalBasis
            ? {
                retainedLegalBases: [
                  { evidenceClass, recordId: trimmedRecordId, legalBasis: trimmedLegalBasis },
                ],
              }
            : {}),
        },
        controller.signal,
      );
      if (controller.signal.aborted) return;
      rotateRequestId();
      const message = result.tombstones.length > 0 && result.retainedItems.length === 0
        ? "Evidence deleted to digest tombstone"
        : result.retainedItems.length > 0 && result.tombstones.length === 0
          ? "Retention legal basis recorded"
          : "Erasure execution completed";
      onExecuted(message);
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      if (isAuthError(failure)) {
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
      title="Execute evidence erasure"
      subtitle={`${request.requesterRef} · Uses the shared deletion-to-tombstone path.`}
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel={requiresLegalBasis ? "Record legal basis and execute" : "Execute erasure"}
      isSubmitting={busy}
      isDirty={isDirty}
      disabledReason={submitted && missing ? missing : undefined}
      error={error || undefined}
    >
      {blockedItems.length > 0 && (
        <Banner
          status="warning"
          role="status"
          title="Held record — legal basis required to retain"
          description={blockedItems
            .map((item) => `${EVIDENCE_CLASS_LABELS[item.evidenceClass]} (${item.recordId}) is held by: ${formatHolders(item.blockers)}.`)
            .join(" ")}
        />
      )}

      <Selector
        label="Evidence class"
        value={evidenceClass}
        options={EVIDENCE_CLASS_OPTIONS}
        onChange={(next) => {
          if (next) {
            const nextClass = next as DsrEvidenceClass;
            handleTargetChange(nextClass, nextClass === evidenceClass ? recordId : "");
          }
        }}
        isDisabled={busy}
      />

      {evidenceClass === "people_records" ? (
        <PeopleRecordField
          access={access}
          open={isOpen}
          value={recordId}
          onChange={(next) => handleTargetChange(evidenceClass, next)}
          status={submitted && recordIdError ? { type: "error", message: recordIdError } : undefined}
          isDisabled={busy}
          onAccessChange={onAccessChange}
        />
      ) : (
        <TextInput
          label="Record ID"
          description="Use check ID for connector receipts, documentId:vN for uploaded documents, or event ID for activity log."
          placeholder={evidenceClass === "uploaded_documents" ? "12:v1" : "record-id"}
          value={recordId}
          onChange={(next) => handleTargetChange(evidenceClass, next)}
          status={submitted && recordIdError ? { type: "error", message: recordIdError } : undefined}
          isDisabled={busy}
        />
      )}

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
  settings: DsrSettings;
  onAccessChange: (error?: ApiError) => void;
};

/**
 * Retention & audit trail section (unframed, aligned on the left content line): configured
 * retention rule (or "Not set"), personal data anonymisation state, cursor-paged chronological
 * audit trail with the standard Astryx `Pagination` bar, and shared-path evidence erasure
 * tombstones and retained legal bases for erasure requests.
 */
export function DsrDetailRetentionSection({
  access,
  request,
  settings,
  onAccessChange,
}: DsrDetailRetentionSectionProps) {
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const closed = isDsrClosed(request);
  const [cursors, setCursors] = useState<Array<string | null>>([null]);
  const [erasureOpen, setErasureOpen] = useState(false);

  const pageNumber = cursors.length;
  const currentCursor = cursors[pageNumber - 1] ?? null;

  const eventsQuery = useQuery({
    queryKey: dsrKeys.events(access, request.id, currentCursor),
    queryFn: ({ signal }) => listDataSubjectRequestEvents(request.id, currentCursor, signal),
    enabled: currentCursor !== null,
    placeholderData: keepPreviousData,
  });

  const failure = eventsQuery.error;
  useEffect(() => {
    if (isAuthError(failure)) {
      onAccessChange(failure);
    }
  }, [failure, onAccessChange]);

  const events = currentCursor === null ? request.events : (eventsQuery.data?.events ?? request.events);
  const totalEvents = currentCursor === null ? request.eventsTotal : (eventsQuery.data?.total ?? request.eventsTotal);
  const nextBefore = currentCursor === null
    ? request.eventsNextBefore
    : (eventsQuery.data?.nextBefore ?? null);

  const meta = totalEvents === 1 ? "1 event" : `${totalEvents} events`;
  const retentionText = settings.retentionDays === null
    ? "Not set"
    : settings.retentionDays === 1
      ? "1 day after closure"
      : `${settings.retentionDays.toLocaleString("en")} days after closure`;

  const erasureTombstones = request.erasureTombstones ?? [];
  const erasureRetainedItems = request.erasureRetainedItems ?? [];
  const isErasureRequest = request.requestTypes.includes("erasure");
  const canExecuteErasure = isErasureRequest && !closed && hasPrivacyAccess(access);
  const showErasureSection = isErasureRequest
    && (canExecuteErasure || erasureTombstones.length > 0 || erasureRetainedItems.length > 0);

  function handlePageChange(target: number) {
    if (target < pageNumber && pageNumber > 1) {
      setCursors((current) => current.slice(0, Math.max(1, target)));
    } else if (target > pageNumber && nextBefore !== null) {
      setCursors((current) => [...current, nextBefore]);
    }
  }

  return (
    <>
      {showErasureSection && (
        <Region
          title="Evidence erasure and legal basis"
          description="Delete eligible stored evidence to verifiable digest tombstones or record the legal basis for held items."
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
                <Heading level={3}>Deleted to digest tombstones</Heading>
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
                                <TruncatedMachineValue key="record" value={tombstone.recordId} />,
                                <TruncatedMachineValue key="digest" value={tombstone.originalDigest} />,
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
                <Heading level={3}>Retained with recorded legal basis</Heading>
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
                                  <TruncatedMachineValue key="record" value={item.recordId} />,
                                  <TruncatedMachineValue key="digest" value={item.originalDigest} />,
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
              <Text color="secondary">
                No evidence records have been erased or retained with a legal basis under this request yet.
              </Text>
            )}
          </ContentStack>

          {canExecuteErasure && (
            <DsrErasureDrawer
              isOpen={erasureOpen}
              access={access}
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
                  label="Anonymised"
                  detail={<DateText value={request.anonymisedAt} />}
                />
              ) : closed ? (
                <StatusMark form="progress" label="Retained until anonymised" />
              ) : (
                <StatusMark form="plain" label="Active request" />
              )}
            </MetadataListItem>
            <MetadataListItem label="Deadline audit trail">
              Kept permanently
            </MetadataListItem>
            <MetadataListItem label={request.anonymisedAt ? "Anonymised by" : "Logged by"}>
              <Person person={request.anonymisedAt ? request.anonymisedBy : request.createdBy} />
            </MetadataListItem>
          </Facts>

          <TightStack>
            <Heading level={3}>Audit timeline</Heading>
            {currentCursor !== null && eventsQuery.isError && (
              <Banner
                status="warning"
                role="status"
                title={<Heading level={4}>Could not load older audit events</Heading>}
                description="Try loading this page of events again."
                endContent={<Button label="Retry" variant="secondary" onClick={() => void eventsQuery.refetch()} />}
              />
            )}
            {events.length === 0 ? (
              <Text color="secondary">No audit events recorded yet.</Text>
            ) : (
              <ContentStack>
                <Rows kind="log" aria-label="Request audit trail">
                  {events.map((event) => (
                    <AuditEventRow key={event.id} event={event} />
                  ))}
                </Rows>
                {(pageNumber > 1 || nextBefore !== null) && (
                  <Pagination
                    variant="none"
                    label="Audit trail pages"
                    page={pageNumber}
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
