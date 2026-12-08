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
import { invalidateRetentionRunQueries } from "../evidence-retention/queries";
import { ApiError, isAuthError } from "../shared/apiError";
import { TEXT_MAX } from "../shared/limits";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { formatDate } from "../ui/format";
import { Identifier } from "../ui/Identifier";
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
  DsrRetentionBlocker,
  DsrSettings,
} from "./types";

const ISO_DATE_IN_TEXT = /\b(\d{4}-\d{2}-\d{2})\b/g;
const MAX_RECORD_ID_CHARS = 256;
const MAX_LEGAL_BASIS_CHARS = TEXT_MAX;

const EVIDENCE_CLASS_LABELS: Record<DsrEvidenceClass, string> = {
  connector_receipts: "Connector receipts",
  uploaded_documents: "Uploaded documents",
  people_records: "People records",
  activity_log: "Activity log",
};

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

function formatBlockers(blockers: readonly DsrRetentionBlocker[]): string {
  return blockers
    .map((blocker) => (blocker.reason ? `${blocker.label} (${blocker.reason})` : blocker.label))
    .join(", ");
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
    ? "Enter the target record ID."
    : [...trimmedRecordId].length > MAX_RECORD_ID_CHARS
      ? `Use up to ${MAX_RECORD_ID_CHARS} characters.`
      : undefined;

  const legalBasisError = !requiresLegalBasis
    ? undefined
    : !trimmedLegalBasis
      ? "Enter the legal basis for retaining this held record."
      : [...trimmedLegalBasis].length > MAX_LEGAL_BASIS_CHARS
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
      if (failure instanceof ApiError && failure.reason === "retention_legal_basis_required") {
        rotateRequestId();
        setBlockedItems(dsrBlockedItemsFromError(failure));
        setSubmitted(false);
        return;
      }
      if (failure instanceof ApiError && failure.reason === "request_id_reused") {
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
            .map((item) => `${EVIDENCE_CLASS_LABELS[item.evidenceClass]} (${item.recordId}) is held by: ${formatBlockers(item.blockers)}.`)
            .join(" ")}
        />
      )}

      <Selector
        label="Evidence class"
        value={evidenceClass}
        options={EVIDENCE_CLASS_OPTIONS}
        onChange={(next) => {
          if (next) handleTargetChange(next as DsrEvidenceClass, recordId);
        }}
        isDisabled={busy}
      />

      <TextInput
        label="Record ID"
        description="Use check ID for connector receipts, documentId:vN for uploaded documents, member:<id> / google_admin:<id> / hr_roster:<provider> for people records, or event ID for activity log."
        placeholder={evidenceClass === "uploaded_documents" ? "12:v1" : evidenceClass === "people_records" ? "member:alex-kim" : "record-id"}
        value={recordId}
        onChange={(next) => handleTargetChange(evidenceClass, next)}
        status={submitted && recordIdError ? { type: "error", message: recordIdError } : undefined}
        isDisabled={busy}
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
    if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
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
              onClick={() => setErasureOpen(true)}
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
                          <MachineText type="supporting">{tombstone.recordId}</MachineText>
                          <LifecycleText kind="retention" state="tombstoned" />
                        </InlineRow>
                      )}
                      description={(
                        <TightStack>
                          <InlineRow>
                            <Text type="supporting" color="secondary">Original digest</Text>
                            <Identifier value={tombstone.originalDigest} label="original digest" />
                          </InlineRow>
                          <InlineRow>
                            {tombstone.deletedBy && <Person person={tombstone.deletedBy} inline />}
                            <Text type="supporting" color="secondary">
                              <DateText value={tombstone.deletedAt} withTime />
                            </Text>
                          </InlineRow>
                          <Text color="secondary">
                            Reason: {tombstone.deletionReason}
                          </Text>
                        </TightStack>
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
                  {erasureRetainedItems.map((item) => (
                    <ListItem
                      key={item.id}
                      align="first-line"
                      label={(
                        <InlineRow>
                          <Text weight="semibold">{EVIDENCE_CLASS_LABELS[item.evidenceClass]}</Text>
                          <MachineText type="supporting">{item.recordId}</MachineText>
                          <LifecycleText kind="retention" state="active_hold" />
                        </InlineRow>
                      )}
                      description={(
                        <TightStack>
                          <Text>Legal basis: {item.legalBasis}</Text>
                          {item.holdBlockers.length > 0 && (
                            <Text type="supporting" color="secondary">
                              Held by: {formatBlockers(item.holdBlockers)}
                            </Text>
                          )}
                          <InlineRow>
                            <Text type="supporting" color="secondary">Original digest</Text>
                            <Identifier value={item.originalDigest} label="original digest" />
                          </InlineRow>
                          <InlineRow>
                            {item.recordedBy && <Person person={item.recordedBy} inline />}
                            <Text type="supporting" color="secondary">
                              <DateText value={item.recordedAt} withTime />
                            </Text>
                          </InlineRow>
                        </TightStack>
                      )}
                    />
                  ))}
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
