// Per-check independent review dispositions, historical snapshots & follow-up threads (IAN-13).
// External security review finding/report/retest tracking is separate from this surface.
import { Badge, type BadgeVariant } from "@astryxdesign/core/Badge";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import { Collapsible } from "@astryxdesign/core/Collapsible";
import { Divider } from "@astryxdesign/core/Divider";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon, type IconName } from "@astryxdesign/core/Icon";
import { Link } from "@astryxdesign/core/Link";
import { List, ListItem } from "@astryxdesign/core/List";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Selector, type SelectorOptionData } from "@astryxdesign/core/Selector";
import { Spinner } from "@astryxdesign/core/Spinner";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import { ApiError, loadSession, type Check, type Observation, type WorkspaceAccess } from "./api";
import {
  acknowledgementMatchesAccess,
  createReviewFollowUp,
  createReviewRequestId,
  loadCheckReview,
  loadReviewedEvidenceRevision,
  recordReviewDisposition,
  resolveReviewFollowUp,
  respondToReviewFollowUp,
  ReviewApiError,
  reviewMatchesAccess,
  safeExternalReferenceHref,
  type FollowUpStatus,
  type ParsedMutationResult,
  type RecordedDisposition,
  type ReviewDisposition,
  type ReviewedEvidenceReceipt,
  type ReviewFollowUp,
  type ReviewResponse,
} from "./auditorReviewApi";
import { CheckResult, CheckTimestamp } from "./WorkspaceOverview";
import "./auditor-review.css";

const dispositionSpecs: Record<
  ReviewDisposition,
  { label: string; icon: IconName; variant: BadgeVariant }
> = {
  pending_review: { label: "Pending review", icon: "clock", variant: "neutral" },
  accepted: { label: "Accepted", icon: "checkDouble", variant: "green" },
  follow_up_requested: { label: "Follow-up requested", icon: "info", variant: "blue" },
  exception_noted: { label: "Exception noted", icon: "warning", variant: "purple" },
};

const followUpSpecs: Record<
  FollowUpStatus,
  { label: string; icon: IconName; variant: BadgeVariant }
> = {
  open: { label: "Open", icon: "clock", variant: "orange" },
  responded: { label: "Responded", icon: "info", variant: "blue" },
  resolved: { label: "Resolved", icon: "check", variant: "neutral" },
  superseded: { label: "Superseded", icon: "stop", variant: "neutral" },
};

const dispositionChoices: ReadonlyArray<{
  value: RecordedDisposition;
  label: string;
  description: string;
}> = [
  {
    value: "accepted",
    label: "Accepted",
    description: "Evidence supports the control for this revision.",
  },
  {
    value: "follow_up_requested",
    label: "Follow-up requested",
    description: "Additional clarification or supporting reference is needed before acceptance.",
  },
  {
    value: "exception_noted",
    label: "Exception noted",
    description: "Reviewed with a documented exception explained in the rationale.",
  },
];

const wholeCheckScope = "__whole_check__";

type ReviewLoadState =
  | { kind: "loading" }
  | { kind: "ready"; review: ReviewResponse; loadedAt: string; refreshError?: string }
  | { kind: "unavailable" }
  | { kind: "forbidden" }
  | { kind: "error"; acknowledgedBeforeError?: boolean };

type WriteOutcome = "applied" | "committed_refresh_failed" | "failed";

export type ReviewNotFoundScope =
  | { kind: "review" }
  | { kind: "snapshot"; digest: string };

export type ConfirmedReview404 = ReviewNotFoundScope & {
  navRevision: number;
};

type SnapshotState =
  | { kind: "loading"; digest: string }
  | { kind: "ready"; receipt: ReviewedEvidenceReceipt }
  | { kind: "error"; digest: string; message: string };

type ActionFeedback =
  | {
      kind: "conflict";
      message: string;
      currentRevisionDigest?: string;
      refreshEvidence?: boolean;
    }
  | { kind: "error"; message: string }
  | { kind: "info"; message: string }
  | { kind: "success"; message: string };

type RequestTracker = {
  id: string;
  attempts: number;
};

export function ReviewDispositionBadge({ disposition }: { disposition: ReviewDisposition }) {
  const spec = dispositionSpecs[disposition];
  return (
    <Badge
      className={`review-badge review-badge-${disposition}`}
      variant={spec.variant}
      icon={<Icon icon={spec.icon} />}
      label={<span className="review-badge-label">{spec.label}</span>}
    />
  );
}

export function FollowUpStatusBadge({ status }: { status: FollowUpStatus }) {
  const spec = followUpSpecs[status];
  return (
    <Badge
      className={`review-badge followup-badge-${status}`}
      variant={spec.variant}
      icon={<Icon icon={spec.icon} />}
      label={<span className="review-badge-label">{spec.label}</span>}
    />
  );
}

function sameSession(current: WorkspaceAccess, next: WorkspaceAccess) {
  return current.workspaceId === next.workspaceId
    && current.memberId === next.memberId
    && current.role === next.role;
}

function nextAttempt(ref: { current: RequestTracker | undefined }): RequestTracker {
  if (!ref.current) {
    ref.current = { id: createReviewRequestId(), attempts: 1 };
  } else {
    ref.current = { id: ref.current.id, attempts: ref.current.attempts + 1 };
  }
  return ref.current;
}

function describeWriteError(error: unknown, fallback: string): ActionFeedback {
  if (error instanceof ReviewApiError) {
    if (error.status === 409 && error.code === "revision_changed") {
      return {
        kind: "conflict",
        message: "The check evidence changed since this review was loaded. Reload the latest revision before saving.",
        currentRevisionDigest: error.currentRevisionDigest,
        refreshEvidence: true,
      };
    }
    if (error.status === 409 && error.code === "follow_up_resolved") {
      return {
        kind: "conflict",
        message: "This follow-up request is already resolved. Reload to view the latest review state.",
      };
    }
    if (error.status === 409 && error.code === "idempotency_conflict") {
      return {
        kind: "conflict",
        message: "A previous submission already used this request identifier with different input. Reload the latest review before trying again.",
      };
    }
    if (error.status === 409 && error.code === "review_history_limit") {
      return {
        kind: "conflict",
        message: "This check reached the maximum review history limit (200 entries). Existing open follow-up requests can still be resolved.",
      };
    }
    if (error.status === 403 && error.code === "reviewer_role_required") {
      return {
        kind: "error",
        message: "Only an assigned independent reviewer can perform this action.",
      };
    }
    if (error.status === 403 && error.code === "operator_role_required") {
      return {
        kind: "error",
        message: "Only a workspace operator can post a follow-up response.",
      };
    }
    if (error.status === 403 && error.code === "session_changed") {
      return {
        kind: "error",
        message: "Your active workspace session changed. Reload to verify your access.",
      };
    }
    if (error.status === 403) {
      return {
        kind: "error",
        message: "Your current session does not have permission to save this review update.",
      };
    }
    if (error.status === 404) {
      return {
        kind: "error",
        message: "This check review record is no longer available in your workspace scope.",
      };
    }
    if (error.status === 400 && error.code === "invalid_source_reference") {
      return {
        kind: "error",
        message: "Source reference must be an HTTPS URL (without credentials) or a plain ticket/artifact identifier.",
      };
    }
    if (error.status === 400 && error.code === "invalid_observation") {
      return {
        kind: "error",
        message: "The selected observation does not belong to this check.",
      };
    }
    if (error.status === 400) {
      return {
        kind: "error",
        message: "Review input was rejected. Check required fields and try again.",
      };
    }
  }
  return { kind: "error", message: fallback };
}

function renderFollowUpTargetLabel(
  followUp: ReviewFollowUp,
  currentDigest: string,
  currentObservations: Observation[],
  historicalReceipt?: ReviewedEvidenceReceipt,
) {
  if (followUp.observationId === null || followUp.observationId === undefined) {
    return "Check-wide";
  }
  const sourceObservations = followUp.evidenceRevisionDigest === currentDigest
    ? currentObservations
    : historicalReceipt?.evidence.observations;
  const label = sourceObservations?.find((entry) => entry.id === followUp.observationId)?.label.trim();
  if (label) {
    return (
      <>
        Observation: {label} (<Code size="inherit">{followUp.observationId}</Code>)
      </>
    );
  }
  return (
    <>
      Observation <Code size="inherit">{followUp.observationId}</Code>
    </>
  );
}

function HistoricalSnapshotPanel({
  snapshot,
  onClose,
  onRetry,
}: {
  snapshot: SnapshotState;
  onClose: () => void;
  onRetry: (digest: string) => void;
}) {
  return (
    <section aria-labelledby="historical-snapshot-heading" className="auditor-snapshot-panel">
      <VStack gap={3}>
        <HStack gap={2} justify="between" vAlign="center" wrap="wrap">
          <VStack gap={0.5}>
            <Text as="span" className="auditor-review-eyebrow">Retained receipt</Text>
            <Heading level={4} id="historical-snapshot-heading">Historical evidence snapshot</Heading>
          </VStack>
          <Button label="Close snapshot" variant="ghost" size="sm" onClick={onClose} />
        </HStack>

        {snapshot.kind === "loading" && (
          <Spinner label="Loading historical evidence snapshot" />
        )}

        {snapshot.kind === "error" && (
          <Banner
            status="error"
            role="alert"
            title="Could not load historical evidence snapshot"
            description={snapshot.message}
            endContent={
              <Button
                label="Retry snapshot"
                variant="secondary"
                size="sm"
                onClick={() => onRetry(snapshot.digest)}
              />
            }
          />
        )}

        {snapshot.kind === "ready" && (
          <VStack gap={3}>
            <MetadataList label={{ position: "top" }} orientation="horizontal">
              <MetadataListItem label="Snapshot revision">
                <Code size="inherit" className="auditor-digest">{snapshot.receipt.evidenceRevisionDigest}</Code>
              </MetadataListItem>
              <MetadataListItem label="Recorded outcome">
                <CheckResult status={snapshot.receipt.evidence.status} />
              </MetadataListItem>
              <MetadataListItem label="Repository">
                <Code size="inherit">{snapshot.receipt.evidence.repository}</Code>
              </MetadataListItem>
              <MetadataListItem label="Checked">
                <CheckTimestamp value={snapshot.receipt.evidence.checkedAt} />
              </MetadataListItem>
              {snapshot.receipt.captureDigest && (
                <MetadataListItem label="Capture digest">
                  <Code size="inherit" className="auditor-digest">{snapshot.receipt.captureDigest}</Code>
                </MetadataListItem>
              )}
            </MetadataList>

            <VStack gap={1}>
              <Text as="span" type="supporting" color="secondary" weight="semibold">Rule at review time</Text>
              <Text as="p">{snapshot.receipt.evidence.rule}</Text>
            </VStack>

            <VStack gap={1.5}>
              <Text as="span" type="supporting" color="secondary" weight="semibold">
                Observations in snapshot ({snapshot.receipt.evidence.observations.length})
              </Text>
              {snapshot.receipt.evidence.observations.length > 0 ? (
                <List density="compact" hasDividers edge="flush" listStyle="decimal">
                  {snapshot.receipt.evidence.observations.map((observation) => (
                    <ListItem
                      key={observation.id}
                      align="start"
                      label={<Text as="span" type="label" weight="semibold">{observation.label}</Text>}
                      description={
                        <VStack as="span" gap={1}>
                          <Text as="span" color="secondary" className="auditor-prose">
                            {observation.detail}
                          </Text>
                          <Text as="span" type="supporting" color="secondary" hasTabularNumbers>
                            <CheckTimestamp value={observation.recordedAt} /> · Source <bdi>{observation.source}</bdi>
                          </Text>
                        </VStack>
                      }
                    />
                  ))}
                </List>
              ) : (
                <Text as="p" color="secondary">No observations were recorded in this snapshot.</Text>
              )}
            </VStack>
          </VStack>
        )}
      </VStack>
    </section>
  );
}

function FollowUpCard({
  followUp,
  currentDigest,
  observations,
  historicalReceipt,
  role,
  busy,
  inspectedDigest,
  onInspectSnapshot,
  onRespond,
  onResolve,
}: {
  followUp: ReviewFollowUp;
  currentDigest: string;
  observations: Observation[];
  historicalReceipt?: ReviewedEvidenceReceipt;
  role: WorkspaceAccess["role"];
  busy: boolean;
  inspectedDigest?: string;
  onInspectSnapshot: (digest: string, trigger: HTMLButtonElement | null) => void;
  onRespond: (
    followUpId: string,
    note: string,
    sourceReference: string,
    tracker: RequestTracker,
    onCommitted: () => void,
  ) => Promise<WriteOutcome>;
  onResolve: (
    followUpId: string,
    resolutionNote: string,
    tracker: RequestTracker,
    onCommitted: () => void,
  ) => Promise<WriteOutcome>;
}) {
  const [replyOpen, setReplyOpen] = useState(false);
  const [replyNote, setReplyNote] = useState("");
  const [sourceReference, setSourceReference] = useState("");
  const [resolveOpen, setResolveOpen] = useState(false);
  const [resolutionNote, setResolutionNote] = useState("");
  const replyTriggerRef = useRef<HTMLButtonElement>(null);
  const resolveTriggerRef = useRef<HTMLButtonElement>(null);
  const snapshotTriggerRef = useRef<HTMLButtonElement>(null);
  const replyRequestRef = useRef<RequestTracker | undefined>(undefined);
  const resolveRequestRef = useRef<RequestTracker | undefined>(undefined);

  const targetLabel = renderFollowUpTargetLabel(followUp, currentDigest, observations, historicalReceipt);
  const isActionable = followUp.status === "open" || followUp.status === "responded";
  const isHistoricalDigest = followUp.evidenceRevisionDigest !== currentDigest;

  async function submitReply(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const trimmed = replyNote.trim();
    if (!trimmed || busy) return;
    const tracker = nextAttempt(replyRequestRef);
    const outcome = await onRespond(followUp.id, trimmed, sourceReference.trim(), tracker, () => {
      replyRequestRef.current = undefined;
      setReplyNote("");
      setSourceReference("");
      setReplyOpen(false);
    });
    if (outcome === "applied") {
      window.requestAnimationFrame(() => replyTriggerRef.current?.focus());
    }
  }

  async function submitResolve(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    const tracker = nextAttempt(resolveRequestRef);
    await onResolve(followUp.id, resolutionNote.trim(), tracker, () => {
      resolveRequestRef.current = undefined;
      setResolutionNote("");
      setResolveOpen(false);
    });
  }

  return (
    <li className="auditor-followup-card">
      <VStack gap={3}>
        <HStack gap={2} justify="between" vAlign="center" wrap="wrap">
          <HStack gap={2} vAlign="center" wrap="wrap">
            <FollowUpStatusBadge status={followUp.status} />
            <Badge
              variant="neutral"
              label={targetLabel}
            />
          </HStack>
          <Text as="span" type="supporting" color="secondary" hasTabularNumbers>
            Requested <CheckTimestamp value={followUp.requestedAt} /> by{" "}
            <Code size="inherit" className="auditor-member-id">{followUp.requestedByMemberId}</Code>
          </Text>
        </HStack>

        <Text as="p" className="auditor-prose">{followUp.prompt}</Text>

        <HStack gap={2} justify="between" vAlign="center" wrap="wrap">
          <Text as="p" type="supporting" color="secondary">
            Bound revision:{" "}
            <Code size="inherit" className="auditor-digest">{followUp.evidenceRevisionDigest}</Code>
          </Text>
          {isHistoricalDigest && (
            <Button
              ref={snapshotTriggerRef}
              label={inspectedDigest === followUp.evidenceRevisionDigest ? "Hide snapshot" : "Inspect snapshot"}
              aria-expanded={inspectedDigest === followUp.evidenceRevisionDigest}
              variant="ghost"
              size="sm"
              onClick={() => onInspectSnapshot(followUp.evidenceRevisionDigest, snapshotTriggerRef.current)}
            />
          )}
        </HStack>

        {followUp.responses.length > 0 && (
          <div className="auditor-followup-responses">
            <List density="compact" hasDividers edge="flush">
              {followUp.responses.map((response) => {
                const safeHref = response.sourceReference
                  ? safeExternalReferenceHref(response.sourceReference)
                  : undefined;
                return (
                  <ListItem
                    key={response.id}
                    align="start"
                    label={
                      <HStack as="span" gap={2} wrap="wrap" vAlign="center">
                        <Text as="span" type="label" weight="semibold">Operator response</Text>
                        <Code size="inherit" className="auditor-member-id">{response.authorMemberId}</Code>
                        <Text as="span" type="supporting" color="secondary" hasTabularNumbers>
                          <CheckTimestamp value={response.recordedAt} />
                        </Text>
                      </HStack>
                    }
                    description={
                      <VStack as="span" gap={1}>
                        <Text as="span" color="primary" className="auditor-prose">
                          {response.note}
                        </Text>
                        {response.sourceReference && (
                          <Text as="span" type="supporting" color="secondary">
                            Source reference:{" "}
                            {safeHref ? (
                              <Link
                                href={safeHref}
                                target="_blank"
                                rel="noopener noreferrer"
                                hasUnderline
                                className="auditor-source-link"
                              >
                                {response.sourceReference}
                              </Link>
                            ) : (
                              <Code size="inherit" className="auditor-source-code">
                                {response.sourceReference}
                              </Code>
                            )}
                          </Text>
                        )}
                      </VStack>
                    }
                  />
                );
              })}
            </List>
          </div>
        )}

        {followUp.status === "resolved" && followUp.resolvedAt && (
          <div className="auditor-followup-resolution">
            <VStack gap={1}>
              <Text as="p" type="supporting" color="secondary" hasTabularNumbers>
                Resolved <CheckTimestamp value={followUp.resolvedAt} />
                {followUp.resolvedByMemberId && (
                  <>
                    {" "}by <Code size="inherit" className="auditor-member-id">{followUp.resolvedByMemberId}</Code>
                  </>
                )}
              </Text>
              {followUp.resolutionNote && (
                <Text as="p" type="supporting" className="auditor-prose">{followUp.resolutionNote}</Text>
              )}
            </VStack>
          </div>
        )}

        {followUp.status === "superseded" && (
          <div className="auditor-followup-superseded">
            <Text as="p" type="supporting" color="secondary">
              Superseded by a newer evidence revision. This thread is read-only; open a new follow-up on the current revision if clarification is still needed.
            </Text>
          </div>
        )}

        {isActionable && role === "operator" && !replyOpen && (
          <HStack gap={2} wrap="wrap" className="auditor-action-bar">
            <Button
              ref={replyTriggerRef}
              label={followUp.responses.length > 0 ? "Add follow-up response" : "Respond to follow-up"}
              variant="secondary"
              size="sm"
              isDisabled={busy}
              onClick={() => {
                replyRequestRef.current = { id: createReviewRequestId(), attempts: 0 };
                setReplyOpen(true);
              }}
            />
          </HStack>
        )}

        {isActionable && role === "operator" && replyOpen && (
          <form className="auditor-form-surface" onSubmit={(event) => void submitReply(event)}>
            <VStack gap={3}>
              <TextArea
                label="Operator response"
                description="Share clarification or supporting context. Recorded connector observations remain unchanged."
                value={replyNote}
                onChange={setReplyNote}
                rows={3}
                maxLength={2000}
                isRequired
                isDisabled={busy}
                width="100%"
                hasAutoFocus
              />
              <TextInput
                label="Source reference"
                isOptional
                description="Optional HTTPS URL or change ticket identifier."
                value={sourceReference}
                onChange={setSourceReference}
                placeholder="https://tickets.example.internal/CHG-8841"
                isDisabled={busy}
                width="100%"
              />
              <HStack gap={2} wrap="wrap" className="auditor-action-bar">
                <Button
                  type="submit"
                  label="Post response"
                  size="sm"
                  isLoading={busy}
                  isDisabled={!replyNote.trim() || busy}
                />
                <Button
                  label="Cancel"
                  variant="ghost"
                  size="sm"
                  isDisabled={busy}
                  onClick={() => {
                    replyRequestRef.current = undefined;
                    setReplyOpen(false);
                    window.requestAnimationFrame(() => replyTriggerRef.current?.focus());
                  }}
                />
              </HStack>
            </VStack>
          </form>
        )}

        {isActionable && role === "reviewer" && !resolveOpen && (
          <HStack gap={2} wrap="wrap" className="auditor-action-bar">
            <Button
              ref={resolveTriggerRef}
              label="Mark resolved"
              variant="secondary"
              size="sm"
              isDisabled={busy}
              onClick={() => {
                resolveRequestRef.current = { id: createReviewRequestId(), attempts: 0 };
                setResolveOpen(true);
              }}
            />
          </HStack>
        )}

        {isActionable && role === "reviewer" && resolveOpen && (
          <form className="auditor-form-surface" onSubmit={(event) => void submitResolve(event)}>
            <VStack gap={3}>
              <TextInput
                label="Resolution note"
                isOptional
                description="Optional note confirming how the follow-up was verified."
                value={resolutionNote}
                onChange={setResolutionNote}
                isDisabled={busy}
                width="100%"
                hasAutoFocus
              />
              <HStack gap={2} wrap="wrap" className="auditor-action-bar">
                <Button
                  type="submit"
                  label="Confirm resolution"
                  size="sm"
                  isLoading={busy}
                  isDisabled={busy}
                />
                <Button
                  label="Cancel"
                  variant="ghost"
                  size="sm"
                  isDisabled={busy}
                  onClick={() => {
                    resolveRequestRef.current = undefined;
                    setResolveOpen(false);
                    window.requestAnimationFrame(() => resolveTriggerRef.current?.focus());
                  }}
                />
              </HStack>
            </VStack>
          </form>
        )}
      </VStack>
    </li>
  );
}

export default function AuditorReview({
  checkId,
  access,
  confirmed404,
  onEvidenceSynced,
  onReviewNotFound,
  onAccessChange,
}: {
  checkId: string;
  access: WorkspaceAccess;
  confirmed404?: ConfirmedReview404;
  onEvidenceSynced: (evidence: Check) => void;
  onReviewNotFound: (checkId: string, scope: ReviewNotFoundScope) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { workspaceId, memberId, role } = access;
  const expectedAccess = useMemo<WorkspaceAccess>(
    () => ({ workspaceId, memberId, role }),
    [workspaceId, memberId, role],
  );

  const [state, setState] = useState<ReviewLoadState>(() =>
    confirmed404?.kind === "review" ? { kind: "unavailable" } : { kind: "loading" },
  );
  const [attempt, setAttempt] = useState(0);
  const [busy, setBusy] = useState(false);
  const [feedback, setFeedback] = useState<ActionFeedback>();
  const [snapshot, setSnapshot] = useState<SnapshotState | undefined>(() =>
    confirmed404?.kind === "snapshot"
      ? {
          kind: "error",
          digest: confirmed404.digest,
          message: "This historical evidence snapshot is not retained for the selected revision.",
        }
      : undefined,
  );
  const [loadedReceipts, setLoadedReceipts] = useState<Record<string, ReviewedEvidenceReceipt>>({});

  const [dispositionFormOpen, setDispositionFormOpen] = useState(false);
  const [selectedDisposition, setSelectedDisposition] = useState<RecordedDisposition>("accepted");
  const [rationale, setRationale] = useState("");

  const [followUpFormOpen, setFollowUpFormOpen] = useState(false);
  const [followUpScope, setFollowUpScope] = useState<string>(wholeCheckScope);
  const [followUpPrompt, setFollowUpPrompt] = useState("");

  const dispositionTriggerRef = useRef<HTMLButtonElement>(null);
  const followUpTriggerRef = useRef<HTMLButtonElement>(null);
  const staleBannerSnapshotRef = useRef<HTMLButtonElement>(null);
  const lastSnapshotTriggerRef = useRef<HTMLButtonElement | null>(null);
  const dispositionRequestRef = useRef<RequestTracker | undefined>(undefined);
  const followUpRequestRef = useRef<RequestTracker | undefined>(undefined);
  const receiptCacheRef = useRef<Map<string, ReviewedEvidenceReceipt>>(new Map());
  const snapshotAbortRef = useRef<AbortController | undefined>(undefined);
  const lifetimeRef = useRef<AbortController | null>(null);
  const writeAbortRef = useRef<AbortController | undefined>(undefined);

  useEffect(() => {
    const lifetime = new AbortController();
    lifetimeRef.current = lifetime;
    return () => {
      lifetime.abort();
      writeAbortRef.current?.abort();
      snapshotAbortRef.current?.abort();
    };
  }, []);

  const revalidateSession = useCallback(async (fallbackError?: ApiError): Promise<boolean> => {
    const lifetime = lifetimeRef.current;
    if (!lifetime || lifetime.signal.aborted) return true;
    try {
      const next = await loadSession(AbortSignal.any([lifetime.signal, AbortSignal.timeout(5_000)]));
      if (lifetime.signal.aborted) return true;
      if (!sameSession(expectedAccess, next)) {
        onAccessChange();
        return true;
      }
      if (fallbackError?.status === 401) {
        onAccessChange(fallbackError);
        return true;
      }
      return false;
    } catch (sessionError) {
      if (lifetime.signal.aborted) return true;
      if (sessionError instanceof ApiError && (sessionError.status === 401 || sessionError.status === 403)) {
        onAccessChange(sessionError);
        return true;
      }
      if (fallbackError?.status === 401) {
        onAccessChange(fallbackError);
        return true;
      }
      return false;
    }
  }, [expectedAccess, onAccessChange]);

  const triggerScopeRecheck = useCallback((scope: ReviewNotFoundScope) => {
    snapshotAbortRef.current?.abort();
    setSnapshot(undefined);
    receiptCacheRef.current.clear();
    setLoadedReceipts({});
    setFeedback(undefined);
    dispositionRequestRef.current = undefined;
    followUpRequestRef.current = undefined;
    setDispositionFormOpen(false);
    setFollowUpFormOpen(false);
    setState({ kind: "loading" });
    onReviewNotFound(checkId, scope);
  }, [checkId, onReviewNotFound]);

  const applyLiveReview = useCallback((review: ReviewResponse) => {
    onEvidenceSynced(review.evidence);
    setState({ kind: "ready", review, loadedAt: new Date().toISOString() });
  }, [onEvidenceSynced]);

  const skipInitialReviewFetch = confirmed404?.kind === "review" && attempt === 0;

  useEffect(() => {
    if (skipInitialReviewFetch) return;
    const controller = new AbortController();
    const signal = AbortSignal.any([controller.signal, AbortSignal.timeout(10_000)]);

    void loadCheckReview(checkId, signal).then(
      async (review) => {
        if (controller.signal.aborted) return;
        if (!reviewMatchesAccess(review, expectedAccess, checkId)) {
          const redirected = await revalidateSession();
          if (!controller.signal.aborted && !redirected) {
            setState({ kind: "error" });
          }
          return;
        }
        applyLiveReview(review);
      },
      async (error: unknown) => {
        if (controller.signal.aborted) return;
        if (error instanceof ReviewApiError) {
          if (error.status === 401) {
            await revalidateSession(error);
            return;
          }
          if (error.status === 403) {
            const redirected = await revalidateSession(error);
            if (!controller.signal.aborted && !redirected) {
              setState({ kind: "forbidden" });
            }
            return;
          }
          if (error.status === 404) {
            if (error.code === "route_unmounted") {
              setState({ kind: "unavailable" });
              return;
            }
            triggerScopeRecheck({ kind: "review" });
            return;
          }
        }
        setState((current) =>
          current.kind === "ready"
            ? { ...current, refreshError: "Could not refresh independent review records." }
            : { kind: "error" },
        );
      },
    );

    return () => controller.abort();
  }, [
    checkId,
    expectedAccess,
    attempt,
    skipInitialReviewFetch,
    applyLiveReview,
    revalidateSession,
    triggerScopeRecheck,
  ]);

  const reloadReview = useCallback((alsoRefreshWorkspace = false) => {
    dispositionRequestRef.current = undefined;
    followUpRequestRef.current = undefined;
    setFeedback(undefined);
    if (alsoRefreshWorkspace) {
      onAccessChange();
      return;
    }
    setState((current) => (current.kind === "ready" ? { ...current, refreshError: undefined } : { kind: "loading" }));
    setAttempt((value) => value + 1);
  }, [onAccessChange]);

  const fetchSnapshot = useCallback(async (digest: string) => {
    snapshotAbortRef.current?.abort();
    const cached = receiptCacheRef.current.get(digest);
    if (cached) {
      setLoadedReceipts((current) => (current[digest] === cached ? current : { ...current, [digest]: cached }));
      setSnapshot({ kind: "ready", receipt: cached });
      return;
    }
    const controller = new AbortController();
    snapshotAbortRef.current = controller;
    setSnapshot({ kind: "loading", digest });
    try {
      const receipt = await loadReviewedEvidenceRevision(
        checkId,
        digest,
        AbortSignal.any([controller.signal, AbortSignal.timeout(10_000)]),
      );
      if (controller.signal.aborted) return;
      receiptCacheRef.current.set(digest, receipt);
      setLoadedReceipts((current) => ({ ...current, [digest]: receipt }));
      setSnapshot({ kind: "ready", receipt });
    } catch (error) {
      if (controller.signal.aborted) return;
      if (error instanceof ReviewApiError && (error.status === 401 || error.status === 403)) {
        const redirected = await revalidateSession(error);
        if (redirected || controller.signal.aborted) return;
      }
      if (error instanceof ReviewApiError && error.status === 404) {
        triggerScopeRecheck({ kind: "snapshot", digest });
        return;
      }
      setSnapshot({
        kind: "error",
        digest,
        message: "The archived evidence snapshot could not be retrieved or verified.",
      });
    } finally {
      if (snapshotAbortRef.current === controller) snapshotAbortRef.current = undefined;
    }
  }, [checkId, revalidateSession, triggerScopeRecheck]);

  const inspectedDigest =
    snapshot?.kind === "ready" ? snapshot.receipt.evidenceRevisionDigest : snapshot?.digest;

  const toggleSnapshot = useCallback((digest: string, trigger: HTMLButtonElement | null) => {
    if (inspectedDigest === digest) {
      snapshotAbortRef.current?.abort();
      setSnapshot(undefined);
      window.requestAnimationFrame(() => (trigger ?? lastSnapshotTriggerRef.current)?.focus());
      return;
    }
    lastSnapshotTriggerRef.current = trigger;
    void fetchSnapshot(digest);
  }, [fetchSnapshot, inspectedDigest]);

  const closeSnapshot = useCallback(() => {
    snapshotAbortRef.current?.abort();
    setSnapshot(undefined);
    window.requestAnimationFrame(() => lastSnapshotTriggerRef.current?.focus());
  }, []);

  async function runWrite(
    operation: (signal: AbortSignal) => Promise<ParsedMutationResult>,
    tracker: RequestTracker,
    submittedDigest: string,
    successMessage: string,
    failureFallback: string,
    onCommitted: () => void,
  ): Promise<WriteOutcome> {
    if (busy) return "failed";
    writeAbortRef.current?.abort();
    const controller = new AbortController();
    writeAbortRef.current = controller;
    const signal = AbortSignal.any([controller.signal, AbortSignal.timeout(10_000)]);
    setBusy(true);
    setFeedback(undefined);

    try {
      const result = await operation(signal);
      if (controller.signal.aborted) return "failed";

      if (result.kind === "acknowledged") {
        if (!acknowledgementMatchesAccess(result.acknowledgement, expectedAccess, checkId, tracker.id)) {
          const redirected = await revalidateSession();
          if (!controller.signal.aborted && !redirected) {
            setFeedback({
              kind: "error",
              message: "Returned review acknowledgement did not match your active session. Reload before retrying.",
            });
          }
          return "failed";
        }

        // The submission is already committed server-side; retire it immediately before refreshing GET /review
        // so a follow-up GET failure or Retry can never re-send a duplicate POST.
        onCommitted();

        try {
          const live = await loadCheckReview(checkId, signal);
          if (controller.signal.aborted) return "committed_refresh_failed";
          if (!reviewMatchesAccess(live, expectedAccess, checkId)) {
            const redirected = await revalidateSession();
            if (!controller.signal.aborted && !redirected) {
              setState({ kind: "error", acknowledgedBeforeError: true });
            }
            return "committed_refresh_failed";
          }
          applyLiveReview(live);
          setFeedback(
            live.evidenceRevisionDigest !== submittedDigest
              ? {
                  kind: "info",
                  message: `Prior submission was already recorded on revision ${submittedDigest}. Loaded the newer current evidence revision (${live.evidenceRevisionDigest}) before another action.`,
                }
              : { kind: "success", message: successMessage },
          );
          return "applied";
        } catch (refreshFailure) {
          if (controller.signal.aborted) return "committed_refresh_failed";
          if (refreshFailure instanceof ReviewApiError && refreshFailure.status === 404) {
            if (refreshFailure.code === "route_unmounted") {
              setState({ kind: "unavailable" });
              return "committed_refresh_failed";
            }
            triggerScopeRecheck({ kind: "review" });
            return "committed_refresh_failed";
          }
          if (refreshFailure instanceof ReviewApiError && (refreshFailure.status === 401 || refreshFailure.status === 403)) {
            const redirected = await revalidateSession(refreshFailure);
            if (redirected || controller.signal.aborted) return "committed_refresh_failed";
            if (refreshFailure.status === 403) {
              setState({ kind: "forbidden" });
              return "committed_refresh_failed";
            }
          }
          // Block all mutation controls until GET /api/checks/{id}/review recovers via Retry.
          snapshotAbortRef.current?.abort();
          setSnapshot(undefined);
          setState({ kind: "error", acknowledgedBeforeError: true });
          return "committed_refresh_failed";
        }
      }

      if (!reviewMatchesAccess(result.response, expectedAccess, checkId)) {
        const redirected = await revalidateSession();
        if (!controller.signal.aborted && !redirected) {
          setFeedback({
            kind: "error",
            message: "Returned review identity did not match your active session. Reload before retrying.",
          });
        }
        return "failed";
      }

      onCommitted();

      if (result.response.evidenceRevisionDigest !== submittedDigest) {
        try {
          const live = await loadCheckReview(checkId, signal);
          if (controller.signal.aborted) return "committed_refresh_failed";
          if (!reviewMatchesAccess(live, expectedAccess, checkId)) {
            const redirected = await revalidateSession();
            if (!controller.signal.aborted && !redirected) {
              setState({ kind: "error", acknowledgedBeforeError: true });
            }
            return "committed_refresh_failed";
          }
          applyLiveReview(live);
          setFeedback({
            kind: "info",
            message: `Submission recorded on revision ${submittedDigest}. Loaded the newer current evidence revision (${live.evidenceRevisionDigest}) before another action.`,
          });
          return "applied";
        } catch (refreshFailure) {
          if (controller.signal.aborted) return "committed_refresh_failed";
          if (refreshFailure instanceof ReviewApiError && refreshFailure.status === 404) {
            if (refreshFailure.code === "route_unmounted") {
              setState({ kind: "unavailable" });
              return "committed_refresh_failed";
            }
            triggerScopeRecheck({ kind: "review" });
            return "committed_refresh_failed";
          }
          if (refreshFailure instanceof ReviewApiError && (refreshFailure.status === 401 || refreshFailure.status === 403)) {
            const redirected = await revalidateSession(refreshFailure);
            if (redirected || controller.signal.aborted) return "committed_refresh_failed";
            if (refreshFailure.status === 403) {
              setState({ kind: "forbidden" });
              return "committed_refresh_failed";
            }
          }
          snapshotAbortRef.current?.abort();
          setSnapshot(undefined);
          setState({ kind: "error", acknowledgedBeforeError: true });
          return "committed_refresh_failed";
        }
      }

      applyLiveReview(result.response);
      setFeedback({ kind: "success", message: successMessage });
      return "applied";
    } catch (error) {
      if (controller.signal.aborted) return "failed";
      if (error instanceof ReviewApiError && error.status === 404) {
        triggerScopeRecheck({ kind: "review" });
        return "failed";
      }
      if (error instanceof ReviewApiError && (error.status === 401 || error.status === 403)) {
        const redirected = await revalidateSession(error);
        if (redirected || controller.signal.aborted) return "failed";
      }
      setFeedback(describeWriteError(error, failureFallback));
      return "failed";
    } finally {
      if (writeAbortRef.current === controller) writeAbortRef.current = undefined;
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  async function handleDispositionSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (state.kind !== "ready") return;
    const trimmed = rationale.trim();
    if (!trimmed) return;
    const tracker = nextAttempt(dispositionRequestRef);
    const submittedDigest = state.review.evidenceRevisionDigest;

    const outcome = await runWrite(
      (signal) =>
        recordReviewDisposition(
          checkId,
          {
            workspaceId,
            memberId,
            requestId: tracker.id,
            evidenceRevisionDigest: submittedDigest,
            disposition: selectedDisposition,
            rationale: trimmed,
          },
          signal,
        ),
      tracker,
      submittedDigest,
      "Independent review disposition recorded.",
      "Could not record independent review disposition. Try again.",
      () => {
        dispositionRequestRef.current = undefined;
        setRationale("");
        setDispositionFormOpen(false);
      },
    );

    if (outcome === "applied") {
      window.requestAnimationFrame(() => dispositionTriggerRef.current?.focus());
    }
  }

  async function handleFollowUpSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (state.kind !== "ready") return;
    const trimmed = followUpPrompt.trim();
    if (!trimmed) return;
    const tracker = nextAttempt(followUpRequestRef);
    const submittedDigest = state.review.evidenceRevisionDigest;

    const observationId = followUpScope === wholeCheckScope ? null : followUpScope;
    const outcome = await runWrite(
      (signal) =>
        createReviewFollowUp(
          checkId,
          {
            workspaceId,
            memberId,
            requestId: tracker.id,
            evidenceRevisionDigest: submittedDigest,
            observationId,
            prompt: trimmed,
          },
          signal,
        ),
      tracker,
      submittedDigest,
      "Follow-up request sent to workspace operators.",
      "Could not create follow-up request. Try again.",
      () => {
        followUpRequestRef.current = undefined;
        setFollowUpPrompt("");
        setFollowUpScope(wholeCheckScope);
        setFollowUpFormOpen(false);
      },
    );

    if (outcome === "applied") {
      window.requestAnimationFrame(() => followUpTriggerRef.current?.focus());
    }
  }

  async function handleRespond(
    followUpId: string,
    note: string,
    sourceReference: string,
    tracker: RequestTracker,
    onCommitted: () => void,
  ): Promise<WriteOutcome> {
    if (state.kind !== "ready") return "failed";
    const submittedDigest = state.review.evidenceRevisionDigest;
    return runWrite(
      (signal) =>
        respondToReviewFollowUp(
          checkId,
          followUpId,
          {
            workspaceId,
            memberId,
            requestId: tracker.id,
            evidenceRevisionDigest: submittedDigest,
            note,
            sourceReference: sourceReference || null,
          },
          signal,
        ),
      tracker,
      submittedDigest,
      "Follow-up response recorded.",
      "Could not record follow-up response. Try again.",
      onCommitted,
    );
  }

  async function handleResolve(
    followUpId: string,
    resolutionNote: string,
    tracker: RequestTracker,
    onCommitted: () => void,
  ): Promise<WriteOutcome> {
    if (state.kind !== "ready") return "failed";
    const submittedDigest = state.review.evidenceRevisionDigest;
    return runWrite(
      (signal) =>
        resolveReviewFollowUp(
          checkId,
          followUpId,
          {
            workspaceId,
            memberId,
            requestId: tracker.id,
            evidenceRevisionDigest: submittedDigest,
            resolutionNote: resolutionNote || null,
          },
          signal,
        ),
      tracker,
      submittedDigest,
      "Follow-up request marked resolved.",
      "Could not resolve follow-up request. Try again.",
      onCommitted,
    );
  }

  // Always derive observation options & labels from the same-response review.evidence object.
  const reviewedObservations = state.kind === "ready" ? state.review.evidence.observations : [];
  const observationOptions: SelectorOptionData[] = [
    { value: wholeCheckScope, label: "Whole check (all observations)" },
    ...reviewedObservations.map((observation) => ({
      value: observation.id,
      label: observation.label,
      description: observation.source,
    })),
  ];

  const isReviewer = access.role === "reviewer";
  const hasCurrentRevisionDisposition =
    state.kind === "ready" && state.review.disposition !== "pending_review";
  const activeFollowUpCount =
    state.kind === "ready"
      ? state.review.followUps.filter((item) => item.status === "open" || item.status === "responded").length
      : 0;

  return (
    <VStack as="section" gap={3} aria-labelledby="independent-review-heading" className="auditor-review-section">
      <div className="auditor-review-card">
        <div className="auditor-review-card-header">
          <HStack gap={3} justify="between" vAlign="start" wrap="wrap">
            <VStack gap={1} className="auditor-review-header-title">
              <Text as="span" className="auditor-review-eyebrow">Auditor attestation</Text>
              <Heading level={3} id="independent-review-heading">Independent review</Heading>
              <Text as="p" type="supporting" color="secondary">
                Tracked separately from the automated check outcome and bound to this evidence revision.
              </Text>
            </VStack>
            {state.kind === "ready" && (
              <ReviewDispositionBadge disposition={state.review.disposition} />
            )}
          </HStack>
        </div>

        <VStack gap={4} className="auditor-review-card-body">
          {state.kind === "loading" && (
            <Spinner label="Loading independent review" />
          )}

          {state.kind === "unavailable" && (
            <Banner
              status="info"
              title="Independent review unavailable"
              description="Independent review records are not available for this check in the current scope. Check observations and evidence export remain available."
              endContent={<Button label="Retry" variant="secondary" size="sm" onClick={() => reloadReview(false)} />}
            />
          )}

          {state.kind === "forbidden" && (
            <Banner
              status="warning"
              role="alert"
              title="Independent review access unavailable"
              description="Your current session does not have permission to view independent review records for this check."
            />
          )}

          {state.kind === "error" && (
            <Banner
              status="error"
              role="alert"
              title="Could not load independent review"
              description={
                state.acknowledgedBeforeError
                  ? "Your submission was already acknowledged and retired so it will not be sent again. Reload independent review records before taking another review action."
                  : "Independent review records could not be retrieved. Reload the current review before taking another review action."
              }
              endContent={<Button label="Retry" variant="secondary" size="sm" onClick={() => reloadReview(false)} />}
            />
          )}

          {state.kind === "ready" && (
            <>
              {state.refreshError && (
                <Banner
                  status="warning"
                  role="status"
                  title={state.refreshError}
                  description={<>Showing review state loaded at <CheckTimestamp value={state.loadedAt} />.</>}
                  endContent={<Button label="Retry" variant="secondary" size="sm" onClick={() => reloadReview(false)} />}
                />
              )}

              {feedback?.kind === "conflict" && (
                <Banner
                  status="warning"
                  role="alert"
                  title="Review state conflict"
                  description={
                    <>
                      {feedback.message}
                      {feedback.currentRevisionDigest && (
                        <>
                          {" "}Current digest:{" "}
                          <Code size="inherit" className="auditor-digest">{feedback.currentRevisionDigest}</Code>
                        </>
                      )}
                    </>
                  }
                  endContent={
                    <Button
                      label={feedback.refreshEvidence ? "Reload latest revision" : "Reload review"}
                      variant="secondary"
                      size="sm"
                      onClick={() => reloadReview(false)}
                    />
                  }
                />
              )}

              {feedback?.kind === "error" && (
                <Banner
                  status="error"
                  role="alert"
                  title="Review update could not be saved"
                  description={feedback.message}
                />
              )}

              {feedback?.kind === "info" && (
                <Banner
                  status="info"
                  role="status"
                  title="Current evidence revision reloaded"
                  description={feedback.message}
                />
              )}

              {feedback?.kind === "success" && (
                <Banner
                  status="success"
                  role="status"
                  title={feedback.message}
                />
              )}

              {state.review.currentDisposition
                && state.review.currentDisposition.evidenceRevisionDigest !== state.review.evidenceRevisionDigest && (
                <Banner
                  status="warning"
                  role="status"
                  title="Evidence revision changed since last disposition"
                  description={
                    <>
                      The prior disposition applies to revision{" "}
                      <Code size="inherit" className="auditor-digest">
                        {state.review.currentDisposition.evidenceRevisionDigest}
                      </Code>
                      . Review the current evidence before recording a disposition for this revision.
                    </>
                  }
                  endContent={
                    <Button
                      ref={staleBannerSnapshotRef}
                      label={
                        inspectedDigest === state.review.currentDisposition.evidenceRevisionDigest
                          ? "Hide snapshot"
                          : "Inspect prior snapshot"
                      }
                      aria-expanded={inspectedDigest === state.review.currentDisposition.evidenceRevisionDigest}
                      variant="secondary"
                      size="sm"
                      onClick={() =>
                        toggleSnapshot(
                          state.review.currentDisposition!.evidenceRevisionDigest,
                          staleBannerSnapshotRef.current,
                        )
                      }
                    />
                  }
                />
              )}

              <div className="auditor-review-metadata">
                <MetadataList label={{ position: "top" }} orientation="horizontal">
                  <MetadataListItem label="Check ID">
                    <Code size="inherit" className="auditor-digest">{state.review.checkId}</Code>
                  </MetadataListItem>
                  <MetadataListItem label="Evidence revision">
                    <Code size="inherit" className="auditor-digest">{state.review.evidenceRevisionDigest}</Code>
                  </MetadataListItem>
                  {state.review.currentDisposition && (
                    <MetadataListItem label="Disposition recorded">
                      <CheckTimestamp value={state.review.currentDisposition.recordedAt} />
                    </MetadataListItem>
                  )}
                  {state.review.currentDisposition && (
                    <MetadataListItem label="Reviewer">
                      <Code size="inherit" className="auditor-member-id">
                        {state.review.currentDisposition.reviewerMemberId}
                      </Code>
                    </MetadataListItem>
                  )}
                </MetadataList>
              </div>

              {state.review.currentDisposition ? (
                <div className="auditor-rationale-block">
                  <VStack gap={1}>
                    <Text as="span" type="supporting" color="secondary" weight="semibold">
                      Recorded rationale (Revision {state.review.currentDisposition.revisionNumber})
                    </Text>
                    <Text as="p" className="auditor-prose">
                      {state.review.currentDisposition.rationale}
                    </Text>
                  </VStack>
                </div>
              ) : (
                <Text as="p" color="secondary">
                  {isReviewer
                    ? "No independent disposition has been recorded for this evidence revision yet."
                    : "No independent disposition has been recorded for this evidence revision yet. Awaiting review by an external auditor."}
                </Text>
              )}

              {isReviewer ? (
                dispositionFormOpen ? (
                  <form className="auditor-form-surface" onSubmit={(event) => void handleDispositionSubmit(event)}>
                    <VStack gap={4}>
                      <RadioList
                        label="Independent disposition"
                        description="Bound to the current check ID and evidence revision digest."
                        value={selectedDisposition}
                        onChange={(value) => setSelectedDisposition(value as RecordedDisposition)}
                        isRequired
                        isDisabled={busy}
                        width="100%"
                      >
                        {dispositionChoices.map((choice) => (
                          <RadioListItem
                            key={choice.value}
                            value={choice.value}
                            label={choice.label}
                            description={choice.description}
                            align="first-line"
                          />
                        ))}
                      </RadioList>
                      <TextArea
                        label="Disposition rationale"
                        description="Document what you inspected. Saving creates a new revision and preserves prior history."
                        value={rationale}
                        onChange={setRationale}
                        rows={3}
                        maxLength={2000}
                        isRequired
                        isDisabled={busy}
                        width="100%"
                      />
                      <HStack gap={2} wrap="wrap" className="auditor-action-bar">
                        <Button
                          type="submit"
                          label={hasCurrentRevisionDisposition ? "Save revised disposition" : "Save disposition"}
                          isLoading={busy}
                          isDisabled={!rationale.trim() || busy}
                        />
                        <Button
                          label="Cancel"
                          variant="ghost"
                          isDisabled={busy}
                          onClick={() => {
                            dispositionRequestRef.current = undefined;
                            setDispositionFormOpen(false);
                            window.requestAnimationFrame(() => dispositionTriggerRef.current?.focus());
                          }}
                        />
                      </HStack>
                    </VStack>
                  </form>
                ) : (
                  <HStack gap={2} wrap="wrap" className="auditor-action-bar">
                    <Button
                      ref={dispositionTriggerRef}
                      label={hasCurrentRevisionDisposition ? "Revise disposition" : "Record disposition"}
                      variant="secondary"
                      size="sm"
                      isDisabled={busy}
                      onClick={() => {
                        dispositionRequestRef.current = { id: createReviewRequestId(), attempts: 0 };
                        setSelectedDisposition(state.review.currentDisposition?.disposition ?? "accepted");
                        setRationale("");
                        setDispositionFormOpen(true);
                      }}
                    />
                  </HStack>
                )
              ) : (
                <div className="auditor-readonly-note">
                  <Text as="p" type="supporting" color="secondary">
                    Read-only for operators. Independent dispositions can only be recorded or revised by an assigned reviewer.
                  </Text>
                </div>
              )}

              {state.review.dispositionHistory.length > 0 && (
                <div className="auditor-history-collapsible">
                  <Collapsible
                    defaultIsOpen={false}
                    trigger={
                      <Text as="span" type="label" weight="semibold">
                        Disposition history ({state.review.dispositionHistory.length}{" "}
                        {state.review.dispositionHistory.length === 1 ? "revision" : "revisions"})
                      </Text>
                    }
                  >
                    <List density="compact" hasDividers edge="flush">
                      {state.review.dispositionHistory.map((revision) => (
                        <ListItem
                          key={revision.id}
                          align="start"
                          label={
                            <HStack as="span" gap={2} wrap="wrap" vAlign="center" className="auditor-history-meta">
                              <Text as="span" type="label" weight="semibold" hasTabularNumbers>
                                Revision {revision.revisionNumber}
                              </Text>
                              <ReviewDispositionBadge disposition={revision.disposition} />
                              <Text as="span" type="supporting" color="secondary" hasTabularNumbers>
                                <CheckTimestamp value={revision.recordedAt} />
                              </Text>
                            </HStack>
                          }
                          endContent={
                            <Button
                              label={
                                inspectedDigest === revision.evidenceRevisionDigest
                                  ? "Hide snapshot"
                                  : "Inspect snapshot"
                              }
                              aria-expanded={inspectedDigest === revision.evidenceRevisionDigest}
                              variant="ghost"
                              size="sm"
                              onClick={(event) =>
                                toggleSnapshot(
                                  revision.evidenceRevisionDigest,
                                  event.currentTarget instanceof HTMLButtonElement ? event.currentTarget : null,
                                )
                              }
                            />
                          }
                          description={
                            <VStack as="span" gap={1}>
                              <Text as="span" color="primary" className="auditor-prose">
                                {revision.rationale}
                              </Text>
                              <Text as="span" type="supporting" color="secondary">
                                Reviewer:{" "}
                                <Code size="inherit" className="auditor-member-id">
                                  {revision.reviewerMemberId}
                                </Code>
                                {" · "}Revision digest:{" "}
                                <Code size="inherit" className="auditor-digest">
                                  {revision.evidenceRevisionDigest}
                                </Code>
                              </Text>
                            </VStack>
                          }
                        />
                      ))}
                    </List>
                  </Collapsible>
                </div>
              )}

              {snapshot && (
                <HistoricalSnapshotPanel
                  snapshot={snapshot}
                  onClose={closeSnapshot}
                  onRetry={(digest) => void fetchSnapshot(digest)}
                />
              )}

              <Divider />

              <VStack as="section" gap={3} aria-labelledby="follow-ups-heading">
                <HStack gap={2} justify="between" vAlign="center" wrap="wrap">
                  <VStack gap={0.5}>
                    <Heading level={4} id="follow-ups-heading">Follow-up requests</Heading>
                    <Text as="p" type="supporting" color="secondary" hasTabularNumbers>
                      {state.review.followUps.length === 0
                        ? "No follow-up requests open for this check."
                        : `${activeFollowUpCount} active · ${state.review.followUps.length} total`}
                    </Text>
                  </VStack>
                  {isReviewer && !followUpFormOpen && (
                    <Button
                      ref={followUpTriggerRef}
                      label="Request follow-up"
                      variant="secondary"
                      size="sm"
                      isDisabled={busy}
                      onClick={() => {
                        followUpRequestRef.current = { id: createReviewRequestId(), attempts: 0 };
                        setFollowUpFormOpen(true);
                      }}
                    />
                  )}
                </HStack>

                {isReviewer && followUpFormOpen && (
                  <form className="auditor-form-surface" onSubmit={(event) => void handleFollowUpSubmit(event)}>
                    <VStack gap={3}>
                      <Selector
                        label="Scoped target"
                        description="Pin this follow-up to a specific observation or the entire check."
                        options={observationOptions}
                        value={followUpScope}
                        onChange={setFollowUpScope}
                        isDisabled={busy}
                        width="100%"
                      />
                      <TextArea
                        label="Requested clarification or artifact"
                        description="Workspace operators can reply with source-linked notes without modifying recorded observations."
                        value={followUpPrompt}
                        onChange={setFollowUpPrompt}
                        rows={3}
                        maxLength={2000}
                        isRequired
                        isDisabled={busy}
                        width="100%"
                        hasAutoFocus
                      />
                      <HStack gap={2} wrap="wrap" className="auditor-action-bar">
                        <Button
                          type="submit"
                          label="Send follow-up request"
                          size="sm"
                          isLoading={busy}
                          isDisabled={!followUpPrompt.trim() || busy}
                        />
                        <Button
                          label="Cancel"
                          variant="ghost"
                          size="sm"
                          isDisabled={busy}
                          onClick={() => {
                            followUpRequestRef.current = undefined;
                            setFollowUpFormOpen(false);
                            window.requestAnimationFrame(() => followUpTriggerRef.current?.focus());
                          }}
                        />
                      </HStack>
                    </VStack>
                  </form>
                )}

                {state.review.followUps.length > 0 && (
                  <ul className="auditor-followup-list">
                    {state.review.followUps.map((followUp) => (
                      <FollowUpCard
                        key={followUp.id}
                        followUp={followUp}
                        currentDigest={state.review.evidenceRevisionDigest}
                        observations={reviewedObservations}
                        historicalReceipt={loadedReceipts[followUp.evidenceRevisionDigest]}
                        role={role}
                        busy={busy}
                        inspectedDigest={inspectedDigest}
                        onInspectSnapshot={toggleSnapshot}
                        onRespond={handleRespond}
                        onResolve={handleResolve}
                      />
                    ))}
                  </ul>
                )}
              </VStack>
            </>
          )}
        </VStack>
      </div>
    </VStack>
  );
}
