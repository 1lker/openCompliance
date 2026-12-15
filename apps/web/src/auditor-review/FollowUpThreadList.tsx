import { Button } from "@astryxdesign/core/Button";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useRef, useState, type FormEvent } from "react";
import type { Observation, WorkspaceAccess } from "../api";
import { type MemberViewer, useMemberPeople } from "../people/useMemberPeople";
import { API_LIMITS, TEXT_MAX } from "../shared/limits";
import { createRequestId } from "../shared/requestId";
import { Actions, ContentStack, DividerRows, InlineRow, TightStack, TimelineEntry } from "../ui/layout";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WrittenText } from "../ui/WrittenText";
import { CheckTimestamp } from "../WorkspaceOverview";
import { MessagePicker } from "./MessageTemplates";
import { FollowUpResponseList } from "./FollowUpResponseList";
import { FollowUpTargetText } from "./FollowUpTargetText";
import { nextAttempt, resolveFollowUpTarget } from "./selectors";
import type {
  RequestTracker,
  ReviewedEvidenceReceipt,
  ReviewFollowUp,
  WriteOutcome,
} from "./types";

function FollowUpCard({
  checkId,
  viewer,
  followUp,
  currentDigest,
  observations,
  historicalReceipt,
  role,
  responds,
  busy,
  inspectedDigest,
  requestedFollowUpId,
  onInspectSnapshot,
  onRespond,
  onResolve,
}: {
  checkId: string;
  viewer: MemberViewer;
  followUp: ReviewFollowUp;
  currentDigest: string;
  observations: Observation[];
  historicalReceipt?: ReviewedEvidenceReceipt;
  role: WorkspaceAccess["role"];
  /** An operator may answer the follow-up: program management. */
  responds: boolean;
  busy: boolean;
  inspectedDigest?: string;
  requestedFollowUpId?: string | null;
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

  const cardRef = useRef<HTMLDivElement>(null);
  const handledDeepLinkRef = useRef<string | null>(null);
  const pendingReplyFocusRef = useRef(false);
  const replyTriggerRef = useRef<HTMLButtonElement>(null);
  const resolveTriggerRef = useRef<HTMLButtonElement>(null);
  const snapshotTriggerRef = useRef<HTMLButtonElement>(null);
  const replyRequestRef = useRef<RequestTracker | undefined>(undefined);
  const resolveRequestRef = useRef<RequestTracker | undefined>(undefined);

  const people = useMemberPeople(viewer);
  const target = resolveFollowUpTarget(followUp, currentDigest, observations, historicalReceipt);
  const isActionable = followUp.status === "open" || followUp.status === "responded";
  const isHistoricalDigest = followUp.evidenceRevisionDigest !== currentDigest;

  useEffect(() => {
    if (requestedFollowUpId !== followUp.id) {
      handledDeepLinkRef.current = null;
      pendingReplyFocusRef.current = false;
      return;
    }
    const deepLinkKey = `${checkId}:${requestedFollowUpId}`;
    if (handledDeepLinkRef.current === deepLinkKey) return;
    handledDeepLinkRef.current = deepLinkKey;
    cardRef.current?.scrollIntoView({ block: "nearest" });
    if (role === "operator" && responds && followUp.status === "open") {
      replyRequestRef.current ??= { id: createRequestId(), attempts: 0 };
      pendingReplyFocusRef.current = true;
      setReplyOpen(true);
    } else {
      cardRef.current?.focus();
    }
  }, [checkId, followUp.id, followUp.status, requestedFollowUpId, responds, role]);

  useEffect(() => {
    if (!replyOpen || !pendingReplyFocusRef.current) return;
    const frame = window.requestAnimationFrame(() => {
      pendingReplyFocusRef.current = false;
      cardRef.current?.querySelector<HTMLTextAreaElement>("textarea")?.focus();
    });
    return () => window.cancelAnimationFrame(frame);
  }, [checkId, replyOpen, requestedFollowUpId]);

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
    <ContentStack
      id={`review-follow-up-${followUp.id}`}
      tabIndex={-1}
      containerRef={cardRef}
    >
      <TimelineEntry
        title={<FollowUpTargetText target={target} isTitle />}
        status={<LifecycleText kind="follow_up" state={followUp.status} />}
        meta={[
          <InlineRow key="by" as="span">
            <Text as="span" type="supporting" color="secondary">Requested by</Text>
            {people(followUp.requestedBy)}
          </InlineRow>,
          <CheckTimestamp key="at" value={followUp.requestedAt} />,
        ]}
      />

      <WrittenText as="p">{followUp.prompt}</WrittenText>

      <InlineRow justify="between">
        <Text as="p" color="secondary">
          {isHistoricalDigest
            ? "Bound to an earlier revision of this evidence."
            : "Bound to the current revision of this evidence."}
        </Text>
        {isHistoricalDigest && (
          <Button
            ref={snapshotTriggerRef}
            label={inspectedDigest === followUp.evidenceRevisionDigest ? "Hide snapshot" : "Inspect snapshot"}
            aria-expanded={inspectedDigest === followUp.evidenceRevisionDigest}
            variant="ghost"
            onClick={() => onInspectSnapshot(followUp.evidenceRevisionDigest, snapshotTriggerRef.current)}
          />
        )}
      </InlineRow>

      <FollowUpResponseList responses={followUp.responses} viewer={viewer} />

      {followUp.status === "resolved" && followUp.resolvedAt && (
        <TightStack>
          <InlineRow>
            <Text as="span" type="supporting" color="secondary" hasTabularNumbers>
              Resolved <CheckTimestamp value={followUp.resolvedAt} />
              {followUp.resolvedBy && " by"}
            </Text>
            {followUp.resolvedBy && people(followUp.resolvedBy)}
          </InlineRow>
          {followUp.resolutionNote && (
            <WrittenText as="p">{followUp.resolutionNote}</WrittenText>
          )}
        </TightStack>
      )}

      {followUp.status === "superseded" && (
        <Text as="p" color="secondary">
          Superseded by a newer evidence revision. This thread is read-only; open a new follow-up on the current revision if clarification is still needed.
        </Text>
      )}

      {isActionable && role === "operator" && responds && !replyOpen && (
        <Actions stretchBelow="narrow">
          <Button
            ref={replyTriggerRef}
            label={followUp.responses.length > 0 ? "Add follow-up response" : "Respond to follow-up"}
            variant="secondary"
            isDisabled={busy}
            onClick={() => {
              replyRequestRef.current = { id: createRequestId(), attempts: 0 };
              setReplyOpen(true);
            }}
          />
        </Actions>
      )}

      {isActionable && role === "operator" && responds && replyOpen && (
        <form onSubmit={(event) => void submitReply(event)}>
          <ContentStack>
            <FormLayout defaultOptionality="required">
              <TextArea
                label="Operator response"
                description="Share clarification or supporting context. Recorded connector observations remain unchanged."
                value={replyNote}
                onChange={setReplyNote}
                rows={3}
                maxLength={TEXT_MAX}
                isRequired
                isDisabled={busy}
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
              />
            </FormLayout>
            <Actions stretchBelow="narrow">
              <Button
                type="submit"
                label="Post response"
                isLoading={busy}
                isDisabled={!replyNote.trim() || busy}
              />
              <Button
                label="Cancel"
                variant="ghost"
                isDisabled={busy}
                onClick={() => {
                  replyRequestRef.current = undefined;
                  setReplyOpen(false);
                  window.requestAnimationFrame(() => replyTriggerRef.current?.focus());
                }}
              />
            </Actions>
          </ContentStack>
        </form>
      )}

      {isActionable && role === "reviewer" && !resolveOpen && (
        <Actions stretchBelow="narrow">
          <Button
            ref={resolveTriggerRef}
            label="Mark resolved"
            variant="secondary"
            isDisabled={busy}
            onClick={() => {
              resolveRequestRef.current = { id: createRequestId(), attempts: 0 };
              setResolveOpen(true);
            }}
          />
        </Actions>
      )}

      {isActionable && role === "reviewer" && resolveOpen && (
        <form onSubmit={(event) => void submitResolve(event)}>
          <ContentStack>
            <FormLayout defaultOptionality="required">
              <MessagePicker value={resolutionNote} onChange={setResolutionNote} busy={busy} limit={API_LIMITS.reviewMessageMax} />
              <TextArea
                maxLength={API_LIMITS.reviewMessageMax}
                label="Resolution note"
                isOptional
                description="Optional note confirming how the follow-up was verified."
                value={resolutionNote}
                onChange={setResolutionNote}
                isDisabled={busy}
                hasAutoFocus
              />
            </FormLayout>
            <Actions stretchBelow="narrow">
              <Button
                type="submit"
                label="Confirm resolution"
                isLoading={busy}
                isDisabled={busy}
              />
              <Button
                label="Cancel"
                variant="ghost"
                isDisabled={busy}
                onClick={() => {
                  resolveRequestRef.current = undefined;
                  setResolveOpen(false);
                  window.requestAnimationFrame(() => resolveTriggerRef.current?.focus());
                }}
              />
            </Actions>
          </ContentStack>
        </form>
      )}
    </ContentStack>
  );
}

export function FollowUpThreadList({
  checkId,
  viewer,
  followUps,
  currentDigest,
  observations,
  loadedReceipts,
  role,
  responds,
  busy,
  inspectedDigest,
  requestedFollowUpId,
  onInspectSnapshot,
  onRespond,
  onResolve,
}: {
  checkId: string;
  viewer: MemberViewer;
  followUps: ReviewFollowUp[];
  currentDigest: string;
  observations: Observation[];
  loadedReceipts: Record<string, ReviewedEvidenceReceipt>;
  role: WorkspaceAccess["role"];
  responds: boolean;
  busy: boolean;
  inspectedDigest?: string;
  requestedFollowUpId?: string | null;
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
  if (followUps.length === 0) return null;
  return (
    <DividerRows>
      {followUps.map((followUp) => (
        <FollowUpCard
          key={followUp.id}
          checkId={checkId}
          viewer={viewer}
          followUp={followUp}
          currentDigest={currentDigest}
          observations={observations}
          historicalReceipt={loadedReceipts[followUp.evidenceRevisionDigest]}
          role={role}
          responds={responds}
          busy={busy}
          inspectedDigest={inspectedDigest}
          requestedFollowUpId={requestedFollowUpId}
          onInspectSnapshot={onInspectSnapshot}
          onRespond={onRespond}
          onResolve={onResolve}
        />
      ))}
    </DividerRows>
  );
}
