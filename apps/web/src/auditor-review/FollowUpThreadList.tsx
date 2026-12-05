import { Button } from "@astryxdesign/core/Button";
import { HStack } from "@astryxdesign/core/HStack";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { useRef, useState, type FormEvent } from "react";
import type { Observation, WorkspaceAccess } from "../api";
import { type MemberViewer, useMemberPeople } from "../people/useMemberPeople";
import { CheckTimestamp } from "../WorkspaceOverview";
import { FollowUpResponseList } from "./FollowUpResponseList";
import { LifecycleText } from "../ui/status/LifecycleText";
import { FollowUpTargetText } from "./FollowUpTargetText";
import { nextAttempt, resolveFollowUpTarget } from "./selectors";
import { createReviewRequestId } from "./transport";
import type {
  RequestTracker,
  ReviewedEvidenceReceipt,
  ReviewFollowUp,
  WriteOutcome,
} from "./types";

function FollowUpCard({
  viewer,
  followUp,
  currentDigest,
  observations,
  historicalReceipt,
  role,
  responds,
  busy,
  inspectedDigest,
  onInspectSnapshot,
  onRespond,
  onResolve,
}: {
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

  const people = useMemberPeople(viewer);
  const target = resolveFollowUpTarget(followUp, currentDigest, observations, historicalReceipt);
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
            <LifecycleText kind="follow_up" state={followUp.status} />
            <FollowUpTargetText target={target} />
          </HStack>
          <HStack as="span" gap={1.5} wrap="wrap" vAlign="center">
            <Text as="span" type="supporting" color="secondary" hasTabularNumbers>
              Requested <CheckTimestamp value={followUp.requestedAt} /> by
            </Text>
            {people(followUp.requestedBy)}
          </HStack>
        </HStack>

        <Text as="p" className="auditor-prose">{followUp.prompt}</Text>

        <HStack gap={2} justify="between" vAlign="center" wrap="wrap">
          <Text as="p" type="supporting" color="secondary">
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
              size="sm"
              onClick={() => onInspectSnapshot(followUp.evidenceRevisionDigest, snapshotTriggerRef.current)}
            />
          )}
        </HStack>

        <FollowUpResponseList responses={followUp.responses} viewer={viewer} />

        {followUp.status === "resolved" && followUp.resolvedAt && (
          <div className="auditor-followup-resolution">
            <VStack gap={1}>
              <HStack as="span" gap={1.5} wrap="wrap" vAlign="center">
                <Text as="span" type="supporting" color="secondary" hasTabularNumbers>
                  Resolved <CheckTimestamp value={followUp.resolvedAt} />
                  {followUp.resolvedBy && " by"}
                </Text>
                {followUp.resolvedBy && people(followUp.resolvedBy)}
              </HStack>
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

        {isActionable && role === "operator" && responds && !replyOpen && (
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

        {isActionable && role === "operator" && responds && replyOpen && (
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

export function FollowUpThreadList({
  viewer,
  followUps,
  currentDigest,
  observations,
  loadedReceipts,
  role,
  responds,
  busy,
  inspectedDigest,
  onInspectSnapshot,
  onRespond,
  onResolve,
}: {
  viewer: MemberViewer;
  followUps: ReviewFollowUp[];
  currentDigest: string;
  observations: Observation[];
  loadedReceipts: Record<string, ReviewedEvidenceReceipt>;
  role: WorkspaceAccess["role"];
  responds: boolean;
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
  if (followUps.length === 0) return null;
  return (
    <ul className="auditor-followup-list">
      {followUps.map((followUp) => (
        <FollowUpCard
          key={followUp.id}
          viewer={viewer}
          followUp={followUp}
          currentDigest={currentDigest}
          observations={observations}
          historicalReceipt={loadedReceipts[followUp.evidenceRevisionDigest]}
          role={role}
          responds={responds}
          busy={busy}
          inspectedDigest={inspectedDigest}
          onInspectSnapshot={onInspectSnapshot}
          onRespond={onRespond}
          onResolve={onResolve}
        />
      ))}
    </ul>
  );
}
