import { Trans, useTranslation } from "react-i18next";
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
import { Actions, ContentStack, DividerRows, InlineFacts, InlineRow, TightStack } from "../ui/layout";
import { useUnsavedText } from "../ui/overlay/useUnsavedText";
import { StatusMark } from "../ui/status/StatusMark";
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
  const { t } = useTranslation("audit-review");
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

  const hasText = (replyOpen && Boolean(replyNote.trim() || sourceReference.trim())) || (resolveOpen && resolutionNote.trim() !== "");
  const unsaved = useUnsavedText(hasText, t("followUpRequests"), { isSaving: hasText && busy });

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
      {unsaved.dialog}
      <TightStack>
        <InlineRow>
          <Text weight="semibold"><FollowUpTargetText target={target} isTitle /></Text>
          <StatusMark form={followUp.status === "resolved" ? "done" : followUp.status === "superseded" ? "plain" : "progress"} label={t(followUp.status)} />
        </InlineRow>
        <InlineFacts
          items={[
            <InlineRow key="by" as="span">
              <Text as="span" type="supporting" color="secondary">{t("requestedBy")}</Text>
              {people(followUp.requestedBy)}
            </InlineRow>,
            <CheckTimestamp key="at" value={followUp.requestedAt} />,
          ]}
        />
      </TightStack>

      <WrittenText as="p">{followUp.prompt}</WrittenText>

      <InlineRow justify="between">
        <Text as="p" color="secondary">
          {isHistoricalDigest
            ? t("boundToAnEarlierRevisionOfThisEvidence")
            : t("boundToTheCurrentRevisionOfThisEvidence")}
        </Text>
        {isHistoricalDigest && (
          <Button
            ref={snapshotTriggerRef}
            label={inspectedDigest === followUp.evidenceRevisionDigest ? t("hideSnapshot") : t("inspectSnapshot")}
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
              <Trans ns="audit-review" i18nKey={followUp.resolvedBy ? "resolvedBy" : "resolvedOn"}
                components={{ date: <CheckTimestamp value={followUp.resolvedAt} /> }} />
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
          {t("supersededByANewerEvidenceRevisionThisThread")}
        </Text>
      )}

      {isActionable && role === "operator" && responds && !replyOpen && (
        <Actions stretchBelow="narrow">
          <Button
            ref={replyTriggerRef}
            label={followUp.responses.length > 0 ? t("addFollowUpResponse") : t("respondToFollowUp")}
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
                label={t("operatorResponse")}
                labelTooltip={t("shareClarificationOrSupportingContextRecordedConnectorObservations")}
                value={replyNote}
                onChange={setReplyNote}
                rows={3}
                maxLength={TEXT_MAX}
                isRequired
                isDisabled={busy}
                hasAutoFocus
              />
              <TextInput
                label={t("sourceReferenceText")}
                isOptional
                labelTooltip={t("optionalHTTPSURLOrChangeTicketIdentifier")}
                value={sourceReference}
                onChange={setSourceReference}
                placeholder={t("ticketExample")}
                isDisabled={busy}
              />
            </FormLayout>
            <Actions stretchBelow="narrow">
              <Button
                type="submit"
                label={t("postResponse")}
                isLoading={busy}
                isDisabled={!replyNote.trim() || busy}
              />
              <Button
                label={t("cancel")}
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
            label={t("markResolved")}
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
                label={t("resolutionNote")}
                isOptional
                value={resolutionNote}
                onChange={setResolutionNote}
                isDisabled={busy}
                hasAutoFocus
              />
            </FormLayout>
            <Actions stretchBelow="narrow">
              <Button
                type="submit"
                label={t("confirmResolution")}
                isLoading={busy}
                isDisabled={busy}
              />
              <Button
                label={t("cancel")}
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
