import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useEffect, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { isAuthError, isNotFoundError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import { clearToasts } from "../ui/feedback";
import { Identifier } from "../ui/Identifier";
import { Facts, InlineFacts, PageFailure, Rows, TightStack } from "../ui/layout";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { Person } from "../ui/Person";
import { PeekSkeleton } from "../ui/states/PageSkeleton";
import { DispositionText } from "../ui/status/DispositionText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WrittenText } from "../ui/WrittenText";
import {
  pinnedControlLabel,
  type TargetDispositionSummary,
  type TargetFollowUpSummary,
} from "./helpers";
import { readAuditControlRevision } from "./transport";
import type { DispositionSelection, SelectedControl } from "./types";

type LoadState =
  | { status: "idle" }
  | { status: "loading"; key: string }
  | { status: "ready"; key: string; control: SelectedControl }
  | { status: "missing"; key: string }
  | { status: "error"; key: string; message: string };

/**
 * Read-only side peek (`InfoDrawer`, DESIGN.md §1.6) inspecting a control register record at the
 * exact revision pinned to an audit engagement. Reviewer disposition & follow-up forms open as a
 * sibling `FormDrawer` owned by `EngagementDetailSheet`, never nested inside this drawer.
 */
export default function ControlInspectDrawer({
  access,
  engagementId,
  target,
  summary,
  isOpen,
  canReview,
  canRespond,
  disposition,
  followUps,
  onClose,
  onRecordDisposition,
  onOpenFollowUpDrawer,
  onViewFollowUpThread,
  onEngagementMissing,
  onAuthFailure,
}: {
  access: WorkspaceAccess;
  engagementId: string;
  target: { controlId: string; revision: number } | null;
  summary?: SelectedControl;
  isOpen: boolean;
  canReview: boolean;
  canRespond: boolean;
  disposition?: TargetDispositionSummary;
  followUps: readonly TargetFollowUpSummary[];
  onClose: () => void;
  onRecordDisposition: (target: DispositionSelection, label: string) => void;
  onOpenFollowUpDrawer: (target: DispositionSelection, label: string) => void;
  onViewFollowUpThread: (followUpId: string) => void;
  onEngagementMissing: () => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const [load, setLoad] = useState<LoadState>({ status: "idle" });
  const [attempt, setAttempt] = useState(0);
  const accessRef = useRef(access);
  accessRef.current = access;
  const onAuthFailureRef = useRef(onAuthFailure);
  onAuthFailureRef.current = onAuthFailure;
  const onEngagementMissingRef = useRef(onEngagementMissing);
  onEngagementMissingRef.current = onEngagementMissing;
  const settledRef = useRef<{ key: string; attempt: number } | null>(null);

  const controlId = target?.controlId ?? null;
  const targetRevision = target?.revision ?? null;
  const requestKey = controlId !== null && targetRevision !== null
    ? `${access.workspaceId}:${access.memberId}:${access.role}:${engagementId}:${controlId}:${targetRevision}`
    : null;

  useEffect(() => {
    if (requestKey) clearToasts();
  }, [requestKey]);

  useEffect(() => {
    if (controlId === null || targetRevision === null || !requestKey) {
      settledRef.current = null;
      setLoad({ status: "idle" });
      return;
    }
    if (!isOpen) return;
    if (settledRef.current?.key === requestKey && settledRef.current.attempt === attempt) return;

    const controller = new AbortController();
    setLoad((current) =>
      current.status === "ready" && current.key === requestKey
        ? current
        : { status: "loading", key: requestKey },
    );

    void readAuditControlRevision(
      accessRef.current,
      engagementId,
      controlId,
      targetRevision,
      withRequestTimeout(controller.signal),
    ).then(
      (response) => {
        if (controller.signal.aborted) return;
        settledRef.current = { key: requestKey, attempt };
        setLoad({ status: "ready", key: requestKey, control: response.control });
      },
      (failure: unknown) => {
        if (controller.signal.aborted) return;
        if (failure instanceof ControlScopeError) {
          onAuthFailureRef.current();
          return;
        }
        if (isAuthError(failure)) {
          onAuthFailureRef.current(failure);
          return;
        }
        if (isNotFoundError(failure)) {
          settledRef.current = { key: requestKey, attempt };
          setLoad({ status: "missing", key: requestKey });
          onEngagementMissingRef.current();
          return;
        }
        settledRef.current = null;
        setLoad({
          status: "error",
          key: requestKey,
          message: "Could not load this pinned control revision.",
        });
      },
    );

    return () => controller.abort();
  }, [attempt, controlId, engagementId, isOpen, requestKey, targetRevision]);

  const control = load.status === "ready" && load.key === requestKey ? load.control : undefined;
  const title = control?.title ?? summary?.title ?? "Pinned control revision";
  const revision = control?.revision ?? target?.revision ?? summary?.revision;
  const subtitle = revision !== undefined ? `Revision ${revision} · Pinned control` : "Pinned control";
  const feedbackTarget: DispositionSelection | undefined = control
    ? { kind: "control", controlId: control.controlId, revision: control.revision }
    : undefined;
  const feedbackLabel = control ? pinnedControlLabel(control) : title;
  const footer = canReview && feedbackTarget ? (
    <>
      <Button
        label="Open follow-up"
        variant="secondary"
        onClick={() => onOpenFollowUpDrawer(feedbackTarget, feedbackLabel)}
      />
      <Button
        label="Record disposition"
        variant="primary"
        onClick={() => onRecordDisposition(feedbackTarget, feedbackLabel)}
      />
    </>
  ) : undefined;

  return (
    <InfoDrawer
      title={title}
      subtitle={subtitle}
      isOpen={isOpen && Boolean(target)}
      onClose={onClose}
      wholeTimes
      footer={footer}
    >
      {(!requestKey || load.status === "idle" || (load.status === "loading" && load.key === requestKey)) && (
        <PeekSkeleton label="Loading pinned control revision" />
      )}

      {load.status === "missing" && load.key === requestKey && (
        <EmptyState
          isCompact
          headingLevel={3}
          title="Control revision unavailable"
          description="This pinned control revision could not be found in your current scope."
        />
      )}

      {load.status === "error" && load.key === requestKey && (
        <PageFailure
          kind="load"
          title={load.message}
          onRetry={() => setAttempt((value) => value + 1)}
        />
      )}

      {control && (
        <>
          <PeekBlock title="Revision details">
            <Facts placement="stack" aria-label="Pinned control details">
              <MetadataListItem label="Applicability">
                <Text>{control.applicability === "excluded" ? "Excluded" : "Applicable"}</Text>
              </MetadataListItem>
              <MetadataListItem label="Owner">
                <Person person={control.owner} inline />
              </MetadataListItem>
              <MetadataListItem label="Next review">
                <DateText value={control.nextReviewOn} />
              </MetadataListItem>
              <MetadataListItem label="Revised">
                <DateText value={control.revisedAt} withTime />
              </MetadataListItem>
              <MetadataListItem label="Revision fingerprint">
                <Identifier value={control.revisionDigest} label="control revision fingerprint" />
              </MetadataListItem>
            </Facts>
          </PeekBlock>

          <PeekBlock title="Objective">
            <WrittenText>{control.objective}</WrittenText>
          </PeekBlock>

          <PeekBlock title="Scope">
            <WrittenText>{control.scope}</WrittenText>
          </PeekBlock>

          {control.applicabilityRationale && (
            <PeekBlock title="Applicability rationale">
              <WrittenText>{control.applicabilityRationale}</WrittenText>
            </PeekBlock>
          )}

          <PeekBlock title="Reviewer feedback">
            <TightStack>
              {disposition ? (
                <>
                  <DispositionText
                    disposition={disposition.disposition}
                    reviewer={disposition.reviewerName}
                  />
                  <Text type="supporting" color="secondary">
                    Recorded <DateText value={disposition.recordedAt} withTime />
                  </Text>
                  {disposition.rationale && (
                    <WrittenText color="secondary">{disposition.rationale}</WrittenText>
                  )}
                </>
              ) : (
                <DispositionText disposition="pending_review" />
              )}
            </TightStack>

            {followUps.length > 0 && (
              <Rows kind="log" aria-label="Control follow-ups">
                {followUps.map((item) => (
                  <ListItem
                    key={item.id}
                    align="start"
                    label={
                      <LifecycleText
                        kind="follow_up"
                        state={item.resolved ? "resolved" : "open"}
                      />
                    }
                    description={
                      <TightStack>
                        <InlineFacts
                          items={[
                            item.authorName ?? undefined,
                            <DateText value={item.recordedAt} withTime />,
                            item.replyCount > 0
                              ? (item.replyCount === 1 ? "1 reply" : `${item.replyCount} replies`)
                              : undefined,
                          ]}
                        />
                        {item.prompt && <WrittenText>{item.prompt}</WrittenText>}
                      </TightStack>
                    }
                    endContent={
                      <Button
                        label={canRespond && !item.resolved ? "Respond" : "Open thread"}
                        variant="ghost"
                        onClick={() => onViewFollowUpThread(item.id)}
                      />
                    }
                  />
                ))}
              </Rows>
            )}
          </PeekBlock>
        </>
      )}
    </InfoDrawer>
  );
}
